"""Der lokale Server der Oberfläche. Nur Standardbibliothek.

Schutz, nicht verhandelbar:
  - Der Server hört nur auf 127.0.0.1. Anfragen mit fremdem Host-Kopf weist er ab (Schutz vor DNS-Rebinding),
    ebenso Anfragen, die eine fremde Seite auslöst (Origin, Sec-Fetch-Site).
  - Lesen geht mit GET und HEAD. Ändern geht nur mit POST und nur mit dem Geheimnis, das beim Start entsteht
    (tools/ui/bedienung.py). Läuft die Oberfläche im Modus «nur lesen», gibt es keinen Weg, über sie etwas zu ändern.
  - Was echte Angaben zeigen kann (der Akten-Eingang mit den Namen hochgeladener Dateien, der Bildschirm der
    Pseudonymisierung), gibt der Server nur per POST und nur gegen das Geheimnis heraus. Eine hochgeladene Datei nimmt
    er erst an, wenn die Anfrage das Geheimnis trägt. Den Körper einer abgewiesenen Anfrage wertet er nicht aus und behält
    ihn nicht: Er verwirft ihn beim Schliessen der Verbindung (ausklingen), damit die Absage die Gegenseite erreicht.
  - Die Seite lädt nichts von aussen (Content-Security-Policy). Skripte kommen nur aus der eigenen Datei app.js.
  - Rohdateien liefert er als Text oder als Bild aus, nie als HTML. Was aus einer Quelle stammt, wird nicht ausgeführt.
  - Gespeicherte Dokumente der Akte (Abschlussrapport.html) laufen in einem Rahmen ohne Skripte.
  - Die Fall-DB (Werte aus allen Fällen) zeigt nur die bedienbare Oberfläche, und nur gegen das Geheimnis (POST /api/falldb). Im Modus
    «nur lesen» antwortet ihr Weg mit 403: So startet ein Agent die Oberfläche, und die Fall-DB befragt er nur über das Gateway, mit Beleg.
"""
from __future__ import annotations

import json
import mimetypes
import os
import socket
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from tools._html import STIL
from tools.ui import bedienung as bedienung_modul, daten, falldb_seite, fehlerbuch, formulare, paket, seiten, sitzung as sitzung_modul

ORT = Path(__file__).resolve().parent
# Das Zeichen im Reiter des Browsers (favicon.svg) kommt wie Skript und Stil vom eigenen Server: Die CSP erlaubt Bilder nur von hier (img-src 'self')
STATISCH = {"/app.js": ("app.js", "text/javascript; charset=utf-8"), "/app.css": ("app.css", "text/css; charset=utf-8"),
            "/bedienung.css": ("bedienung.css", "text/css; charset=utf-8"), "/favicon.svg": ("favicon.svg", "image/svg+xml")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
CSP_DOKUMENT = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; base-uri 'none'; form-action 'none'"
SEITE = """<!DOCTYPE html>
<html lang="de-CH"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OSINT-Arbeitsplatz</title><link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/basis.css"><link rel="stylesheet" href="/app.css"><link rel="stylesheet" href="/bedienung.css"></head>
<body><a class="sprung" href="#mitte">Zum Inhalt</a>
<div id="rahmen">
<nav id="nav" aria-label="Navigation"></nav>
<div id="haupt"><div id="leiste"></div><header id="kopf"></header>
<div id="mitte" tabindex="-1" role="main"><p class="klein">Die Oberfläche wird geladen …</p></div></div>
<aside id="rand" aria-label="Arbeitsspur und Chat" hidden><section id="spur" aria-label="Arbeitsspur"></section><section id="chatrand" aria-label="Chat" hidden></section></aside>
</div>
<div id="rueckfrage-ebene" hidden></div><div id="ansage" class="nur-text" role="status"></div>
<noscript><p class="banner">Die Oberfläche braucht JavaScript. Es wird nur die eigene Datei app.js geladen, nichts von aussen.</p></noscript>
<script src="/app.js"></script></body></html>
"""
ANSICHTEN = {"uebersicht": ("Fallübersicht", lambda f, a: seiten.uebersicht(f)), "rapport": ("Rapport", lambda f, a: seiten.rapport_seite(f)),
             "indikatoren": ("Indikatoren", lambda f, a: seiten.indikatoren_seite(f)), "indikator": ("Datenblatt", lambda f, a: seiten.datenblatt(f, a)),
             "beleg": ("Beleg", lambda f, a: seiten.beleg_seite(f, a)), "roh": ("Rohdatei", lambda f, a: seiten.roh_seite(f, a)),
             "rohdaten": ("Rohdaten", lambda f, a: seiten.rohdaten_seite(f)), "belege": ("Belege", lambda f, a: seiten.belege_seite(f)),
             "suche": ("Suche", lambda f, a: seiten.suche_seite(f, a)),
             "dokumente": ("Dokumente", lambda f, a: seiten.dokumente_seite(f)), "dokument": ("Dokument", lambda f, a: seiten.dokument_seite(f, a)),
             "ergebnisse": ("Ergebnisse", lambda f, a: seiten.ergebnisse_seite(f))}
OHNE_GEHEIMNIS = ("Diese Anfrage trägt das Geheimnis der Oberfläche nicht. Es wurde nichts geändert. "
                  "Bedienen lässt sich die Oberfläche nur aus dem Browserfenster, das sie beim Start geöffnet hat.")


class Zustand:
    """Die geöffneten Fälle. Eine Sperre hält gleichzeitige Anfragen auseinander."""

    def __init__(self) -> None:
        self.faelle: dict[str, daten.Fall] = {}
        self.sperre = threading.Lock()

    def fall(self, fall_id: str) -> daten.Fall:
        fall = self.faelle.get(fall_id)
        if fall is None or not (fall.pfad / "fall.json").is_file():      # ein Fall kann gelöscht worden sein
            self.faelle.pop(fall_id, None)
            fall = self.faelle[fall_id] = daten.Fall(fall_id)
        return fall


KOERPER = 8 * 1024 * 1024       # grösste Anfrage in JSON. Dateien kommen nicht als JSON, sondern einzeln über /api/hochladen

# Ausklang einer Verbindung, siehe ausklingen()
AUSKLANG_DAUER = 5.0            # Sekunden: so lange nimmt der Server den Rest einer Anfrage höchstens noch entgegen
AUSKLANG_PAUSE = 1.0            # Sekunden: kommt so lange nichts, wartet er nicht weiter
AUSKLANG_MENGE = 2 * bedienung_modul.DATEI_GROESSE     # Bytes: mehr verwirft er nicht


def ausklingen(verbindung: socket.socket) -> None:
    """Beendet eine Verbindung geordnet: das Ende ankündigen, verwerfen, was von der Anfrage noch ankommt, dann erst schliessen.

    Der Grund: Schliesst ein Server, während Daten der Anfrage noch unterwegs sind oder ungelesen bei ihm liegen, bricht das
    Betriebssystem die Verbindung ab (TCP-Reset). Die Gegenseite kann damit auch die Antwort verlieren, die schon gesendet
    ist (gesehen am 19.11.2026 in der CI unter Windows: WinError 10053 statt der Absage). Das trifft jede Absage, die fällt,
    bevor der Körper der Anfrage gelesen ist: ohne Geheimnis, in falscher Form, von fremder Seite, zu gross, im Modus «nur lesen».

    Was hier ankommt, wird nicht ausgewertet und nicht behalten. Dauer, Pause und Menge sind begrenzt: Wer die Verbindung
    offen hält oder endlos sendet, hält den Server nicht auf. Hat die Gegenseite schon geschlossen, kehrt der Aufruf sofort zurück."""
    try:
        verbindung.shutdown(socket.SHUT_WR)
        ende, rest = time.monotonic() + AUSKLANG_DAUER, AUSKLANG_MENGE
        while rest > 0 and (bleibt := ende - time.monotonic()) > 0:
            verbindung.settimeout(min(AUSKLANG_PAUSE, bleibt))
            stueck = verbindung.recv(min(65536, rest))
            if not stueck:
                return
            rest -= len(stueck)
    except OSError:     # die Gegenseite schweigt, hat geschlossen oder abgebrochen: Dann gibt es nichts mehr zu verwerfen
        pass


class Bearbeiter(BaseHTTPRequestHandler):
    server_version = "OSINT-Oberflaeche"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    zustand: Zustand
    erlaubt: set
    bedienung: "bedienung_modul.Bedienung | None" = None

    def log_message(self, *args) -> None:       # keine Zugriffszeilen im Terminal
        pass

    # ---- Antworten
    def senden(self, status: int, inhalt: bytes, typ: str, csp: str = CSP, weitere: dict | None = None) -> None:
        self.send_response(status)
        for name, wert in {"Content-Type": typ, "Content-Length": str(len(inhalt)), "Content-Security-Policy": csp, "X-Content-Type-Options": "nosniff",
                           "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "Cross-Origin-Resource-Policy": "same-origin",
                           "X-Frame-Options": "SAMEORIGIN", **({"Connection": "close"} if self.close_connection else {}), **(weitere or {})}.items():
            self.send_header(name, wert)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(inhalt)

    def json(self, daten_: object, status: int = 200) -> None:
        self.senden(status, json.dumps(daten_, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def fehler(self, status: int, text: str) -> None:
        if self.path.startswith("/api/"):
            self.json({"fehler": text}, status)
        else:
            self.senden(status, text.encode("utf-8"), "text/plain; charset=utf-8")

    # ---- Schutz
    def zulaessig(self) -> bool:
        # Was hier abgewiesen wird, steht als Hinweis im Fehlerprotokoll, ohne die fremde Adresse und höchstens einmal je Minute.
        # So zeigt sich auch, wenn jemand die Oberfläche unter einem anderen Namen als 127.0.0.1 oder localhost öffnet.
        if (self.headers.get("Host") or "").strip().lower() not in self.erlaubt:
            self.festhalten("Oberfläche", "hinweis", "Eine Anfrage unter einem anderen Namen als 127.0.0.1 oder localhost wurde abgewiesen (403). "
                                                     "Die Oberfläche antwortet nur unter der Adresse, die sie beim Start genannt hat.", selten="fremder-host")
            self.fehler(403, "Abgewiesen: Diese Oberfläche antwortet nur unter 127.0.0.1 und localhost.")
            return False
        herkunft = self.headers.get("Origin")
        if (herkunft and urlsplit(herkunft).netloc.lower() not in self.erlaubt) or (self.headers.get("Sec-Fetch-Site") or "").lower() == "cross-site":
            self.festhalten("Oberfläche", "hinweis", "Eine Anfrage, die eine fremde Seite ausgelöst hat, wurde abgewiesen (403).", selten="fremde-seite")
            self.fehler(403, "Abgewiesen: Die Anfrage kommt von einer fremden Seite.")
            return False
        return True

    def do_GET(self) -> None:
        if not self.zulaessig():
            return
        try:
            with self.zustand.sperre:
                self.verteilen()
        except daten.NichtGefunden as e:
            self.fehler(404, str(e))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:      # eine Ansicht darf scheitern, der Server läuft weiter
            traceback.print_exc(file=sys.stderr)
            self.festhalten("Oberfläche", "fehler", "Ansicht " + self.ort(), e, fall=self.fall_im_weg())
            self.fehler(500, f"Die Ansicht konnte nicht aufgebaut werden ({type(e).__name__}). {self.wo_steht_es()}")

    do_HEAD = do_GET

    # ---- Fehlerprotokoll: Was schiefgeht, steht nicht nur im Terminal. Im Modus «nur lesen» gibt es keins
    def ort(self) -> str:
        """Wohin die Anfrage ging, ohne das, was jemand eingetippt hat: die ersten Teile des Pfads, ohne Suchbegriff. Von einer
        Adresse mit einer Karte für einen Abruf steht nur der Anfang da."""
        teile = urlsplit(self.path).path.split("/")[1:5]
        return "/" + "/".join(teile[:1] + ["…"] if teile[:1] == ["klartext"] else teile)

    def fall_im_weg(self) -> str:
        """Der Fall, um den es in der Adresse geht (/api/fall/<Fall-ID>/… oder /fall/<Fall-ID>/…), wenn es ihn gibt."""
        teile = [unquote(t) for t in urlsplit(self.path).path.split("/") if t]
        return self.fall_wenn_echt(teile[teile.index("fall") + 1]) if "fall" in teile[:2] and len(teile) > teile.index("fall") + 1 else ""

    @staticmethod
    def fall_wenn_echt(kandidat: object) -> str:
        """Eine Fall-ID nur, wenn sie eine ist und es den Fall gibt: Ins Fehlerprotokoll kommt nichts, was jemand frei eingetippt hat."""
        kandidat = str(kandidat or "")
        return kandidat if bedienung_modul.FALL_RE.match(kandidat) and (bedienung_modul.fall_pfad(kandidat) / "fall.json").is_file() else ""

    def wo_steht_es(self) -> str:
        return ("Einzelheiten stehen im Fehlerprotokoll (Seite «Fehlerprotokoll»)." if self.bedienung is not None else
                "Einzelheiten stehen im Terminal, in dem die Oberfläche läuft.")

    def festhalten(self, bereich: str, stufe: str, meldung: str, fehler: BaseException | None = None, selten: str = "", fall: str = "") -> None:
        """`selten`: ein Name für Meldungen, die sich von aussen beliebig oft auslösen lassen. Sie stehen höchstens einmal je Minute da."""
        buch = getattr(self.bedienung, "fehlerbuch", None)
        if buch is None:
            return
        try:
            if selten and not buch.selten(selten):
                return
            if fehler is not None:
                buch.ausnahme(bereich, meldung, fehler, fall)
            else:
                buch.eintragen(bereich, stufe, meldung, "", fall)
        except Exception:       # das Festhalten eines Fehlers darf selbst nie einer werden
            pass

    def absage_festhalten(self, weg: list[str], fehler: "bedienung_modul.Fehler", fall: str = "") -> None:
        """Eine Absage an eine Aktion. Mit der Meldung, die auch im Fenster stand, wenn die Aktion keinen Dateinamen und keine
        Eingabe nennen kann (fehlerbuch.MIT_WORTLAUT). Sonst steht nur da, dass es die Absage gab."""
        aktion = weg[2] if len(weg) == 3 and weg[:2] == ["api", "aktion"] else "/".join(weg[1:3])
        aktion = "".join(z for z in aktion[:60] if z.isalnum() or z in "_/-") or "unbekannt"
        wortlaut = aktion.startswith(fehlerbuch.MIT_WORTLAUT) and not fehler.heikel
        self.festhalten("Aktion", "hinweis", f"{aktion}: Absage ({fehler.status})."
                        + (f" {fehler}" if wortlaut else " Der Wortlaut stand im Fenster. Hier steht er nicht: Er kann einen Dateinamen oder eine Eingabe nennen."), fall=fall)

    def nicht_erlaubt(self) -> None:
        self.send_response(405)
        self.send_header("Allow", "GET, HEAD, POST" if self.bedienung is not None else "GET, HEAD")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = nicht_erlaubt

    def finish(self) -> None:
        try:
            self.wfile.flush()
        except OSError:
            pass
        ausklingen(self.connection)
        super().finish()

    # ---- Ändern: nur mit POST, nur mit dem Geheimnis des Starts. Angaben kommen als JSON, eine Datei als Rohinhalt
    def do_POST(self) -> None:
        if self.bedienung is None:
            return self.nicht_erlaubt()
        # Bis der Körper gelesen ist, beendet jede Absage die Verbindung: Was von der Anfrage noch kommt, gehört zu keiner nächsten.
        schliessen, self.close_connection = self.close_connection, True
        if not self.zulaessig():
            return
        url = urlsplit(self.path)
        weg = [unquote(t) for t in url.path.split("/") if t]
        try:
            laenge = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            laenge = -1
        typ = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        b = self.bedienung
        angaben: dict = {}
        try:
            if weg == ["api", "hochladen"]:
                return self.hochladen(parse_qs(url.query), laenge, typ, schliessen)
            if laenge < 0 or laenge > KOERPER or typ != "application/json":
                return self.fehler_json(400, "Die Anfrage hat nicht die erwartete Form.")
            roh = self.rfile.read(laenge)
            self.close_connection = schliessen or len(roh) != laenge     # der Körper ist gelesen: Die Verbindung kann bleiben
            try:
                angaben = json.loads(roh or b"{}")
                if not isinstance(angaben, dict):
                    raise ValueError
            except (ValueError, UnicodeDecodeError):
                return self.fehler_json(400, "Die Anfrage hat nicht die erwartete Form.")
            if weg == ["api", "anmelden"]:      # der eine Weg ohne Geheimnis: Er gibt es heraus, genau einmal, gegen den Startcode
                return self.json({"geheimnis": b.anmelden(str(angaben.get("startcode") or ""))})
            if weg == ["api", "rueckfrage"]:    # die Frage einer gesteuerten Sitzung: Ihre Karte taugt nur zum Fragen, nie zum Erlauben
                return self.json(sitzung_modul.rueckfrage(b, angaben))
            if not b.berechtigt(self.headers.get("X-OSINT-Geheimnis")):
                self.festhalten("Aktion", "hinweis", "Eine Anfrage ohne das Geheimnis der Oberfläche wurde abgewiesen (403). Bedienen lässt sich die Oberfläche nur aus "
                                                     "dem Fenster, das sie beim Start geöffnet hat.", selten="ohne-geheimnis")
                return self.fehler_json(403, OHNE_GEHEIMNIS)
            if len(weg) == 3 and weg[:2] == ["api", "aktion"]:
                antwort = self.aktion(weg[2], angaben)
                self.json(antwort)
                if weg[2] in ("abschalten", "arbeitsplatz_loeschen") and antwort.get("abgeschaltet"):
                    # Erst antworten, dann enden: serve_forever() kehrt zurück, und wer den Server gestartet hat, räumt auf.
                    # Aus einem eigenen Faden, denn shutdown() wartet auf die Schleife, in der diese Anfrage noch steckt.
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                elif weg[2] == "arbeitsplatz_deinstallieren" and antwort.get("abgeschaltet"):      # ebenso: Danach entfernt der Helfer den Ordner
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                return None
            # Ansichten, die echte Angaben zeigen können: nur per POST und nur mit Geheimnis
            if weg == ["api", "klartext", "pseudo"]:
                pseudo = b.pseudo_holen(angaben.get("vorgang"))
                with b.sperre:
                    seite = formulare.klartext_seite(pseudo, str(angaben.get("vorgang")))
                return self.json({"titel": "Pseudonymisieren (lokal, Klartext)", "html": seite, "ziel": pseudo.ziel})
            if weg == ["api", "klartext", "korb"]:
                ziel = str(angaben.get("ziel") or "").strip()
                with b.sperre:
                    seite = formulare.akten_seite(b, ziel)
                return self.json({"titel": f"Akten · {ziel}" if ziel else "Neuer Fall", "html": seite})
            if weg == ["api", "falldb"]:        # die Fall-DB: Werte aus allen Fällen. Nur gegen das Geheimnis, jede Suche ins Zugriffsprotokoll
                return self.json(falldb_seite.seite(angaben, b.geheimnis))
            if weg == ["api", "klartext", "fehler"]:    # das Fehlerprotokoll: bereinigt, aber Namen erkennt niemand. Darum nur gegen das Geheimnis
                # Neben der Seite der Text zum Kopieren und Speichern, mit einem Kopf, der sagt, was das ist und wie es bereinigt wurde
                return self.json({"titel": "Fehlerprotokoll", "html": formulare.fehler_seite(b), "zahl": b.fehlerbuch.zahl(),
                                  "text": b.fehlerbuch.text(formulare.fehler_kopf(b, sitzung_modul.verfuegbar())),
                                  "name": "fehlerprotokoll-" + time.strftime("%Y%m%d-%H%M%S") + ".txt"})
            return self.fehler_json(404, "Diese Aktion gibt es nicht.")
        except bedienung_modul.Fehler as e:
            self.absage_festhalten(weg, e, self.fall_wenn_echt(angaben.get("fall")))
            return self.json({"fehler": str(e), **e.mehr}, e.status)
        except (daten.NichtGefunden, FileNotFoundError) as e:
            return self.fehler_json(404, str(e))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:      # eine Aktion darf scheitern, der Server läuft weiter. Die Meldung nennt nie Inhalte
            traceback.print_exc(file=sys.stderr)
            self.festhalten("Aktion", "fehler", "Aktion " + self.ort(), e, fall=self.fall_wenn_echt(angaben.get("fall")))
            return self.fehler_json(500, f"Die Aktion ist gescheitert ({type(e).__name__}). {self.wo_steht_es()}")

    def fehler_json(self, status: int, text: str) -> None:
        self.json({"fehler": text}, status)

    def hochladen(self, frage: dict, laenge: int, typ: str, schliessen: bool) -> None:
        """Eine Datei für den Akten-Eingang: der Rohinhalt im Körper der Anfrage, ihr Name (mit Ordnern) im Kopf X-OSINT-Name.
        Erst das Geheimnis, dann der Inhalt: Ohne Geheimnis nimmt der Server nichts an. Nach einer Absage endet die Verbindung,
        und was vom Inhalt noch ankommt, wird verworfen (ausklingen). `schliessen`: ob die Verbindung nach der Antwort ohnehin endet."""
        b = self.bedienung
        if not b.berechtigt(self.headers.get("X-OSINT-Geheimnis")):
            self.festhalten("Aktion", "hinweis", "Eine Datei ohne das Geheimnis der Oberfläche wurde abgewiesen (403) und nicht angenommen.", selten="ohne-geheimnis")
            return self.fehler_json(403, OHNE_GEHEIMNIS)
        name = unquote(self.headers.get("X-OSINT-Name") or "")
        if typ != "application/octet-stream" or laenge < 0 or not name.strip():
            return self.fehler_json(400, "Die Anfrage hat nicht die erwartete Form.")
        if laenge > bedienung_modul.DATEI_GROESSE:
            return self.fehler_json(413, f"{bedienung_modul.sauberer_name(name)[0]}: grösser als {bedienung_modul.DATEI_GROESSE // (1024 * 1024)} MB, nicht angenommen.")
        inhalt = self.rfile.read(laenge)
        if len(inhalt) != laenge:
            return self.fehler_json(400, "Die Datei ist nicht vollständig angekommen.")
        self.close_connection = schliessen      # der Inhalt ist gelesen: Die Verbindung kann bleiben
        return self.json(b.hochladen((frage.get("ziel") or [""])[0], name, inhalt))

    def aktion(self, name: str, angaben: dict) -> dict:
        b = self.bedienung
        if name in bedienung_modul.AKTIONEN:
            return getattr(b, name)(angaben)
        if name in sitzung_modul.AKTIONEN:
            return getattr(sitzung_modul, name)(b, {**angaben, "_port": self.server.server_address[1]})
        raise bedienung_modul.Fehler("Diese Aktion gibt es nicht.", 404)

    # ---- Wege
    def verteilen(self) -> None:
        url = urlsplit(self.path)
        weg = [unquote(t) for t in url.path.split("/") if t]
        frage = parse_qs(url.query)
        if url.path == "/":
            return self.senden(200, SEITE.encode("utf-8"), "text/html; charset=utf-8")
        if len(weg) == 2 and weg[0] == "klartext" and self.bedienung is not None:
            # Eine Datei aus der Ablage ausserhalb des Projekts, gegen eine Karte für genau einen Abruf. Skripte laufen darin nicht.
            try:
                pfad = self.bedienung.ticket_einloesen(weg[1])
            except bedienung_modul.Fehler as e:
                raise daten.NichtGefunden(str(e)) from e
            typ = "text/html; charset=utf-8" if pfad.suffix == ".html" else "text/plain; charset=utf-8"
            return self.senden(200, pfad.read_bytes(), typ, CSP_DOKUMENT)
        if url.path == "/basis.css":
            return self.senden(200, STIL.encode("utf-8"), "text/css; charset=utf-8")
        if url.path in STATISCH:
            name, typ = STATISCH[url.path]
            return self.senden(200, (ORT / name).read_bytes(), typ)
        if weg[:1] == ["api"]:
            return self.api(weg[1:], frage)
        if len(weg) >= 4 and weg[0] == "fall" and weg[2] in ("datei", "rohdaten"):
            fall = self.zustand.fall(weg[1])
            name = "/".join(weg[3:]) if weg[2] == "datei" else "rohdaten/" + "/".join(weg[3:])
            roh = fall.rohdatei(name)
            if roh.form == "fehlt":
                raise daten.NichtGefunden("Diese Rohdatei fehlt in der Fallakte.")
            typ = daten.BILD.get(roh.pfad.suffix.lower(), "text/plain; charset=utf-8")      # nie text/html: Fremdes wird nicht ausgeführt
            return self.senden(200, roh.pfad.read_bytes(), typ, "default-src 'none'; sandbox")
        if len(weg) == 4 and weg[0] == "fall" and weg[2] == "dokument":
            pfad = self.zustand.fall(weg[1]).dokument(weg[3])
            holen = {"Content-Disposition": f'attachment; filename="{weg[1]}_{pfad.name}"'}
            if pfad.suffix == ".html":      # zum Ansehen im Rahmen ohne Skripte, mit ?holen als Datei zum Mitnehmen
                return self.senden(200, pfad.read_bytes(), "text/html; charset=utf-8", CSP_DOKUMENT, holen if "holen" in frage else None)
            typ = "application/pdf" if pfad.suffix == ".pdf" else "text/csv; charset=utf-8"
            return self.senden(200, pfad.read_bytes(), typ, "default-src 'none'; sandbox", holen)
        if len(weg) == 3 and weg[0] == "fall" and weg[2] == "befunde.json":
            pfad = self.zustand.fall(weg[1]).pfad / "befunde.json"
            if not pfad.is_file():
                raise daten.NichtGefunden("befunde.json gibt es in diesem Fall noch nicht.")
            return self.senden(200, pfad.read_bytes(), "application/json; charset=utf-8", "default-src 'none'; sandbox",
                               {"Content-Disposition": f'attachment; filename="{weg[1]}_befunde.json"'})
        if len(weg) == 3 and weg[0] == "fall" and weg[2] == "paket.zip":
            # Alles zum Mitnehmen als ein Archiv. Es entsteht im Speicher und liest die Fallakte nur
            fall = self.zustand.fall(weg[1])
            teile = {t for t in ",".join(frage.get("teile") or []).split(",") if t in paket.TEILE}
            sitzung = self.bedienung.ermittlungen.get(fall.id) if self.bedienung is not None else None
            verlauf = [dict(z) for z in sitzung.verlauf] if sitzung is not None else None
            inhalt, _ = paket.bauen(fall, teile, verlauf, sitzung_modul.verlauf_datei(self.bedienung) if verlauf else "")
            return self.senden(200, inhalt, "application/zip", "default-src 'none'; sandbox",
                               {"Content-Disposition": f'attachment; filename="{weg[1]}_{paket.dateiname(teile)}.zip"'})
        raise daten.NichtGefunden("Diese Adresse gibt es in der Oberfläche nicht.")

    def lage_holen(self, fall: daten.Fall) -> tuple[dict, dict | None, bool]:
        """Wie der Fall steht und was als Nächstes dran ist, aus Fallakte und Sitzung: für das Fallband und den Block «Lage» der Fallübersicht,
        damit beide dasselbe sagen. Dazu der Stand der Sitzung und ob die Oberfläche bedienbar ist."""
        bedienbar = self.bedienung is not None
        sitzung = sitzung_modul.stand(self.bedienung, fall.id)
        return seiten.lage(fall, sitzung, bedienbar, frist_min=sitzung_modul.WARTEZEIT // 60), sitzung, bedienbar

    def api(self, weg: list[str], frage: dict) -> None:
        if weg == ["faelle"]:
            # Die Startseite: je Fall die Lage (leicht gerechnet, mit der Sitzung, die diese Oberfläche gestartet hat), was auf den Sachbearbeiter
            # wartet, und die Quellen. Das Skript bekommt je Fall Stand und Stufe dazu und einmal die Zahl der bereiten Quellen (für die Leiste)
            bedienbar = self.bedienung is not None
            lagen = seiten.faelle_stand(bedienbar, self.zustand.fall, lambda fall_id: sitzung_modul.stand(self.bedienung, fall_id),
                                        sitzung_modul.WARTEZEIT // 60)
            fehlt = sitzung_modul.verfuegbar() if bedienbar else ""
            faelle = [{**f, "stand": seiten.stand_text(lagen[f["id"]]) if f["id"] in lagen else "",
                       "stufe": (lagen.get(f["id"], {}).get("lage") or {}).get("stufe", "")} for f in daten.faelle()]
            return self.json({"titel": "Fälle", "html": seiten.faelle_seite(bedienbar, lagen, [fehlt] if fehlt else []), "faelle": faelle,
                              "quellen": seiten.quellen_kurz()})
        if weg == ["rueckfragen"]:      # Rückfragen, die gerade auf den Sachbearbeiter warten, über alle Fälle: für den Dialog in jeder Ansicht
            fragen = sitzung_modul.offene_fragen(self.bedienung)
            # Der Dialog nennt, wie lange die Ermittlung wartet, und bei einer aktiven Massnahme, ob der Fall der ersten Rückfrage die Freigabe hat
            freigaben = None
            if fragen:
                try:
                    freigaben = self.zustand.fall(str(fragen[0].get("fall") or "")).freigaben()
                except (daten.NichtGefunden, OSError, ValueError):     # der Fall lässt sich nicht lesen: Dann fehlt der Satz zur Freigabe
                    freigaben = None
            antwort = {"anzahl": len(fragen), "html": formulare.rueckfrage_dialog(fragen, sitzung_modul.WARTEZEIT // 60, freigaben)}
            if self.bedienung is not None:      # dazu, wie viele Einträge das Fehlerprotokoll in diesem Lauf hat: für die Zahl in der Navigation
                antwort["fehler"] = self.bedienung.fehlerbuch.zahl()
            return self.json(antwort)
        if weg == ["fehler"]:           # ohne Geheimnis nur der Hinweis, wo das Fehlerprotokoll zu sehen ist
            return self.json({"titel": "Fehlerprotokoll", "html": formulare.fehler_lesen(self.bedienung is not None)})
        if weg == ["falldb"]:
            # Die Fall-DB gibt es im Modus «nur lesen» nicht: Ein Agent darf die Oberfläche nur so starten und die Fall-DB nur über das Gateway
            # befragen (.claude/settings.json verbietet ihm db/ und tools/db.py). Bedienbar, aber ohne Geheimnis: nur, wo sie zu sehen ist
            if self.bedienung is None:
                return self.json({"fehler": f"{falldb_seite.NUR_BEDIENBAR} {falldb_seite.NUR_LESEN_GRUND}"}, 403)
            return self.json({"titel": falldb_seite.TITEL, "html": falldb_seite.lesen_hinweis()})
        if weg == ["quellen"]:
            return self.json({"titel": "Quellen", "html": formulare.quellen_seite(self.bedienung) + "<h2>Begriffe</h2>" + seiten.begriffe(),
                              "quellen": seiten.quellen_kurz()})       # die Zahl am Eintrag «Quellen»: nach einem neuen Schlüssel gleich wieder richtig
        if weg == ["begriffe"]:         # Begriffe und Zeichen: liest nur, auch im Modus «nur lesen»
            return self.json({"titel": "Begriffe und Zeichen", "html": seiten.begriffe_seite()})
        if weg == ["bedienung"]:        # ob sich die Oberfläche bedienen lässt, und wer hier antwortet. Das Geheimnis steht hier nie
            from tools import dienste
            # Prozess und Projekt: Daran prüft «tools/dienste.py aus», dass hinter einem Merker wirklich diese Oberfläche steht
            return self.json({"aktiv": self.bedienung is not None, "claude": sitzung_modul.verfuegbar() if self.bedienung is not None else "",
                              "prozess": os.getpid(), "projekt": dienste.kennung(), "fassung": dienste.fassung_stand()})
        if weg == ["neu"]:
            return self.json({"titel": "Neuer Fall", "html": formulare.neu_seite(self.bedienung)})
        if weg == ["arbeitsplatz"]:     # was zum Arbeitsplatz gehört und läuft, und der Knopf «Alles abschalten»
            return self.json({"titel": "Arbeitsplatz", "html": formulare.arbeitsplatz_seite(self.bedienung)})
        if len(weg) >= 3 and weg[0] == "fall":
            fall = self.zustand.fall(weg[1])
            ansicht, arg = weg[2], "/".join(weg[3:])
            if ansicht == "spur":
                try:
                    ab = max(0, int((frage.get("ab") or ["0"])[0]))
                except ValueError:
                    ab = 0
                return self.json(seiten.spur_daten(fall, ab))
            if ansicht == "bedienen":
                return self.json({"titel": f"Bedienen · {fall.id}", "html": formulare.bedienen_seite(fall, self.bedienung)})
            if ansicht == "freigaben":      # die drei Freigaben allein. Im Modus «nur lesen» dieselben Karten ohne Formular
                return self.json({"titel": f"Freigaben · {fall.id}", "html": formulare.bedienen_seite(fall, self.bedienung, teil="freigaben")})
            if ansicht == "akten":      # ohne Geheimnis: nur, was im Eingang des Falls liegt. Den Akten-Eingang gibt es per POST
                return self.json({"titel": f"Akten · {fall.id}", "html": formulare.akten_lesen(fall.id, self.bedienung is not None)})
            if ansicht == "ermittlung":
                bedienbar = self.bedienung is not None
                stand = sitzung_modul.verlauf(self.bedienung, fall.id) if bedienbar else None
                return self.json({"titel": f"Ermittlung · {fall.id}", "html": formulare.ermittlung_seite(
                    fall, self.bedienung, stand, sitzung_modul.verfuegbar() if bedienbar else "", sitzung_modul.abrechnung()["text"] if bedienbar else "")})
            if ansicht == "verlauf":    # der Chat: Stand der gesteuerten Sitzung und, was seit der genannten Version dazukam
                try:
                    version = max(0, int((frage.get("v") or ["0"])[0]))
                except ValueError:
                    version = 0
                stand = sitzung_modul.verlauf(self.bedienung, fall.id, version)
                bereit = sitzung_modul.verfuegbar() if self.bedienung is not None else ""
                return self.json({**stand, "bedienbar": self.bedienung is not None, "claude": bereit,
                                  "feld": formulare.ermittlung_feld(fall.id, stand, bereit, fall.klartext_stellen()) if self.bedienung is not None else "",
                                  "tafel": formulare.wer_tafel(stand) if self.bedienung is not None else "",
                                  "pflicht": seiten.pflichtquellen_html(fall, formulare.PFLICHT_STAND_KOPF), "pflicht_kurz": seiten.pflichtquellen_kurz(fall)})
            if ansicht == "ergebnisse":
                return self.json({"titel": f"Ergebnisse · {fall.id}", "html": seiten.ergebnisse_seite(fall, self.bedienung is not None)})
            if ansicht == "belege":         # bedienbar steht am Fuss der Weg, eine Abklärung von Hand zu erfassen
                return self.json({"titel": f"Belege · {fall.id}", "html": seiten.belege_seite(fall, self.bedienung is not None)})
            if ansicht == "zurueck":
                return self.json({"titel": f"Zurückführen · {fall.id}", "html": formulare.zurueck_seite(fall, self.bedienung)})
            if ansicht == "kopf":
                # Das Fallband: wie der Fall steht und was als Nächstes dran ist, aus Fallakte und Sitzung. Daneben dieselbe Aussage für das
                # Skript (lage) und was die Navigation an den Einträgen des Falls zeigt (nav), dazu die Zahl am Eintrag «Quellen»: Ein Fenster,
                # das direkt im Fall öffnet, hat die Liste der Fälle nie geholt
                lage, sitzung, bedienbar = self.lage_holen(fall)
                return self.json({"html": seiten.kopf(fall, lage), "titel": fall.daten.get("titel") or "",
                                  "indikatoren": [{"id": i.get("id"), "wert": i.get("wert"), "typ": i.get("typ")} for i in fall.indikatoren()],
                                  "lage": {k: lage[k] for k in ("regel", "stufe", "zeichen", "wort", "ziel")},
                                  "nav": {**seiten.nav_stand(fall, sitzung, bedienbar), "quellen": seiten.quellen_kurz()}})
            if ansicht == "uebersicht":     # dieselbe Lage wie im Fallband, und bedienbar die Wege zu den weiteren Schritten
                lage, _sitzung, bedienbar = self.lage_holen(fall)
                return self.json({"titel": f"Fallübersicht · {fall.id}", "html": seiten.uebersicht(fall, lage, bedienbar)})
            if ansicht in ANSICHTEN:
                titel, bauen = ANSICHTEN[ansicht]
                return self.json({"titel": f"{titel}{' ' + arg if arg and ansicht != 'suche' else ''} · {fall.id}", "html": bauen(fall, arg)})
        raise daten.NichtGefunden("Diese Ansicht gibt es nicht.")


def starten(port: int = 8765, versuche: int = 20, bedienung: "bedienung_modul.Bedienung | None" = None) -> ThreadingHTTPServer:
    """Startet den Server auf 127.0.0.1. Ist der Port belegt, nimmt er den nächsten freien. Port 0: irgendeinen freien.
    Ohne `bedienung` läuft er im Modus «nur lesen»: Dann gibt es kein POST und nichts, was sich ändern liesse."""
    mimetypes.init()
    letzter: OSError | None = None
    for p in ([0] if port == 0 else range(port, port + versuche)):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", p), Bearbeiter)
        except OSError as e:
            letzter = e
            continue
        echt = server.server_address[1]
        bearbeiter = type("Bearbeiter", (Bearbeiter,), {"zustand": Zustand(), "erlaubt": {f"127.0.0.1:{echt}", f"localhost:{echt}"}, "bedienung": bedienung})
        server.RequestHandlerClass = bearbeiter
        server.daemon_threads = True
        return server
    raise OSError(f"Kein freier Port zwischen {port} und {port + versuche - 1}: {letzter}")

#!/usr/bin/env python3
"""Erzeugt den Abschlussrapport eines Falls aus befunde.json.

    python3 tools/rapport.py <Fall-ID>             prüft und erzeugt den Rapport
    python3 tools/rapport.py <Fall-ID> --entwurf   erzeugt trotz Mängeln, als Entwurf gekennzeichnet
    python3 tools/rapport.py <Fall-ID> --nur-pruefen

Ergebnis: faelle/<Fall-ID>/rapport/Abschlussrapport.html (in sich geschlossen, druckbar als PDF)
          faelle/<Fall-ID>/rapport/indikatoren.csv

Der Rapport wird nur erzeugt, wenn jede Aussage belegt ist. Geprüft wird unter anderem:
  - Jeder Beleg (P-0001 … vom Gateway, X-0001 … von weiteren Werkzeugen wie Robin) existiert im
    Protokoll der Fallakte und war keine fehlgeschlagene Abfrage.
  - Feststellungen und Bewertungen haben mindestens einen Beleg.
  - Sicherheit 'hoch' stützt sich auf mindestens zwei verschiedene Quellen. Bei einer Auswertung des Gateways
    (Geldfluss, Zuordnung) zählen die Quellen, aus denen ihre Tatsachen stammen.
  - Ein Geldfluss-Diagramm verweist auf eine Auswertung von krypto_geldfluss in der Fallakte.
  - Jede IP-Adresse trägt den Wert, ob sie zu einem Anonymisierungsdienst gehört: «ja», «kein Hinweis» oder
    «nicht geprüft». Der Wert muss zu dem passen, was ip_einordnung oder eine von Hand erfasste Abklärung in der
    Fallakte ergeben hat. Eine Empfehlung an einen Zugangsanbieter nennt die betroffene IP und bekommt den Vorbehalt,
    der zum Wert gehört.
  - Jeder Befund hat eine Erklärung in einfachen Worten und ist gegengeprüft.
  - Hat der Sachbearbeiter Pflichtquellen vorgegeben, wurde jede für jeden passenden Indikator aus den Eingangsdokumenten
    abgefragt. Ein Fehlschlag zählt als gefragt und steht im Rapport. Nie gefragt ist ein Mangel, und was das Gateway
    abgelehnt hat, ist nie gefragt.
  - Das Abfrageprotokoll ist unverändert (Hash-Kette).
  - Ein Befund, der einen Bezug zu einem anderen Fall nennt, stützt sich auf die Auswertung von fall_bezuege (oder
    fall_suche), die diesen Bezug zeigt. Zeigt sie zu diesem Fall nur schwache Bezüge (gleiches Netz, gleiches AS, gleicher
    Kontoname ohne Plattform), ist
    der Befund keine Feststellung.
Abschnitt 7 enthält «Bezüge zu anderen Fällen» aus der jüngsten Auswertung von fall_bezuege. Ist der Rapport erzeugt,
kommt der Fall in die Fall-DB des Arbeitsplatzes (gateway/falldb.py), ausser dem Musterfall: Spätere Fälle finden ihn dort.
Ist die Fall-DB ausgeschaltet (OSINT_FALL_DB=aus), nimmt er ihn nicht auf und sagt es, und der Abschnitt sagt «Fall-DB ausgeschaltet».
Die Prüfregel zu Bezügen gilt weiter.
Rückgabewert 0: erzeugt. 1: Mängel, nichts erzeugt. 2: Fall oder befunde.json fehlt.
"""
from __future__ import annotations

import contextlib
import csv
import hashlib
import json
import os
import re
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway import falldb, pflichtquellen, plattform, quellen as quellenverzeichnis  # noqa: E402

if __name__ == "__main__":
    plattform.start()

from gateway.akte import (FREIGABE_TEXT, FREIGABEN, IP_VORBEHALT, IP_WERTE, VON_HAND, belege_lesen, fall_daten, fall_pfad,  # noqa: E402
                          freigabe_erteilt, ist_abfrage, kette_pruefen)
from tools._html import (FLUSS_KLASSEN, STATUS, TYPEN, _FLUSS_ART, _FLUSS_WORT, balken, csv_sicher, esc, geldfluss, graf,  # noqa: E402
                         graf_tabelle, kachel, kuerzen, kurz_adresse, seite, verteilung, zahl_ch)

try:
    ZONE = plattform.zeitzone()
except plattform.Zeitzonenfehler as e:
    sys.exit(f"FEHLER: {e}")


def erstellt() -> datetime:
    """Erstellzeit des Dokuments. Für den Musterfall gestellt, damit er bei jedem Lauf gleich ausfällt."""
    if os.environ.get("OSINT_TESTZEIT"):
        return datetime.strptime(os.environ["OSINT_TESTZEIT"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)
SICHERHEIT = {"hoch": "●●● hoch", "mittel": "●●○ mittel", "tief": "●○○ tief"}
ARTEN = {"feststellung": "Feststellung", "bewertung": "Bewertung", "hypothese": "Hypothese"}
PRUEFUNG = {"bestaetigt": ("✓ Gegenprüfung: bestätigt", "var(--gut)"),
            "eingeschraenkt": ("✓ Gegenprüfung: bestätigt mit Einschränkung", "var(--warnung)"),
            "widerlegt": ("✕ Gegenprüfung: widerlegt", "var(--kritisch)"),
            "offen": ("○ Gegenprüfung: offen", "var(--neutral)")}
BRAUCHBAR = ("ok", "kein_treffer")


# --------------------------------------------------------------------------- Einordnung der IP-Adressen

ZUGANG = re.compile(r"zugangsanbieter|access[- ]?provider|internet[- ]?anbieter|anschlussinhaber|fernmeldedienst", re.I)


def _einmal(werte: list) -> list:
    return list(dict.fromkeys(w for w in werte if w))


def ip_stand(ip: str, protokoll: dict[str, dict], pfad: Path | None) -> dict:
    """Was die Fallakte zur Frage sagt, ob eine IP zu einem Anonymisierungsdienst gehört (VPN, Proxy, Tor, Residential Proxy).
    Gelesen werden die Rohdateien aller Auswertungen von ip_einordnung und aller von Hand erfassten Abklärungen zu dieser
    Adresse. Nichts davon stammt aus befunde.json.

    Führt eine Stimme die Adresse, heisst der Wert «ja», auch wenn eine andere sie nicht führt (dann mit Vermerk
    «Quellen uneinig»). «kein Hinweis» ist kein «nein». Ohne verwertbare Stimme: «nicht geprüft».

    ``quellen`` nennt bei «ja» nur die Quellen, die die Adresse führen, bei «kein Hinweis» die befragten. Rolle (Ausgang,
    Eingang), gelöschter Eintrag und Ansatzpunkt kommen aus der jüngsten Auswertung des Gateways mit «ja»: Der Rapport bildet
    dazu keine eigenen Sätze."""
    stimmen: list[dict] = []
    for e in protokoll.values():
        if e.get("ziel") != ip or e.get("ergebnis") != "ok":
            continue
        gateway = e.get("art") == "auswertung" and e.get("werkzeug") == "ip_einordnung"
        if not gateway and not (e.get("art") == "von_hand" and e.get("werkzeug") == VON_HAND):
            continue
        try:
            roh = json.loads((pfad / e["antwort"]["rohdaten"]).read_text(encoding="utf-8"))  # type: ignore[operator]
        except (KeyError, OSError, ValueError, TypeError):
            stimmen.append({"beleg": e["id"], "wert": None, "von_hand": not gateway})
            continue
        if gateway:
            b = roh.get("befund") or {}
            a = b.get("anonymisierung") or {}
            # «geantwortet» sind alle Quellen, die sich zur Frage geäussert haben, auch die, die die Adresse nicht führen. Hinter
            # «laut» gehören nur die aus «aussagen»: Bis zum 29.11.2026 standen dort alle
            fuehrend = [str(x["quelle"]) for x in a.get("aussagen") or [] if isinstance(x, dict) and x.get("quelle")]
            stimmen.append({"beleg": e["id"], "von_hand": False, "wert": a.get("wert"), "vermerk": a.get("vermerk"),
                            "residential": bool(a.get("residential")), "dienste": a.get("dienste") or [], "arten": a.get("arten") or [],
                            "quellen": a.get("geantwortet") or [], "fuehrend": fuehrend,
                            "rollen": a.get("rollen") if isinstance(a.get("rollen"), dict) else {}, "rolle": a.get("rolle"),
                            "rollen_arten": a.get("rollen_arten") if isinstance(a.get("rollen_arten"), dict) else {},
                            "nur_geloescht": bool(a.get("nur_geloescht")), "firmenzugang": a.get("firmenzugang") or [],
                            "proxy_netz": a.get("proxy_netz") or [], "abfragezeit": b.get("abfragezeit"),
                            "aelteste_antwort": b.get("aelteste_antwort"), "tatzeit": b.get("tatzeit"),
                            "netz": b.get("netz") or {}, "anschlussart": b.get("anschlussart") or [], "erklaerung": b.get("erklaerung"),
                            "ansatzpunkt": b.get("ansatzpunkt")})
        else:
            a = roh.get("anonymisierung") or {}
            stimmen.append({"beleg": e["id"], "von_hand": True, "wert": a.get("wert"), "residential": bool(a.get("residential")),
                            "dienste": [a["dienst"]] if a.get("dienst") else [], "arten": [a["art"]] if a.get("art") else [],
                            "quellen": [f"{roh.get('quelle')} (von Hand erfasst)"], "abfragezeit": roh.get("abgeklaert_am"),
                            "tatzeit": roh.get("tatzeit"), "durch": roh.get("erfasst_durch"), "wortlaut": roh.get("wortlaut")})
    werte = [s.get("wert") for s in stimmen]
    wert = "ja" if "ja" in werte else "kein Hinweis" if "kein Hinweis" in werte else "nicht geprüft"
    ja = [s for s in stimmen if s.get("wert") == "ja"]
    uneinig = bool(ja) and ("kein Hinweis" in werte or any(s.get("vermerk") for s in ja))
    gateway_ja = next((s for s in reversed(ja) if not s["von_hand"]), None)      # die jüngste Auswertung des Gateways mit «ja»
    bezug = gateway_ja or next((s for s in reversed(stimmen) if not s["von_hand"] and s.get("wert") in IP_WERTE), {})
    return {"wert": wert, "vermerk": "Quellen uneinig" if uneinig else None, "stimmen": stimmen,
            "belege": [s["beleg"] for s in stimmen], "unlesbar": [s["beleg"] for s in stimmen if s.get("wert") not in IP_WERTE],
            "residential": any(s.get("residential") for s in ja), "dienste": _einmal([d for s in ja for d in s.get("dienste") or []]),
            "arten": _einmal([x for s in ja for x in s.get("arten") or []]),
            "quellen": (_einmal([q for s in ja for q in s.get("fuehrend") or s.get("quellen") or []]) if ja else
                        _einmal([q for s in stimmen if s.get("wert") == "kein Hinweis" for q in s.get("quellen") or []])),
            "ansatzpunkt": (gateway_ja or {}).get("ansatzpunkt"), "rollen": (gateway_ja or {}).get("rollen") or {},
            "rollen_arten": (gateway_ja or {}).get("rollen_arten") or {},
            "rolle": (gateway_ja or {}).get("rolle"), "nur_geloescht": bool(ja) and all(s.get("nur_geloescht") for s in ja),
            "firmenzugang": bezug.get("firmenzugang") or [], "proxy_netz": bezug.get("proxy_netz") or []}


def ip_vorbehalt(ip: str, stand: dict, an_zugang: bool) -> str | None:
    """Der Satz, den der Rapport zu einer Empfehlung setzt, die eine IP betrifft. Er fehlt nie und wird nie abgeschwächt: Bei
    «ja» ist es der Ansatzpunkt, den das Gateway zur Auswertung geschrieben hat (fester Wortlaut im Code, in der Rohdatei
    gesichert). Der Rapport bildet dazu keinen eigenen Satz mehr: Der eigene sagte bis zum 29.11.2026 «ist laut … der Ausgang»,
    auch wenn keine Quelle eine Rolle nannte, der Eintrag gelöscht war oder die Adresse nur als Eingang geführt wurde.
    Eine Person nennt er nie: Eine IP-Adresse identifiziert niemanden."""
    # Nennt eine Quelle für das Netz der Adresse ein Merkmal für Residential Proxies (Spur: CALLBACK_PROXY), zählt das nicht als
    # Eintrag. Es steht aber bei jeder Empfehlung zu dieser Adresse: Hinter ihr kann ein Unbeteiligter stehen. Ebenso der Zugang einer
    # Firma: Auch dessen Betreiber kann wissen, wer über die Adresse kam. Der Ansatzpunkt des Gateways nennt beides schon
    merkmal = (f" {', '.join(str(q) for q in stand['proxy_netz'])} nennt für das Netz der Adresse ein Merkmal für Residential Proxies "
               "(CALLBACK_PROXY), ohne beobachteten Verkehr von dieser Adresse. Das gehört ins Begehren und in die Würdigung der Antwort."
               if stand.get("proxy_netz") else "")
    f = next((x for x in stand.get("firmenzugang") or [] if isinstance(x, dict)), None)
    firma = (f" {f.get('quelle')} führt die Adresse als Zugang einer Firma ({f.get('art')}, Betreiber: {f.get('betreiber') or 'nicht genannt'}): "
             "Auch dessen Betreiber kann wissen, wer über die Adresse kam." if f else "")
    if stand["wert"] == "ja":
        if stand.get("ansatzpunkt"):
            t = f"Zu {ip}: {stand['ansatzpunkt']}"
        else:
            # Nur von Hand erfasst (oder eine Auswertung ohne Ansatzpunkt): Die Abklärung nennt Art und Dienst, keine Rolle
            wer = ", ".join(stand["quellen"]) or "den befragten Quellen"
            art = f" ({', '.join(stand['arten'])})" if stand["arten"] else ""
            dienst = ", ".join(stand["dienste"]) or "von der Quelle nicht benannt"
            t = (f"Zu {ip}: Die Adresse gehört laut {wer} zu einem Anonymisierungsdienst{art}. Trifft das zu, nennt der Netzbetreiber "
                 "oder Zugangsanbieter nur den Kunden, dem die Adresse zugeteilt ist. Wer zur Tatzeit über die Adresse kam, kann nur der "
                 f"Betreiber des Dienstes wissen ({dienst}).")
            if "Tor" in stand["arten"]:
                t += (" Ist die Adresse ein Ausgang des Tor-Netzes, führt auch ein Begehren an dessen Betreiber nicht zum Nutzer: Der "
                      "Ausgang kennt die Herkunft der Verbindungen nicht.")
            t += firma + merkmal
        if stand["residential"] and "Residential Proxy" not in t:
            t += (" Bei einem Residential Proxy läuft der Dienst über das Gerät eines Anschlussinhabers, der davon in der Regel "
                  "nichts weiss. Er ist voraussichtlich unbeteiligt.")
        if stand["vermerk"] and "uneinig" not in t:
            t += " Die Abklärungen in der Fallakte sind uneinig, siehe Einordnung der IP-Adressen."
        return t
    if stand["wert"] == "nicht geprüft":
        return (f"Zu {ip}: Ob die Adresse zu einem Anonymisierungsdienst gehört, ist nicht geprüft. {IP_VORBEHALT} Die Abklärung vor "
                "einem Begehren nachholen: mit dem Werkzeug ip_einordnung, oder von Hand und als Beleg erfasst (tools/beleg.py)." + firma + merkmal)
    if an_zugang or merkmal or firma:
        return (f"Zu {ip}: Kein Hinweis auf einen Anonymisierungsdienst (befragt: {', '.join(stand['quellen']) or '–'}). "
                f"Das ist kein «nein». {IP_VORBEHALT}" + firma + merkmal)
    return None


def empfehlung_ips(e: dict, indikatoren: dict) -> list[dict]:
    """Die IP-Indikatoren, die eine Empfehlung betrifft: unter 'indikatoren' genannt oder im Text ausgeschrieben."""
    text = str(e.get("text") or "")
    genannt = [indikatoren[i] for i in e.get("indikatoren") or [] if i in indikatoren and indikatoren[i].get("typ") == "ip"]
    im_text = [i for i in indikatoren.values() if i.get("typ") == "ip" and i.get("wert")
               and re.search(rf"(?<![\d.]){re.escape(str(i['wert']))}(?![\d])", text)]
    return list({i.get("id"): i for i in genannt + im_text}.values())


def an_zugangsanbieter(e: dict) -> bool:
    return e.get("adressat") == "zugangsanbieter" or bool(ZUGANG.search(str(e.get("text") or "")))


# --------------------------------------------------------------------------- Bezüge zu anderen Fällen (Fall-DB)

# Wie ein Befund einen Bezug zu einem anderen Fall nennt, auch ohne dessen Fall-ID. Bis zum 30.11.2026 erkannte die Regel nur die
# Einzahl «in einem früheren Fall» (Befund der Gegenprüfung): «in zwei früheren Fällen», «aus früheren Fällen bekannt» und «in der
# Falldatenbank» gingen durch. Zwei Stufen:
#   BEZUG_WORT     sicher ein Bezug zu einem Fall dieses Arbeitsplatzes («in einem früheren Fall», «in zwei früheren Fällen», «in
#                  der Falldatenbank», «Verfahren dieses Arbeitsplatzes»): ohne Beleg der Auswertung ein Mangel
#   BEZUG_ZWEIFEL  vielleicht einer («in einem anderen Verfahren», «in einer älteren Ermittlung», «in anderen Fällen»): Das kann aus
#                  dem Eingangsdokument stammen oder allgemein gemeint sein, deshalb ohne Beleg ein Hinweis
_VOR = r"\b(?:in|aus|im|zu|mit|von|bei|seit)\s+(?:\w+\s+){0,3}"
_FRUEHER = r"(?:früheren|frueheren|älteren|aelteren|vorherigen|vorangegangenen|bisherigen)"
_ANDERE = r"(?:anderen|andern|weiteren|mehreren)"
_FAELLE = r"(?:Fall|Falle|Fälle|Fällen|Faelle|Faellen|Fallakten?)"
BEZUG_WORT = re.compile(_VOR + _FRUEHER + r"\s+" + _FAELLE + r"\b|"
                        r"\b(?:in|aus|im|zu|mit|von)\s+(?:einem\s+|dem\s+)?(?:anderen|weiteren)\s+Fall\b|\bFall-DB\b|\bFall-?Datenbank|"
                        r"\bfallübergreifend|\bfalluebergreifend|\bBezug\s+zu(?:m)?\s+(?:einem\s+)?(?:anderen\s+)?Fall\b|"
                        r"\b(?:Fall|Fälle|Fällen|Verfahren|Ermittlung(?:en)?)\s+dieses\s+Arbeitsplatzes", re.I)
BEZUG_ZWEIFEL = re.compile(_VOR + r"(?:" + _FRUEHER + "|" + _ANDERE + r")\s+(?:Verfahren|Ermittlung(?:en)?|Untersuchung(?:en)?)\b|"
                           + _VOR + _ANDERE + r"\s+(?:Fälle|Fällen|Faelle|Faellen)\b", re.I)
# «Fall <Kennung>»: eine Kennung mit mindestens einer Ziffer, wie akte.FALL_RE sie zulässt. Gross geschrieben, damit «falls» nicht zählt
FALL_GENANNT = re.compile(r"\bFall\s+([A-Za-z0-9][A-Za-z0-9._-]{2,63})")
# Woran man einen schwachen Bezug im Text erkennt: Netz, Netzbetreiber, AS, gleicher Kontoname ohne Plattform
SCHWACH_WORT = re.compile(r"\bNetz(?:es|betreiber[s]?|bereich)?\b|\b(?:/24|/64)\b|\bAS\s?\d+|\bselben\s+AS\b|\bgleichen\s+AS\b|"
                          r"\bPlattform\s+unbekannt|\bohne\s+(?:bekannte\s+)?Plattform", re.I)


def db_auswertungen(protokoll: dict[str, dict], pfad: Path | None) -> list[dict]:
    """Die Auswertungen von fall_bezuege und fall_suche in der Fallakte, mit dem Inhalt ihrer Rohdatei, in der Reihenfolge des
    Protokolls. Was die Rohdatei nicht hergibt, steht als nicht lesbar da: Der Rapport nimmt nichts aus der Erinnerung."""
    aus = []
    for e in protokoll.values():
        if e.get("werkzeug") not in falldb.WERKZEUGE or e.get("art") != "auswertung" or e.get("ergebnis") not in BRAUCHBAR:
            continue
        try:
            roh = json.loads((pfad / e["antwort"]["rohdaten"]).read_text(encoding="utf-8"))  # type: ignore[operator]
        except (KeyError, OSError, ValueError, TypeError):
            roh = None
        befund = (roh or {}).get("befund") if isinstance((roh or {}).get("befund"), dict) else {}
        details = (roh or {}).get("details") if isinstance((roh or {}).get("details"), dict) else {}
        liste = details.get("bezuege") if isinstance(details.get("bezuege"), list) else befund.get("bezuege") or []
        aus.append({"eintrag": e, "lesbar": roh is not None, "befund": befund, "parameter": (roh or {}).get("parameter") or {},
                    "bezuege": [b for b in liste if isinstance(b, dict) and isinstance(b.get("dort"), dict)],
                    "verglichen": details.get("verglichen") if isinstance(details.get("verglichen"), list) else None})
    return sorted(aus, key=lambda a: a["eintrag"].get("nr") or 0)


def db_bezug_maengel(f: dict, wo: str, db: list[dict], eigener_fall: str) -> tuple[list[str], list[str]]:
    """Prüfregel: Ein Befund, der einen Bezug zu einem anderen Fall nennt, braucht den Beleg der Auswertung, die ihn zeigt. Genannt ist
    ein Bezug, wenn der Befund die Fall-ID eines anderen Falls nennt (aus der Fall-DB oder aus einer Auswertung der Fallakte) oder
    in Worten von einem anderen Fall spricht (BEZUG_WORT). Zeigt die Auswertung zu dem genannten Fall nur schwache Bezüge, ist er
    keine Feststellung. Gibt (Mängel, Hinweise) zurück. Ein Hinweis entsteht, wo der Bezug nicht sicher aus der Fall-DB stammt (ein
    anderes Verfahren, eine Fall-ID, die die Fall-DB nicht kennt) und wo eine Feststellung neben starken Bezügen einen schwachen nennt."""
    text = " ".join(str(f.get(k) or "") for k in ("titel", "text", "erlaeuterung"))
    je_beleg = {a["eintrag"]["id"]: a for a in db}
    bekannt = {b["dort"].get("fall") for a in db for b in a["bezuege"]}
    if falldb.eingeschaltet():      # ausgeschaltet wird db/ nicht gelesen: Dann kennt die Regel nur, was die Abgleiche der Fallakte zeigen
        with contextlib.suppress(OSError, falldb.Fehler):
            bekannt |= set(falldb.faelle())
    genannt = sorted(x for x in bekannt if x and x != eigener_fall and re.search(rf"(?<![\w-]){re.escape(str(x))}(?![\w-])", text))
    fremd = sorted({m.group(1).rstrip(".-") for m in FALL_GENANNT.finditer(text)
                    if re.search(r"\d", m.group(1)) and m.group(1).rstrip(".-") not in bekannt and m.group(1).rstrip(".-") != eigener_fall})
    belege = [pid for pid in f.get("belege") or [] if pid in je_beleg]
    # Eine Fall-ID, die weder die Fall-DB noch ein Abgleich kennt, neben einem zitierten Abgleich: Der zeigt sie nicht
    unbekannt = ([f"{wo}: nennt den Fall {', '.join(fremd)}. Ihn kennen weder die Fall-DB noch die zitierte Auswertung "
                  f"({', '.join(belege)}). Stammt die Angabe aus dem Eingangsdokument, die Fundstelle nennen."] if belege and fremd else [])
    if not genannt and not BEZUG_WORT.search(text):
        if not belege and (fremd or BEZUG_ZWEIFEL.search(text)):
            if not falldb.eingeschaltet():      # kein Abgleich möglich: Der Rat, die Auswertung zu zitieren, liefe ins Leere
                return [], [f"{wo}: spricht von einem anderen Verfahren oder Fall{' (' + ', '.join(fremd) + ')' if fremd else ''}. Die "
                            "Fall-DB ist ausgeschaltet, ein Abgleich mit anderen Fällen ist nicht möglich: Stammt die Angabe aus dem "
                            "Eingangsdokument, die Fundstelle nennen, sonst streichen."]
            return [], [f"{wo}: spricht von einem anderen Verfahren oder Fall{' (' + ', '.join(fremd) + ')' if fremd else ''}. Stammt das aus "
                        "der Fall-DB, gehört die Auswertung von fall_bezuege oder fall_suche unter 'belege'. Stammt es aus dem "
                        "Eingangsdokument, die Fundstelle nennen."]
        return [], unbekannt
    if not belege:
        return [f"{wo}: nennt einen Bezug zu einem anderen Fall{' (' + ', '.join(genannt) + ')' if genannt else ''}. Ein solcher Befund braucht "
                "unter 'belege' die Auswertung von fall_bezuege oder fall_suche, die den Bezug zeigt."], []
    maengel, hinweise = [], list(unbekannt)
    for fall in genannt:
        gezeigt = [b for pid in belege for b in je_beleg[pid]["bezuege"] if b["dort"].get("fall") == fall]
        if not gezeigt:
            maengel.append(f"{wo}: nennt den Fall {fall}, die zitierte Auswertung ({', '.join(belege)}) zeigt aber keinen Bezug zu ihm.")
        elif f.get("art") == "feststellung" and all(b.get("staerke") == "schwach" for b in gezeigt):
            maengel.append(f"{wo}: Zum Fall {fall} zeigt die Auswertung nur schwache Bezüge (gleiches Netz, gleiches AS oder gleicher "
                           "Kontoname ohne Plattform). Ein schwacher Bezug ist ein Hinweis, keine Feststellung: als Hypothese führen.")
        elif f.get("art") == "feststellung" and any(b.get("staerke") == "schwach" for b in gezeigt) and SCHWACH_WORT.search(text):
            hinweise.append(f"{wo}: Die Feststellung zum Fall {fall} nennt auch einen schwachen Bezug (Netz, AS oder Kontoname ohne "
                            "Plattform). Der ist ein Hinweis, keine Feststellung: in einen eigenen Befund mit art «hypothese» verschieben.")
    return maengel, hinweise


# --------------------------------------------------------------------------- Prüfung

def pruefen(b: dict, protokoll: dict[str, dict], entwurf: bool, pfad: Path | None = None) -> tuple[list[str], list[str]]:
    """Gibt (Mängel, Hinweise) zurück. Mängel verhindern den Rapport. ``pfad`` ist der Ordner der Fallakte: Von dort
    kommen die Rohdateien, aus denen die Einordnung der IP-Adressen gelesen wird."""
    maengel: list[str] = []
    hinweise: list[str] = []
    indikatoren = {i.get("id"): i for i in b.get("indikatoren") or []}
    befunde = b.get("befunde") or []

    def belege_pruefen(wo: str, belege: list | None) -> set[str]:
        quellen = set()
        for pid in belege or []:
            e = protokoll.get(pid)
            if not e:
                maengel.append(f"{wo}: Beleg {pid} steht nicht im Abfrageprotokoll.")
            elif e.get("ergebnis") not in BRAUCHBAR:
                was = {"fehler": "fehlgeschlagene", "abgelehnt": "abgelehnte", "nicht_ausgefuehrt": "nicht ausgeführte"}.get(e.get("ergebnis"), str(e.get("ergebnis")))
                maengel.append(f"{wo}: Beleg {pid} war eine {was} Abfrage und belegt nichts."
                               + (f" ({e['fehler']})" if e.get("ergebnis") == "nicht_ausgefuehrt" and e.get("fehler") else ""))
            elif e.get("art") == "auswertung":      # das Gateway hat gerechnet: Es zählen die Quellen der Tatsachen
                quellen.update(e.get("quellen") or [])
            else:
                quellen.add(e.get("quelle"))
        return quellen

    if not [a for a in b.get("zusammenfassung") or [] if str(a).strip()]:
        maengel.append("zusammenfassung fehlt (mindestens ein Absatz).")
    for name, liste in (("Indikator", b.get("indikatoren") or []), ("Befund", befunde)):
        ids = [x.get("id") for x in liste]
        for doppelt in {i for i in ids if ids.count(i) > 1}:
            maengel.append(f"{name}-ID {doppelt} ist mehrfach vergeben.")

    for i in b.get("indikatoren") or []:
        wo = f"Indikator {i.get('id')}"
        if not i.get("wert") or i.get("typ") not in TYPEN:
            maengel.append(f"{wo}: 'wert' fehlt oder 'typ' unbekannt (erlaubt: {', '.join(TYPEN)}).")
        if i.get("bewertung") not in STATUS:
            maengel.append(f"{wo}: 'bewertung' muss eines sein von {', '.join(STATUS)}.")
        if not str(i.get("herkunft") or "").strip():
            maengel.append(f"{wo}: 'herkunft' fehlt (Fundstelle im Eingangsdokument oder Pivot aus welchem Beleg).")
        belege_pruefen(wo, i.get("belege"))
        if i.get("bewertung") in ("boesartig", "verdaechtig") and not i.get("belege"):
            maengel.append(f"{wo}: Bewertung '{i.get('bewertung')}' ohne Beleg.")
        if i.get("typ") == "ip" and i.get("wert"):
            # Hinter einer IP kann ein Unbeteiligter stehen. Deshalb trägt jede IP den Wert, und er stammt aus der Fallakte
            stand = ip_stand(str(i["wert"]), protokoll, pfad)
            a = i.get("anonymisierung") if isinstance(i.get("anonymisierung"), dict) else {}
            woher = ", ".join(stand["belege"]) or "keine Einordnung in der Fallakte"
            if a.get("wert") not in IP_WERTE:
                maengel.append(f"{wo}: 'anonymisierung.wert' fehlt. Jede IP-Adresse trägt genau einen von: {', '.join(IP_WERTE)}. "
                               f"Der Wert kommt aus dem Werkzeug ip_einordnung oder aus einer von Hand erfassten Abklärung (laut Fallakte: «{stand['wert']}», {woher}).")
            elif a["wert"] != stand["wert"]:
                maengel.append(f"{wo}: 'anonymisierung.wert' ist «{a['wert']}», die Fallakte ergibt «{stand['wert']}» ({woher}). "
                               "Der Wert wird aus dem Ergebnis übernommen, nie aus der Erinnerung. «kein Hinweis» ist kein «nein».")
            for pid in a.get("belege") or []:
                if pid not in stand["belege"]:
                    maengel.append(f"{wo}: 'anonymisierung.belege' nennt {pid}. Das ist keine Einordnung dieser IP "
                                   "(Auswertung von ip_einordnung oder von Hand erfasste Abklärung).")
            if stand["belege"] and not a.get("belege"):
                maengel.append(f"{wo}: 'anonymisierung.belege' fehlt. In der Fallakte liegt dazu: {woher}.")
            for pid in stand["unlesbar"]:
                maengel.append(f"{wo}: Die Einordnung {pid} liegt nicht lesbar in der Fallakte.")

    db = db_auswertungen(protokoll, pfad)
    eigener_fall = str(b.get("fall_id") or (pfad.name if pfad is not None else ""))
    # Die Frist der Fall-DB wendet main() vor dieser Prüfung an, nicht diese Funktion: Die Oberfläche ruft sie zum Anzeigen (Rapport, offene
    # Punkte), auch im Modus «nur lesen», und ändert dabei nichts unter db/. Bis zur Nachbesserung vom 02.12.2026 stand die Frist hier (Befund
    # der Gegenprüfung)
    for f in befunde:
        wo = f"Befund {f.get('id')}"
        art = f.get("art")
        db_maengel, db_hinweise = db_bezug_maengel(f, wo, db, eigener_fall)
        maengel.extend(db_maengel)
        hinweise.extend(db_hinweise)
        if art not in ARTEN:
            maengel.append(f"{wo}: 'art' muss feststellung, bewertung oder hypothese sein.")
        if f.get("sicherheit") not in SICHERHEIT:
            maengel.append(f"{wo}: 'sicherheit' muss hoch, mittel oder tief sein.")
        for feld in ("titel", "text"):
            if not str(f.get(feld) or "").strip():
                maengel.append(f"{wo}: '{feld}' fehlt.")
        if len(str(f.get("erlaeuterung") or "").strip()) < 30:
            maengel.append(f"{wo}: 'erlaeuterung' fehlt. Jeder Befund braucht eine Erklärung in einfachen Worten.")
        quellen = belege_pruefen(wo, f.get("belege"))
        if art in ("feststellung", "bewertung") and not f.get("belege"):
            maengel.append(f"{wo}: Eine {ARTEN[art]} braucht mindestens einen Beleg. Ohne Beleg ist es eine Hypothese.")
        if f.get("sicherheit") == "hoch" and len(quellen) < 2:
            maengel.append(f"{wo}: Sicherheit 'hoch' verlangt Belege aus mindestens zwei verschiedenen Quellen "
                           f"(vorhanden: {', '.join(sorted(q for q in quellen if q)) or 'keine'}). Sonst 'mittel'.")
        if art == "hypothese" and f.get("sicherheit") == "hoch":
            maengel.append(f"{wo}: Eine Hypothese kann nicht Sicherheit 'hoch' haben.")
        if f.get("sicherheit") == "hoch" and any((protokoll.get(pid) or {}).get("werkzeug") == "krypto_geldfluss"
                                                 and (protokoll.get(pid) or {}).get("art") == "auswertung" for pid in f.get("belege") or []):
            # Zwei Explorer bestätigen die einzelnen Zahlungen. Welcher Teil eines Betrags über mehrere Stationen wohin ging, ist
            # trotzdem eine Zuordnung nach einem Verfahren, keine Beobachtung.
            maengel.append(f"{wo}: stützt sich auf einen Geldfluss über mehrere Stationen. Diese Zuordnung ist eine Bewertung nach einem "
                           "Verfahren und höchstens 'mittel'. Eine einzelne Zahlung belegt krypto_transaktion, dann ist 'hoch' möglich.")
        for iid in f.get("indikatoren") or []:
            if iid not in indikatoren:
                maengel.append(f"{wo}: verweist auf unbekannten Indikator {iid}.")
        stand = f.get("gegenpruefung") or "offen"
        if stand not in PRUEFUNG:
            maengel.append(f"{wo}: 'gegenpruefung' muss bestaetigt, eingeschraenkt, widerlegt oder offen sein.")
        elif stand == "widerlegt":
            maengel.append(f"{wo}: Die Gegenprüfung hat den Befund widerlegt. Befund streichen oder überarbeiten.")
        elif stand == "offen":
            (hinweise if entwurf else maengel).append(f"{wo}: noch nicht gegengeprüft.")
        elif stand == "eingeschraenkt" and not str(f.get("gegenpruefung_notiz") or "").strip():
            maengel.append(f"{wo}: Gegenprüfung 'eingeschraenkt' braucht 'gegenpruefung_notiz' (worin die Einschränkung besteht).")

    befund_ids = {f.get("id") for f in befunde}
    for n, k in enumerate(b.get("kernaussagen") or [], 1):
        wo = f"Kernaussage {n}"
        belege_pruefen(wo, k.get("belege"))
        for bid in k.get("befunde") or []:
            if bid not in befund_ids:
                maengel.append(f"{wo}: verweist auf unbekannten Befund {bid}.")
        if not k.get("belege") and not k.get("befunde"):
            maengel.append(f"{wo}: braucht einen Verweis auf Befunde oder Belege.")
    for n, r in enumerate(b.get("beziehungen") or [], 1):
        wo = f"Beziehung {n} ({r.get('von')} → {r.get('nach')})"
        for seite_ in ("von", "nach"):
            if r.get(seite_) not in indikatoren:
                maengel.append(f"{wo}: unbekannter Indikator {r.get(seite_)}.")
        belege_pruefen(wo, r.get("belege"))
        if not r.get("belege") and not str(r.get("quelle") or "").strip() and r.get("sicherheit") != "tief":
            maengel.append(f"{wo}: ohne 'belege' oder 'quelle' (Fundstelle im Eingangsdokument) nur mit Sicherheit 'tief' zulässig.")
    for n, z in enumerate(b.get("zeitachse") or [], 1):
        belege_pruefen(f"Zeitachse {n}", z.get("belege"))
        if not zeit_lesen(z.get("zeit")):
            maengel.append(f"Zeitachse {n}: 'zeit' nicht lesbar ({z.get('zeit')}). Format: 2026-10-02 oder 2026-10-02T14:10:00Z.")
        if not z.get("belege") and not str(z.get("quelle") or "").strip():
            maengel.append(f"Zeitachse {n}: braucht 'belege' oder 'quelle' (z. B. 'Rapport Ziff. 2').")
    for n, g in enumerate(b.get("geldfluesse") or [], 1):
        wo = f"Geldfluss {n}"
        e = protokoll.get(g.get("beleg"))
        if not str(g.get("titel") or "").strip():
            maengel.append(f"{wo}: 'titel' fehlt (was wird verfolgt, in einem Satz).")
        if not e:
            maengel.append(f"{wo}: Beleg {g.get('beleg')} steht nicht im Abfrageprotokoll.")
        elif e.get("werkzeug") != "krypto_geldfluss" or e.get("art") != "auswertung" or e.get("ergebnis") != "ok":
            maengel.append(f"{wo}: Beleg {g.get('beleg')} ist keine Auswertung von krypto_geldfluss. Als 'beleg' gilt die "
                           "protokoll_id, die das Werkzeug zurückgegeben hat.")
        for bid in g.get("befunde") or []:
            if bid not in {f.get("id") for f in befunde}:
                maengel.append(f"{wo}: verweist auf unbekannten Befund {bid}.")
    for n, e in enumerate(b.get("empfehlungen") or [], 1):
        wo = f"Empfehlung {n}"
        for iid in e.get("indikatoren") or []:
            if iid not in indikatoren:
                maengel.append(f"{wo}: verweist auf unbekannten Indikator {iid}.")
        if an_zugangsanbieter(e) and not empfehlung_ips(e, indikatoren):
            maengel.append(f"{wo}: richtet sich an einen Zugangsanbieter, nennt aber keine IP-Adresse des Falls. Unter 'indikatoren' "
                           "die betroffene IP angeben. Der Rapport setzt dann den Vorbehalt dazu, der zu ihrer Einordnung gehört.")
    if not b.get("luecken"):
        hinweise.append("'luecken' ist leer. Wirklich alles geklärt? Offene Punkte und Grenzen gehören in den Rapport.")
    letzte = next((a for a in reversed(db) if a["eintrag"].get("werkzeug") == "fall_bezuege" and a["verglichen"] is not None), None)
    if letzte:      # der Abschnitt «Bezüge zu anderen Fällen» stützt sich auf den jüngsten Abgleich: Kam danach ein Indikator dazu, fehlt er dort
        verglichen = {(x.get("typ"), x.get("normal") or falldb.normalisieren(str(x.get("typ")), x.get("wert"), x))
                      for x in letzte["verglichen"] if isinstance(x, dict)}
        jetzt_im_fall = pflichtquellen.indikatoren_laden(pfad, b) if pfad is not None else b.get("indikatoren") or []     # wie das Gateway
        neu = [x["id"] or x["wert"] for x in falldb.vergleichbar(jetzt_im_fall)[0] if (x["typ"], x["normal"]) not in verglichen]
        if neu:
            hinweise.append(f"Der Abgleich mit anderen Fällen ({letzte['eintrag']['id']}) ist älter als die Indikatorliste: {', '.join(neu[:12])}"
                            f"{' …' if len(neu) > 12 else ''} wurden nicht abgeglichen. "
                            + ("fall_bezuege vor dem Rapport noch einmal aufrufen." if falldb.eingeschaltet() else
                               "Die Fall-DB ist inzwischen ausgeschaltet: Ein neuer Abgleich ist nicht möglich, der Rapport nennt den älteren."))
    if pfad is not None:        # was der Sachbearbeiter vorgegeben hat, muss gefragt worden sein: laut Protokoll, nicht laut Rapport
        pflicht = pflicht_stand(pfad, b, list(protokoll.values()))
        maengel.extend(pflichtquellen.maengel(pflicht))
        hinweise.extend(pflichtquellen.hinweise(pflicht))
    genutzt = verwendete_belege(b, protokoll)
    # Was Robin im Container erledigt (Bereitschaft melden, Suchtext schärfen), ist keine Abfrage: Es muss im Rapport nicht vorkommen
    ungenutzt = [p for p, e in protokoll.items() if p not in genutzt and e.get("ergebnis") in BRAUCHBAR
                 and not (e.get("antwort") or {}).get("aus_cache") and e.get("art") != "robin_lokal"]
    if ungenutzt:
        hinweise.append(f"{len(ungenutzt)} Abfrage(n) tauchen im Rapport nicht auf: {', '.join(ungenutzt[:12])}"
                        f"{' …' if len(ungenutzt) > 12 else ''}. Auch Abfragen ohne Treffer sind ein Ergebnis.")
    return maengel, hinweise


def pflicht_stand(pfad: Path, b: dict, eintraege: list[dict], fall: dict | None = None) -> dict | None:
    """Der Stand der Pflichtquellen eines Falls, oder None ohne Vorgabe. Die Vorgabe steht in fall.json. Die Indikatoren kommen aus
    der Extraktion und aus befunde.json zusammen: So fällt keiner aus der Pflicht, weil er im Rapport fehlt."""
    if fall is None:
        try:
            fall = json.loads((pfad / "fall.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    if not pflichtquellen.vorgabe(fall):
        return None
    return pflichtquellen.stand(fall, pflichtquellen.indikatoren_laden(pfad, b), eintraege, pfad)


def verwendete_belege(b: dict, protokoll: dict[str, dict] | None = None) -> set[str]:
    """Belege, auf die der Rapport verweist. Wer eine Auswertung zitiert, hat auch die Abfragen dahinter verwendet."""
    genutzt: set[str] = set()
    for liste in ("indikatoren", "befunde", "kernaussagen", "beziehungen", "zeitachse"):
        for x in b.get(liste) or []:
            genutzt.update(x.get("belege") or [])
    genutzt.update(g.get("beleg") for g in b.get("geldfluesse") or [] if g.get("beleg"))
    # Der Abschnitt «Bezüge zu anderen Fällen» nennt jeden Abgleich mit der Fall-DB, den die Fallakte enthält
    genutzt.update(pid for pid, e in (protokoll or {}).items()
                   if e.get("werkzeug") in falldb.WERKZEUGE and e.get("art") == "auswertung" and e.get("ergebnis") in BRAUCHBAR)
    for pid in list(genutzt):
        genutzt.update((protokoll or {}).get(pid, {}).get("grundlage") or [])
    return genutzt


# --------------------------------------------------------------------------- Darstellung

def zeit_lesen(wert: object) -> datetime | None:
    if not isinstance(wert, str) or not wert.strip():
        return None
    w = wert.strip().replace("Z", "+00:00")
    for versuch in (w, w + "T00:00:00+00:00" if len(w) == 10 else w):
        try:
            d = datetime.fromisoformat(versuch)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def zeit_zeigen(wert: object) -> str:
    d = zeit_lesen(wert)
    if not d:
        return str(wert or "")
    if isinstance(wert, str) and len(wert.strip()) == 10:
        return d.strftime("%d.%m.%Y")
    return d.astimezone(ZONE).strftime("%d.%m.%Y, %H:%M")


def beleg_links(belege: list | None, protokoll: dict[str, dict]) -> str:
    teile = []
    for pid in belege or []:
        e = protokoll.get(pid) or {}
        titel = f"{e.get('quelle', '?')} · {e.get('werkzeug', '?')} · {e.get('ziel', '?')} · {zeit_zeigen(e.get('zeit_utc'))}"
        teile.append(f'<a class="beleg" href="Ermittlungsprotokoll.html#{esc(pid)}" title="{esc(titel)}">{esc(pid)}</a>')
    return " ".join(teile) or '<span class="klein">–</span>'


def marke(text: str, farbe: str | None = None) -> str:
    punkt = f'<span class="punkt" style="background:{farbe}"></span>' if farbe else ""
    return f'<span class="marke">{punkt}{esc(text)}</span>'


def absaetze(texte: list | str | None) -> str:
    if isinstance(texte, str):
        texte = [texte]
    return "".join(f"<p>{esc(str(t))}</p>" for t in texte or [] if str(t).strip())


def kennzahlen_text(k: dict | None) -> str:
    if not k:
        return ""
    teile = []
    if "abuse_score" in k:
        teile.append(f"AbuseIPDB {k['abuse_score']}/100")
    if "vt_boesartig" in k:
        teile.append(f"VirusTotal {k['vt_boesartig']}" + (f"/{k['vt_gesamt']}" if k.get("vt_gesamt") else ""))
    if k.get("offene_ports"):
        teile.append("Ports " + ", ".join(str(p) for p in k["offene_ports"][:8]))
    for name, wert in k.items():
        if name not in ("abuse_score", "vt_boesartig", "vt_gesamt", "offene_ports"):
            teile.append(f"{name}: {wert}")
    return "; ".join(teile)


_UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


def ortszeit(text: str) -> str:
    """Zeitangaben in UTC, wie sie die Werkzeuge schreiben, in die Ortszeit des Rapports."""
    return _UTC.sub(lambda m: zeit_zeigen(m.group(0)), text or "")


def geldfluss_abschnitt(g: dict, protokoll: dict[str, dict], pfad: Path) -> str:
    """Ein Geldfluss: Kopf, Verbleib als Balken, Flussbild, Tabellen, Ansatzpunkte und Verfahren.
    Alles stammt aus der Rohdatei der Auswertung, nichts aus der Erinnerung."""
    e = protokoll.get(g.get("beleg")) or {}
    h = [f"<h3>Geldfluss: {esc(g.get('titel') or '')}</h3>" + absaetze(g.get("text"))]
    try:
        d = json.loads((pfad / e["antwort"]["rohdaten"]).read_text(encoding="utf-8"))["details"]
    except (KeyError, OSError, ValueError, TypeError):
        return h[0] + f"<p class='klein'>Die Auswertung {esc(str(g.get('beleg')))} liegt nicht lesbar in der Fallakte.</p>"
    start, einheit = d.get("start") or {}, (d.get("wert") or {}).get("symbol") or ""
    wert = start.get("gegenwert") or {}
    womit = (f"Zahlung {start.get('tx', '')} an {start.get('adresse', '')}" if start.get("art") == "zahlung"
             else f"alle Abgänge der Adresse {start.get('adresse', '')}")
    h.append('<div class="kopf">'
             f"<div style='grid-column:1/-1'><b>Verfolgt</b><span class='mono'>{esc(womit)}</span></div>"
             f"<div><b>Startbetrag</b>{esc(zahl_ch(d.get('startbetrag', '')))} {esc(einheit)}"
             + (f" (CHF {esc(zahl_ch(wert['chf']))})" if wert.get("chf") else "") + "</div>"
             f"<div><b>Zeitpunkt</b>{esc(zeit_zeigen(start.get('zeit')) or '–')}</div>"
             f"<div><b>Kette</b>{esc(d.get('kette_anzeige') or d.get('kette') or '')}</div>"
             f"<div><b>Beleg</b>{beleg_links([g.get('beleg')], protokoll)}</div></div>")
    if wert.get("chf"):
        kurs = start.get("kurs") or {}
        h.append(f"<p class='klein'>Gegenwerte zum Kurs am Tag der Startzahlung ({esc(' und '.join(kurs.get('quellen') or []))}"
                 + (f", Wechselkurs vom {esc(zeit_zeigen(kurs['wechselkurs_vom']))}" if kurs.get("wechselkurs_vom") else "")
                 + "). Ein Gegenwert ist eine Bewertung zum Tageskurs, kein ausbezahlter Betrag.</p>")
    balken_ = verteilung(d)
    if balken_:
        h.append(f"<figure>{balken_}<figcaption>Verbleib des Startbetrags nach dem Ende der Verfolgung.</figcaption></figure>")
    bild = geldfluss(d)
    if bild:
        h.append(f"<figure>{bild}<figcaption>Weg des Geldes von links nach rechts. Die Breite der Bänder entspricht dem Betrag, "
                 "die Nummern verweisen auf die Tabelle der Stationen. Jede einzelne Zahlung ist eine Feststellung aus der "
                 "Blockchain. Die Zuordnung über mehrere Stationen ist eine Bewertung nach dem unten genannten Verfahren.</figcaption></figure>")
    enden = d.get("enden") or []
    if enden:
        h.append('<div class="tabelle-breit"><table><tr><th>Verbleib</th><th>Station</th><th class="zahl">Betrag</th>'
                 '<th class="zahl">Anteil</th><th>Begründung</th></tr>')
        for x in enden[:30]:
            farbe = FLUSS_KLASSEN[_FLUSS_ART.get(x.get("art"), "offen")][1]
            wer = f"{esc(str(x['station']))} · <span class='mono'>{esc(kurz_adresse(str(x.get('adresse', ''))))}</span>" if x.get("station") else "–"
            h.append(f"<tr><td class='nw'>{marke(x.get('bezeichnung', ''), farbe)}" + (f"<div class='klein'>{esc(x['name'])}</div>" if x.get("name") else "")
                     + f"</td><td class='nw'>{wer}</td><td class='zahl nw'>{esc(zahl_ch(x.get('betrag', '')))} {esc(einheit)}</td>"
                     f"<td class='zahl nw'>{esc(str(x.get('anteil', '')))} %</td><td class='klein'>{esc(ortszeit(x.get('grund') or ''))}"
                     + (f". Transaktion <span class='mono'>{esc(x['tx'])}</span>" if x.get("tx") else "") + "</td></tr>")
        h.append("</table></div>")
        if len(enden) > 30:
            h.append(f"<p class='klein'>{len(enden) - 30} weitere, kleinere Enden stehen in der Rohdatei der Auswertung.</p>")
    stationen = d.get("stationen") or []
    if stationen:
        h.append('<div class="tabelle-breit"><table><tr><th>Nr.</th><th>Adresse</th><th>Rolle</th><th class="zahl">Betrag</th><th>Etiketten und Hinweise</th></tr>')
        for x in stationen[:60]:
            zusatz = ortszeit("; ".join((x.get("etiketten") or []) + (x.get("hinweise") or [])))
            h.append(f"<tr><td class='nw'>{esc(str(x.get('nr', '')))}</td><td class='mono'>{esc(str(x.get('adresse', '')))}</td>"
                     f"<td class='nw'>{esc(_FLUSS_WORT.get(x.get('art'), str(x.get('art'))))}" + (f"<div class='klein'>{esc(x['name'])}</div>" if x.get("name") else "")
                     + f"</td><td class='zahl nw'>{esc(zahl_ch(x.get('betrag', '')))} {esc(einheit)}</td><td class='klein'>{esc(zusatz)}</td></tr>")
        h.append("</table></div>")
    if d.get("ansatzpunkte"):
        h.append("<p><b>Ansatzpunkte aus der Auswertung</b> <span class='klein'>(vom Werkzeug aus dem Geldfluss abgeleitet, durch die "
                 "fallführende Stelle zu würdigen)</span></p><ul>" + "".join(f"<li>{esc(ortszeit(a))}</li>" for a in d["ansatzpunkte"]) + "</ul>")
    if d.get("methode"):
        h.append(f"<p class='klein'><b>Verfahren:</b> {esc(d['methode'])}</p>")
    return "".join(h)


STRICH = "<span class='klein'>–</span>"
IP_MARKE = {"ja": ("ja", "var(--warnung)"), "kein Hinweis": ("kein Hinweis", "var(--neutral)"), "nicht geprüft": ("nicht geprüft", "var(--kritisch)")}


def _netz_text(netz: dict) -> str:
    """Netz in einer Zeile: Präfix, AS, Inhaber, Land, Meldestelle. Nur was die Quellen genannt haben."""
    inhaber = next((str(netz[f]) for f in ("inhaber", "as_inhaber", "betreiber", "organisation", "netzname")
                    if netz.get(f) and not str(netz[f]).upper().startswith("ORG-")), "")
    stelle = netz.get("meldestelle")
    teile = [netz.get("praefix"), netz.get("as"), inhaber, netz.get("land"),
             f"Meldestelle {', '.join(stelle) if isinstance(stelle, list) else stelle}" if stelle else None]
    return " · ".join(str(x) for x in teile if x)


def ip_abschnitt(indikatoren: list[dict], protokoll: dict[str, dict], pfad: Path) -> str:
    """Tabelle «Einordnung der IP-Adressen». Jede Angabe stammt aus den Rohdateien der Auswertungen, nicht aus befunde.json."""
    ips = [i for i in indikatoren if i.get("typ") == "ip" and i.get("wert")]
    if not ips:
        return ""
    h = ["<h3>Einordnung der IP-Adressen</h3>"
         "<p class='klein'>Für jede IP-Adresse ist festgehalten, ob sie zu einem Anonymisierungsdienst gehört (VPN, Proxy, Tor, "
         "Residential Proxy). «ja» heisst: Mindestens eine Quelle führt die Adresse. Ob als Ausgang oder als Eingang des Dienstes, "
         "steht dabei, wenn eine Quelle es nennt. «kein Hinweis» heisst: Die befragten Quellen "
         "führen sie nicht. Das ist kein «nein». «nicht geprüft» heisst: Keine Quelle konnte dazu befragt werden. "
         f"{esc(IP_VORBEHALT)} Die Auskunft gilt für den Abfragezeitpunkt, nicht ohne Weiteres für die Tatzeit.</p>"
         '<div class="tabelle-breit"><table><tr><th>Nr.</th><th>IP-Adresse und Netz</th><th>Art des Anschlusses</th>'
         "<th>Anonymisierungsdienst</th><th>Abfrage und Tatzeit</th><th>Belege</th></tr>"]
    for i in ips:
        stand = ip_stand(str(i["wert"]), protokoll, pfad)
        stimmen = [s for s in stand["stimmen"] if s.get("wert") in IP_WERTE]
        letzte = next((s for s in reversed(stimmen) if not s["von_hand"]), {})        # Netz und Anschlussart: die jüngste Auswertung
        text, farbe = IP_MARKE[stand["wert"]]
        zusatz = []
        if stand["wert"] == "ja":
            zusatz.append("; ".join(x for x in (", ".join(stand["arten"]), ("Dienst: " + ", ".join(stand["dienste"])) if stand["dienste"] else "") if x)
                          or "Art und Dienst von der Quelle nicht benannt")
            zusatz.append("Laut " + ", ".join(stand["quellen"]))
            je_rolle: dict[str, list[str]] = {}
            mehrere = len(stand["arten"]) > 1
            for quelle, rolle in stand["rollen"].items():       # die Rolle steht bei der Quelle, die sie nennt, für die Art, zu der sie sie nennt
                arten = stand.get("rollen_arten", {}).get(quelle) or []
                je_rolle.setdefault(str(rolle) + (f" ({', '.join(map(str, arten))})" if mehrere and arten else ""), []).append(str(quelle))
            zusatz.extend(f"Als {rolle} geführt von {', '.join(wer)}" for rolle, wer in je_rolle.items())
            if stand["rolle"] == "Eingang":
                zusatz.append("Als Ausgang führt sie keine Quelle")
            if stand["nur_geloescht"]:
                zusatz.append("Eintrag gelöscht: Zum Abfragezeitpunkt führt die Quelle die Adresse nicht mehr")
            if stand["residential"]:
                zusatz.append("Privat- oder Mobilfunkanschluss: Inhaber voraussichtlich unbeteiligt")
        elif stand["wert"] == "kein Hinweis":
            zusatz.append("Befragt: " + ", ".join(stand["quellen"]))
        else:
            zusatz.append("Keine Quelle konnte befragt werden")
        if stand["firmenzugang"]:
            zusatz.append("Als Zugang einer Firma geführt von " + ", ".join(_einmal([str(f.get("quelle")) for f in stand["firmenzugang"] if isinstance(f, dict)])))
        if stand["proxy_netz"]:
            zusatz.append(f"Merkmal für Residential Proxies am Netz der Adresse ({', '.join(str(q) for q in stand['proxy_netz'])}), kein Eintrag")
        if stand["vermerk"]:
            zusatz.append(stand["vermerk"])
        for s in stimmen:
            if s["von_hand"]:
                zusatz.append(f"Von Hand erfasst ({s['beleg']}) durch {s.get('durch') or '?'}")
        arten = "<br>".join(f"{esc(str(x.get('art')))} <span class='klein'>({esc(str(x.get('quelle')))})</span>" for x in letzte.get("anschlussart") or [])
        zeiten = "<br>".join(f"{'von Hand, ' if s['von_hand'] else ''}Abfrage {esc(zeit_zeigen(s.get('abfragezeit')) or '–')}"
                             # ein Teil der Antworten kam aus dem Fall-Cache: Die Auskunft ist so alt wie die Abfrage von damals
                             + (f"<br>älteste Antwort {esc(zeit_zeigen(s['aelteste_antwort']))} (Fall-Cache)" if s.get("aelteste_antwort") else "")
                             + (f"<br>Tatzeit {esc(zeit_zeigen(s['tatzeit']))}" if s.get("tatzeit") else "") for s in stimmen[-2:])
        h.append(f"<tr><td class='nw'><a class='beleg' href='#{esc(i.get('id', ''))}'>{esc(i.get('id', ''))}</a></td>"
                 f"<td><span class='mono'>{esc(str(i['wert']))}</span><div class='klein'>{esc(_netz_text(letzte.get('netz') or {})) or '–'}</div></td>"
                 f"<td>{arten or STRICH}</td>"
                 f"<td>{marke(text, farbe)}<div class='klein'>{esc('. '.join(zusatz))}</div></td>"
                 f"<td class='klein'>{zeiten or '–'}</td><td>{beleg_links(stand['belege'], protokoll)}</td></tr>")
        erklaerung = letzte.get("erklaerung") or next((s.get("wortlaut") and f"Von Hand erfasste Abklärung, Wortlaut der Quelle: «{s['wortlaut']}»"
                                                       for s in stimmen if s["von_hand"]), "")
        if erklaerung:
            h.append(f"<tr><td></td><td colspan='5'><div class='einfach'><b>Einfach erklärt:</b> {esc(ortszeit(str(erklaerung)))}</div></td></tr>")
    h.append("</table></div>")
    return "".join(h)


PFLICHT_MARKE = {"erfuellt": ("✓ abgefragt", "var(--gut)"), "fehlgeschlagen": ("✕ Fehlschlag", "var(--warnung)"),
                 "offen": ("○ nicht abgefragt", "var(--kritisch)"), "entfaellt": ("– entfällt", "var(--neutral)"),
                 "wartet": ("… noch nicht fällig", "var(--neutral)"), "unbekannt": ("? unbekannt", "var(--kritisch)")}


def pflicht_abschnitt(s: dict | None, protokoll: dict[str, dict]) -> str:
    """Die Pflichtquellen im Rapport: was der Sachbearbeiter vorgegeben hat und was das Protokoll dazu zeigt."""
    if not s:
        return ""
    wer = f" am {zeit_zeigen(s['am'])}" if s.get("am") else ""
    wer += f" durch {s['durch']}" if s.get("durch") else ""
    wer += f", über die {s['weg']}" if s.get("weg") else ""
    h = [f"<h3>Pflichtquellen</h3><p>Für diesen Fall waren Quellen vorgegeben{esc(wer)}. Jede davon war für jeden Indikator aus den "
         "Eingangsdokumenten abzufragen, zu dem sie etwas sagen kann. Suchquellen und Quellen für Gruppen und Konten mindestens einmal. "
         "Die Tabelle zeigt, was das Protokoll dazu enthält.</p>",
         '<div class="tabelle-breit"><table><tr><th>Quelle</th><th>Fällig für</th><th>Stand</th><th>Belege</th></tr>']
    ausgesetzt = False
    for z in s["zeilen"]:
        text, farbe = PFLICHT_MARKE.get(z["stand"], (z["stand"], None))
        if z["einmal"]:
            faellig = "einmal im Fall" if z["faellig"] else "–"
        else:
            faellig = " ".join(f'<a class="beleg" href="#{esc(i)}">{esc(i)}</a>' for i in z["faellig"]) or "–"
        belege = list(dict.fromkeys(b for i in z["faellig"] for b in z["belege"].get(i, [])[:1]))
        # Wofür nicht gefragt wurde, weil die Quelle nach einer Abweisung ausgesetzt war, steht nicht unter «Fehlschlag für»: Dort ging
        # keine Abfrage hinaus. Der Grund der Zeile nennt es mit dem Beleg der Abweisung (pflichtquellen.ausgesetzt_text). Bis zum
        # 29.11.2026 stand beides zusammen da, mit der Legende «Die Quelle wurde gefragt und hat nicht verwertbar geantwortet»
        gescheitert = [i for i in z["fehlgeschlagen"] if i not in (z.get("ausgesetzt") or {})]
        ausgesetzt = ausgesetzt or bool(z.get("ausgesetzt"))
        if z["stand"] == "fehlgeschlagen" and z.get("ausgesetzt") and not gescheitert:      # gescheitert ist hier keine einzige Abfrage
            text = "✕ nicht gefragt (ausgesetzt)"
        zusatz = []
        if z["stand"] != "erfuellt" and z["erfuellt"] and not z["einmal"]:
            zusatz.append(f"abgefragt für {len(z['erfuellt'])} von {len(z['faellig'])}")
        if gescheitert and not z["einmal"]:
            zusatz.append("Fehlschlag für " + ", ".join(gescheitert))
        if z["offen"] and not z["einmal"]:
            zusatz.append("nicht abgefragt für " + ", ".join(z["offen"]))
        if z["grund"]:
            zusatz.append(z["grund"])
        h.append(f"<tr><td>{esc(z['quelle'])}</td><td>{faellig}</td><td>{marke(text, farbe)}"
                 + (f"<div class='klein'>{esc(' · '.join(zusatz))}</div>" if zusatz else "") + "</td>"
                 f"<td>{beleg_links(belege, protokoll) if belege else STRICH}</td></tr>")
    h.append("</table></div><p class='klein'>«Abgefragt» heisst: Zu jedem passenden Indikator steht eine Abfrage bei dieser Quelle im Protokoll, "
             "mit oder ohne Treffer. «Fehlschlag»: Die Quelle wurde gefragt und hat nicht verwertbar geantwortet. "
             + ("«Nicht gefragt»: Hier ging keine Abfrage hinaus. Die Quelle hatte zuvor abgewiesen, und das Gateway hat sie deshalb "
                "ausgesetzt, je nach Quelle für den Rest des Aufrufs oder bis zum Neustart des Gateways. Der genannte Beleg zeigt die "
                "Abweisung, der Beleg in der Tabelle den Eintrag, der festhält, dass hier gefragt werden sollte. Für die Vorgabe ist das "
                "eine Lücke wie ein Fehlschlag. " if ausgesetzt else "")
             + "«Entfällt»: Der Fall enthält "
             "keinen Indikator, zu dem die Quelle etwas sagen könnte. Weitere Quellen hat das Team nach eigenem Ermessen gefragt.</p>")
    return "\n".join(h)


FALL_DB_AUS = "Fall-DB ausgeschaltet"       # statt «Nicht abgeglichen», wenn der Sachbearbeiter die Fall-DB ausgeschaltet hat (OSINT_FALL_DB=aus)
BEZUG_MARKE = {"stark": ("stark", "var(--kritisch)"), "abgeleitet": ("abgeleitet", "var(--warnung)"), "schwach": ("Hinweis (schwach)", "var(--neutral)")}
BEZUG_ERKLAERT = ("Die Fall-DB ist das Gedächtnis dieses Arbeitsplatzes: Sie enthält die technischen Indikatoren früherer Fälle, deren Rapport "
                  "erstellt ist. Ein Bezug heisst, dass derselbe Wert (oder ein eng verwandter) auch in einem anderen Fall vorkam. Das ist ein "
                  "Ansatz, beide Fälle zusammen anzusehen. Er sagt nicht, dass dieselbe Person dahintersteht: Server werden vermietet und "
                  "weitergegeben, und hinter derselben Adresse können verschiedene Täter stehen. «Stark» heisst: derselbe Wert. «Abgeleitet»: Die "
                  "Adresse einer Webseite liegt auf der Domain oder IP-Adresse des anderen Falls. «Hinweis (schwach)»: nur dasselbe Netz oder "
                  "derselbe Netzbetreiber (AS), oder derselbe Kontoname, ohne dass die Plattform bekannt ist. Das teilen sich oft viele "
                  "Unbeteiligte, es ist keine Feststellung. Platzhalter wie [ORG_01] "
                  "werden nie verglichen: Sie stehen in jedem Fall für etwas anderes. Im Titel eines anderen Falls erscheinen sie als «[Platzhalter]».")


def bezuege_abschnitt(db: list[dict], b: dict, protokoll: dict[str, dict]) -> str:
    """«Bezüge zu anderen Fällen» aus der jüngsten Auswertung von fall_bezuege. Alles stammt aus deren Rohdatei. Frühere Abgleiche und
    einzelne Suchen (fall_suche) stehen darunter mit ihrem Beleg."""
    h = ["<h3>Bezüge zu anderen Fällen</h3>", f"<div class='einfach'><b>Einfach erklärt:</b> {esc(BEZUG_ERKLAERT)}</div>"]
    abgleiche = [a for a in db if a["eintrag"].get("werkzeug") == "fall_bezuege"]
    suchen = [a for a in db if a["eintrag"].get("werkzeug") == "fall_suche"]
    aus = not falldb.eingeschaltet()
    if not abgleiche and aus:
        h.append(f"<p class='klein'><b>{FALL_DB_AUS}.</b> An diesem Arbeitsplatz ist die Fall-DB ausgeschaltet (Einstellung "
                 f"{esc(falldb.EINSTELLUNG)}=aus). Ob Werte dieses Falls in anderen Fällen des Arbeitsplatzes vorkamen, ist nicht geprüft. Das ist "
                 "eine Einstellung des Arbeitsplatzes, kein Mangel der Ermittlung.</p>")
    elif not abgleiche:
        h.append("<p class='klein'>Nicht abgeglichen: In der Fallakte liegt keine Auswertung von fall_bezuege. Ob Werte dieses Falls in anderen "
                 "Fällen des Arbeitsplatzes vorkamen, ist nicht geprüft.</p>")
    else:
        a = abgleiche[-1]
        e, befund = a["eintrag"], a["befund"]
        stand = befund.get("fall_db") if isinstance(befund.get("fall_db"), dict) else {}
        ids = {i.get("id") for i in b.get("indikatoren") or []}
        if not a["lesbar"]:
            h.append(f"<p class='klein'>Die Auswertung {esc(e['id'])} liegt nicht lesbar in der Fallakte.</p>")
        elif not a["bezuege"]:
            h.append("<p><b>Keine.</b> Kein Indikator dieses Falls kam in einem anderen Fall der Fall-DB vor, weder mit demselben Wert noch "
                     "abgeleitet oder im selben Netz.</p>")
        else:
            z = Counter(x.get("staerke") for x in a["bezuege"])
            h.append(f"<p>{len(a['bezuege'])} {'Bezug' if len(a['bezuege']) == 1 else 'Bezüge'}: {z['stark']} stark, {z['abgeleitet']} abgeleitet, "
                     f"{z['schwach']} {'Hinweis' if z['schwach'] == 1 else 'Hinweise'} (schwach).</p>")
            h.append('<div class="tabelle-breit"><table><tr><th>Stärke und Art des Bezugs</th><th>In diesem Fall</th><th>Anderer Fall</th><th>Dort</th></tr>')
            for x in a["bezuege"]:
                hier, dort = x.get("hier") or {}, x.get("dort") or {}
                text, farbe = BEZUG_MARKE.get(x.get("staerke"), (str(x.get("staerke")), None))
                nr = (f"<a class='beleg' href='#{esc(hier['id'])}'>{esc(hier['id'])}</a> " if hier.get("id") in ids else
                      f"{esc(hier.get('id') or '')} ")
                bewertung = STATUS.get(dort.get("bewertung"), STATUS["unbekannt"])
                h.append(f"<tr><td>{marke(text, farbe)}<div class='klein'>{esc(x.get('art') or '')}</div></td>"
                         f"<td style='min-width:170px'>{nr}{esc(TYPEN.get(hier.get('typ'), (str(hier.get('typ') or ''),))[0])}"
                         f"<div class='mono'>{esc(kuerzen(str(hier.get('wert') or ''), 80))}</div></td>"
                         f"<td><b class='nw'>{esc(dort.get('fall') or '')}</b><div class='klein'>{esc(dort.get('titel') or '')}"
                         f"{'<br>' if dort.get('titel') else ''}aufgenommen am {esc(zeit_zeigen(dort.get('aufgenommen')) or '–')}"
                         f"{', Rapport als Entwurf' if dort.get('rapport') else ''}</div></td>"
                         f"<td style='min-width:170px'>{esc(TYPEN.get(dort.get('typ'), (str(dort.get('typ')),))[0])}"
                         f"<div class='mono'>{esc(kuerzen(str(dort.get('wert') or ''), 80))}</div>"
                         f"<div class='klein'>Bewertung dort: {esc(bewertung[0])}</div></td></tr>")
            h.append("</table></div>")
        if a["lesbar"]:
            verglichen = len(a["verglichen"]) if a["verglichen"] is not None else befund.get("verglichen")
            ausgelassen = befund.get("ausgelassen") if isinstance(befund.get("ausgelassen"), dict) else {}
            weg = ", ".join(f"{n} {falldb.AUSSCHLUSS_WORT.get(g, g)}" for g, n in ausgelassen.items() if n)
            andere = stand.get("andere_faelle")
            h.append(f"<p class='klein'>Abgleich {beleg_links([e['id']], protokoll)} vom {esc(zeit_zeigen(e.get('zeit_utc')))}: {esc(str(verglichen))} "
                     f"Indikatoren dieses Falls, verglichen mit {esc(str(andere))} {'anderen Fall' if andere == 1 else 'anderen Fällen'} der Fall-DB"
                     + (f" (zuletzt aufgenommen am {esc(zeit_zeigen(stand['zuletzt_aufgenommen']))})" if stand.get("zuletzt_aufgenommen") else "")
                     + "." + (f" Nicht verglichen: {esc(weg)}." if weg else "") + "</p>")
        if aus:
            h.append(f"<p class='klein'>{FALL_DB_AUS}: Inzwischen ist die Fall-DB an diesem Arbeitsplatz ausgeschaltet (Einstellung "
                     f"{esc(falldb.EINSTELLUNG)}=aus). Der Abgleich oben stammt aus der Zeit davor und steht so in der Fallakte.</p>")
        if len(abgleiche) > 1:
            h.append("<p class='klein'>Frühere Abgleiche in dieser Fallakte: " + "; ".join(
                f"{beleg_links([x['eintrag']['id']], protokoll)} vom {esc(zeit_zeigen(x['eintrag'].get('zeit_utc')))} ({len(x['bezuege'])} Bezüge)"
                for x in abgleiche[:-1]) + ". Es gilt der jüngste.</p>")
    if suchen:
        h.append("<p class='klein'>Einzelne Werte gesucht (fall_suche): " + "; ".join(
            f"{beleg_links([x['eintrag']['id']], protokoll)} <span class='mono'>{esc(kuerzen(str(x['parameter'].get('wert') or x['eintrag'].get('ziel') or ''), 40))}</span>: "
            f"{len(x['bezuege'])} {'Bezug' if len(x['bezuege']) == 1 else 'Bezüge'}" + ("".join(
                f", {BEZUG_MARKE.get(y.get('staerke'), ('?',))[0]} zu {y['dort'].get('fall')}" for y in x["bezuege"][:3]))
            for x in suchen) + ".</p>")
    return "\n".join(h)


def kennzahlen(b: dict, eintraege: list[dict]) -> dict:
    """Die Zahlen aus Abschnitt 3 des Rapports. Auch die Oberfläche nimmt sie von hier, damit beide nie voneinander abweichen.
    «Abfragen» sind Anfragen bei Quellen. Auswertungen des Gateways, lokal befragte Listen, was Robin im Container erledigt,
    ohne nach aussen zu gehen, und was Robin nicht ausgeführt hat, zählen nicht dazu (akte.ist_abfrage)."""
    indikatoren = b.get("indikatoren") or []
    befunde = b.get("befunde") or []
    abfragen = [e for e in eintraege if ist_abfrage(e)]
    return {"indikatoren": len(indikatoren),
            "bewertung": Counter((i.get("bewertung") or "unbekannt") for i in indikatoren),
            "abfragen": abfragen,
            "auswertungen": [e for e in eintraege if e.get("art") == "auswertung"],
            "listen": [e for e in eintraege if e.get("art") == "lokal"],          # lokal befragte Listen: keine Anfrage nach aussen
            "quellen": Counter(e.get("quelle") for e in abfragen if e.get("ergebnis") in BRAUCHBAR),
            "ohne_treffer": sum(1 for e in abfragen if e.get("ergebnis") == "kein_treffer"),
            "fehlgeschlagen": sum(1 for e in abfragen if e.get("ergebnis") == "fehler"),
            "abgelehnt": sum(1 for e in abfragen if e.get("ergebnis") == "abgelehnt"),
            # verlangt, es ging nichts hinaus: Aufrufe von Robin (Tor nicht bereit) und Abfragen des Gateways an eine Quelle, die nach
            # einer Abweisung ausgesetzt war. Diese tragen den Vermerk «ausgesetzt» (ohne_ausfuehrung_satz nennt beide getrennt)
            "nicht_ausgefuehrt": [e for e in eintraege if e.get("ergebnis") == "nicht_ausgefuehrt"],
            "befunde": len(befunde),
            "gegengeprueft": sum(1 for f in befunde if f.get("gegenpruefung") in ("bestaetigt", "eingeschraenkt"))}


def abfragen_zusatz(k: dict) -> str:
    """Die zweite Zeile der Kachel «Abfragen». Auch die Oberfläche nimmt sie von hier. Was nicht ausgeführt wurde, zählt nicht zu den
    Abfragen und steht deshalb nicht hier, sondern in einem eigenen Satz (``ohne_ausfuehrung_satz``)."""
    return f"{k['ohne_treffer']} ohne Treffer, {k['fehlgeschlagen']} fehlgeschlagen" + (f", {k['abgelehnt']} abgelehnt" if k["abgelehnt"] else "")


def ohne_ausfuehrung_satz(k: dict) -> str:
    """Was einen Beleg hat, aber nicht ausgeführt wurde, in einem Satz je Art. Leer, wenn es nichts davon gibt. Auch die Oberfläche
    nimmt den Text von hier. Zwei Arten, die an verschiedenen Stellen des Ermittlungsprotokolls stehen:

    - Aufrufe von Robin, die nichts ausführten (Tor nicht bereit, Bereich nicht genannt): Abschnitt 3.
    - Abfragen des Gateways, die nicht hinausgingen, weil die Quelle nach einer Abweisung ausgesetzt war (Vermerk ``ausgesetzt``):
      Abschnitt 2. Bis zum 29.11.2026 standen sie im Satz zu Robin: «belegen keine Suche und keine gelesene Seite … Abschnitte 3 und 4»."""
    nie = [e for e in k["nicht_ausgefuehrt"] if not e.get("ausgesetzt")]
    ausgesetzt = [e for e in k["nicht_ausgefuehrt"] if e.get("ausgesetzt")]
    saetze = []
    if nie:
        gruende = Counter((e.get("fehler") or "ohne Meldung").strip() for e in nie)
        saetze.append(f"Verlangt, aber nicht ausgeführt: {len(nie)} {'Aufruf' if len(nie) == 1 else 'Aufrufe'} ({', '.join(e['id'] for e in nie[:12])}{' …' if len(nie) > 12 else ''}). "
                      + " ".join(f"{n}-mal: {g}" for g, n in gruende.most_common(3))
                      + " Sie zählen nicht als Abfrage und belegen keine Suche und keine gelesene Seite. Einzelheiten und weitere nicht ausgeführte "
                        "Aufrufe: Ermittlungsprotokoll, Abschnitte 3 und 4.")
    if ausgesetzt:
        quellen = Counter(str(e.get("quelle") or "?") for e in ausgesetzt)
        wegen = list(dict.fromkeys((e["ausgesetzt"].get("wegen") if isinstance(e["ausgesetzt"], dict) else None) for e in ausgesetzt))
        belege = [w for w in wegen if w]
        woher = ((f"Beleg der Abweisung: {', '.join(belege[:6])}{' …' if len(belege) > 6 else ''}" if belege else "")
                 + ("; " if belege and None in wegen else "") + (pflichtquellen.ANDERE_FALLAKTE if None in wegen else ""))
        einer = len(ausgesetzt) == 1
        saetze.append(f"Nicht gefragt, weil die Quelle nach einer Abweisung ausgesetzt war: {len(ausgesetzt)} {'Eintrag' if einer else 'Einträge'} "
                      f"({', '.join(e['id'] for e in ausgesetzt[:12])}{' …' if len(ausgesetzt) > 12 else ''}) zu "
                      f"{', '.join(f'{q} ({n})' if len(quellen) > 1 else q for q, n in quellen.most_common())}. {woher[0].upper() + woher[1:]}. "
                      f"Es ging nichts hinaus: {'Er zählt' if einer else 'Sie zählen'} nicht als Abfrage. "
                      f"{'Der Eintrag steht' if einer else 'Jeder dieser Einträge steht'} mit seinem Grund im Ermittlungsprotokoll, Abschnitt 2.")
    return " ".join(saetze)


def bauen(fall_id: str, fall: dict, b: dict, eintraege: list[dict], kettenstand: dict,
          maengel: list[str], hinweise: list[str], entwurf: bool) -> str:
    protokoll = {e["id"]: e for e in eintraege}
    indikatoren = b.get("indikatoren") or []
    befunde = b.get("befunde") or []
    pflicht = pflicht_stand(fall_pfad(fall_id), b, eintraege, fall)       # vor dem Zählen: Dafür braucht es auch die Auswertungen
    h: list[str] = []

    # ---- Kopf
    if fall.get("muster"):
        h.append('<div class="banner">MUSTER – fiktiver Fall mit erfundenen Daten. Dient nur zur Veranschaulichung.</div>')
    if entwurf:
        h.append(f'<div class="banner">ENTWURF – {len(maengel)} Mangel/Mängel und {len(hinweise)} Hinweis(e) offen. '
                 'Nicht zur Weitergabe. Liste am Ende des Dokuments.</div>')
    h.append(f"<h1>Abschlussrapport OSINT-Ermittlung</h1><p class='unter'>{esc(fall.get('titel') or fall_id)}</p>")
    h.append('<div class="kopf">'
             f"<div><b>Fall</b>{esc(fall_id)}</div>"
             f"<div><b>Stand</b>{esc(zeit_zeigen(b.get('stand') or erstellt().isoformat()))}</div>"
             f"<div><b>Sachbearbeitung</b>{esc(fall.get('sachbearbeiter') or '–')}</div>"
             f"<div><b>Klassifizierung</b>{esc(fall.get('klassifizierung') or '–')}</div>"
             f"<div><b>Fassung</b>pseudonymisiert</div></div>")
    h.append('<p class="klein">Personen und Organisationen erscheinen als Platzhalter in eckigen Klammern, zum Beispiel '
             '[PERSON_01]. Die Zuordnung liegt ausschliesslich bei der fallführenden Stelle. Zeiten in Ortszeit '
             f'({esc(str(ZONE))}). Verweise wie <span class="beleg">P-0007</span> führen zum Eintrag im Ermittlungsprotokoll.</p>')

    # ---- 1 Das Wichtigste
    h.append("<h2>1 Das Wichtigste in Kürze</h2>" + absaetze(b.get("zusammenfassung")))
    if b.get("kernaussagen"):
        h.append("<ul>")
        for k in b["kernaussagen"]:
            verweise = " ".join(f'<a class="beleg" href="#{esc(x)}">{esc(x)}</a>' for x in k.get("befunde") or [])
            h.append(f"<li>{esc(k.get('text', ''))} {marke(SICHERHEIT.get(k.get('sicherheit'), '?'))} "
                     f"{verweise} {beleg_links(k.get('belege'), protokoll) if k.get('belege') else ''}</li>")
        h.append("</ul>")

    # ---- 2 Auftrag
    h.append("<h2>2 Auftrag und Ausgangslage</h2>")
    h.append(absaetze(fall.get("auftrag")) or '<p class="klein">Kein Auftrag in der Fallakte vermerkt.</p>')
    h.append(absaetze(b.get("ausgangslage")))
    register = fall.get("_eingang") or {}
    if register:
        h.append('<table><tr><th>Eingangsdokument</th><th>PII-Prüfung</th><th>SHA-256</th></tr>')
        for name, e in sorted(register.items()):
            h.append(f"<tr><td>{esc(name)}</td><td>{esc(e.get('ergebnis', ''))}</td><td class='mono'>{esc(e.get('sha256', ''))}</td></tr>")
        h.append("</table>")

    # ---- 3 Überblick in Zahlen
    k = kennzahlen(b, eintraege)
    zaehler, auswertungen, listen, quellen = k["bewertung"], k["auswertungen"], k["listen"], k["quellen"]
    eintraege = k["abfragen"]                                               # ab hier: nur Abfragen bei Quellen
    ohne_treffer, fehlgeschlagen, abgelehnt, geprueft = k["ohne_treffer"], k["fehlgeschlagen"], k["abgelehnt"], k["gegengeprueft"]
    h.append("<h2>3 Überblick in Zahlen</h2><div class='kacheln'>")
    h.append(kachel(len(indikatoren), "Indikatoren", f"{zaehler['boesartig']} bösartig, {zaehler['verdaechtig']} verdächtig"))
    h.append(kachel(len(eintraege), "Abfragen", abfragen_zusatz(k)))
    h.append(kachel(len(quellen), "Quellen genutzt", f"{len(auswertungen)} Auswertungen daraus" if auswertungen else ""))
    h.append(kachel(len(befunde), "Befunde", f"{geprueft} gegengeprüft"))
    h.append("</div>")
    if k["nicht_ausgefuehrt"]:
        h.append(f"<p class='klein'>{esc(ohne_ausfuehrung_satz(k))}</p>")
    if indikatoren:
        zeilen = [{"name": f"{STATUS[s][2]} {STATUS[s][0]}", "wert": zaehler[s], "anzeige": str(zaehler[s]), "farbe": STATUS[s][1]}
                  for s in ("boesartig", "verdaechtig", "unauffaellig", "unbekannt") if zaehler[s]]
        h.append("<figure>" + balken(zeilen, beschriftung="Indikatoren nach Bewertung", namensspalte=150) +
                 "<figcaption>Indikatoren nach Bewertung. Die Bewertung jedes einzelnen Indikators steht in Abschnitt 5.</figcaption></figure>")

    # ---- 4 Vorgehen
    h.append("<h2>4 Vorgehen</h2>")
    h.append(absaetze(b.get("vorgehen")) or
             "<p>Die Indikatoren aus den Eingangsdokumenten wurden über das OSINT-Gateway bei den unten aufgeführten "
             "Quellen abgefragt. Jede Abfrage ist mit Zeitpunkt, Ziel, Zweck und Prüfsumme der Antwort protokolliert, "
             "die Antworten liegen unverändert in der Fallakte. Die Befunde wurden von einer zweiten, unabhängigen "
             "Instanz anhand der Rohdaten gegengeprüft.</p>")
    if quellen:
        zeilen = [{"name": q or "?", "wert": n, "anzeige": str(n)} for q, n in quellen.most_common()]
        h.append("<figure>" + balken(zeilen, beschriftung="Abfragen je Quelle") +
                 "<figcaption>Verwertbare Abfragen je Quelle (mit und ohne Treffer). Einzelnachweis im Ermittlungsprotokoll.</figcaption></figure>")
    for quelle in sorted({e.get("quelle") for e in listen}):
        letzte = [e for e in listen if e.get("quelle") == quelle][-1]
        stand = (letzte.get("antwort") or {}).get("stand") or {}
        h.append(f"<p class='klein'>Lokal befragte Liste: {esc(str(quelle))}, Stand {esc(str(stand.get('stand', '?')))} vom "
                 f"{esc(zeit_zeigen(stand.get('datum')))}, {esc(zahl_ch(str(stand.get('eintraege', '?'))))} Einträge ({esc(str(stand.get('umfang', '?')))}). "
                 f"Die Adressen wurden auf dem eigenen Rechner nachgeschlagen, es ging dafür keine Anfrage hinaus. Beleg {beleg_links([letzte['id']], protokoll)}. "
                 "Etiketten einer Liste sind Angaben Dritter und geben den Stand ihres Datums wieder.</p>")
    h.append("<table><tr><th>Freigabe</th><th>Stand</th><th>Bedeutung</th></tr>")
    for name in FREIGABEN:
        e = (fall.get("freigaben") or {}).get(name) or {}
        stand = f"erteilt durch {e.get('durch')} am {zeit_zeigen(e.get('am'))}" if freigabe_erteilt(fall, name) else "nicht erteilt"
        h.append(f"<tr><td>{esc(name)}</td><td>{esc(stand)}</td><td>{esc(FREIGABE_TEXT[name])}</td></tr>")
    h.append("</table>")
    if pflicht:
        h.append(pflicht_abschnitt(pflicht, protokoll))

    # ---- 5 Indikatoren
    h.append("<h2>5 Indikatoren</h2>")
    if indikatoren:
        h.append('<div class="tabelle-breit"><table><tr><th>Nr.</th><th>Typ</th><th>Wert</th><th>Rolle und Herkunft</th>'
                 "<th>Bewertung</th><th>Belege</th></tr>")
        for i in indikatoren:
            name, farbe, zeichen, _ = STATUS.get(i.get("bewertung"), STATUS["unbekannt"])
            zahlen = kennzahlen_text(i.get("kennzahlen"))
            h.append(f"<tr id='{esc(i.get('id', ''))}'><td class='nw'>{esc(i.get('id', ''))}</td>"
                     f"<td class='nw'>{esc(TYPEN.get(i.get('typ'), ('?',))[0])}</td>"
                     f"<td class='mono wert'>{esc(i.get('wert', ''))}</td>"
                     f"<td>{esc(i.get('rolle') or '')}<div class='klein'>Herkunft: {esc(i.get('herkunft') or '')}</div></td>"
                     f"<td>{marke(f'{zeichen} {name}', farbe)}" + (f"<div class='klein'>{esc(zahlen)}</div>" if zahlen else "") + "</td>"
                     f"<td>{beleg_links(i.get('belege'), protokoll)}</td></tr>")
        h.append("</table></div>")
        h.append(ip_abschnitt(indikatoren, protokoll, fall_pfad(fall_id)))
        abuse = [{"name": f"{i['id']} · {i['wert']}", "wert": i["kennzahlen"]["abuse_score"], "anzeige": f"{i['kennzahlen']['abuse_score']} von 100"}
                 for i in indikatoren if isinstance((i.get("kennzahlen") or {}).get("abuse_score"), (int, float))]
        if abuse:
            h.append("<figure>" + balken(abuse, maximum=100, beschriftung="AbuseIPDB-Score je IP-Adresse") +
                     "<figcaption>AbuseIPDB-Score je IP-Adresse (0 bis 100). Der Score beruht auf Missbrauchsmeldungen Dritter. "
                     "Er zeigt, wie oft eine Adresse negativ auffiel, und ist ein Hinweis, kein Beweis.</figcaption></figure>")
        vt = [{"name": f"{i['id']} · {kuerzen(i['wert'], 22)}", "wert": i["kennzahlen"]["vt_boesartig"],
               "anzeige": f"{i['kennzahlen']['vt_boesartig']} von {i['kennzahlen'].get('vt_gesamt', '?')}",
               "_gesamt": i["kennzahlen"].get("vt_gesamt") or 0}
              for i in indikatoren if isinstance((i.get("kennzahlen") or {}).get("vt_boesartig"), (int, float))]
        if vt:
            h.append("<figure>" + balken(vt, maximum=max([z["_gesamt"] for z in vt] + [z["wert"] for z in vt] + [1]),
                                         beschriftung="VirusTotal: Scanner mit Befund je Indikator") +
                     "<figcaption>VirusTotal: Zahl der Sicherheitsprodukte, die den Indikator als bösartig einstufen, von allen "
                     "beteiligten Produkten. Wenige Treffer können Fehlalarme sein, viele übereinstimmende sind ein starkes Indiz.</figcaption></figure>")
    else:
        h.append('<p class="klein">Keine Indikatoren erfasst.</p>')

    # ---- 6 Befunde
    h.append("<h2>6 Befunde im Einzelnen</h2>")
    for f in befunde:
        art = f.get("art")
        text, farbe = PRUEFUNG.get(f.get("gegenpruefung") or "offen", PRUEFUNG["offen"])
        verweise = " ".join(f'<a class="beleg" href="#{esc(x)}">{esc(x)}</a>' for x in f.get("indikatoren") or [])
        h.append(f"<div class='karte{' hypothese' if art == 'hypothese' else ''}' id='{esc(f.get('id', ''))}'>"
                 f"<h3>{esc(f.get('id', ''))} · {esc(f.get('titel', ''))}</h3>{absaetze(f.get('text'))}"
                 f"<div class='einfach'><b>Einfach erklärt:</b> {esc(f.get('erlaeuterung') or '')}</div>"
                 f"<div class='zeile'>{marke(ARTEN.get(art, '?'))}{marke('Sicherheit ' + SICHERHEIT.get(f.get('sicherheit'), '?'))}"
                 + (marke('Quelle/Information ' + str(f["quellenbewertung"])) if f.get("quellenbewertung") else "")
                 + marke(text, farbe) + "</div>"
                 + (f"<p class='klein'>Zur Gegenprüfung: {esc(f['gegenpruefung_notiz'])}</p>" if f.get("gegenpruefung_notiz") else "")
                 + f"<div class='zeile klein'>Indikatoren: {verweise or '–'} &nbsp; Belege: {beleg_links(f.get('belege'), protokoll)}</div></div>")
    if not befunde:
        h.append('<p class="klein">Keine Befunde erfasst.</p>')

    # ---- 7 Zusammenhänge
    beziehungen = b.get("beziehungen") or []
    h.append("<h2>7 Zusammenhänge</h2>")
    if beziehungen:
        # Der Graf zeigt jede Gruppe zusammenhängender Indikatoren für sich, die übrigen als Liste darunter. Die Nummer einer
        # Verbindung im Bild ist ihre Zeile in der Tabelle «Verbindungen» (und die Nummer der Beziehung in den Prüfregeln).
        h.append(graf(indikatoren, beziehungen))
        h.append("<p class='klein'>So liest man das Bild: Jedes Kästchen ist ein Indikator. Farbe und Zeichen zeigen die Bewertung, "
                 "die Form den Typ. Ein Pfeil zeigt die Richtung einer Verbindung, eine gestrichelte Linie eine unsichere. "
                 "Wo die Art der Verbindung nicht ins Bild passt, steht ihre Nummer; Art, Sicherheit und Beleg stehen unter "
                 "derselben Nummer in der Tabelle «Verbindungen». Indikatoren, die nicht zusammenhängen, haben je ein eigenes Bild.</p>")
        h.append(graf_tabelle(indikatoren, beziehungen, lambda r: beleg_links(r.get("belege"), protokoll) if r.get("belege")
                              else esc(r.get("quelle") or "ohne Beleg (Hypothese)"), SICHERHEIT))
    elif not b.get("geldfluesse"):
        h.append('<p class="klein">Keine Beziehungen zwischen Indikatoren festgestellt.</p>')
    for g in b.get("geldfluesse") or []:
        h.append(geldfluss_abschnitt(g, protokoll, fall_pfad(fall_id)))
    h.append(bezuege_abschnitt(db_auswertungen(protokoll, fall_pfad(fall_id)), b, protokoll))

    # ---- 8 Zeitachse
    h.append("<h2>8 Zeitachse</h2>")
    ereignisse = sorted(b.get("zeitachse") or [], key=lambda z: zeit_lesen(z.get("zeit")) or datetime.max.replace(tzinfo=timezone.utc))
    if ereignisse:
        h.append('<ol class="zeitachse">')
        for z in ereignisse:
            nachweis = beleg_links(z.get("belege"), protokoll) if z.get("belege") else f"<span class='klein'>{esc(z.get('quelle') or '')}</span>"
            h.append(f"<li><time>{esc(zeit_zeigen(z.get('zeit')))}</time><span class='spur'></span>"
                     f"<div class='text'>{esc(z.get('ereignis', ''))} {nachweis}</div></li>")
        h.append("</ol>")
    else:
        h.append('<p class="klein">Keine zeitlich einordenbaren Ereignisse.</p>')

    # ---- 9 Lücken, 10 Empfehlungen
    h.append("<h2>9 Lücken und Grenzen</h2>")
    h.append("<ul>" + "".join(f"<li>{esc(str(x))}</li>" for x in b.get("luecken") or []) + "</ul>" if b.get("luecken")
             else '<p class="klein">Keine Lücken vermerkt.</p>')
    h.append("<p class='klein'>Allgemein gilt: Offene Quellen zeigen, was Dritte beobachtet und gespeichert haben. Sie können "
             "veraltet, unvollständig oder falsch sein. Eine IP-Adresse oder ein Konto identifiziert für sich allein keine Person.</p>")
    h.append("<h2>10 Empfehlungen</h2>")
    if b.get("empfehlungen"):
        rang = {"hoch": 0, "mittel": 1, "tief": 2}
        h.append("<table><tr><th>Priorität</th><th>Empfehlung</th></tr>")
        je_id = {i.get("id"): i for i in indikatoren}
        for e in sorted(b["empfehlungen"], key=lambda e: rang.get(e.get("prioritaet"), 3)):
            # Betrifft die Empfehlung eine IP, setzt der Rapport den Vorbehalt dazu, der zu ihrer Einordnung gehört
            saetze = [ip_vorbehalt(str(i["wert"]), ip_stand(str(i["wert"]), protokoll, fall_pfad(fall_id)), an_zugangsanbieter(e))
                      for i in empfehlung_ips(e, je_id)]
            vorbehalt = "".join(f"<div class='einfach'>{esc(s)}</div>" for s in saetze if s)
            h.append(f"<tr><td>{esc(e.get('prioritaet') or '–')}</td><td>{esc(e.get('text', ''))}{vorbehalt}</td></tr>")
        h.append("</table>")
    else:
        h.append('<p class="klein">Keine Empfehlungen.</p>')

    # ---- Anhang
    h.append("<h2>Anhang A: Lesehilfe</h2>"
             "<table><tr><th>Begriff</th><th>Bedeutung in diesem Rapport</th></tr>"
             "<tr><td>Feststellung</td><td>Was eine Quelle unmittelbar zeigt. Beispiel: «Auf der IP ist Port 443 offen.»</td></tr>"
             "<tr><td>Bewertung</td><td>Schluss aus einer oder mehreren Feststellungen. Beispiel: «Die Domain wurde eigens für die Tat registriert.»</td></tr>"
             "<tr><td>Hypothese</td><td>Mögliche Erklärung, die noch nicht belegt ist. Gestrichelt umrandet.</td></tr>"
             "<tr><td>Sicherheit hoch</td><td>Mindestens zwei voneinander unabhängige Quellen stimmen überein.</td></tr>"
             "<tr><td>Sicherheit mittel</td><td>Eine zuverlässige Quelle, kein Widerspruch.</td></tr>"
             "<tr><td>Sicherheit tief</td><td>Einzelhinweis, unbestätigt oder mit Widersprüchen.</td></tr>"
             "<tr><td>Quelle/Information (z. B. B2)</td><td>Buchstabe: Zuverlässigkeit der Quelle von A (zuverlässig) bis F (nicht beurteilbar). "
             "Ziffer: Glaubhaftigkeit der Information von 1 (bestätigt) bis 6 (nicht beurteilbar).</td></tr>"
             "<tr><td>Gegenprüfung</td><td>Eine zweite Instanz ohne Kenntnis des Ermittlungsverlaufs hat den Befund anhand der Rohdaten nachvollzogen.</td></tr>"
             "<tr><td>Auswertung</td><td>Ergebnis, das das Gateway aus mehreren Abfragen errechnet hat, zum Beispiel ein Geldfluss. "
             "Der Eintrag im Ermittlungsprotokoll nennt die Abfragen, auf denen es beruht.</td></tr>"
             "</table>")
    if b.get("glossar"):
        h.append("<h2>Anhang B: Glossar</h2><table><tr><th>Begriff</th><th>Erklärung</th></tr>")
        for g in sorted(b["glossar"], key=lambda g: str(g.get("begriff", "")).lower()):
            h.append(f"<tr><td>{esc(g.get('begriff', ''))}</td><td>{esc(g.get('erklaerung', ''))}</td></tr>")
        h.append("</table>")
    h.append("<h2>Anhang C: Nachvollziehbarkeit</h2>"
             f"<p>Das Abfrageprotokoll umfasst {kettenstand['anzahl']} Einträge des Gateways"
             + (f" und {kettenstand['anzahl_extern']} gesicherte Antworten weiterer Werkzeuge" if kettenstand["anzahl_extern"] else "") + ". "
             + ("Verkettung und Rohdaten wurden bei der Erstellung dieses Rapports geprüft und sind unverändert."
                if kettenstand["ok"] else "<b>Die Prüfung der Verkettung hat Abweichungen ergeben.</b>")
             + f"</p><p class='klein'>Letzter Kettenwert: <span class='mono'>{esc(kettenstand.get('letzter_hash') or '–')}</span><br>"
             + (f"Letzter Kettenwert der weiteren Werkzeuge: <span class='mono'>{esc(kettenstand['letzter_hash_extern'])}</span><br>"
                if kettenstand.get("letzter_hash_extern") else "") +
             f"Prüfsumme befunde.json: <span class='mono'>{esc(b.get('_sha256', ''))}</span><br>"
             "Einzelnachweis aller Abfragen: <a href='Ermittlungsprotokoll.html'>Ermittlungsprotokoll.html</a>. "
             f"Prüfung jederzeit wiederholbar mit <code>python3 tools/audit_pruefen.py {esc(fall_id)}</code>.</p>"
             # Wer Ergebnisse dieser Anbieter weitergibt, muss sie nennen: für jede Quelle, deren Belege der Rapport verwendet. Ein
             # Beleg ohne Ergebnis zählt nicht: Die Grundlage einer Auswertung führt auch gescheiterte Teilabfragen, und von einem
             # Anbieter, bei dem jede Abfrage scheiterte, stammt keine Angabe
             + quellenverzeichnis.nennungen_fuer(protokoll.get(pid) for pid in verwendete_belege(b, protokoll)))
    if entwurf and (maengel or hinweise):
        h.append("<h2>Offene Mängel und Hinweise (Entwurf)</h2><ul>"
                 + "".join(f"<li><b>Mangel:</b> {esc(m)}</li>" for m in maengel)
                 + "".join(f"<li>Hinweis: {esc(x)}</li>" for x in hinweise) + "</ul>")
    h.append(f"<div class='fuss'>Erstellt am {esc(zeit_zeigen(erstellt().isoformat()))} aus befunde.json und dem "
             "Abfrageprotokoll der Fallakte. Die Aussagen stützen sich auf offene Quellen und sind vor einer Verwendung "
             "im Verfahren durch die fallführende Stelle zu würdigen.</div>")
    return seite(f"Abschlussrapport {fall_id}", "\n".join(h))


# --------------------------------------------------------------------------- Ablauf

def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 1 or "--help" in argv or "-h" in argv:
        print(__doc__)
        return 0 if ("--help" in argv or "-h" in argv) else 2
    fall_id = args[0]
    entwurf, nur_pruefen = "--entwurf" in argv, "--nur-pruefen" in argv
    try:
        fall = fall_daten(fall_id)
        pfad = fall_pfad(fall_id)
    except (ValueError, FileNotFoundError) as e:
        print(f"FEHLER: {e}", file=sys.stderr)
        return 2
    datei = pfad / "befunde.json"
    if not datei.is_file():
        print(f"FEHLER: {datei} fehlt. Die Befunde schreibt der Rapportführer (Skill /abschlussrapport).", file=sys.stderr)
        return 2
    roh = datei.read_bytes()
    try:
        b = json.loads(roh)
    except json.JSONDecodeError as e:
        print(f"FEHLER: befunde.json ist kein gültiges JSON: Zeile {e.lineno}, Spalte {e.colno}: {e.msg}", file=sys.stderr)
        return 2
    b["_sha256"] = hashlib.sha256(roh).hexdigest()
    eintraege = belege_lesen(fall_id)
    kettenstand = kette_pruefen(fall_id)
    if falldb.eingeschaltet():      # Die Prüfregel zu Bezügen kennt die Fall-IDs der Fall-DB: zuerst die Frist, ein abgelaufener Fall gilt nicht mehr
        with contextlib.suppress(OSError, falldb.Fehler):
            falldb.frist_anwenden()
    maengel, hinweise = pruefen(b, {e["id"]: e for e in eintraege}, entwurf, pfad)
    if not kettenstand["ok"]:
        maengel = [f"Abfrageprotokoll: {f}" for f in kettenstand["fehler"]] + maengel

    for h in hinweise:
        print(f"Hinweis: {h}")
    if maengel:
        print(f"\n{len(maengel)} Mangel/Mängel in befunde.json:")
        for m in maengel:
            print(f"  - {m}")
    if nur_pruefen:
        print("\nPrüfung " + ("bestanden." if not maengel else "nicht bestanden."))
        return 1 if maengel else 0
    if maengel and not entwurf:
        print("\nKein Rapport erzeugt. Mängel in befunde.json beheben und erneut ausführen. "
              "Die Prüfregeln werden nicht umgangen: Wo ein Beleg fehlt, wird die Aussage herabgestuft oder gestrichen.")
        return 1

    register = pfad / "eingang" / ".freigabe.json"
    if register.is_file():
        fall["_eingang"] = json.loads(register.read_text(encoding="utf-8")).get("dateien", {})
    ziel = pfad / "rapport"
    ziel.mkdir(exist_ok=True)
    plattform.text_schreiben(
        ziel / "Abschlussrapport.html",
        bauen(fall_id, fall, b, eintraege, kettenstand, maengel, hinweise, entwurf and bool(maengel or hinweise)))
    with open(ziel / "indikatoren.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["id", "typ", "wert", "bewertung", "rolle", "herkunft", "belege", "anonymisierungsdienst"])
        protokoll = {e["id"]: e for e in eintraege}
        for i in b.get("indikatoren") or []:
            stand = ip_stand(str(i.get("wert")), protokoll, pfad) if i.get("typ") == "ip" else None
            w.writerow(csv_sicher([i.get("id"), i.get("typ"), i.get("wert"), i.get("bewertung"), i.get("rolle") or "",
                                   i.get("herkunft") or "", " ".join(i.get("belege") or []),
                                   (stand["wert"] + (f" ({stand['vermerk']})" if stand["vermerk"] else "")) if stand else ""]))
    print(f"\nRapport erzeugt: faelle/{fall_id}/rapport/Abschlussrapport.html"
          + (" (ENTWURF)" if entwurf and maengel else ""))
    print(f"Indikatorliste:  faelle/{fall_id}/rapport/indikatoren.csv")
    if not fall.get("muster") and not falldb.eingeschaltet():       # ausgeschaltet: nicht aufnehmen, und es sagen
        frist_ = falldb.frist()         # eine ungültige oder zu lange Frist meldet die Ausgabe auch ausgeschaltet: Die Frist gilt weiter
        print(f"Fall-DB:         ausgeschaltet ({falldb.EINSTELLUNG}=aus). Der Fall wurde nicht aufgenommen. {falldb.einschalten()} "
              f"Danach aufnehmen: {plattform.PY} tools/db.py aufnehmen {fall_id}" + (f" {frist_['meldung']}" if frist_["meldung"] else ""))
        with contextlib.suppress(OSError, falldb.Fehler):       # die Frist gilt auch ausgeschaltet (liest nur das Datum der Aufnahme)
            falldb.frist_anwenden()
    elif not fall.get("muster"):      # in die Fall-DB: Spätere Fälle finden seine Werte. Der Musterfall ist erfunden und bleibt draussen
        try:
            r = falldb.aufnehmen(fall_id, rapport="entwurf" if entwurf and maengel else "geprueft")
            frist_ = falldb.frist()
            print(f"Fall-DB:         {'aufgenommen' if r['neu'] else 'auf den Stand gebracht'} ({r['indikatoren']} Indikatoren). "
                  f"Spätere Fälle finden seine Werte mit fall_bezuege. Er bleibt höchstens {frist_['jahre']} "
                  f"{'Jahr' if frist_['jahre'] == 1 else 'Jahre'} ab heute in der Fall-DB, jede neue Aufnahme setzt die Frist neu."
                  + (f" {frist_['meldung']}" if frist_["meldung"] else ""))
        except falldb.Fehler as e:
            print(f"Fall-DB:         nicht aufgenommen. {e}")
        except (OSError, sqlite3.Error) as e:
            print(f"Fall-DB:         nicht aufgenommen ({type(e).__name__}). Nachholen: {plattform.PY} tools/db.py aufnehmen {fall_id}")
    if not (ziel / "Ermittlungsprotokoll.html").is_file():
        print(f"Noch offen:      {plattform.PY} tools/protokoll.py {fall_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

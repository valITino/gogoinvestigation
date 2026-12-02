"""Fall-DB: das Gedächtnis des Arbeitsplatzes über die Fälle hinweg. Nur Standardbibliothek.

    db/faelle/<Fall-ID>.json   die Quelle: je Fall die technischen Indikatoren der Täterseite, mit Typ, Wert wie im Fall,
                               normalisiertem Wert, Bewertung, Rolle und Belegen des Falls. Schreibt nur dieses Modul
                               (über tools/db.py, tools/rapport.py und tools/fall.py).
    db/index.sqlite            der Suchindex. Er entsteht aus den JSON-Dateien und lässt sich jederzeit neu aufbauen.
                               Volltext über FTS5 (Trigramme), wo SQLite es kann, sonst ein Rückfall auf LIKE mit
                               denselben Treffern.

Was nie hineinkommt: Werte mit einem Platzhalter ([PERSON_01], [ORG_01], HEIMATORT_01, %5BPERSON_01%5D …), interne und
reservierte IP-Adressen, die Seite der Geschädigten, Texte aus Eingangsdokumenten, Rohdaten, Klartexte, der Musterfall. Ein
Platzhalter steht in jedem Fall für etwas anderes: [PERSON_01] in zwei Fällen ist nicht dieselbe Person. Deshalb wird er nie
verglichen, und in Titeln anderer Fälle erscheint er als «[Platzhalter]».

Bezüge zwischen Fällen (``bezuege``):

    stark       derselbe normalisierte Wert in einem anderen Fall
    abgeleitet  der Rechner einer URL ist eine Domain (oder IP-Adresse) des anderen Falls, oder umgekehrt
    schwach     dasselbe Netz (IPv4 /24, IPv6 /64) oder dasselbe AS. Das AS zählt nur, wenn es in beiden Fällen aus einer
                Auswertung von ip_einordnung belegt ist. Ebenso derselbe Kontoname ohne bekannte Plattform («admin»).
                Ein schwacher Bezug ist ein Hinweis, nie eine Feststellung.

Ein Bezug sagt, dass ein Wert auch in einem anderen Fall vorkam. Er sagt nicht, dass dieselbe Person dahintersteht.

Einen Dienst im Hintergrund gibt es nicht: Aufnehmen und Suchen laufen sofort, in dem Prozess, der sie braucht (Gateway,
Rapport, Werkzeug). Ist der Index älter als die JSON-Dateien, fehlt er oder ist er beschädigt, baut ihn der nächste
Zugriff neu auf.

Ausschalten (Einstellung OSINT_FALL_DB=aus): Dann nimmt niemand einen Fall auf, niemand sucht oder vergleicht, und was schon
unter db/ liegt, bleibt liegen und wird nicht gelesen (``Ausgeschaltet``). Nur das Entfernen eines Falls und die Frist gehen weiter:
Daten entfernen ist immer erlaubt. Die Frist liest dafür nur das Datum der Aufnahme am Anfang jeder Datei.

    db/zugriffe.jsonl          das Zugriffsprotokoll der Oberfläche: je Suche und je Abruf von Bezügen eine Zeile mit Zeit, Art,
                               Typ, gesuchtem Wert oder Fall-ID und Zahl der Treffer (``zugriff_festhalten``). Nie ein Geheimnis.
    db/frist.jsonl             je Herausnehmen nach Frist eine Zeile: Fall-ID, letzte Aufnahme, Frist, Zeitpunkt. Nie ein Inhalt.

Frist (Entscheid des Eigentümers vom 02.12.2026): Ein Fall bleibt höchstens zehn Jahre nach seiner letzten Aufnahme in der Fall-DB,
kürzer, wenn OSINT_FALL_DB_FRIST_JAHRE es sagt. Danach nimmt der nächste Zugriff ihn heraus, samt MISP-Export, und ebenso die Zeilen
des Zugriffsprotokolls, die älter sind (``frist_anwenden``). Das gilt auch bei ausgeschalteter Fall-DB: Daten entfernen ist immer
erlaubt, und gelesen wird dafür nur das Datum der Aufnahme am Anfang jeder Datei.

Vorgangsnummer (Entscheid vom 02.12.2026): Das MISP-Ereignis eines Falls trägt «Case-<Vorgangsnummer>» (``misp_ereignis``). Die Nummer
steht nur in der JSON-Datei des Falls unter db/ (``vorgang_merken``), nie in der Fallakte, im Index oder in der Oberfläche.
"""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, unquote, urlsplit

from . import akte, plattform
from .krypto_adressen import erkennen
from .robin import PLATZHALTER

FORMAT = 1
QUELLE = "Fall-DB"                              # so steht die Fall-DB unter den Quellen einer Auswertung
WERKZEUGE = ("fall_bezuege", "fall_suche")      # die Werkzeuge des Gateways, die sie befragen
TYPEN = ("ip", "domain", "url", "hash", "email", "onion", "wallet", "transaktion", "gruppe", "konto")   # die Typen von ioc-extraktion
STAERKEN = ("stark", "abgeleitet", "schwach")
STAERKE_WORT = {"stark": "stark", "abgeleitet": "abgeleitet", "schwach": "Hinweis (schwach)"}
BEWERTUNGEN = ("boesartig", "verdaechtig", "unauffaellig", "unbekannt")
VERDECKT = "[Platzhalter]"
MINDESTLAENGE = 3       # kürzere Suchtexte findet nur die genaue Suche: Trigramme brauchen drei Zeichen
# Netze, in denen dasselbe /24 nichts heisst: Sie werden in jedem Haus wieder verwendet (RFC 1918, Carrier-Grade NAT, lokale Adressen)
_OHNE_NETZ = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                                                 "100.64.0.0/10", "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10", "::/128")]
# Plattformen für Konten: Name im Fall (Anmerkung, Rolle, Feld «plattform») oder Rechner einer Adresse -> Schreibweise in der Fall-DB
PLATTFORMEN = {"telegram": "telegram", "t.me": "telegram", "telegram.me": "telegram", "mastodon": "mastodon", "x.com": "x",
               "twitter.com": "x", "twitter": "x", "github.com": "github", "github": "github", "instagram.com": "instagram",
               "instagram": "instagram", "tiktok.com": "tiktok", "tiktok": "tiktok", "facebook.com": "facebook", "facebook": "facebook",
               "discord": "discord", "discord.gg": "discord", "reddit.com": "reddit", "reddit": "reddit", "youtube.com": "youtube",
               "youtube": "youtube", "jabber": "jabber", "xmpp": "jabber", "signal": "signal", "session": "session", "tox": "tox",
               "threema": "threema", "skype": "skype", "whatsapp": "whatsapp", "4chan": "4chan"}
_UNBEKANNT = "unbekannt"


class Fehler(Exception):
    """Etwas, das dem Menschen oder dem Agenten gesagt werden muss. Geändert ist dann nichts. ``grund`` ist ein festes Kennwort
    (ZUGRIFF_GRUENDE) für das Zugriffsprotokoll: Der Text der Meldung wiederholt oft die Eingabe, das Kennwort nie."""

    def __init__(self, text: str = "", grund: str = "") -> None:
        super().__init__(text)
        self.grund = grund


class Ausgeschaltet(Fehler):
    """Die Fall-DB ist an diesem Arbeitsplatz ausgeschaltet (OSINT_FALL_DB=aus). Es wurde nichts gelesen und nichts geschrieben."""


# --------------------------------------------------------------------------- Schalter

EINSTELLUNG = "OSINT_FALL_DB"       # in der Schlüsseldatei .env. Ohne Eintrag ist die Fall-DB an
_AN = {"an", "ein", "ja", "1", "true", "on"}
_AUS = {"aus", "nein", "0", "false", "off"}
# Wo der Schalter gelesen wird. Werkzeuge, Rapport und Oberfläche lesen ihn bei jedem Aufruf: zuerst die Umgebung, dann .env. Das
# Gateway hat .env beim Start in seine Umgebung übernommen (kern._env_laden) und setzt danach NUR_UMGEBUNG: Dort gilt der Stand vom
# Start, wie bei den Schaltern der Quellen (OSINT_QUELLEN_AUS). Bis zum 01.12.2026 las auch das Gateway .env bei jedem Aufruf nach,
# wenn der Schalter beim Start fehlte: Ein später gesetztes «aus» wirkte dann sofort, ein später entferntes erst nach dem Neustart.
NUR_UMGEBUNG = False


def schalter() -> dict:
    """Der Stand des Schalters: {"an": bool, "wert": wie er dasteht, "unbekannt": ein Wert, der weder an noch aus heisst,
    "herkunft": «Umgebung» (in der Umgebung dieses Prozesses gesetzt, gilt vor .env), «.env», «Start» (im Gateway: Umgebung und .env
    vom Start, nicht mehr zu unterscheiden) oder «» (ohne Eintrag)}.
    Ohne Eintrag ist die Fall-DB an. Ein Wert, den diese Liste nicht kennt, gilt als aus: Wer ihn setzt, wollte die Vorgabe ändern,
    und im Zweifel wird nichts über Fälle hinweg verglichen. Gelesen wird bei jedem Aufruf. Im Gateway (NUR_UMGEBUNG) nur in der
    Umgebung, in der .env vom Start steht: Ein Wechsel gilt dort ab dem nächsten Start oder Fortsetzen einer Ermittlung."""
    umgebung = os.environ.get(EINSTELLUNG, "").strip()
    wert = umgebung if umgebung or NUR_UMGEBUNG else plattform.einstellung(EINSTELLUNG, "").strip()
    herkunft = "" if not wert else "Start" if NUR_UMGEBUNG else "Umgebung" if umgebung else ".env"
    klein = wert.casefold()
    if not klein or klein in _AN:
        return {"an": True, "wert": wert, "unbekannt": False, "herkunft": herkunft}
    return {"an": False, "wert": wert, "unbekannt": klein not in _AUS, "herkunft": herkunft}


def eingeschaltet() -> bool:
    return schalter()["an"]


EINSCHALTEN = (f"Einschalten: in der Schlüsseldatei .env die Zeile {EINSTELLUNG}=aus entfernen oder {EINSTELLUNG}=an setzen. Das gilt für "
               "Ermittlungen, die danach starten oder fortgesetzt werden.")
EINSCHALTEN_UMGEBUNG = (f"Einschalten: {EINSTELLUNG} ist in der Umgebung des Terminals gesetzt und gilt dort vor der Schlüsseldatei .env, ein "
                        f"Eintrag in .env ändert also nichts. Die Variable im Terminal entfernen oder {EINSTELLUNG}=an setzen, dann die "
                        "Oberfläche oder die Ermittlung aus diesem Terminal neu starten.")


def einschalten() -> str:
    """Wie man die Fall-DB einschaltet: in .env, oder, wenn der Schalter in der Umgebung des Terminals steht, dort."""
    return EINSCHALTEN_UMGEBUNG if schalter()["herkunft"] == "Umgebung" else EINSCHALTEN


def aus_meldung() -> str:
    """Was ein Werkzeug sagt, das bei ausgeschalteter Fall-DB nichts tut. Für Mensch und Agent gleich."""
    s = schalter()
    wie = f"{EINSTELLUNG}={s['wert']}" + (" (ein unbekannter Wert gilt als aus)" if s["unbekannt"] else "")
    return (f"Die Fall-DB ist an diesem Arbeitsplatz ausgeschaltet ({wie}). Es wird nichts aufgenommen, gesucht oder verglichen, und was "
            "schon unter db/ liegt, wird nicht gelesen, ausser dem Datum der Aufnahme für die Frist. " + einschalten())


def _verlangt_an() -> None:
    if not eingeschaltet():
        raise Ausgeschaltet(aus_meldung())


# --------------------------------------------------------------------------- Ort

def ort() -> Path:
    """Der Ordner der Fall-DB: db/ im Projekt. OSINT_DB setzt einen anderen (Musterfall, Selbsttests)."""
    eigen = os.environ.get("OSINT_DB", "").strip()
    return Path(eigen) if eigen else akte.PROJEKT / "db"


def _quellordner() -> Path:
    return ort() / "faelle"


def _indexdatei() -> Path:
    return ort() / "index.sqlite"


def _sperre():
    ort().mkdir(parents=True, exist_ok=True)
    return plattform.dateisperre(_indexdatei())


def _jetzt() -> str:
    try:
        return datetime.now(plattform.zeitzone(plattform.einstellung("OSINT_ZEITZONE", "Europe/Zurich"))).isoformat(timespec="seconds")
    except plattform.Zeitzonenfehler:
        return datetime.now().astimezone().isoformat(timespec="seconds")


def fall_id_pruefen(fall_id: str) -> str:
    if not akte.FALL_RE.match(fall_id or ""):
        raise Fehler(f"Ungültige Fall-ID '{fall_id}'.", "ungültige Fall-ID")
    return fall_id


# --------------------------------------------------------------------------- Normalisieren

# Platzhalter erkennt die Fall-DB breiter als die Suche über Robin (robin.PLATZHALTER). Dort träfe ein zu breites Muster auch
# Suchbegriffe wie «LOCKBIT_30». Hier kostet ein falsch erkannter Platzhalter nur einen Treffer, ein übersehener aber einen Vergleich
# über Fälle hinweg, den der Eigentümer ausgeschlossen hat. Deshalb gilt zusätzlich:
#   ohne Klammern  jede Folge aus Grossbuchstaben (auch mit Unterstrich) und _Nummer, wie die PII-Prüfung sie als Platzhalter annimmt
#                  (HEIMATORT_01, FIRMA_02, NAME_03). Klein geschrieben («lockbit_30») ist es kein Platzhalter
#   in Klammern    auch mit Bindestrich oder Leerzeichen vor der Nummer ([PERSON-01]) und in Prozent-Schreibweise (%5BPERSON_01%5D)
# Bis zum 30.11.2026 erkannte die Fall-DB ohne Klammern nur die zwölf Typen, die dieser Arbeitsplatz vergibt (Befund der Gegenprüfung).
_PLATZHALTER_OHNE = re.compile(r"(?<![\w\[])[A-ZÄÖÜ][A-ZÄÖÜ_]{2,30}_\d{1,3}(?![\w\]])")
_PLATZHALTER_KLAMMER = re.compile(r"(?i:(?:\[|%5B)\s*[A-ZÄÖÜ][A-ZÄÖÜ_]*[_\- ]\d+\s*(?:\]|%5D))")


def platzhalter(wert: object) -> bool:
    """Trägt der Wert einen Platzhalter aus der Pseudonymisierung? Dann wird er nie aufgenommen, gesucht oder verglichen. Geprüft wird
    auch die dekodierte Form einer Adresse (%5BPERSON_01%5D ist [PERSON_01])."""
    text = str(wert or "")
    if "_" not in text and "[" not in text and "%" not in text:     # jede Form braucht eins davon; so bleiben IP, Hash, Wallet schnell
        return False
    for _ in range(3):          # auch doppelt kodiert (%255B)
        if PLATZHALTER.search(text) or _PLATZHALTER_OHNE.search(text) or _PLATZHALTER_KLAMMER.search(text):
            return True
        dekodiert = unquote(text)
        if dekodiert == text:
            return False
        text = dekodiert
    return False


def verdeckt(text: object) -> str:
    """Text aus einem anderen Fall (Titel, Rolle): Platzhalter erscheinen ausserhalb ihres Falls nie, sie stehen dort für etwas anderes."""
    t = str(text or "")
    for muster in (_PLATZHALTER_KLAMMER, PLATZHALTER, _PLATZHALTER_OHNE):
        t = muster.sub(VERDECKT, t)
    return t


def _entschaerfen(wert: str) -> str:
    """Entschärfte Schreibweisen (hxxp, [.], (dot), [@]) wieder lesbar machen. Dieselben Regeln wie im Gateway (kern.entschaerfen)."""
    w = str(wert or "").strip().strip("<>\"'")
    w = re.sub(r"^hxxp", "http", w, flags=re.I)
    for alt, neu in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"), ("[://]", "://"), ("[@]", "@"), ("[at]", "@"), ("(at)", "@")):
        w = w.replace(alt, neu)
    return w


def _ip(wert: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    w = _entschaerfen(wert).strip("[]")
    try:
        ip = ipaddress.ip_address(w)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:     # ::ffff:203.0.113.7 ist 203.0.113.7
        return ip.ipv4_mapped
    return ip


def _rechner(host: str) -> str | None:
    """Ein Rechnername klein, ohne Punkt am Ende, mit Umlauten in der Schreibweise des DNS (IDNA). Eine IP-Adresse kanonisch."""
    h = (host or "").strip().rstrip(".").lower()
    if not h or any(z in h for z in " \t/\\@"):
        return None
    ip = _ip(h)
    if ip is not None:
        return str(ip)
    if not h.isascii():
        with contextlib.suppress(UnicodeError):
            h = h.encode("idna").decode("ascii")
    return h


def _url(wert: str) -> tuple[str, str] | None:
    """(normalisierte URL, Rechner). Schema und Rechner klein, ohne Fragment, ohne Standard-Port, leerer Pfad als «/».
    Pfad und Abfrage bleiben, wie sie sind: Dort zählt die Schreibweise."""
    w = _entschaerfen(wert)
    if not w or any(z in w for z in " \t\n"):
        return None
    t = urlsplit(w if "://" in w else "//" + w)
    roh_host = t.hostname or ""
    host = _rechner(roh_host)
    if not host:
        return None
    try:
        port = t.port
    except ValueError:
        return None
    schema = t.scheme.lower()
    if port and (schema, port) in (("http", 80), ("https", 443)):
        port = None
    netz = t.netloc.rsplit("@", 1)
    benutzer = netz[0] + "@" if len(netz) == 2 else ""
    rechner = f"[{host}]" if ":" in host else host
    pfad = t.path or "/"
    url = f"{schema + ':' if schema else ''}//{benutzer}{rechner}{':' + str(port) if port else ''}{pfad}{'?' + t.query if t.query else ''}"
    return url, host


_HEX = re.compile(r"[0-9a-fA-F]+")
_BECH32 = re.compile(r"(?:bc|tb|bcrt|ltc|tltc)1[02-9ac-hj-np-z]{6,}", re.I)
_EVM = re.compile(r"0x[0-9a-fA-F]{40}")
_ONION = re.compile(r"(?:[a-z2-7]{16}|[a-z2-7]{56})")


# Namen, die auch gewöhnliche Wörter sind («in der Session vom 3.10.», «ein Signal an …», «tox»): Sie gelten nur als Plattform, wenn
# das Feld «plattform» sie nennt oder Anmerkung oder Rolle mit ihnen beginnt
_PLATTFORM_MEHRDEUTIG = {"session", "signal", "tox"}


def _plattform(i: dict) -> str:
    """Die Plattform eines Kontos: Feld «plattform», sonst ein Plattformname am Anfang von Anmerkung oder Rolle, sonst ein eindeutiger
    Plattformname darin (der erste, der vorkommt). Sonst «unbekannt»."""
    for feld in ("plattform", "anmerkung", "rolle"):
        text = i.get(feld)
        if not text:
            continue
        klein = " ".join(str(text).casefold().split())
        if klein in PLATTFORMEN:
            return PLATTFORMEN[klein]
        if klein in PLATTFORMEN.values():       # schon in der Schreibweise der Fall-DB (x, github …)
            return klein
        treffer = []
        for wort in PLATTFORMEN:
            for m in re.finditer(rf"(?<![\w.]){re.escape(wort)}(?![\w])", klein):
                if feld == "plattform" or m.start() == 0 or wort not in _PLATTFORM_MEHRDEUTIG:
                    treffer.append((m.start(), -len(wort), PLATTFORMEN[wort]))
        if treffer:
            return min(treffer)[2]
    return _UNBEKANNT


# Erster Teil des Pfads, der bei einer Plattform keinen Namen nennt: Seiten, Beiträge, Suchen. Eine solche Adresse ergibt kein Konto
_KEIN_NAME = {
    "telegram": {"addstickers", "addemoji", "addtheme", "setlanguage", "share", "proxy", "socks", "iv", "login", "confirmphone", "bg", "invoice"},
    "x": {"i", "home", "search", "explore", "hashtag", "intent", "share", "settings", "notifications", "messages", "login", "signup", "tos",
          "privacy", "compose"},
    "instagram": {"p", "reel", "reels", "tv", "explore", "accounts", "direct", "about", "legal"},
    "facebook": {"events", "watch", "photo.php", "photo", "photos", "story.php", "permalink.php", "share", "sharer", "sharer.php", "login",
                 "marketplace", "hashtag", "reel", "videos", "help", "privacy", "l.php", "home.php", "gaming"},
    "github": {"settings", "login", "join", "features", "topics", "marketplace", "explore", "about", "search", "notifications", "pulls",
               "issues", "new", "apps", "collections", "trending", "pricing", "enterprise"},
}


def _konto_aus_adresse(plattform_: str, teile: list[str], abfrage: str) -> str | None:
    """Der Name eines Kontos aus dem Pfad einer Adresse auf einer bekannten Plattform, oder None, wenn der Pfad keinen Namen nennt.
    Einladungen (+…) und Kanal-Nummern behalten ihre Schreibweise: Dort zählt sie."""
    if not teile:
        return None
    erster, zweiter = teile[0], (teile[1] if len(teile) > 1 else "")
    if erster.casefold() in _KEIN_NAME.get(plattform_, set()):
        return None
    if plattform_ == "telegram":
        if erster == "s":                                   # t.me/s/<name>: Vorschau eines öffentlichen Kanals
            return zweiter.lstrip("@").casefold() or None
        if erster == "joinchat":                            # t.me/joinchat/<Einladung>, dasselbe wie t.me/+<Einladung>
            return f"+{zweiter}" if zweiter else None
        if erster.startswith("+"):
            return erster if len(erster) > 1 else None
        if erster == "c":                                   # t.me/c/<Nummer>/<Beitrag>: privater Kanal
            return f"c/{zweiter}" if zweiter.isdigit() else None
        return erster.lstrip("@").casefold()
    if plattform_ == "youtube":
        if erster.startswith("@"):
            return erster[1:].casefold() or None
        if erster == "channel":                             # youtube.com/channel/UC…: Die Nummer des Kanals
            return f"channel/{zweiter}" if zweiter else None
        if erster in ("c", "user"):                         # ältere Namen, eigener Namensraum
            return f"{erster}/{zweiter.casefold()}" if zweiter else None
        return None                                          # watch, shorts, playlist …: ein Video, kein Konto
    if plattform_ == "facebook":
        if erster == "profile.php":                         # facebook.com/profile.php?id=<Nummer> ist facebook.com/<Nummer>
            nummer = (parse_qs(abfrage).get("id") or [""])[0]
            return nummer if nummer.isdigit() else None
        if erster == "groups":
            return f"groups/{zweiter.casefold()}" if zweiter else None
        if erster in ("pages", "people"):                   # facebook.com/pages/<Name>/<Nummer>
            return teile[2] if len(teile) > 2 and teile[2].isdigit() else None
        return erster.casefold()
    if plattform_ == "instagram":
        if erster == "stories":                             # instagram.com/stories/<name>/<Beitrag>
            return zweiter.casefold() or None
        return erster.lstrip("@").casefold()
    if plattform_ == "reddit":
        if erster in ("user", "u"):
            return zweiter.casefold() or None
        if erster == "r":                                   # ein Subreddit, kein Benutzer
            return f"r/{zweiter.casefold()}" if zweiter else None
        return None
    if plattform_ == "tiktok":                              # tiktok.com/@<name>/video/…; ohne @ ein Video oder eine Seite
        if not erster.startswith("@"):
            return None
        return erster[1:].casefold() or None
    if plattform_ == "discord":                             # discord.gg/<Einladung>
        return f"+{erster}"
    if plattform_ == "github" and erster in ("orgs", "sponsors"):     # github.com/orgs/<name>
        return zweiter.casefold() or None
    return erster.lstrip("@").casefold()


def _name(roh: str) -> str:
    """Der Name in der Schreibweise der Fall-DB: klein und ohne @, ausser bei Einladungen (+…) und Kanal-Nummern (channel/…)."""
    if roh.startswith("+"):
        return roh
    if roh.casefold().startswith("channel/"):
        return "channel/" + roh.split("/", 1)[1]
    return roh.lstrip("@").casefold()


def _konto(wert: str, i: dict) -> str | None:
    """Konto mit Plattform: «plattform:name», der Name klein und ohne @ davor. Aus einer Adresse (t.me/name) ergibt sich die
    Plattform aus dem Rechner, aus «@name@instanz» Mastodon. «telegram:name» bleibt, wie es ist. Eine Adresse, deren Pfad keinen
    Namen nennt (t.me/share/…, x.com/i/status/…, ein Video), ergibt None: lieber nicht aufgenommen als unter einem falschen Namen."""
    w = _entschaerfen(wert)
    if not w or any(z in w for z in " \t\n"):
        return None
    m = re.fullmatch(r"([a-z0-9]+):(?!//)(.+)", w, re.I)
    if m and m.group(1).casefold() in PLATTFORMEN.values():
        return f"{m.group(1).casefold()}:{_name(m.group(2))}"
    if "/" in w:
        t = urlsplit(w if "://" in w else "https://" + w)
        host = (t.hostname or "")
        for vorsatz in ("www.", "m.", "mobile."):
            host = host.removeprefix(vorsatz)
        teile = [p for p in t.path.split("/") if p]
        if host in PLATTFORMEN:
            name = _konto_aus_adresse(PLATTFORMEN[host], teile, t.query)
            return f"{PLATTFORMEN[host]}:{name}" if name else None
        if teile and teile[0].startswith("@") and len(teile[0]) > 1:     # https://mastodon.example/@name
            return f"mastodon:{teile[0][1:].casefold()}@{host}"
        return None
    m = re.fullmatch(r"@?([^@\s]+)@([^@\s]+\.[^@\s]+)", w)
    if m and w.startswith("@"):
        return f"mastodon:{m.group(1).casefold()}@{(_rechner(m.group(2)) or m.group(2)).casefold()}"
    return f"{_plattform(i)}:{w.lstrip('@').casefold()}"


def normalisieren(typ: str, wert: object, i: dict | None = None) -> str | None:
    """Der Wert in der Schreibweise, in der gleiche Werte sich finden. None: so nicht lesbar, wird nicht aufgenommen.

    ip           kanonisch (IPv6 kurz, ::ffff:a.b.c.d als IPv4)
    domain       klein, ohne Punkt am Ende, Umlaute als IDNA (xn--…)
    url          Schema und Rechner klein, ohne Fragment, ohne Standard-Port, leerer Pfad als «/»
    hash         klein
    email        klein, Domain wie oben
    onion        klein, nur die Adresse (ohne Schema und Pfad), mit .onion
    wallet       je Kette: EVM (0x…) klein, ohne Prüfsummen-Schreibung; bech32 (bc1…) klein; Bitcoin, TRON und andere wie sie sind
    transaktion  klein, wo sie hexadezimal ist (Bitcoin, TRON, 0x…), sonst wie sie ist
    gruppe       ohne doppelte Leerzeichen, klein
    konto        «plattform:name», der Name klein und ohne @
    """
    if typ not in TYPEN or wert is None or platzhalter(wert):
        return None
    w = str(wert).strip()
    if not w:
        return None
    i = i or {}
    if typ == "ip":
        ip = _ip(w)
        return str(ip) if ip is not None else None
    if typ == "domain":
        d = _entschaerfen(w)
        if "://" in d:
            d = urlsplit(d).hostname or ""
        return _rechner(d)
    if typ == "url":
        u = _url(w)
        return u[0] if u else None
    if typ == "hash":
        return w.lower() if not any(z in w for z in " \t\n") else None
    if typ == "email":
        e = _entschaerfen(w).removeprefix("mailto:").strip()
        lokal, at, domain = e.rpartition("@")
        host = _rechner(domain) if at and lokal else None
        return f"{lokal.lower()}@{host}" if host and not any(z in lokal for z in " \t\n@") else None
    if typ == "onion":
        o = _entschaerfen(w)
        if "://" in o or "/" in o:
            o = urlsplit(o if "://" in o else "http://" + o).hostname or ""
        o = o.strip().rstrip(".").lower()
        if _ONION.fullmatch(o):
            o += ".onion"
        return o if o.endswith(".onion") and len(o) > 6 else None
    if typ == "wallet":
        if any(z in w for z in " \t\n"):
            return None
        if _EVM.fullmatch(w) or _BECH32.fullmatch(w):
            return w.lower()
        return w
    if typ == "transaktion":
        if any(z in w for z in " \t\n"):
            return None
        return w.lower() if _HEX.fullmatch(w.removeprefix("0x").removeprefix("0X")) else w
    if typ == "gruppe":
        return " ".join(w.split()).casefold()
    if typ == "konto":
        return _konto(w, i)
    return None


def intern(ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
    """Eine Adresse, die in jedem Haus wieder vorkommt (RFC 1918, Carrier-Grade NAT, lokal, Loopback, Multicast, reserviert,
    unbestimmt). Dieselbe Adresse in zwei Fällen heisst dann nichts. Die Bereiche für Dokumentation (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) gehören nicht dazu: Sie sind die öffentlich bekannten Beispielwerte des Musterfalls und der Selbsttests."""
    if ip is None:
        return False
    return ip.is_multicast or ip.is_reserved or ip.is_unspecified or any(ip in n for n in _OHNE_NETZ if n.version == ip.version)


def netz(ip_text: str) -> str | None:
    """Das Netz einer Adresse für schwache Bezüge: IPv4 /24, IPv6 /64. Keins für interne und lokale Bereiche."""
    ip = _ip(ip_text)
    if ip is None or intern(ip):
        return None
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))


def as_nummer(wert: object) -> str | None:
    m = re.fullmatch(r"(?:AS)?\s*(\d{1,10})", str(wert or "").strip(), re.I)
    return f"AS{int(m.group(1))}" if m else None


def ausschluss(i: dict) -> str | None:
    """Weshalb ein Indikator nicht in die Fall-DB gehört, oder None. Nur technische Indikatoren der Täterseite kommen hinein.

    typ                kein Typ aus ioc-extraktion
    platzhalter        der Wert trägt einen Platzhalter
    intern             eine interne oder reservierte IP-Adresse (192.168.1.1, 127.0.0.1 …), auch als Rechner einer URL: Sie kommt
                       in jedem Haus wieder vor, derselbe Wert in zwei Fällen hiesse nichts
    geschaedigtenseite die Extraktion hat ihn ausgenommen (abfragen: false) oder als Geschädigtenseite bezeichnet
    unlesbar           der Wert lässt sich für seinen Typ nicht lesen"""
    return _einordnen(i)[0]


def _einordnen(i: dict) -> tuple[str | None, str | None]:
    """(Grund des Ausschlusses oder None, normalisierter Wert). Normalisiert nur einmal je Indikator."""
    typ, wert = i.get("typ"), i.get("wert")
    if typ not in TYPEN:
        return "typ", None
    if platzhalter(wert):
        return "platzhalter", None
    normal = normalisieren(str(typ), wert, i)
    if typ == "ip" and intern(_ip(normal or "")) or typ == "url" and normal and intern(_ip((_url(str(wert)) or ("", ""))[1])):
        return "intern", normal
    rolle = " ".join(str(i.get("rolle") or "").split()).casefold()
    if i.get("abfragen") is False or "geschädigtenseite" in rolle or "geschaedigtenseite" in rolle or "nicht abfragen" in rolle:
        return "geschaedigtenseite", normal
    if normal is None:
        return "unlesbar", None
    return None, normal


AUSSCHLUSS_WORT = {"typ": "kein Typ aus der IOC-Extraktion", "platzhalter": "mit Platzhalter (nie verglichen)",
                   "intern": "interne oder reservierte Adresse (kommt in jedem Haus vor)",
                   "geschaedigtenseite": "Geschädigtenseite oder von der Abfrage ausgenommen", "unlesbar": "für ihren Typ nicht lesbar"}


def vergleichbar(indikatoren: Iterable[dict], as_belege: dict[str, tuple[str, str]] | None = None) -> tuple[list[dict], dict[str, int]]:
    """Die Indikatoren in der Form der Fall-DB, und wie viele aus welchem Grund ausgelassen sind (nur Zahlen, keine Werte).
    ``as_belege``: IP -> (AS, Beleg) aus den Auswertungen von ip_einordnung im Fall."""
    aus: dict[tuple[str, str], dict] = {}
    ausgelassen: dict[str, int] = {}
    for i in indikatoren:
        if not isinstance(i, dict):
            continue
        grund, normal = _einordnen(i)
        if grund:
            ausgelassen[grund] = ausgelassen.get(grund, 0) + 1
            continue
        typ = str(i["typ"])
        schluessel = (typ, normal or "")
        bewertung = i.get("bewertung") if i.get("bewertung") in BEWERTUNGEN else "unbekannt"
        if schluessel in aus:       # derselbe Wert zweimal im Fall (verschiedene Schreibweisen): ein Eintrag mit allen Belegen
            alt = aus[schluessel]
            alt["belege"] = list(dict.fromkeys(alt["belege"] + [str(b) for b in i.get("belege") or []]))
            if alt["bewertung"] == "unbekannt":
                alt["bewertung"] = bewertung
            continue
        e: dict[str, Any] = {"id": str(i.get("id") or ""), "typ": typ, "wert": str(i["wert"]).strip(), "normal": normal,
                             "bewertung": bewertung, "rolle": " ".join(str(i.get("rolle") or "").split()),
                             "belege": [str(b) for b in i.get("belege") or []]}
        if typ == "url":
            e["rechner"] = (_url(str(i["wert"])) or ("", ""))[1]
        if typ == "konto":          # die Plattform steht im Fall oft nur in der Anmerkung: Sie bleibt beim Eintrag, die Anmerkung nicht
            e["plattform"] = (normal or "").split(":", 1)[0]
        if typ == "ip":
            e["netz"] = netz(normal or "")
            if as_belege and normal in as_belege:
                e["as"], e["as_beleg"] = as_belege[normal]
        aus[schluessel] = e
    return sorted(aus.values(), key=lambda x: (x["id"], x["typ"], x["normal"])), dict(sorted(ausgelassen.items()))


# --------------------------------------------------------------------------- Aus der Fallakte

def as_aus_fallakte(pfad: Path) -> dict[str, tuple[str, str]]:
    """IP -> (AS, Beleg): je Adresse das AS aus der jüngsten gelungenen Auswertung von ip_einordnung. Nur was belegt ist."""
    aus: dict[str, tuple[str, str]] = {}
    for e in akte.jsonl_lesen(pfad / "protokoll" / "abfragen.jsonl"):
        if e.get("werkzeug") != "ip_einordnung" or e.get("art") != "auswertung" or e.get("ergebnis") != "ok":
            continue
        try:
            roh = json.loads((pfad / e["antwort"]["rohdaten"]).read_text(encoding="utf-8"))
        except (KeyError, TypeError, OSError, ValueError):
            continue
        nummer = as_nummer(((roh.get("befund") or {}).get("netz") or {}).get("as"))
        ip = _ip(str(e.get("ziel") or ""))
        if nummer and ip is not None:
            aus[str(ip)] = (nummer, e["id"])
    return aus


def indikatoren_des_falls(fall_id: str) -> tuple[list[dict], dict[str, int]]:
    """Die Indikatoren eines Falls in der Form der Fall-DB, wie sie jetzt in der Fallakte stehen: die Liste der Extraktion
    (arbeitsstand/indikatoren.json) und befunde.json zusammen. Was die Extraktion ausnimmt, bleibt ausgenommen."""
    from .pflichtquellen import indikatoren_laden     # erst hier: pflichtquellen lädt das Verzeichnis der Quellen
    pfad = akte.fall_pfad(fall_id)
    return vergleichbar(indikatoren_laden(pfad), as_aus_fallakte(pfad))


def eintrag_bauen(fall_id: str, *, rapport: str = "geprueft", zeit: str | None = None) -> dict:
    """Der Eintrag eines Falls für die Fall-DB, aus seiner Fallakte. Der Musterfall gehört nicht hinein: Seine Werte sind erfunden."""
    fall_id_pruefen(fall_id)
    try:
        fall = akte.fall_daten(fall_id)
    except FileNotFoundError as e:
        raise Fehler(str(e)) from e
    if fall.get("muster"):
        raise Fehler("Der Musterfall gehört zum Projekt und kommt nicht in die Fall-DB: Seine Werte sind erfunden.")
    pfad = akte.fall_pfad(fall_id)
    stand = None
    with contextlib.suppress(OSError, ValueError, AttributeError):
        stand = json.loads((pfad / "befunde.json").read_text(encoding="utf-8")).get("stand")
    indikatoren, ausgelassen = indikatoren_des_falls(fall_id)
    if not indikatoren:
        raise Fehler(f"Fall {fall_id} hat keine Indikatoren, die in die Fall-DB gehören (ausgelassen: "
                     + (", ".join(f"{n} {AUSSCHLUSS_WORT.get(g, g)}" for g, n in ausgelassen.items()) or "keine") + ").")
    return {"format": FORMAT, "fall_id": fall_id, "titel": " ".join(str(fall.get("titel") or fall_id).split()),
            "eroeffnet": fall.get("eroeffnet") or "", "aufgenommen": zeit or _jetzt(), "rapport": rapport,
            "befunde_stand": stand or "", "indikatoren": indikatoren, "ausgelassen": ausgelassen}


def eintrag_pruefen(eintrag: dict) -> dict:
    """Prüft einen Eintrag vor dem Schreiben. Auch was nicht aus einer Fallakte kommt (Musterfall, Selbsttest), hält sich an
    dieselben Regeln: kein Platzhalter, nur bekannte Typen, normalisiert wie hier."""
    fall_id_pruefen(str(eintrag.get("fall_id") or ""))
    if "vorgang" in eintrag and not (isinstance(eintrag["vorgang"], str) and _VORGANG_GEMERKT.fullmatch(eintrag["vorgang"])):
        raise Fehler(f"{eintrag['fall_id']}: Die gemerkte Vorgangsnummer ist nicht in der Form der Fall-DB (12 Zeichen, Ziffern und A bis Z).")
    for i in eintrag.get("indikatoren") or []:
        grund, normal = _einordnen(i)           # prüft auch den Wert auf Platzhalter
        if grund == "platzhalter" or platzhalter(i.get("normal")):
            raise Fehler(f"{eintrag['fall_id']}: Ein Wert mit Platzhalter gehört nie in die Fall-DB.")
        if i.get("typ") not in TYPEN or normal != i.get("normal"):
            raise Fehler(f"{eintrag['fall_id']}: Indikator {i.get('id')} ist nicht in der Form der Fall-DB.")
        if grund:           # auch ein Eintrag von früher hält sich an die Regeln von heute, sonst fehlt er im Index
            raise Fehler(f"{eintrag['fall_id']}: Indikator {i.get('id')} gehört nicht in die Fall-DB ({AUSSCHLUSS_WORT.get(grund, grund)}).")
    return eintrag


# --------------------------------------------------------------------------- Schreiben

def _json_schreiben(datei: Path, daten: dict) -> None:
    datei.parent.mkdir(parents=True, exist_ok=True)
    neu = datei.with_name(datei.name + ".neu")
    plattform.text_schreiben(neu, json.dumps(daten, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
    os.replace(neu, datei)


def _ablegen(eintrag: dict) -> None:
    """Schreibt einen geprüften Eintrag und führt den Index nach: nur diesen Fall, wenn der Index vorher aktuell war, sonst ganz neu.
    Nur unter der Sperre rufen."""
    aktuell = _index_aktuell()
    datei = _quellordner() / f"{eintrag['fall_id']}.json"
    _json_schreiben(datei, eintrag)
    if not (aktuell and _nachfuehren(eintrag["fall_id"], eintrag, datei.read_bytes())):
        _neu_aufbauen()


def eintrag_schreiben(eintrag: dict) -> dict:
    """Legt einen Eintrag ab (ersetzt einen früheren desselben Falls) und bringt den Index auf den Stand: nur diesen Fall, wenn
    der Index vorher aktuell war, sonst ganz neu. Vorher gilt die Frist für die übrigen Fälle. Bei ausgeschalteter Fall-DB:
    Ausgeschaltet, es wird nichts geschrieben."""
    _verlangt_an()
    eintrag_pruefen(eintrag)
    frist_anwenden()
    with _sperre():
        _ablegen(eintrag)
    return eintrag


def aufnehmen(fall_id: str, *, rapport: str = "geprueft", zeit: str | None = None) -> dict:
    """Nimmt einen Fall in die Fall-DB auf oder bringt ihn auf den Stand. Gibt zurück: Fall, Zahl der Indikatoren, was ausgelassen
    ist (Zahlen je Grund), ob er neu ist. Bei ausgeschalteter Fall-DB: Ausgeschaltet, bevor die Fallakte gelesen wird.
    Zuerst gilt die Frist: Ein Fall, dessen Frist abgelaufen ist, kommt neu hinein, ohne die Vorgangsnummer von damals. Sonst bleibt
    die gemerkte Vorgangsnummer stehen, und die Aufnahme setzt die Frist neu in Gang (sie zählt ab der letzten Aufnahme)."""
    _verlangt_an()
    fall_id_pruefen(fall_id)
    frist_anwenden()
    neu = not (_quellordner() / f"{fall_id}.json").is_file()
    e = eintrag_pruefen(eintrag_bauen(fall_id, rapport=rapport, zeit=zeit))
    with _sperre():
        alt = eintrag_lesen(fall_id) or {}
        if isinstance(alt.get("vorgang"), str) and _VORGANG_GEMERKT.fullmatch(alt["vorgang"]):
            e["vorgang"] = alt["vorgang"]
        _ablegen(e)
    return {"fall": fall_id, "indikatoren": len(e["indikatoren"]), "ausgelassen": e["ausgelassen"], "neu": neu, "aufgenommen": e["aufgenommen"]}


def misp_ablage(fall_id: str) -> Path:
    """Wohin tools/db.py misp ein Ereignis legt, wenn kein Ziel genannt ist. Es gehört zur Fall-DB und geht mit dem Fall."""
    return ort() / "misp" / f"{fall_id_pruefen(fall_id)}.json"


def entfernen(fall_id: str) -> bool:
    """Nimmt einen Fall aus der Fall-DB, samt seinem MISP-Ereignis unter db/misp/ (ein Export an einem selbst gewählten Ort bleibt) und
    seiner gemerkten Vorgangsnummer (sie steht in seiner JSON-Datei). Die Fallakte bleibt, wie sie ist. True, wenn er drin war.
    Der Index entsteht danach neu, als neue Datei, die die alte ersetzt (``_neu_aufbauen``): Nachgeführt (DELETE) blieben Werte, Titel und
    Fall-ID in den freien Seiten der alten Datei lesbar. Bis zum 02.12.2026 war es so (Befund der Gegenprüfung).
    Das geht auch bei ausgeschalteter Fall-DB: Daten entfernen ist immer erlaubt. Dann werden die übrigen Fälle nicht gelesen. Statt den
    Index neu zu bauen, fällt er weg (er enthielte den Fall noch). Nach dem Einschalten baut ihn der nächste Zugriff aus den JSON-Dateien neu."""
    datei = _quellordner() / f"{fall_id_pruefen(fall_id)}.json"
    export = misp_ablage(fall_id)
    export_da = export.is_file()
    export.unlink(missing_ok=True)
    if not eingeschaltet():
        if not datei.is_file():
            return export_da
        with _sperre():
            datei.unlink(missing_ok=True)
            for rest in (_indexdatei(), _indexdatei().with_name(_indexdatei().name + ".neu")):
                rest.unlink(missing_ok=True)
        return True
    if not datei.is_file() and not _indexdatei().is_file():
        return export_da
    with _sperre():
        war = datei.is_file()
        datei.unlink(missing_ok=True)
        _neu_aufbauen()         # nie nachführen: Die alte Datei mit ihren freien Seiten geht ganz
    return war or export_da


def eintrag_lesen(fall_id: str) -> dict | None:
    datei = _quellordner() / f"{fall_id_pruefen(fall_id)}.json"
    try:
        return json.loads(datei.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def faelle() -> list[str]:
    """Die Fall-IDs in der Fall-DB, nach den JSON-Dateien."""
    ordner = _quellordner()
    return sorted(p.stem for p in ordner.glob("*.json") if akte.FALL_RE.match(p.stem)) if ordner.is_dir() else []


def drin(fall_id: str) -> bool:
    """Steht dieser Fall in der Fall-DB? Sieht nur nach, ob seine Datei da ist, und liest sie nicht: Das geht auch bei ausgeschalteter
    Fall-DB (tools/db.py entfernen)."""
    return (_quellordner() / f"{fall_id_pruefen(fall_id)}.json").is_file()


# --------------------------------------------------------------------------- Index

def volltext_moeglich() -> bool:
    """Kann dieses SQLite FTS5 mit Trigrammen? Mit OSINT_DB_OHNE_FTS=1 gilt nein (Rückfall, für die Selbsttests)."""
    if os.environ.get("OSINT_DB_OHNE_FTS", "").strip() == "1":
        return False
    try:
        with contextlib.closing(sqlite3.connect(":memory:")) as c:
            c.execute("CREATE VIRTUAL TABLE t USING fts5(x, tokenize='trigram case_sensitive 1')")
        return True
    except sqlite3.Error:
        return False


def _fingerabdruck() -> str:
    """Name, Grösse und Änderungszeit jeder JSON-Datei: Ändert sich eine, ist der Index veraltet."""
    h = hashlib.sha256()
    ordner = _quellordner()
    for p in sorted(ordner.glob("*.json")) if ordner.is_dir() else []:
        s = p.stat()
        h.update(f"{p.name}|{s.st_size}|{s.st_mtime_ns}\n".encode())
    return h.hexdigest()


_SCHEMA = """
CREATE TABLE meta(schluessel TEXT PRIMARY KEY, wert TEXT);
CREATE TABLE faelle(fall_id TEXT PRIMARY KEY, titel TEXT, eroeffnet TEXT, aufgenommen TEXT, rapport TEXT, indikatoren INTEGER, quelle_sha256 TEXT);
CREATE TABLE indikatoren(nr INTEGER PRIMARY KEY, fall_id TEXT, iid TEXT, typ TEXT, wert TEXT, normal TEXT, bewertung TEXT, rolle TEXT,
                         belege TEXT, rechner TEXT, netz TEXT, as_nr TEXT, as_beleg TEXT, suchtext TEXT);
CREATE INDEX ix_wert ON indikatoren(typ, normal);
CREATE INDEX ix_rechner ON indikatoren(rechner);
CREATE INDEX ix_netz ON indikatoren(netz);
CREATE INDEX ix_as ON indikatoren(as_nr);
CREATE INDEX ix_fall ON indikatoren(fall_id);
"""


def _einfuegen(c: sqlite3.Connection, fall_id: str, e: dict, roh: bytes, volltext: bool) -> int:
    """Ein Fall in den Index: seine Zeile unter «faelle», je Indikator eine Zeile und, mit Volltext, sein Suchtext."""
    c.execute("INSERT INTO faelle VALUES (?,?,?,?,?,?,?)", (fall_id, e.get("titel") or "", e.get("eroeffnet") or "", e.get("aufgenommen") or "",
                                                             e.get("rapport") or "", len(e["indikatoren"]), hashlib.sha256(roh).hexdigest()))
    for i in e["indikatoren"]:
        suchtext = f"{i['normal']}\n{i['wert']}".casefold()
        cur = c.execute("INSERT INTO indikatoren(fall_id, iid, typ, wert, normal, bewertung, rolle, belege, rechner, netz, as_nr, as_beleg, suchtext) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (fall_id, i.get("id") or "", i["typ"], i["wert"], i["normal"], i.get("bewertung") or "unbekannt", i.get("rolle") or "",
                         json.dumps(i.get("belege") or []), i.get("rechner"), i.get("netz"), as_nummer(i.get("as")), i.get("as_beleg"), suchtext))
        if volltext:
            c.execute("INSERT INTO volltext(rowid, suchtext) VALUES (?, ?)", (cur.lastrowid, suchtext))
    return len(e["indikatoren"])


def _lesen(fall_id: str) -> tuple[dict, bytes]:
    """Die JSON-Datei eines Falls, geprüft. Wirft Fehler (oder OSError, ValueError …), wenn sie nicht in Ordnung ist."""
    roh = (_quellordner() / f"{fall_id}.json").read_bytes()
    e = eintrag_pruefen(json.loads(roh))
    if e["fall_id"] != fall_id:
        raise Fehler("Fall-ID und Dateiname passen nicht zusammen.")
    return e, roh


def _neu_aufbauen() -> dict:
    """Baut den Index aus den JSON-Dateien, in eine neue Datei, die erst am Schluss die alte ersetzt. Nur unter der Sperre rufen."""
    ziel = _indexdatei()
    neu = ziel.with_name(ziel.name + ".neu")
    neu.unlink(missing_ok=True)
    volltext = volltext_moeglich()
    zahlen = {"faelle": 0, "indikatoren": 0, "unlesbar": []}
    with contextlib.closing(sqlite3.connect(str(neu))) as c:
        c.executescript(_SCHEMA)
        if volltext:
            c.execute("CREATE VIRTUAL TABLE volltext USING fts5(suchtext, tokenize='trigram case_sensitive 1')")
        for fall_id in faelle():
            try:
                e, roh = _lesen(fall_id)
            except (OSError, ValueError, KeyError, TypeError, Fehler):
                zahlen["unlesbar"].append(fall_id)
                continue
            zahlen["indikatoren"] += _einfuegen(c, fall_id, e, roh, volltext)
            zahlen["faelle"] += 1
        meta = {"format": str(FORMAT), "fingerabdruck": _fingerabdruck(), "volltext": "fts5" if volltext else "like",
                "gebaut": _jetzt(), "unlesbar": ",".join(zahlen["unlesbar"])}
        c.executemany("INSERT INTO meta VALUES (?,?)", sorted(meta.items()))
        c.commit()
    os.replace(neu, ziel)
    return {**zahlen, "volltext": volltext}


def _index_aktuell() -> bool:
    """Ist der Index auf dem Stand der JSON-Dateien (Format, Fingerabdruck, Art des Volltexts)?"""
    datei = _indexdatei()
    if not datei.is_file():
        return False
    try:
        with contextlib.closing(sqlite3.connect(str(datei))) as c:
            m = _meta(c)
    except sqlite3.Error:
        return False
    return m.get("format") == str(FORMAT) and m.get("fingerabdruck") == _fingerabdruck() and \
        m.get("volltext") == ("fts5" if volltext_moeglich() else "like")


def _nachfuehren(fall_id: str, e: dict | None, roh: bytes) -> bool:
    """Bringt nur diesen einen Fall im Index auf den Stand (e None: herausnehmen) und hält den neuen Fingerabdruck fest. Nur unter
    der Sperre rufen, und nur wenn der Index vor der Änderung der JSON-Datei aktuell war. False: Es ging nicht, ganz neu aufbauen.
    Wer einen Fall herausnimmt (entfernen, Frist), ruft es nicht: SQLite gibt gelöschte Zeilen nur als freie Seiten frei, dort blieben die
    Werte lesbar. Dann entsteht der Index neu (``_neu_aufbauen``)."""
    try:
        with contextlib.closing(sqlite3.connect(str(_indexdatei()))) as c:
            volltext = _meta(c).get("volltext") == "fts5"
            if volltext:
                c.execute("DELETE FROM volltext WHERE rowid IN (SELECT nr FROM indikatoren WHERE fall_id = ?)", (fall_id,))
            c.execute("DELETE FROM indikatoren WHERE fall_id = ?", (fall_id,))
            c.execute("DELETE FROM faelle WHERE fall_id = ?", (fall_id,))
            if e is not None:
                _einfuegen(c, fall_id, e, roh, volltext)
            c.execute("UPDATE meta SET wert = ? WHERE schluessel = 'fingerabdruck'", (_fingerabdruck(),))
            c.commit()
        return True
    except sqlite3.Error:
        return False


def neu_aufbauen() -> dict:
    """Baut den Index aus den JSON-Dateien neu, nachdem die Frist angewandt ist. Gibt zurück: Zahl der Fälle und Indikatoren, unlesbare
    Dateien, ob mit Volltext."""
    _verlangt_an()
    frist_anwenden()
    with _sperre():
        return _neu_aufbauen()


def _meta(c: sqlite3.Connection) -> dict[str, str]:
    return dict(c.execute("SELECT schluessel, wert FROM meta").fetchall())


@contextlib.contextmanager
def _index(frist: bool = True):
    """Eine Verbindung zum Index, der auf dem Stand der JSON-Dateien ist. Vorher gilt die Frist (``frist_anwenden``; False: Der Aufrufer
    hat sie eben angewandt). Fehlt der Index, ist er veraltet oder beschädigt, wird er vorher neu aufgebaut. Gibt None, wenn die Fall-DB
    keinen Fall enthält (dann gibt es nichts zu vergleichen). Lässt er sich weder lesen noch neu aufbauen (kein Platz, keine Rechte, ein
    Ordner, wo die Datei liegen sollte), kommt Fehler mit dem Grund, ebenso, wenn ein fälliger Fall sich nicht herausnehmen lässt. Bei
    ausgeschalteter Fall-DB kommt Ausgeschaltet, bevor etwas unter db/ gelesen wird."""
    _verlangt_an()
    if frist:
        frist_anwenden()
    try:
        c = None
        if faelle():
            if not _index_aktuell():
                with _sperre():
                    _neu_aufbauen()
            c = sqlite3.connect(str(_indexdatei()))
    except (sqlite3.Error, OSError) as e:
        raise Fehler(f"Der Index der Fall-DB lässt sich nicht lesen ({type(e).__name__}). Neu aufbauen: tools/db.py neu-aufbauen",
                     "Index nicht lesbar") from e
    if c is None:
        yield None
        return
    c.row_factory = sqlite3.Row
    try:
        yield c
    except sqlite3.Error as e:
        raise Fehler(f"Der Index der Fall-DB lässt sich nicht lesen ({type(e).__name__}). Neu aufbauen: tools/db.py neu-aufbauen",
                     "Index nicht lesbar") from e
    finally:
        c.close()


def stand(ohne: str | None = None) -> dict:
    """Der Stand der Fall-DB, für fall_status, Rapport und Oberfläche: bereit, Zahl der Fälle (und der anderen, ohne ``ohne``),
    Zahl der Indikatoren, wann zuletzt aufgenommen, ob mit Volltext, die Frist und der Fall, der als nächster fällig wird
    ("frist": {"jahre", "meldung"}, "naechster": {"fall", "aufgenommen", "faellig"} oder None). Ändert nichts, ausser einen veralteten
    Index neu zu bauen und herauszunehmen, was nach der Frist fällig ist.
    Bei ausgeschalteter Fall-DB: {"bereit": False, "aus": True, "grund": …, "frist": …}. Gelesen wird dann nur das Datum der Aufnahme
    jedes Falls, für die Frist, und kein Fall genannt."""
    if not eingeschaltet():
        aus = {"bereit": False, "aus": True, "grund": aus_meldung(), "frist": _frist_kurz(frist())}
        try:
            frist_anwenden()
        except Fehler as e:
            aus["frist_fehler"] = str(e)
        return aus
    try:
        f = frist_anwenden()
        with _index(frist=False) as c:
            if c is None:
                return {"bereit": True, "faelle": 0, "andere_faelle": 0, "indikatoren": 0, "zuletzt_aufgenommen": None,
                        "volltext": volltext_moeglich(), "unlesbar": [], "frist": _frist_kurz(f["frist"]), "naechster": None}
            zeilen = c.execute("SELECT fall_id, aufgenommen FROM faelle").fetchall()
            n = c.execute("SELECT COUNT(*) FROM indikatoren").fetchone()[0]
            m = _meta(c)
    except Fehler as e:         # _index wandelt jeden Fehler beim Lesen und Aufbauen des Index in Fehler mit Grund, frist_anwenden ebenso
        return {"bereit": False, "grund": str(e)}
    andere = [z for z in zeilen if z["fall_id"] != ohne]
    return {"bereit": True, "faelle": len(zeilen), "andere_faelle": len(andere), "indikatoren": n,
            "zuletzt_aufgenommen": max((z["aufgenommen"] for z in andere), default=None), "volltext": m.get("volltext") == "fts5",
            "unlesbar": [f for f in (m.get("unlesbar") or "").split(",") if f], "frist": _frist_kurz(f["frist"]),
            "naechster": (f["faelle"] or [None])[0]}


def uebersicht() -> list[dict]:
    """Die Fälle im Index, die zuletzt aufgenommenen zuerst: Fall-ID, Titel (Platzhalter verdeckt), Eröffnung, Aufnahme, ob der Rapport
    geprüft oder ein Entwurf war, Zahl der Indikatoren. Für die Ansicht «Fall-DB» der Oberfläche. Liest aus dem Index, nicht jede Datei."""
    with _index() as c:
        if c is None:
            return []
        zeilen = c.execute("SELECT fall_id, titel, eroeffnet, aufgenommen, rapport, indikatoren FROM faelle "
                           "ORDER BY aufgenommen DESC, fall_id").fetchall()
    return [{"fall": z["fall_id"], "titel": verdeckt(z["titel"]), "eroeffnet": z["eroeffnet"], "aufgenommen": z["aufgenommen"],
             "rapport": z["rapport"], "indikatoren": z["indikatoren"]} for z in zeilen]


def abbild() -> dict:
    """Der Inhalt des Index ohne die Zeit des Aufbaus: Zwei Aufbauten aus denselben JSON-Dateien ergeben dasselbe Abbild."""
    with _index() as c:
        if c is None:
            return {"faelle": [], "indikatoren": [], "meta": {}}
        faelle_ = [tuple(z) for z in c.execute("SELECT * FROM faelle ORDER BY fall_id")]
        inds = [tuple(z)[1:] for z in c.execute("SELECT * FROM indikatoren ORDER BY fall_id, iid, typ, normal")]
        m = {k: v for k, v in _meta(c).items() if k != "gebaut"}
        voll = sorted(z[0] for z in c.execute("SELECT suchtext FROM volltext")) if m.get("volltext") == "fts5" else None
    return {"faelle": faelle_, "indikatoren": inds, "meta": m, "volltext": voll}


# --------------------------------------------------------------------------- Bezüge

_ZEILE = "fall_id, iid, typ, wert, normal, bewertung, rolle, rechner, netz, as_nr"


def _dort(z: sqlite3.Row, faelle_: dict[str, sqlite3.Row]) -> dict:
    f = faelle_.get(z["fall_id"])
    d = {"fall": z["fall_id"], "titel": verdeckt(f["titel"] if f else ""), "aufgenommen": (f["aufgenommen"] if f else "")[:10],
         "typ": z["typ"], "wert": z["wert"], "bewertung": z["bewertung"]}
    if f and f["rapport"] == "entwurf":
        d["rapport"] = "Entwurf"
    return d


def _vergleichsgruppe(typ: str) -> tuple[str, ...]:
    """Typen, deren Werte gleich sein können: Eine Onion-Adresse kann im anderen Fall als Domain stehen."""
    return ("domain", "onion") if typ in ("domain", "onion") else (typ,)


def bezuege(eigene: list[dict], ohne: str | None = None) -> list[dict]:
    """Bezüge der gegebenen Indikatoren (Form der Fall-DB, siehe ``vergleichbar``) zu allen Fällen ausser ``ohne``.
    Je Paar aus eigenem und fremdem Indikator ein Bezug, der stärkste. Sortiert: stark, abgeleitet, schwach."""
    with _index() as c:
        if c is None:
            return []
        faelle_ = {z["fall_id"]: z for z in c.execute("SELECT fall_id, titel, aufgenommen, rapport FROM faelle")}
        gefunden: dict[tuple, dict] = {}

        def merken(x: dict, z: sqlite3.Row, staerke: str, art: str) -> None:
            k = (x.get("id"), x["typ"], x["normal"], z["fall_id"], z["iid"], z["typ"], z["normal"])
            alt = gefunden.get(k)
            if alt and STAERKEN.index(alt["staerke"]) <= STAERKEN.index(staerke):
                return
            gefunden[k] = {"staerke": staerke, "art": art, "hier": {"id": x.get("id") or "", "typ": x["typ"], "wert": x["wert"]}, "dort": _dort(z, faelle_)}

        for x in eigene:
            if platzhalter(x.get("wert")) or not x.get("normal"):
                continue
            gruppe = _vergleichsgruppe(x["typ"])
            # Ein Konto ohne bekannte Plattform («admin», «support»): Derselbe Name kann auf jeder Plattform jemand anderes sein
            ohne_plattform = x["typ"] == "konto" and str(x["normal"]).startswith(f"{_UNBEKANNT}:")
            for z in c.execute(f"SELECT {_ZEILE} FROM indikatoren WHERE typ IN ({','.join('?' * len(gruppe))}) AND normal = ? AND fall_id IS NOT ?",
                               (*gruppe, x["normal"], ohne)):
                if ohne_plattform:
                    merken(x, z, "schwach", "gleicher Kontoname, Plattform unbekannt")
                else:
                    merken(x, z, "stark", "gleicher Wert")
            if x["typ"] == "url" and x.get("rechner"):
                for z in c.execute(f"SELECT {_ZEILE} FROM indikatoren WHERE typ IN ('domain','onion','ip') AND normal = ? AND fall_id IS NOT ?",
                                   (x["rechner"], ohne)):
                    merken(x, z, "abgeleitet", f"Rechner der URL ist {'die IP-Adresse' if z['typ'] == 'ip' else 'die Domain'} des anderen Falls")
            if x["typ"] in ("domain", "onion", "ip"):
                for z in c.execute(f"SELECT {_ZEILE} FROM indikatoren WHERE typ = 'url' AND rechner = ? AND fall_id IS NOT ?", (x["normal"], ohne)):
                    merken(x, z, "abgeleitet", f"{'IP-Adresse' if x['typ'] == 'ip' else 'Domain'} ist der Rechner einer URL des anderen Falls")
            if x["typ"] == "ip":
                treffer: dict[tuple, tuple[sqlite3.Row, list[str]]] = {}
                if x.get("netz"):
                    for z in c.execute(f"SELECT {_ZEILE} FROM indikatoren WHERE typ = 'ip' AND netz = ? AND normal != ? AND fall_id IS NOT ?",
                                       (x["netz"], x["normal"], ohne)):
                        treffer.setdefault((z["fall_id"], z["iid"], z["normal"]), (z, []))[1].append(f"gleiches Netz {x['netz']}")
                eigenes_as = as_nummer(x.get("as"))
                if eigenes_as:
                    for z in c.execute(f"SELECT {_ZEILE} FROM indikatoren WHERE typ = 'ip' AND as_nr = ? AND normal != ? AND fall_id IS NOT ?",
                                       (eigenes_as, x["normal"], ohne)):
                        treffer.setdefault((z["fall_id"], z["iid"], z["normal"]), (z, []))[1].append(f"gleiches AS ({eigenes_as})")
                for z, gruende in treffer.values():
                    merken(x, z, "schwach", " und ".join(gruende))
    return sorted(gefunden.values(), key=lambda b: (STAERKEN.index(b["staerke"]), b["dort"]["fall"], b["hier"]["id"], b["hier"]["typ"],
                                                     b["hier"]["wert"], b["dort"]["typ"], b["dort"]["wert"]))


def zahlen(liste: list[dict]) -> dict[str, int]:
    return {s: sum(1 for b in liste if b["staerke"] == s) for s in STAERKEN}


def bezuege_fall(fall_id: str) -> dict:
    """Die Bezüge eines Falls, wie seine Fallakte jetzt ist, zu allen anderen Fällen der Fall-DB. Für das Gateway (fall_bezuege),
    die Oberfläche und tools/db.py. Wirft Fehler, wenn der Fall noch keine vergleichbaren Indikatoren hat, Ausgeschaltet bei
    ausgeschalteter Fall-DB."""
    fall_id_pruefen(fall_id)
    _verlangt_an()
    frist_anwenden()            # vor dem Eintrag des Falls selbst: Ist seine Frist abgelaufen, gilt er nicht mehr
    try:
        akte.fall_daten(fall_id)
    except FileNotFoundError:
        eintrag = eintrag_lesen(fall_id)        # die Fallakte gibt es nicht mehr: dann so, wie der Fall in der Fall-DB steht
        if not eintrag:
            raise Fehler(f"Fall {fall_id} gibt es weder als Fallakte noch in der Fall-DB.", "unbekannter Fall") from None
        eigene, ausgelassen = eintrag["indikatoren"], eintrag.get("ausgelassen") or {}
    else:
        eigene, ausgelassen = indikatoren_des_falls(fall_id)
    if not eigene:
        raise Fehler(f"Fall {fall_id} hat noch keine Indikatoren, die sich vergleichen lassen (arbeitsstand/indikatoren.json oder befunde.json). "
                     "Zuerst die Indikatoren ziehen (Skill ioc-extraktion).", "keine vergleichbaren Indikatoren")
    liste = bezuege(eigene, ohne=fall_id)
    s = stand(ohne=fall_id)
    return {"fall": fall_id, "verglichen": [{"id": x["id"], "typ": x["typ"], "wert": x["wert"], "normal": x["normal"]} for x in eigene],
            "ausgelassen": ausgelassen, "fall_db": {k: s.get(k) for k in ("andere_faelle", "zuletzt_aufgenommen")},
            "zahlen": zahlen(liste), "bezuege": liste}


# --------------------------------------------------------------------------- Suche

_DOMAIN = re.compile(r"(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})", re.I)


def typ_erkennen(wert: str) -> list[str]:
    """Welche Typen ein einzelner Wert haben kann, in der Reihenfolge der Wahrscheinlichkeit."""
    w = _entschaerfen(wert)
    if not w:
        return []
    if _ip(w) is not None:
        return ["ip"]
    if "://" in w:
        return ["url"]
    if w.startswith("@") or re.fullmatch(r"[a-z0-9]+:[^/].*", w, re.I) and w.split(":", 1)[0].casefold() in PLATTFORMEN.values():
        return ["konto"]
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", w):
        return ["email"]
    if w.lower().rstrip(".").endswith(".onion"):
        return ["onion"]
    roh = w.removeprefix("0x").removeprefix("0X")
    if _HEX.fullmatch(roh):
        if w[:2].lower() == "0x":
            return ["wallet"] if len(roh) == 40 else ["transaktion"] if len(roh) == 64 else ["hash"]
        if len(roh) == 64:
            return ["hash", "transaktion"]
        if len(roh) in (32, 40, 128):
            return ["hash"]
    if erkennen(w).art == "adresse":
        return ["wallet"]
    if _DOMAIN.fullmatch(w.rstrip(".")):
        return ["domain", "url"] if "/" in w else ["domain"]
    if "/" in w and _DOMAIN.fullmatch(w.split("/", 1)[0]):
        return ["url"]
    return ["gruppe", "konto"]


def als_indikatoren(wert: str, typ: str | None = None) -> list[dict]:
    """Ein einzelner Wert als Indikator(en) in der Form der Fall-DB, für die Suche. Ein Platzhalter wird nie gesucht."""
    if platzhalter(wert):
        raise Fehler("Das ist ein Platzhalter aus der Pseudonymisierung. Platzhalter werden nie gesucht und nie über Fälle hinweg verglichen.",
                     "Platzhalter")
    typen = [typ] if typ else typ_erkennen(wert)
    if typ and typ not in TYPEN:
        raise Fehler(f"Unbekannter Typ '{typ}'. Möglich: {', '.join(TYPEN)}.", "unbekannter Typ")
    eigene, ausgelassen = vergleichbar([{"id": "", "typ": t, "wert": wert} for t in typen])
    if not eigene and "intern" in ausgelassen:
        raise Fehler("Das ist eine interne oder reservierte Adresse. Sie kommt in jedem Haus wieder vor und wird nicht über Fälle hinweg "
                     "verglichen.", "interne Adresse")
    return eigene


def suchen(wert: str, typ: str | None = None, *, ohne: str | None = None, volltext: bool = True) -> dict:
    """Sucht einen Wert in allen Fällen der Fall-DB (ausser ``ohne``). Für tools/db.py und die Oberfläche.

    Zurück kommen die Bezüge wie bei ``bezuege`` (gleicher Wert, abgeleitet, Netz) und, mit ``volltext`` und ab drei Zeichen,
    die Indikatoren, deren Wert den Suchtext enthält (Art «enthält den Suchtext»). Die Rolle eines Treffers steht mit
    verdeckten Platzhaltern da. Bei ausgeschalteter Fall-DB: Ausgeschaltet, auch für einen Platzhalter."""
    _verlangt_an()
    text = " ".join(str(wert or "").split())
    eigene = als_indikatoren(text, typ)
    liste = bezuege(eigene, ohne=ohne)
    gesehen = {(b["dort"]["fall"], b["dort"]["typ"], b["dort"]["wert"]) for b in liste}
    enthaelt: list[dict] = []
    if volltext and len(text) >= MINDESTLAENGE:
        teil = text.casefold()
        with _index() as c:
            if c is not None:
                faelle_ = {z["fall_id"]: z for z in c.execute("SELECT fall_id, titel, aufgenommen, rapport FROM faelle")}
                if _meta(c).get("volltext") == "fts5":
                    zeilen = c.execute(f"SELECT {_ZEILE.replace('fall_id', 'i.fall_id')} FROM volltext v JOIN indikatoren i ON i.nr = v.rowid "
                                       "WHERE volltext MATCH ? ORDER BY i.fall_id, i.iid", ('"' + teil.replace('"', '""') + '"',)).fetchall()
                else:
                    muster = "%" + teil.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
                    zeilen = c.execute(f"SELECT {_ZEILE} FROM indikatoren WHERE suchtext LIKE ? ESCAPE '\\' ORDER BY fall_id, iid", (muster,)).fetchall()
                for z in zeilen:
                    if z["fall_id"] == ohne or (z["fall_id"], z["typ"], z["wert"]) in gesehen:
                        continue
                    gesehen.add((z["fall_id"], z["typ"], z["wert"]))
                    enthaelt.append({"staerke": "volltext", "art": "enthält den Suchtext", "hier": {"id": "", "typ": "", "wert": text},
                                     "dort": {**_dort(z, faelle_), "rolle": verdeckt(z["rolle"])}})
    return {"eingabe": text, "typen": [x["typ"] for x in eigene], "treffer": liste + enthaelt, "zahlen": zahlen(liste),
            "volltext": len(enthaelt)}


# --------------------------------------------------------------------------- Zugriffsprotokoll

ZUGRIFFE = "zugriffe.jsonl"
ZUGRIFF_ARTEN = ("suche", "bezuege")
ZUGRIFF_LAENGE = 300        # so viele Zeichen eines gesuchten Werts stehen höchstens im Protokoll
# Der Grund einer Absage steht nur als eines dieser Kennwörter im Protokoll, nie als Text einer Meldung: Der wiederholt oft die Eingabe
# («Ungültige Fall-ID '[ORG_01]'.»), und die steht schon geprüft unter «wert» oder «fall». Bis zum 01.12.2026 stand dort der Text der
# Meldung, samt Platzhalter oder ungültiger Fall-ID im Wortlaut (Befund der Gegenprüfung).
ZUGRIFF_GRUENDE = ("Platzhalter", "ungültige Fall-ID", "unbekannter Typ", "interne Adresse", "zu lang", "unbekannter Fall",
                   "keine vergleichbaren Indikatoren", "Index nicht lesbar", "anderer Grund")


def zugriffsprotokoll() -> Path:
    """db/zugriffe.jsonl: Es liegt in der Fall-DB und geht mit ihr (Sicherung und Löschen über tools/loeschen.py, das db/ ganz erfasst)."""
    return ort() / ZUGRIFFE


def zugriff_festhalten(art: str, *, wert: str | None = None, typ: str | None = None, fall: str | None = None, treffer: int = 0,
                       ergebnis: str = "ok", grund: str = "", weg: str = "Oberfläche") -> dict:
    """Hält eine Suche (``wert``, ``typ``) oder einen Abruf von Bezügen (``fall``) als Zeile im Zugriffsprotokoll fest: Zeit, Art, Weg,
    Typ, gesuchter Wert oder Fall-ID, Zahl der Treffer, Ergebnis («ok» oder «abgelehnt» mit Grund). Ein Platzhalter steht als
    «[Platzhalter]» da, nie selbst, auch nicht als Fall-ID (HEIMATORT_01 hätte die Form einer Fall-ID). ``grund`` ist ein Kennwort aus
    ZUGRIFF_GRUENDE (Fehler.grund), jeder andere Text wird zu «anderer Grund». Ein Geheimnis (Schlüssel, das Geheimnis der Oberfläche)
    im gesuchten Wert hat der Aufrufer vorher ersetzt: Er kennt es. Gibt die Zeile zurück."""
    if art not in ZUGRIFF_ARTEN:
        raise ValueError(f"unbekannte Art eines Zugriffs: {art}")
    zeile: dict[str, Any] = {"zeit": _jetzt(), "art": art, "weg": weg}
    if art == "suche":
        text = " ".join(str(wert or "").split())
        zeile.update(typ=typ if typ in TYPEN else "(unbekannt)" if typ else None,
                     wert=VERDECKT if platzhalter(text) else text[:ZUGRIFF_LAENGE] + ("…" if len(text) > ZUGRIFF_LAENGE else ""))
    else:
        zeile["fall"] = VERDECKT if platzhalter(fall) else fall if akte.FALL_RE.match(str(fall or "")) else "(keine gültige Fall-ID)"
    zeile.update(treffer=int(treffer), ergebnis=ergebnis)
    if grund:
        zeile["grund"] = grund if grund in ZUGRIFF_GRUENDE else "anderer Grund"
    ort().mkdir(parents=True, exist_ok=True)
    with plattform.dateisperre(zugriffsprotokoll()):
        plattform.zeile_anhaengen(zugriffsprotokoll(), json.dumps(zeile, ensure_ascii=False))
    return zeile


def zugriffe_zahl() -> int:
    """Wie viele Zeilen das Zugriffsprotokoll hat (0, wenn es fehlt)."""
    try:
        with open(zugriffsprotokoll(), "rb") as f:
            return sum(1 for z in f if z.strip())
    except OSError:
        return 0


# --------------------------------------------------------------------------- Frist
#
# Entscheid des Eigentümers vom 02.12.2026, auf die Frage, wie lange Fälle in der Fall-DB bleiben: «So lange, bis wir fertig getestet
# haben. Danach bis zu 10 Jahren max.» Umgesetzt: Ein Fall bleibt höchstens FRIST_HOECHSTENS Jahre nach seiner letzten Aufnahme (Feld
# «aufgenommen», gesetzt bei jedem erzeugten Rapport und bei tools/db.py aufnehmen). Danach nimmt der nächste Zugriff auf die Fall-DB ihn
# heraus: seine JSON-Datei (mit der gemerkten Vorgangsnummer) und seinen MISP-Export unter db/misp/, und der Index entsteht neu. Ebenso
# gehen die Zeilen des Zugriffsprotokolls, die älter sind als die Frist. Eine kürzere Frist stellt FRIST_EINSTELLUNG ein, eine längere
# gibt es nicht. Jedes Herausnehmen hält eine Zeile in db/frist.jsonl fest, ohne Inhalt.
#
# Auch bei ausgeschalteter Fall-DB (OSINT_FALL_DB=aus): Das Ausschalten soll keinen Fall länger aufbewahren, als der Eigentümer erlaubt,
# und Daten entfernen ist immer erlaubt (wie tools/db.py entfernen). Gelesen wird dann nur, was die Frist braucht: das Datum der Aufnahme am
# Anfang jeder JSON-Datei (KOPF Bytes, die Datei ist nach Schlüsseln geordnet und «aufgenommen» kommt zuerst) und die Zeit der ersten
# Zeile des Zugriffsprotokolls. Verglichen, gesucht, gezeigt oder geschrieben wird nichts, ausser es ist etwas fällig.

FRIST_EINSTELLUNG = "OSINT_FALL_DB_FRIST_JAHRE"
FRIST_HOECHSTENS = 10
FRISTPROTOKOLL = "frist.jsonl"
KOPF = 512              # so viele Bytes liest die Frist vom Anfang einer Datei der Fall-DB
_AUFGENOMMEN = re.compile(rb'^\s*"aufgenommen"\s*:\s*"([^"\\]{1,64})"', re.M)
_ZEILE_ZEIT = re.compile(rb'^\{"zeit":\s*"([^"\\]{1,64})"', re.M)
# Datei -> ((Grösse, Änderungszeit, Inode), Datum am Anfang), je Prozess. Gemerkt wird nur, was älter ist als FRISCH Sekunden: Zwei
# Schreibvorgänge im selben Takt der Dateizeit (je nach Dateisystem einige Millisekunden) hätten sonst dieselbe Änderungszeit
_GEMERKT: dict[str, tuple[tuple[int, int, int], str | None]] = {}
FRISCH = 2.0


def jetzt() -> datetime:
    """Die Uhr der Frist. Der Musterfall stellt sie, wie seine übrige Uhr."""
    return datetime.now(timezone.utc)


def frist() -> dict:
    """Die Frist in ganzen Jahren: {"jahre", "wert" (wie eingestellt), "gueltig", "meldung"}. Ohne Eintrag FRIST_HOECHSTENS. Eine ganze
    Zahl von 1 bis FRIST_HOECHSTENS gilt. Ein grösserer oder ungültiger Wert (0, negativ, keine ganze Zahl) gilt als FRIST_HOECHSTENS, und
    «meldung» sagt es: Länger als zehn Jahre bleibt nie ein Fall. Gelesen wie der Schalter (im Gateway die Umgebung vom Start)."""
    roh = (os.environ.get(FRIST_EINSTELLUNG, "") if NUR_UMGEBUNG else plattform.einstellung(FRIST_EINSTELLUNG, "")).strip()
    if not roh:
        return {"jahre": FRIST_HOECHSTENS, "wert": "", "gueltig": True, "meldung": ""}
    if re.fullmatch(r"\d{1,4}", roh) and 1 <= int(roh) <= FRIST_HOECHSTENS:
        return {"jahre": int(roh), "wert": roh, "gueltig": True, "meldung": ""}
    gross = re.fullmatch(r"\+?\d+", roh) is not None and int(roh) > FRIST_HOECHSTENS
    return {"jahre": FRIST_HOECHSTENS, "wert": roh[:40], "gueltig": False,
            "meldung": f"{FRIST_EINSTELLUNG}={roh[:40]} ist {'länger als erlaubt' if gross else 'keine ganze Zahl von 1 bis ' + str(FRIST_HOECHSTENS)}. "
                       f"Es gilt die längste Frist, {FRIST_HOECHSTENS} Jahre: Länger bleibt kein Fall in der Fall-DB."}


def _frist_kurz(f: dict) -> dict:
    return {"jahre": f["jahre"], **({"meldung": f["meldung"]} if f["meldung"] else {})}


def _plus_jahre(d: datetime, jahre: int) -> datetime:
    """Derselbe Kalendertag ``jahre`` später (oder früher). Der 29. Februar wird zum 28.: So wird die Frist nie länger."""
    if not 1 <= d.year + jahre <= 9999:
        return (datetime.max if jahre > 0 else datetime.min).replace(tzinfo=timezone.utc)
    try:
        return d.replace(year=d.year + jahre)
    except ValueError:
        return d.replace(year=d.year + jahre, day=28)


def _zeitpunkt(text: object) -> datetime | None:
    """Ein Zeitpunkt aus ISO 8601 («2026-12-02T10:15:07+01:00»). Ohne Zone gilt UTC. None, wenn er sich nicht lesen lässt."""
    try:
        d = datetime.fromisoformat(str(text or "").strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _zeit_text(d: datetime) -> str:
    try:
        zone = plattform.zeitzone(plattform.einstellung("OSINT_ZEITZONE", "Europe/Zurich"))
    except plattform.Zeitzonenfehler:
        zone = None
    if d in (datetime.max.replace(tzinfo=timezone.utc), datetime.min.replace(tzinfo=timezone.utc)):
        return d.isoformat(timespec="seconds")
    return d.astimezone(zone).isoformat(timespec="seconds")


def _fristdateien() -> list[Path]:
    """Die JSON-Dateien der Fälle, nur die Namen (wie ``faelle``)."""
    ordner = _quellordner()
    return sorted(p for p in ordner.glob("*.json") if akte.FALL_RE.match(p.stem)) if ordner.is_dir() else []


def _kopf(datei: Path) -> bytes:
    """Die ersten KOPF Bytes einer Datei, ungepuffert gelesen. Mehr liest die Frist nicht, solange dort steht, was sie braucht."""
    with open(datei, "rb", buffering=0) as f:
        return f.read(KOPF)


def _aufnahme(datei: Path, ganz: bool) -> tuple[datetime, str] | None:
    """(Zeitpunkt der letzten Aufnahme, Herkunft) eines Falls. Herkunft «aufgenommen»: das Feld am Anfang seiner JSON-Datei. Steht es
    dort nicht, mit ``ganz`` aus der ganzen Datei (nur bei eingeschalteter Fall-DB). Lässt es sich so nicht lesen, oder liegt es nach der
    Änderungszeit der Datei, gilt diese (Herkunft «Änderungszeit der Datei»): Eine Aufnahme kann nicht später sein als das Schreiben ihrer
    Datei. So verlängert ein Datum in der Zukunft (eine falsch gestellte Uhr beim Aufnehmen, eine Änderung von Hand) die Frist nie über die
    Frist ab dem Schreiben hinaus. Bis zur Nachbesserung vom 02.12.2026 galt es unbesehen (Befund der Gegenprüfung). Wer die Datei
    später neu schreibt (Vorgangsnummer merken), behält das frühere «aufgenommen»: Dann ist es das kleinere und gilt. Je Prozess
    gemerkt, solange sich die Datei nicht ändert. None: Die Datei ist weg."""
    try:
        s = datei.stat()
    except OSError:
        return None
    schluessel = (s.st_size, s.st_mtime_ns, s.st_ino)
    merk = _GEMERKT.get(str(datei))
    if merk and merk[0] == schluessel:
        text = merk[1]
    else:
        try:
            m = _AUFGENOMMEN.search(_kopf(datei))
        except OSError:
            m = None
        text = m.group(1).decode("ascii", "replace") if m else None
        if time.time() - s.st_mtime > FRISCH:
            _GEMERKT[str(datei)] = (schluessel, text)
        else:
            _GEMERKT.pop(str(datei), None)
    if _zeitpunkt(text) is None and ganz:
        with contextlib.suppress(OSError, ValueError, AttributeError, TypeError):
            text = str(json.loads(datei.read_bytes()).get("aufgenommen") or "")
    zeit = _zeitpunkt(text)
    geschrieben = datetime.fromtimestamp(s.st_mtime, timezone.utc)
    if zeit is not None and zeit <= geschrieben:
        return zeit, "aufgenommen"
    return geschrieben, "Änderungszeit der Datei"


def fristprotokoll() -> Path:
    """db/frist.jsonl: je Herausnehmen nach Frist eine Zeile. Es liegt in der Fall-DB und geht mit ihr (tools/loeschen.py)."""
    return ort() / FRISTPROTOKOLL


def _frist_festhalten(zeile: dict) -> None:
    with plattform.dateisperre(fristprotokoll()):
        plattform.zeile_anhaengen(fristprotokoll(), json.dumps({"zeit": _zeit_text(jetzt()), **zeile}, ensure_ascii=False))


def _faelle_herausnehmen(faellig: list[str], f: dict, an: bool) -> list[str]:
    """Nimmt die fälligen Fälle heraus, unter der Sperre und nach einem zweiten Blick auf ihr Datum (eine Aufnahme dazwischen hat es
    erneuert): Datei, MISP-Export, Index. Der Index entsteht neu, als neue Datei (wie bei ``entfernen``, nie nachgeführt: sonst blieben
    Werte, Titel und Fall-ID in seinen freien Seiten über die Frist hinaus). Ausgeschaltet fällt er weg, ohne die übrigen Fälle zu lesen."""
    entfernt = []
    with _sperre():
        for fall_id in faellig:
            datei = _quellordner() / f"{fall_id}.json"
            a = _aufnahme(datei, ganz=an)
            if a is None or _plus_jahre(a[0], f["jahre"]) > jetzt():
                continue
            export = misp_ablage(fall_id)
            weg = ["Eintrag"] + (["MISP-Export"] if export.is_file() else [])
            datei.unlink(missing_ok=True)
            export.unlink(missing_ok=True)
            _GEMERKT.pop(str(datei), None)
            _frist_festhalten({"art": "fall", "fall": VERDECKT if platzhalter(fall_id) else fall_id, "aufgenommen": _zeit_text(a[0]),
                               "herkunft": a[1], "frist_jahre": f["jahre"], "faellig": _zeit_text(_plus_jahre(a[0], f["jahre"])), "entfernt": weg})
            entfernt.append(fall_id)
        if entfernt and an:
            _neu_aufbauen()
        elif entfernt:
            for rest in (_indexdatei(), _indexdatei().with_name(_indexdatei().name + ".neu")):
                rest.unlink(missing_ok=True)
    return entfernt


def _zugriffe_kuerzen(f: dict, jetzt_: datetime) -> tuple[int, str | None]:
    """Nimmt die Zeilen des Zugriffsprotokolls heraus, die älter sind als die Frist. Zuerst nur der Anfang der Datei: Ist die erste Zeile
    (die älteste) jünger, ist nichts fällig. (Zahl der entfernten Zeilen, Zeit der ältesten Zeile danach)."""
    datei = zugriffsprotokoll()
    if not datei.is_file():
        return 0, None
    erste = _ZEILE_ZEIT.search(_kopf(datei))
    zeit = _zeitpunkt(erste.group(1).decode("ascii", "replace")) if erste else None
    if zeit is not None and _plus_jahre(zeit, f["jahre"]) > jetzt_:
        return 0, _zeit_text(zeit)
    weg, aelteste = 0, None
    with plattform.dateisperre(datei):
        bleiben = []
        for z in datei.read_bytes().splitlines(keepends=True):
            m = _ZEILE_ZEIT.match(z)
            t = _zeitpunkt(m.group(1).decode("ascii", "replace")) if m else None
            if t is not None and _plus_jahre(t, f["jahre"]) <= jetzt_:
                weg += 1
                continue
            bleiben.append(z)       # eine Zeile ohne lesbare Zeit bleibt: Ihr Alter ist nicht bekannt
            if t is not None and aelteste is None:
                aelteste = t
        if weg:
            neu = datei.with_name(datei.name + ".neu")
            neu.write_bytes(b"".join(bleiben))
            os.replace(neu, datei)
    if weg:
        _frist_festhalten({"art": "zugriffsprotokoll", "zeilen": weg, "frist_jahre": f["jahre"],
                           "aelter_als": _zeit_text(_plus_jahre(jetzt_, -f["jahre"]))})
    return weg, _zeit_text(aelteste) if aelteste else None


def frist_anwenden() -> dict:
    """Wendet die Frist an: Fälle, deren letzte Aufnahme die Frist hinter sich hat, und Zeilen des Zugriffsprotokolls, die älter sind,
    kommen heraus (je eine Zeile in db/frist.jsonl). Läuft bei jedem Zugriff, der die Fall-DB ohnehin öffnet (stand, aufnehmen, Abgleich,
    Suche, Ansicht, MISP-Export), ohne eigenen Dienst: Von jedem Fall liest sie nur den Anfang seiner Datei, und nur, wenn sie sich seit dem
    letzten Mal in diesem Prozess geändert hat. Auch bei ausgeschalteter Fall-DB (siehe oben).
    Gibt zurück: {"frist": frist(), "entfernt": [Fall-ID …], "zugriffe_entfernt": Zahl, "faelle": [{"fall", "aufgenommen", "herkunft",
    "faellig"} …] (die verbleibenden, der nächste fällige zuerst), "zugriffe_aelteste": Zeit der ältesten Zeile oder None}.
    Wirft Fehler, wenn sich ein fälliger Fall nicht herausnehmen lässt: Dann wird die Fall-DB nicht benutzt."""
    f = frist()
    an = eingeschaltet()
    jetzt_ = jetzt()
    try:
        faellig, bleiben = [], []
        for datei in _fristdateien():
            a = _aufnahme(datei, ganz=an)
            if a is None:
                continue
            bis = _plus_jahre(a[0], f["jahre"])
            if bis <= jetzt_:
                faellig.append(datei.stem)
            else:
                bleiben.append({"fall": datei.stem, "aufgenommen": _zeit_text(a[0]), "herkunft": a[1], "faellig": _zeit_text(bis), "_bis": bis})
        entfernt = _faelle_herausnehmen(faellig, f, an) if faellig else []
        zugriffe, aelteste = _zugriffe_kuerzen(f, jetzt_)
    except (OSError, sqlite3.Error) as e:
        raise Fehler(f"Die Frist der Fall-DB lässt sich nicht anwenden ({type(e).__name__}): Ein Fall oder Zeilen des Zugriffsprotokolls "
                     "sind fällig und lassen sich nicht herausnehmen, oder die Fall-DB lässt sich nicht lesen. Bis das behoben ist, wird sie "
                     "nicht benutzt.", "anderer Grund") from e
    bleiben.sort(key=lambda x: (x["_bis"], x["fall"]))
    return {"frist": f, "entfernt": entfernt, "zugriffe_entfernt": zugriffe,
            "faelle": [{k: v for k, v in x.items() if k != "_bis"} for x in bleiben], "zugriffe_aelteste": aelteste}


# --------------------------------------------------------------------------- Vorgangsnummer
#
# Entscheid des Eigentümers vom 02.12.2026, auf die Frage nach der MISP-UUID der Organisation: «"Case-XXXXXXXXXXXX" und die "X"s sind
# unsere interne Vorgangsnummern». Die UUID einer Organisation vergibt die MISP-Instanz, sie bleibt OSINT_MISP_ORG_UUID. «Case-<Nummer>»
# gehört zum Ereignis eines Falls: in «info», als Attribut «Internal reference» und als Grundlage seiner UUID. Die Nummer steht nur in
# der JSON-Datei des Falls unter db/, wohin kein Agent kommt: nicht in fall.json, nicht im Protokoll der Fallakte, nicht im Index und
# nicht in der Oberfläche. Wer den Fall herausnimmt (Frist, entfernen, Löschen), nimmt sie mit.

VORGANG_VORSATZ = "Case-"
VORGANG_LAENGE = 12
_VORGANG_GEMERKT = re.compile(r"[0-9A-Z]{12}")
_VORGANG_EINGABE = re.compile(r"[0-9A-Za-z]{12}")


def vorgang_pruefen(wert: object) -> str:
    """Die Vorgangsnummer in der Form des Exports: genau 12 Zeichen, Ziffern 0 bis 9 und Buchstaben A bis Z. Kleinbuchstaben werden
    gross geschrieben, Leerraum davor und danach fällt weg. Alles andere weist sie mit einer Meldung ab (Fehler)."""
    text = str(wert or "").strip()
    if _VORGANG_EINGABE.fullmatch(text):
        return text.upper()
    if text.casefold().startswith(VORGANG_VORSATZ.casefold()):
        raise Fehler(f"Die Vorgangsnummer ohne «{VORGANG_VORSATZ}» davor angeben: Das setzt der Export selbst. Erwartet sind genau "
                     f"{VORGANG_LAENGE} Zeichen, Ziffern und Buchstaben A bis Z.")
    fremd = sorted({z for z in text if not ("0" <= z <= "9" or "A" <= z.upper() <= "Z" and z.isascii())})
    raise Fehler(f"Die Vorgangsnummer besteht aus genau {VORGANG_LAENGE} Zeichen, nur Ziffern 0 bis 9 und Buchstaben A bis Z (ohne Umlaute). "
                 f"Angegeben: {len(text)} Zeichen" + (", darunter nicht erlaubte: " + " ".join(f"«{z}»" for z in fremd[:6]) if fremd else "") + ".")


def vorgang(fall_id: str) -> str | None:
    """Die gemerkte Vorgangsnummer eines Falls (ohne «Case-»), oder None. Liest seine JSON-Datei unter db/."""
    v = (eintrag_lesen(fall_id) or {}).get("vorgang")
    return v if isinstance(v, str) and _VORGANG_GEMERKT.fullmatch(v) else None


def _vorgang_bei(nummer: str, ausser: str) -> str | None:
    """Der andere Fall der Fall-DB, der diese Vorgangsnummer schon trägt, oder None."""
    for f in faelle():
        if f != ausser and vorgang(f) == nummer:
            return f
    return None


def _vorgang_klaeren(fall_id: str, gemerkt: str | None, wert: object, ersetzen: bool) -> str:
    """Welche Vorgangsnummer gilt: die angegebene (geprüft) oder, ohne Angabe, die gemerkte. Fehler, wenn keine da ist (kein Ersatz durch
    die Fall-ID), wenn eine andere gemerkt ist und ``ersetzen`` fehlt, oder wenn ein anderer Fall dieselbe trägt."""
    if wert in (None, ""):
        if not gemerkt:
            raise Fehler(f"Für Fall {fall_id} ist keine Vorgangsnummer gemerkt. Das MISP-Ereignis trägt «{VORGANG_VORSATZ}<Vorgangsnummer>»: "
                         f"einmal mitgeben, mit tools/db.py misp {fall_id} --vorgang <{VORGANG_LAENGE} Zeichen>. Sie bleibt in der Fall-DB "
                         "gemerkt (nicht in der Fallakte), spätere Exporte nehmen sie von dort.")
        return gemerkt
    nummer = vorgang_pruefen(wert)
    if gemerkt and gemerkt != nummer and not ersetzen:
        raise Fehler(f"Fall {fall_id} trägt schon die Vorgangsnummer {VORGANG_VORSATZ}{gemerkt}. Sie wird nicht still überschrieben. Ersetzen "
                     f"nur ausdrücklich: tools/db.py misp {fall_id} --vorgang {nummer} --ersetzen. Ein Ereignis, das mit der alten Nummer schon "
                     "in einer MISP-Instanz liegt, bleibt dort: Es hat eine andere UUID.")
    anderer = _vorgang_bei(nummer, fall_id)
    if anderer:
        raise Fehler(f"Die Vorgangsnummer {VORGANG_VORSATZ}{nummer} trägt schon Fall {anderer}. Dasselbe MISP-Ereignis (dieselbe UUID) für "
                     "zwei Fälle würde das eine mit dem anderen überschreiben. Nummer prüfen.")
    return nummer


def vorgang_merken(fall_id: str, wert: object, *, ersetzen: bool = False) -> dict:
    """Merkt die Vorgangsnummer eines Falls in seiner JSON-Datei unter db/ (Feld «vorgang»). Eine andere, schon gemerkte ersetzt sie nur mit
    ``ersetzen``. Gibt {"vorgang", "neu", "ersetzt" (die alte oder None)} zurück. Bei ausgeschalteter Fall-DB: Ausgeschaltet."""
    _verlangt_an()
    fall_id_pruefen(fall_id)
    frist_anwenden()
    with _sperre():
        e = eintrag_lesen(fall_id)
        if not e:
            raise Fehler(f"Fall {fall_id} steht nicht in der Fall-DB. Er kommt hinein, sobald sein Rapport erzeugt ist, oder mit: tools/db.py "
                         f"aufnehmen {fall_id}", "unbekannter Fall")
        alt = e.get("vorgang") if isinstance(e.get("vorgang"), str) else None
        nummer = _vorgang_klaeren(fall_id, alt, wert, ersetzen)
        if nummer == alt:
            return {"vorgang": nummer, "neu": False, "ersetzt": None}
        e["vorgang"] = nummer
        _ablegen(eintrag_pruefen(e))
    return {"vorgang": nummer, "neu": alt is None, "ersetzt": alt}


# --------------------------------------------------------------------------- Export im MISP-Format

# MISP core format (draft-dulaunoy-misp-core-format, github.com/MISP/misp-rfc, gelesen am 30.11.2026), Typen und Kategorien laut
# describeTypes.json (github.com/MISP/PyMISP) und www.misp-project.org/datamodels (gelesen am 30.11.2026). Für Ethereum, TRON,
# Transaktionen und Telegram kennt MISP keinen eigenen Typ: Sie gehen als «text» mit einer Angabe im Kommentar hinaus.
TLP = {"clear": "#ffffff", "white": "#ffffff", "green": "#339900", "amber": "#ffc000", "amber+strict": "#ffc000", "red": "#cc0033"}
VERTEILUNG_EIGENE_ORGANISATION = "0"
# Fest: Derselbe Vorgang («Case-<Nummer>») gibt bei jedem Export dieselbe Ereignis-UUID. Bis zum 02.12.2026 folgte sie aus Organisation
# und Fall-ID: Ein früherer Export desselben Falls trägt deshalb eine andere UUID
_NAMENSRAUM = uuid.UUID("6f1c6a0e-3b8e-5d55-9c1a-4f2f0d8b7a11")
_KONTO_TYP = {"x": "twitter-id", "github": "github-username", "jabber": "jabber-id"}


def _misp_typ(i: dict) -> tuple[str, str, str]:
    """(Attributtyp, Kategorie, Zusatz für den Kommentar) für einen Indikator der Fall-DB."""
    typ, wert = i["typ"], i["wert"]
    if typ == "ip":
        rolle = str(i.get("rolle") or "").casefold()
        quelle = re.search(r"anmeld|login|zugriff|eingeliefert|einliefer|absender|verbindung von|quelle", rolle)
        return ("ip-src" if quelle else "ip-dst"), "Network activity", ""
    if typ in ("domain", "url"):
        return typ, "Network activity", ""
    if typ == "onion":
        return "onion-address", "Network activity", ""
    if typ == "hash":
        n = len(i["normal"])
        return {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(n, "text"), ("Payload delivery" if n in (32, 40, 64, 128) else "Other"), \
            ("" if n in (32, 40, 64, 128) else "Hash unbekannter Art")
    if typ == "email":
        return "email-src", "Payload delivery", ""
    if typ == "gruppe":
        return "threat-actor", "Attribution", ""
    if typ == "wallet":
        e = erkennen(wert)
        if e.familie == "bitcoin":
            return "btc", "Financial fraud", ""
        if e.format and "Monero" in e.format:
            return "xmr", "Financial fraud", ""
        art = {"evm": "Ethereum und verwandte Ketten", "tron": "TRON"}.get(e.familie, e.format or "Kette nicht bestimmt")
        return "text", "Financial fraud", f"Wallet ({art})"
    if typ == "transaktion":
        return "text", "Financial fraud", "Transaktions-ID"
    if typ == "konto":
        plattform_ = i["normal"].split(":", 1)[0]
        return _KONTO_TYP.get(plattform_, "text"), "Social network", ("" if plattform_ in _KONTO_TYP else f"Konto ({plattform_})")
    return "text", "Other", ""


def _unix(zeit: str) -> str:
    try:
        d = datetime.fromisoformat(str(zeit).replace("Z", "+00:00"))
    except ValueError:
        return "0"
    return str(int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()))


def misp_ereignis(fall_id: str, *, tlp: str = "amber", organisation: str = "", org_uuid: str = "", vorgang: str | None = None,
                  ersetzen: bool = False) -> dict:
    """Der Fall als MISP-Ereignis (MISP core format, JSON): je Indikator ein Attribut. Verteilung «nur eigene Organisation»
    (0), TLP als Tag. to_ids nur für Indikatoren mit der Bewertung «bösartig». Der Kommentar nennt Fall, Indikator und Belege.
    Grundlage ist der Eintrag des Falls in der Fall-DB: Was dort nicht steht (Platzhalter, Geschädigtenseite), geht nie hinaus.

    Vorgangsnummer (Entscheid vom 02.12.2026): ``vorgang`` oder, ohne Angabe, die gemerkte (``vorgang_merken``). Fehlt sie, kommt Fehler
    mit dem Hinweis auf --vorgang, nie ein Ersatz durch die Fall-ID. Das Ereignis trägt dann «Case-<Nummer>» am Anfang von «info», ein
    Attribut der Kategorie «Internal reference» (Typ «text», to_ids false) und eine UUID, die nur aus «Case-<Nummer>» folgt (UUIDv5 aus
    einem festen Namensraum): Derselbe Vorgang ergibt bei jedem Export dasselbe Ereignis. Diese Funktion merkt nichts, das tut
    ``vorgang_merken`` (tools/db.py misp ruft beide). Bei ausgeschalteter Fall-DB: Ausgeschaltet, der Eintrag wird nicht gelesen."""
    _verlangt_an()
    frist_anwenden()
    e = eintrag_lesen(fall_id)
    if not e:
        raise Fehler(f"Fall {fall_id} steht nicht in der Fall-DB. Er kommt hinein, sobald sein Rapport erzeugt ist, oder mit: tools/db.py aufnehmen {fall_id}")
    tlp = (tlp or "amber").strip().lower().removeprefix("tlp:")
    if tlp not in TLP:
        raise Fehler(f"Unbekannte TLP-Stufe '{tlp}'. Möglich: {', '.join(TLP)}.")
    organisation = " ".join((organisation or plattform.einstellung("OSINT_MISP_ORGANISATION") or "OSINT-Arbeitsplatz").split())
    org_uuid = (org_uuid or plattform.einstellung("OSINT_MISP_ORG_UUID") or str(uuid.uuid5(_NAMENSRAUM, "organisation|" + organisation))).strip()
    try:
        uuid.UUID(org_uuid)
    except ValueError as fehler:
        if org_uuid.casefold().startswith(VORGANG_VORSATZ.casefold()):
            raise Fehler(f"OSINT_MISP_ORG_UUID ist die UUID der eigenen Organisation, wie die MISP-Instanz sie vergeben hat. Eine Vorgangsnummer "
                         f"({VORGANG_VORSATZ}…) gehört zum Ereignis eines Falls: tools/db.py misp {fall_id} --vorgang <Nummer>.") from fehler
        raise Fehler(f"'{org_uuid}' ist keine UUID (OSINT_MISP_ORG_UUID).") from fehler
    gemerkt = e.get("vorgang") if isinstance(e.get("vorgang"), str) and _VORGANG_GEMERKT.fullmatch(e["vorgang"]) else None
    case = VORGANG_VORSATZ + _vorgang_klaeren(fall_id, gemerkt, vorgang, ersetzen)
    ereignis_uuid = str(uuid.uuid5(_NAMENSRAUM, case))
    zeit = _unix(e.get("aufgenommen") or "")
    # Der Verweis auf den Vorgang zuerst: Kategorie «Internal reference», Typ «text», nie für die Erkennung (to_ids false)
    attribute = [{"uuid": str(uuid.uuid5(uuid.UUID(ereignis_uuid), f"vorgang|{case}")), "id": "0", "event_id": "0", "type": "text",
                  "category": "Internal reference", "value": case, "to_ids": False, "distribution": VERTEILUNG_EIGENE_ORGANISATION,
                  "sharing_group_id": "0", "timestamp": zeit, "deleted": False, "disable_correlation": False,
                  "comment": f"Fall {fall_id}, interne Vorgangsnummer"}]
    for i in e["indikatoren"]:
        typ, kategorie, zusatz = _misp_typ(i)
        # Für die Typen mit fester Form geht der normalisierte Wert hinaus (MISP prüft die Form und vergleicht Werte), für ein Konto mit
        # eigenem Typ nur der Name. Wie der Wert im Fall geschrieben ist, steht dann im Kommentar
        wert = i["normal"] if i["typ"] in ("ip", "domain", "url", "hash", "email", "onion") or typ in ("btc", "xmr") else i["wert"]
        if i["typ"] == "konto" and typ != "text":
            wert = i["normal"].split(":", 1)[1]
        kommentar = f"Fall {fall_id}, {i.get('id') or 'ohne ID'}" + (f", {zusatz}" if zusatz else "") + \
            (f", im Fall geschrieben: {i['wert']}" if wert != i["wert"] else "") + \
            (f", Belege: {' '.join(i['belege'][:8])}{' …' if len(i['belege']) > 8 else ''}" if i.get("belege") else ", ohne Beleg")
        attribute.append({"uuid": str(uuid.uuid5(uuid.UUID(ereignis_uuid), f"{i['typ']}|{i['normal']}")), "id": "0", "event_id": "0",
                          "type": typ, "category": kategorie, "value": wert,
                          "to_ids": i.get("bewertung") == "boesartig" and typ not in ("text", "threat-actor", "twitter-id", "github-username", "jabber-id"),
                          "distribution": VERTEILUNG_EIGENE_ORGANISATION, "sharing_group_id": "0", "timestamp": zeit, "deleted": False,
                          "disable_correlation": False, "comment": kommentar})
    datum = str(e.get("eroeffnet") or e.get("aufgenommen") or "")[:10]
    return {"Event": {
        "uuid": ereignis_uuid, "id": "0", "info": f"{case} ({fall_id}): {verdeckt(e.get('titel') or fall_id)}"[:256], "date": datum,
        "threat_level_id": "4", "analysis": "2" if e.get("rapport") == "geprueft" else "1", "distribution": VERTEILUNG_EIGENE_ORGANISATION,
        "sharing_group_id": "0", "published": False, "publish_timestamp": "0", "timestamp": zeit, "org_id": "0", "orgc_id": "0",
        "attribute_count": str(len(attribute)), "extends_uuid": "",
        "Orgc": {"id": "0", "uuid": org_uuid, "name": organisation},
        "Tag": [{"id": "0", "name": f"tlp:{tlp}", "colour": TLP[tlp], "exportable": True}],
        "Attribute": attribute}}


# Pflichtfelder nach dem MISP core format: was die RFC mit MUST oder SHALL verlangt (beides heisst nach RFC 2119 dasselbe). Gelesen
# am 30.11.2026 in raw.md (github.com/MISP/misp-rfc, misp-core-format). Bis zum 30.11.2026 standen hier nur die MUST-Felder, und dem
# Tag fehlte «id» (Befund der Gegenprüfung). Der Selbsttest prüft jeden Export dagegen
MISP_PFLICHT_EREIGNIS = ("uuid", "published", "info", "date", "timestamp", "publish_timestamp", "org_id", "orgc_id", "distribution",
                         "id", "threat_level_id", "analysis", "attribute_count")
MISP_PFLICHT_ATTRIBUT = ("uuid", "type", "category", "value", "to_ids", "distribution", "timestamp", "deleted", "event_id", "id")
MISP_PFLICHT_ORGC = ("uuid", "name", "id")
MISP_PFLICHT_TAG = ("name", "colour", "id", "exportable")

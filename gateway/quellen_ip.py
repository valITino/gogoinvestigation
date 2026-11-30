"""Einordnung einer IP-Adresse: Netz und Inhaber, Art des Anschlusses, und ob die Adresse der Ausgang eines
Anonymisierungsdienstes ist (VPN, Proxy, Tor, Residential Proxy).

Warum das zählt: Hinter der IP eines Privatanschlusses kann ein Unbeteiligter stehen, über dessen Gerät ein
Residential Proxy läuft. Ein Editionsbegehren an den Zugangsanbieter träfe dann den Falschen. Bevor eine IP einem
Anschluss zugeschrieben wird, gehört deshalb geklärt, was die Quellen über sie wissen, und was nicht.

Ein Werkzeug, mehrere Stimmen. ``ip_einordnung`` befragt, was eingerichtet ist:

    proxycheck.io   Erkennungen (VPN, Proxy, Tor, kompromittiert), Betreiber des Dienstes, zuerst und zuletzt gesehen,
                    Löschung aus der Liste. Mit Schlüssel. Fenster der Historie: 60 Tage.
    ipapi.is        zweite Stimme: Art des Anschlusses (Zugangsanbieter, Rechenzentrum, Firma) und eigene Merkmale
                    für VPN, Proxy, Tor. Mit Schlüssel. Ohne Schlüssel liefert der Dienst die Merkmale nicht.
    RIPEstat        was die Register sagen: Präfix, AS und Inhaber, Meldestelle für Missbrauch. Mit Tatzeit: wer das
                    Netz damals ankündigte, und wem es zugeteilt war (nur für die RIPE-Datenbank). Ohne Schlüssel.
    AbuseIPDB       Nutzungsart des Anschlusses, Tor ja oder nein (ohne Angabe, ob Ausgang oder anderer Knoten). Mit Schlüssel.
    Spur            falls ein Token eingetragen ist. Gelesen nach der Dokumentation (docs.spur.us, 28.11.2026), nie gegen
                    den echten Dienst geprüft. Mit Tatzeit fragt das Werkzeug den Stand des Tages (SPUR_HISTORISCH=0 stellt das ab).

Das Ergebnis nennt für den Anonymisierungsdienst genau einen von drei Werten:

    ja              Mindestens eine Quelle führt die Adresse. Sind die Quellen uneinig, steht das dabei.
    kein Hinweis    Mindestens eine Quelle hat geantwortet, keine führt die Adresse. Das ist kein «nein».
    nicht geprüft   Keine Quelle eingerichtet, oder keine hat geantwortet.

Jede Teilabfrage steht einzeln im Protokoll (Werkzeug ``ip_abruf``), die Auswertung als eigener Eintrag mit
Verweis darauf. Die Auskunft gilt für den Abfragezeitpunkt. Die Tat lag früher: Liegt die Tatzeit im Fenster der
Historie von proxycheck.io, nennt das Ergebnis erste und letzte Sichtung, sonst sagt es, dass es nur den
heutigen Stand kennt. Eine Person benennt das Werkzeug nie: Eine IP-Adresse identifiziert niemanden.

Die Rolle einer Adresse im Dienst (Ausgang, Eingang) steht nur bei den Quellen, die sie nennen: Spur über das andere Ende
des Tunnels, ipapi.is über die Art des Eintrags. Die übrigen Quellen sagen nur, dass die Adresse zu einem Dienst gehört.
"""
from __future__ import annotations

import asyncio
import math
import re
import weakref
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from pydantic import Field

from . import kern
from .akte import IP_VORBEHALT as VORBEHALT, IP_WERTE as WERTE
from .kern import (FREMD, Abbruch, Antwort, Fall, Vorgang, Zweck, abfrage, einstellung, nimm, pruef_ip, quelle_sagt, saeubern, schluessel,
                   werkzeug)

ABRUF = "ip_abruf"
QUELLEN = ("proxycheck", "ipapi", "ripestat", "abuseipdb", "spur")
PC_FENSTER = 60                 # Tage, die proxycheck.io zurückreicht (Parameter days, höchstens 60)
# Fassung der Schnittstelle v3, nach der pc_lesen die Antwort liest (Parameter ver). Ohne die Angabe gälte die Fassung, die im
# Konto eingestellt ist: Eine andere Form der Antwort läse das Gateway dann still als «nicht geführt». Von Hand nachführen.
PC_FASSUNG = "24-June-2026"
# So nah (in Sekunden) müssen erste und letzte Sichtung bei der Abfrage liegen, damit der Eintrag als «bei dieser Abfrage
# entstanden» gilt. In beide Richtungen: Die Uhr des Arbeitsplatzes kann der Uhr der Quelle nachgehen.
PC_GLEICHZEITIG = 300
RESIDENTIAL_NETZ = ("Residential", "Wireless")
_ART_IPAPI = {"isp": "Zugangsanbieter", "hosting": "Rechenzentrum", "business": "Firma", "education": "Bildungseinrichtung",
              "government": "Behörde", "banking": "Bank"}
_ART_PC = {"Residential": "Privatanschluss", "Wireless": "Mobilfunk", "Business": "Firma", "Hosting": "Rechenzentrum"}


# --------------------------------------------------------------------------- Zeit

def _tagtext(text: Any) -> str | None:
    """Ist die Tatzeit nur als Tag angegeben, den Tag als JJJJ-MM-TT. Sonst None. Als Tag gelten 2026-10-02 und 20261002
    (so verlangt spur_kontext das Datum): Bis zum 29.11.2026 bekam die zweite Schreibweise still die Uhrzeit 00:00."""
    t = str(text or "").strip()
    if re.fullmatch(r"\d{8}", t):
        t = f"{t[:4]}-{t[4:6]}-{t[6:]}"
    return t if re.fullmatch(r"\d{4}-\d\d-\d\d", t) else None


def zeit_lesen(text: str | None) -> datetime | None:
    """Tatzeit als UTC. Erlaubt: ein Tag (2026-10-02 oder 20261002) oder ein Zeitpunkt mit Uhrzeit (2026-10-02T14:10:00Z, auch
    mit Zeitzone). Ohne Zeitzone gilt UTC. Für einen blossen Tag steht 12:00 UTC als Rechengrösse: siehe tatspanne."""
    if not text or not str(text).strip():
        return None
    tag = _tagtext(text)
    t = f"{tag}T12:00:00+00:00" if tag else str(text).strip().replace("Z", "+00:00")
    try:
        # Ein Zeitpunkt hat nach dem Datum ein «T» oder ein Leerzeichen und eine Uhrzeit. Sonst bekäme etwa eine Kalenderwoche oder ein
        # Tag mit Zeitzone («2026-10-02Z», «2026-10-02+02:00») still eine Uhrzeit: Bis zum 30.11.2026 genügte ein «hh:mm» irgendwo,
        # und das stand dann in der Zeitzone
        if not tag and not re.match(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d", str(text).strip()):
            raise ValueError("weder ein Tag noch ein Zeitpunkt mit Uhrzeit")
        d = datetime.fromisoformat(t)
    except ValueError as e:
        raise Abbruch(f"'{text}' ist keine lesbare Zeit. Format: 2026-10-02 oder 2026-10-02T14:10:00Z.") from e
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def nur_tag(text: Any) -> bool:
    """Ist die Tatzeit nur als Tag angegeben, ohne Uhrzeit?"""
    return _tagtext(text) is not None


def tatspanne(text: Any, tat: datetime | None) -> tuple[datetime, datetime] | None:
    """Der Zeitraum, in dem die Tat liegt: mit Uhrzeit der Zeitpunkt selbst, bei einem blossen Datum der ganze Tag in der
    Zeitzone des Arbeitsplatzes. zeit_lesen setzt für ein Datum 12:00 UTC ein: Das ist eine Rechengrösse, keine Angabe."""
    if tat is None:
        return None
    tag = _tagtext(text)
    if not tag:
        return tat, tat
    anfang = datetime.strptime(tag, "%Y-%m-%d").replace(tzinfo=kern.zeitzone())
    return anfang.astimezone(timezone.utc), (anfang + timedelta(days=1)).astimezone(timezone.utc)


def tat_zeigen(text: Any, tat: datetime) -> str:
    """Die Tatzeit für den Text der Erklärung. Eine Uhrzeit steht nur da, wenn eine angegeben war."""
    if nur_tag(text):
        return f"{tat.strftime('%d.%m.%Y')}, Uhrzeit nicht angegeben"
    return tat.astimezone(kern.zeitzone()).strftime("%d.%m.%Y, %H:%M")


def _iso(d: datetime | None) -> str | None:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def _zeit(wert: Any) -> datetime | None:
    """Zeitangabe einer Quelle (ISO-Text oder Unix-Millisekunden) als UTC, oder None."""
    if isinstance(wert, (int, float)) and wert > 0:
        return datetime.fromtimestamp(wert / 1000 if wert > 1e11 else wert, timezone.utc)
    if isinstance(wert, str) and wert.strip():
        try:
            d = datetime.fromisoformat(wert.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    return None


def _stimme(quelle: str, a: Antwort | None = None, grund: str = "") -> dict:
    """Was eine Quelle zur Adresse sagt, in einheitlicher Form. ``fuehrt``: True, False, oder None (äussert sich nicht dazu)."""
    return {"quelle": quelle, "beleg": a.id if a else None, "geantwortet": bool(a and a.ergebnis == "ok"),
            **({"grund": grund or (a.fehler if a else "") or "keine verwertbare Antwort"} if not (a and a.ergebnis == "ok") else {}),
            "fuehrt": None, "arten": [], "netz": {}}


# --------------------------------------------------------------------------- proxycheck.io

def _pc_deutung(status: int, daten: Any, text: str | None) -> tuple[str, str | None] | None:
    """proxycheck.io nennt den Ausgang im Feld «status»: ok, warning (Antwort mit Hinweis), denied, error. Ein erschöpftes
    Tageskontingent kommt als HTTP 429 mit status denied («1,000 Free queries exhausted», proxycheck.io/api, gelesen am 28.11.2026)."""
    if isinstance(daten, dict) and daten.get("status") in ("denied", "error"):
        zusatz = (" Schlüssel prüfen (PROXYCHECK_API_KEY)." if status == 401 else
                  " Nicht wiederholen: Das Kontingent gilt je Tag." if status == 429 else "")
        return "fehler", (f"proxycheck.io lehnt die Abfrage ab (HTTP {status}): "
                          f"«{saeubern(str(daten.get('message') or daten['status']), 200)}»{zusatz}")
    if status == 200 and not isinstance(daten, dict):
        return "fehler", "proxycheck.io hat kein lesbares JSON geliefert. Details in den Rohdaten."
    return None


def pc_lesen(ip: str, daten: dict, s: dict, tat: datetime | None, im_fenster: bool,
             spanne: tuple[datetime, datetime] | None = None, abgefragt: datetime | None = None) -> dict:
    """Liest die Antwort von proxycheck.io (Schnittstelle v3, Form gesehen am 16.11.2026). Die Erkennungen stehen unter
    detections, das Risiko ebenfalls dort. detection_history nennt, ob und wann der Eintrag gelöscht wurde oder wird.
    ``spanne`` ist der Zeitraum der Tat (bei einer Tatzeit ohne Uhrzeit der ganze Tag), ``abgefragt`` die Zeit der Abfrage,
    auf die die Antwort zurückgeht (bei einer Antwort aus dem Fall-Cache die der ursprünglichen Abfrage)."""
    e = daten.get(ip) if isinstance(daten.get(ip), dict) else {}
    netz, erk = e.get("network") or {}, e.get("detections") or {}
    hist, betreiber = e.get("detection_history") or {}, e.get("operator") if isinstance(e.get("operator"), dict) else None
    if isinstance(hist.get("anonymous"), dict):     # in der Referenz des Anbieters steht die Löschung je Art der Erkennung
        hist = hist["anonymous"]
    ort = e.get("location") or {}
    arten = [name for feld, name in (("tor", "Tor"), ("vpn", "VPN"), ("proxy", "Proxy"), ("compromised", "kompromittiertes Gerät"))
             if erk.get(feld) is True]
    aktuell = bool(arten) or betreiber is not None or erk.get("anonymous") is True
    # Ein gelöschter Eintrag zählt: Die Quelle hat die Adresse geführt, und die Tat kann in diese Zeit fallen.
    frueher = hist.get("delisted") is True
    fuehrt = aktuell or frueher
    geloescht = _zeit(hist.get("delist_datetime") or hist.get("date"))
    angebote = [saeubern(str(x), 40) for x in (betreiber or {}).get("services") or []]
    s.update(fuehrt=fuehrt, arten=arten, anschlussart=_ART_PC.get(netz.get("type"), netz.get("type")),
             netz={k: w for k, w in {"as": netz.get("asn"), "praefix": netz.get("range"), "betreiber": saeubern(netz.get("provider"), 80),
                                     "organisation": saeubern(netz.get("organisation"), 80), "hostname": saeubern(netz.get("hostname"), 100),
                                     "land": ort.get("country_code"), "ort": saeubern(ort.get("city_name"), 60)}.items() if w})
    if betreiber:
        s["dienst"] = saeubern(betreiber.get("name"), 60)
        s["angebote"] = angebote
        weitere = [saeubern(str(x), 60) for x in betreiber.get("additional_operators") or []]
        if weitere:
            s["weitere_dienste"] = weitere
    if fuehrt:
        s["zuerst"], s["zuletzt"] = _iso(_zeit(erk.get("first_seen"))), _iso(_zeit(erk.get("last_seen")))
        s["risiko"], s["sicherheit_der_quelle"] = erk.get("risk"), erk.get("confidence")
        if isinstance(erk.get("times_seen"), int) and not isinstance(erk.get("times_seen"), bool):
            s["sichtungen"] = erk["times_seen"]        # laufende Gesamtzahl laut Anbieter, ohne genannten Zeitraum
        # Ein Privat- oder Mobilfunkanschluss, den die Quelle als Proxy oder als kompromittiertes Gerät führt (oder für den sie
        # Angebote von Residential Proxies nennt): Der Inhaber ist voraussichtlich unbeteiligt. Für einen VPN- oder Tor-Eintrag an
        # einem solchen Anschluss gilt das nicht ohne Weiteres: Dann steht nur da, wo die Adresse liegt. Einen Knoten des
        # Tor-Netzes führt die Quelle zugleich als Proxy (gesehen am 28.11.2026): Wer ihn betreibt, weiss davon.
        am_anschluss = netz.get("type") in RESIDENTIAL_NETZ
        proxyartig = "Tor" not in arten and (any(a in ("Proxy", "kompromittiertes Gerät") for a in arten)
                                             or any(x in angebote for x in ("residential_proxies", "wireless_proxies")))
        s["residential"] = am_anschluss and proxyartig
        if am_anschluss and not proxyartig:
            s["zugangsnetz"] = True
        s["heute"] = "geführt" if aktuell else "gelöscht"
        if frueher:
            s["geloescht_am"] = _iso(geloescht)
        elif geloescht:
            s["austrag_geplant"] = _iso(geloescht)
        if "residential_proxies" in angebote and not s["residential"]:
            s.setdefault("hinweise", []).append("Die Quelle nennt für diese Adresse Angebote von Residential Proxies, führt das Netz selbst aber "
                                                f"als «{netz.get('type') or 'ohne Angabe'}».")
        if aktuell and not arten and not betreiber:
            s.setdefault("hinweise", []).append("Die Quelle führt die Adresse als anonym, nennt aber weder die Art noch einen Dienst.")
            erst_, letzt_ = _zeit(erk.get("first_seen")), _zeit(erk.get("last_seen"))
            bezug = abgefragt or kern.uhr()
            if erst_ and erst_ == letzt_ and erk.get("times_seen") is None and abs((bezug - erst_).total_seconds()) <= PC_GLEICHZEITIG:
                # Gesehen am 28.11.2026 für 8.8.8.8 (öffentlicher DNS-Dienst): anonymous true, Risiko 100, keine Art, kein Dienst,
                # erste und letzte Sichtung gleich der Abfragezeit. Was «anonym» dann heisst, dokumentiert der Anbieter nicht.
                s["hinweise"].append(f"Erste und letzte Sichtung sind gleich und liegen beim Zeitpunkt der Abfrage ({_iso(erst_)}), eine Zahl von "
                                     "Sichtungen nennt die Quelle nicht: Eine frühere Beobachtung belegt der Eintrag nicht. Was «anonym» hier "
                                     "heisst, sagt die Quelle nicht. Ohne zweite Quelle ist das kein Beleg für einen Anonymisierungsdienst.")
        if aktuell and frueher:
            s.setdefault("hinweise", []).append(f"Die Quelle nennt zugleich eine Löschung des Eintrags ({_iso(geloescht) or 'Datum nicht genannt'}). "
                                                "Beides steht so in der Antwort.")
        if frueher and not aktuell:
            s.setdefault("hinweise", []).append(f"Die Quelle hat die Adresse früher geführt und den Eintrag gelöscht ({_iso(geloescht) or 'Datum nicht genannt'}). "
                                                "Art und Dienst nennt sie für gelöschte Einträge nur, wenn die Tatzeit im Fenster der Historie liegt.")
    angriffe = e.get("attack_history") if isinstance(e.get("attack_history"), dict) else {}
    if angriffe:
        s["angriffsmeldungen"] = {saeubern(str(k), 40): v for k, v in list(angriffe.items())[:12] if isinstance(v, int)}
    if tat:
        if not im_fenster:
            s["zur_tatzeit"] = (f"Die Tatzeit liegt vor dem Fenster der Historie ({PC_FENSTER} Tage). Die Auskunft gilt für heute.")
        else:
            erst, letzt = _zeit(erk.get("first_seen")), _zeit(erk.get("last_seen"))
            von, bis = spanne or (tat, tat)         # ohne Uhrzeit: der ganze Tag. Dann gilt eine Aussage nur, wenn sie für den ganzen Tag gilt
            if fuehrt and erst and letzt and erst <= von and bis <= letzt:
                # Kein «war zur Tatzeit geführt»: Einträge laufen bei dieser Quelle zum Teil nach kurzer Zeit ab und werden bei einer
                # neuen Sichtung wieder aufgenommen (Blog des Anbieters vom 10.10.2026). Belegt sind nur die beiden Zeitpunkte.
                s["zur_tatzeit"] = (f"Die Tatzeit liegt zwischen der ersten ({_iso(erst)}) und der letzten Sichtung ({_iso(letzt)}). "
                                    "Die Quelle nennt nur diese beiden Zeitpunkte: Ob sie die Adresse genau zur Tatzeit führte, sagt sie nicht.")
            elif fuehrt and erst and bis < erst:
                s["zur_tatzeit"] = f"Die Quelle hat die Adresse erst nach der Tatzeit zuerst gesehen ({_iso(erst)}). Für die Tatzeit sagt sie nichts."
            elif fuehrt and von != bis and any(z and von <= z <= bis for z in (erst, letzt)):
                s["zur_tatzeit"] = ("Die Tatzeit ist nur als Tag angegeben, und die erste oder die letzte Sichtung der Quelle fällt auf diesen Tag "
                                    f"(erste: {_iso(erst) or 'nicht genannt'}, letzte: {_iso(letzt) or 'nicht genannt'}). Ob die Tat dazwischen "
                                    "lag, lässt sich ohne Uhrzeit nicht sagen.")
            elif fuehrt:
                s["zur_tatzeit"] = "Die Quelle führt die Adresse im abgefragten Zeitraum, nennt aber keine Sichtung, die die Tatzeit einschliesst."
            else:
                # Ohne «tatzeit_gedeckt»: Ob die Quelle abgelaufene Einträge vollständig zeigt, ist nicht belegt. Zum Parameter days
                # schreibt der Anbieter selbst, er halte sich nicht immer daran (proxycheck.io/api, gelesen am 23.11.2026).
                s["zur_tatzeit"] = ("Für den abgefragten Zeitraum, der die Tatzeit einschliesst, nennt die Quelle keinen Eintrag, auch keinen "
                                    "inzwischen gelöschten. Ob sie abgelaufene Einträge vollständig zeigt, ist nicht belegt.")
    return s


async def _proxycheck(v: Vorgang, ip: str, tat: datetime | None, spanne: tuple[datetime, datetime] | None = None) -> dict:
    key = einstellung("PROXYCHECK_API_KEY")
    if not key:
        return _stimme("proxycheck.io", grund=kern.ohne_grund("PROXYCHECK_API_KEY"))
    # tag=0: Die Quelle soll die Abfrage nicht in ihrem Erkennungslog des Kontos ablegen. Ohne das bliebe eine Adresse mit
    # Treffer dort 180 Tage lang stehen. Mit Tatzeit im Fenster: days und history, damit auch gelöschte Einträge erscheinen.
    params: dict[str, Any] = {"key": key, "tag": "0", "ver": PC_FASSUNG}
    im_fenster = False
    if tat:
        # Das Fenster reicht 60 Tage zurück. Gerechnet wird ab dem Anfang der Tatspanne (ohne Uhrzeit: ab Tagesbeginn), und eine
        # Tat am Rand des Fensters fragt mit dem ganzen Fenster: Bis zum 29.11.2026 fiel sie mit 59 Tagen und einer halben Stunde heraus
        alter = (kern.uhr() - (spanne[0] if spanne else tat)).total_seconds() / 86400
        if -5 / 1440 <= alter < 0:      # bis fünf Minuten nach der Uhr des Arbeitsplatzes (so lässt ip_einordnung die Tatzeit zu): wie jetzt
            alter = 0.0
        if 0 <= alter <= PC_FENSTER:
            params.update(days=min(math.ceil(alter) + 1, PC_FENSTER), history=1)
            im_fenster = True
    a = await v.hole("proxycheck.io", ip, "ip", f"https://proxycheck.io/v3/{ip}", schritt="Erkennungen und Betreiber", params=params,
                     geheim=("key",), deutung=_pc_deutung, cache_h=1, nicht_wiederholen=(429,))
    s = _stimme("proxycheck.io", a)
    # Mit status «warning» antwortet die Quelle und sagt etwas dazu (laut Anbieter auch bei einem gesperrten Schlüssel). Die
    # Meldung gehört an jede Rückgabe: Ohne sie sucht der Sachbearbeiter den Grund an der falschen Stelle.
    warnung = (saeubern(str(a.daten["message"]), 160) if a.ergebnis == "ok" and isinstance(a.daten, dict)
               and a.daten.get("status") == "warning" and a.daten.get("message") else "")
    meldet = f" Die Quelle meldet: «{warnung}»" if warnung else ""
    if a.ergebnis != "ok" or not isinstance(a.daten, dict) or not isinstance(a.daten.get(ip), dict):
        if a.ergebnis == "ok":
            s.update(geantwortet=False, grund="Die Antwort enthält keinen Eintrag zur Adresse." + meldet)
        return s
    erkennungen = a.daten[ip].get("detections")
    if not isinstance(erkennungen, dict) or not isinstance(erkennungen.get("anonymous"), bool):
        # Ohne die Erkennungen läse pc_lesen die Adresse als «nicht geführt». Eine unbekannte Form ist keine Auskunft
        s.update(geantwortet=False, grund="Die Antwort von proxycheck.io hat eine unbekannte Form (die Erkennungen fehlen). Rohdaten prüfen." + meldet)
        return s
    if warnung:
        s.setdefault("hinweise", []).append(f"Hinweis der Quelle: «{warnung}»")
    return pc_lesen(ip, a.daten, s, tat, im_fenster, spanne, _zeit(kern.stand_der_antwort(v.akte, a)))


# --------------------------------------------------------------------------- ipapi.is

# Arten des Objekts egress_service laut ipapi.is/developers.html (gelesen am 23.11.2026). Es steht da, «when the address is an
# egress node of a managed service: its traffic comes from that service's users, not from the organization that owns the
# address». Ein Anonymisierungsdienst ist davon nur das Privacy-Relay. Ein Web-Gateway trägt den Verkehr der Firmenkunden eines
# Anbieters (wie ein Firmenzugang), die übrigen Arten sind Merkmale des Anschlusses.
_IPAPI_RELAY = "private_relay"              # «A privacy relay that keeps the user's rough location: iCloud Private Relay, Cloudflare WARP.»
_IPAPI_FIRMA = "secure_web_gateway"         # «A cloud security proxy (SWG, SASE) carrying the web traffic of the vendor's corporate customers»
_IPAPI_MERKMAL = {"satellite": "Satellitenanschluss", "dns_resolver": "öffentlicher DNS-Resolver (sein Verkehr sind Namensabfragen, keine Nutzer)",
                  "email_gateway": "Mail-Gateway (Sicherheitsdienst für E-Mail)"}


def ipapi_lesen(daten: dict, s: dict) -> dict:
    """Liest die Antwort von ipapi.is (Form gesehen am 16.11.2026, Bedeutung der Felder laut ipapi.is/developers.html, gelesen
    am 23.11.2026). Die Merkmale is_* gibt es nur mit Schlüssel. Die Kontaktperson der Meldestelle (abuse.name, address, phone)
    wird nicht weitergegeben: Sie ist eine Person, keine Angabe zum Netz.

    is_tor heisst beim Anbieter «an exit node or another relay»: ein Knoten, nicht zwingend ein Ausgang. is_vpn heisst «a VPN
    exit node or server». Das Objekt vpn nennt die Art: exit_node («we saw traffic leave the VPN from this address») oder
    vpn_server («the provider lists this address as one of its servers»). Ohne Objekt vpn stammt das Merkmal aus allgemeinen
    Merkmalen des Netzes. egress_service ist kein Merkmal für Anonymisierung (siehe oben)."""
    firma, asn = daten.get("company") if isinstance(daten.get("company"), dict) else {}, daten.get("asn") if isinstance(daten.get("asn"), dict) else {}
    ort, vpn = daten.get("location") or {}, daten.get("vpn") if isinstance(daten.get("vpn"), dict) else {}
    ausgang = daten.get("egress_service") if isinstance(daten.get("egress_service"), dict) else {}
    meldestelle = (daten.get("abuse") or {}).get("email") if isinstance(daten.get("abuse"), dict) else None
    s["netz"] = {k: w for k, w in {"as": f"AS{asn['asn']}" if asn.get("asn") else None, "praefix": asn.get("route"),
                                   "betreiber": saeubern(asn.get("org"), 80), "organisation": saeubern(firma.get("name"), 80),
                                   "netzname": saeubern(firma.get("netname"), 60), "bereich": firma.get("network"),
                                   "land": ort.get("country_code") or str(asn.get("country") or "").upper() or None,
                                   "ort": saeubern(ort.get("city"), 60), "register": daten.get("rir"),
                                   "meldestelle": saeubern(meldestelle, 100)}.items() if w}
    if "is_vpn" not in daten and "is_proxy" not in daten:       # gekürzte Antwort ohne Schlüssel: nur Netzangaben als Text
        s["netz"] = {k: saeubern(str(daten[q]), 100) for k, q in (("organisation", "company"), ("betreiber", "asn"), ("land", "country")) if daten.get(q)}
        s["hinweise"] = ["Ohne Schlüssel liefert ipapi.is keine Merkmale für VPN, Proxy und Tor. Die Quelle äussert sich dazu nicht."]
        return s
    arten = [name for feld, name in (("is_tor", "Tor"), ("is_vpn", "VPN"), ("is_proxy", "Proxy")) if daten.get(feld)]
    if vpn and "VPN" not in arten:
        arten.append("VPN")
    hinweise: list[str] = []
    merkmale: list[str] = []
    dienst = saeubern(vpn.get("service"), 60) if vpn else None
    rolle = None
    if daten.get("is_tor"):
        hinweise.append("ipapi.is führt unter «Tor» jeden Knoten des Netzes: einen Ausgang oder ein anderes Relay. Die Quelle unterscheidet das nicht.")
    if "VPN" in arten:
        vpn_art = str(vpn.get("type") or "").lower()
        if vpn_art == "exit_node":
            rolle = "Ausgang"
            hinweise.append("ipapi.is hat Verkehr des VPN-Dienstes von dieser Adresse ausgehen sehen (Eintrag der Art exit_node).")
        elif vpn_art == "vpn_server":
            hinweise.append("ipapi.is führt die Adresse als Server des VPN-Dienstes, weil der Anbieter des Dienstes sie nennt (Eintrag der Art "
                            "vpn_server). Verkehr des Dienstes von dieser Adresse hat die Quelle damit nicht beobachtet.")
        elif not vpn:
            hinweise.append("ipapi.is nennt zum Merkmal VPN keinen Dienst: Es stammt dann aus allgemeinen Merkmalen des Netzes, nicht aus einer "
                            "Beobachtung an dieser Adresse.")
    art = firma.get("type") or asn.get("type")
    egress = str(ausgang.get("type") or "").lower()
    anbieter = saeubern(ausgang.get("provider"), 60) if ausgang else None
    if egress == _IPAPI_RELAY:
        arten.append("Privacy-Relay")
        dienst, rolle = dienst or anbieter, rolle or "Ausgang"
        hinweise.append("ipapi.is führt die Adresse als Ausgang eines Privacy-Relays (egress_service): Ihr Verkehr stammt von den Nutzern "
                        "dieses Dienstes, nicht vom Inhaber des Netzes.")
    elif egress == _IPAPI_FIRMA:
        s["firmenzugang"] = [{"betreiber": anbieter, "art": "Web-Gateway eines Sicherheitsdienstes (SWG, SASE)"}]
        hinweise.append(f"ipapi.is führt die Adresse als Ausgang eines Web-Gateways ({anbieter or 'Anbieter nicht genannt'}): Über sie geht der "
                        "Webverkehr der Firmenkunden dieses Anbieters. Das ist kein Anonymisierungsdienst.")
    elif egress in _IPAPI_MERKMAL:
        merkmale.append(_IPAPI_MERKMAL[egress] + (f": {anbieter}" if anbieter else ""))
    elif ausgang:
        hinweise.append(f"ipapi.is nennt für die Adresse einen Dienst der Art «{saeubern(egress, 40) or 'ohne Angabe'}» (egress_service"
                        f"{', ' + anbieter if anbieter else ''}), die das Gateway nicht kennt. Sie zählt nicht als Anonymisierungsdienst.")
    s.update(fuehrt=bool(arten), arten=arten, anschlussart=_ART_IPAPI.get(art, art))
    if dienst:
        s["dienst"] = dienst
    if vpn:
        s["zuletzt"] = _iso(_zeit(vpn.get("last_seen_str") or vpn.get("last_seen")))
        if s["zuletzt"]:
            # ipapi.is/vpn-detection.html, gelesen am 23.11.2026: «An exit node that is not seen again is removed after at most 45 days»
            hinweise.append("Ein Eintrag bleibt bei ipapi.is nach der letzten Sichtung bis zu 45 Tage stehen: Die letzte Sichtung ist ein "
                            "Hinweis, kein Beleg für einen bestimmten Tag.")
    if s["fuehrt"]:
        s["heute"] = "geführt"
        if rolle:
            # Die Rolle gilt für die Art, zu der die Quelle sie nennt: exit_node für das VPN, egress_service für das Privacy-Relay.
            # Für «Tor» nennt ipapi.is nie eine Rolle: Bis zum 29.11.2026 wurde aus einem VPN-Ausgang an einem Tor-Knoten ein «Ausgang des Tor-Netzes»
            s["rolle"] = rolle
            s["rolle_arten"] = [a for a, gilt in (("VPN", str(vpn.get("type") or "").lower() == "exit_node"), ("Privacy-Relay", egress == _IPAPI_RELAY)) if gilt]
        # ipapi.is nennt nie einen Privatanschluss: «isp» heisst Zugangsanbieter, und Residential Proxies erkennt die Quelle nach
        # eigener Angabe meist nicht. Liegt eine als VPN oder Proxy geführte Adresse im Netz eines Zugangsanbieters oder im
        # Mobilfunk, steht das als Lage da, nicht als «Anschluss eines Unbeteiligten». Aus egress_service und Tor folgt nichts davon.
        s["residential"] = False
        if any(a in ("VPN", "Proxy") for a in arten) and (art == "isp" or daten.get("is_mobile") is True):
            s["zugangsnetz"] = True
    merkmale += [text for feld, text in (("is_datacenter", "Rechenzentrum"), ("is_mobile", "Mobilfunk"), ("is_satellite", "Satellit"),
                                         ("is_anycast", "Anycast: dieselbe Adresse an vielen Standorten"),
                                         ("is_abuser", "als missbräuchlich aufgefallen")) if daten.get(feld) is True]
    if daten.get("is_crawler"):
        merkmale.append(f"Suchmaschinen-Bot ({saeubern(str(daten['is_crawler']), 40)})")
    if merkmale:
        s["merkmale"] = merkmale
    if hinweise:
        s.setdefault("hinweise", []).extend(hinweise)
    return s


# Abweisungen von ipapi.is laut Dokumentation des Anbieters (ipapi.is/developers.html, gelesen am 23.11.2026): seit dem 1.9.2026
# mit HTTP-Status und den Feldern error und error_code. In der Prüfung war keine davon zu sehen.
_IPAPI_ABWEISUNG = {
    "ERR_QUOTA_EXCEEDED": "Das Tageskontingent bei ipapi.is ist aufgebraucht. Nicht wiederholen. Den Stand zeigt ipapi_kontingent.",
    "ERR_FORBIDDEN_INVALID_API_KEY": "ipapi.is nimmt den Schlüssel nicht an. IPAPI_API_KEY prüfen.",
    "ERR_FORBIDDEN_NOT_ALLOWED": "ipapi.is lässt dieses Konto nicht zu (gesperrt oder ausgesetzt). Im Konto bei ipapi.is nachsehen.",
}
# Grund und Beleg, aus dem ipapi.is bis zum Neustart des Gateways nicht mehr gefragt wird, und ob das auch für die Kontoabfrage
# gilt. Der Anbieter sperrt Anschlüsse, die nach einer Abweisung weiterfragen: Nach der ersten Abweisung (HTTP 403 oder 429)
# geht deshalb keine weitere Abfrage hinaus. Für jede Adresse, die danach gefragt werden sollte, steht ein Eintrag
# «nicht_ausgefuehrt» im Protokoll (kern.abfrage, aussetzen). Eine gültige Antwort aus dem Fall-Cache wird weiter bedient.
# Die Felder: Grund mit Belegnummer, Beleg, ob auch die Kontoabfrage ruht, Fallakte der Abweisung, Grund ohne Belegnummer.
# Die Aussetzung gilt je Lauf des Gateways, die Belegnummer nur in der Fallakte, in der sie steht: In einer anderen Fallakte
# nennt der Eintrag sie nicht (bis zum 29.11.2026 stand dort eine Nummer, die es in dieser Akte nicht gab).
_IPAPI_AUS: tuple[str, str, bool, str, str] | None = None
# Je Fallakte die erste Abweisung, die dort im Protokoll steht (Grund, Beleg). Stuft eine Abweisung in einer anderen Fallakte die
# Aussetzung hoch, nennt ein Eintrag hier weiter den eigenen Beleg. Bis zum 30.11.2026 ging er dabei verloren
_IPAPI_JE_FALL: dict[str, tuple[str, str]] = {}
_ipapi_sperren: "weakref.WeakKeyDictionary[Any, asyncio.Lock]" = weakref.WeakKeyDictionary()


def _ipapi_sperre() -> asyncio.Lock:
    """Abfragen an ipapi.is gehen nacheinander hinaus: So sieht der zweite von mehreren gleichzeitigen Aufrufen die Abweisung
    des ersten, bevor er selbst fragt. Eine Sperre je Ereignisschleife (im Betrieb gibt es eine)."""
    return _ipapi_sperren.setdefault(asyncio.get_running_loop(), asyncio.Lock())


def _ipapi_halt(fall: str, konto: bool = False):
    """Die Auskunft für kern.abfrage, ob ipapi.is ausgesetzt ist. Die Kontoabfrage geht nach einem leeren Kontingent weiter
    hinaus (sie zeigt gerade dann den Stand), nicht aber nach einer Sperre des Anschlusses oder des Schlüssels. ``fall`` ist
    die Fallakte, in der gefragt wird: Nur dort, wo die Abweisung im Protokoll steht, nennt der Eintrag ihren Beleg."""
    def halt() -> tuple[str, str | None] | None:
        if not _IPAPI_AUS or (konto and not _IPAPI_AUS[2]):
            return None
        if _IPAPI_AUS[3] == fall:
            return _IPAPI_AUS[0], _IPAPI_AUS[1]
        eigene = _IPAPI_JE_FALL.get(fall)
        if eigene and not konto:        # eine eigene Abweisung in dieser Akte: Sie belegt, weshalb ipapi.is nicht mehr gefragt wird
            return eigene
        return _IPAPI_AUS[4], None
    return halt


def _ipapi_aussetzen(a: Antwort, daten_code: Any, fall: str, konto: bool = False) -> None:
    """Merkt sich eine Abweisung von ipapi.is (HTTP 403 oder 429). Ein leeres Tageskontingent (ERR_QUOTA_EXCEEDED an der
    Schnittstelle) lässt die Kontoabfrage offen, jede andere Abweisung setzt auch sie aus. Wird die Kontoabfrage danach selbst
    abgewiesen, ruht von da an auch sie: Sonst ginge sie nach einer Sperre des Anschlusses bei jedem Aufruf wieder hinaus."""
    global _IPAPI_AUS
    if a.status not in (403, 429) or a.aus_cache:
        return
    if _IPAPI_AUS is None:
        _IPAPI_JE_FALL.clear()          # eine neue Aussetzung (im Betrieb nur nach einem Neustart)
    nur_kontingent = not konto and daten_code == "ERR_QUOTA_EXCEEDED"
    if _IPAPI_AUS and (_IPAPI_AUS[2] or nur_kontingent):
        return          # schon ausgesetzt, und diese Abweisung reicht nicht weiter als die erste
    def grund(wo: str) -> str:
        return (f"ipapi.is hat in dieser Sitzung eine Abfrage abgewiesen (HTTP {a.status}, {wo}): {a.fehler} Danach wurde ipapi.is nicht "
                "mehr gefragt, bis das Gateway neu startet: Der Anbieter sperrt Anschlüsse, die nach einer Abweisung weiterfragen.")
    _IPAPI_JE_FALL.setdefault(fall, (grund(f"Beleg {a.id}"), a.id))
    _IPAPI_AUS = (grund(f"Beleg {a.id}"), a.id, not nur_kontingent, fall,
                  grund("die Abweisung steht im Protokoll einer anderen Fallakte dieses Laufs"))


def _ipapi_deutung(status: int, daten: Any, text: str | None) -> tuple[str, str | None] | None:
    """ipapi.is kann einen Fehler mit HTTP 200 melden (Feld error). Abweisungen kommen mit HTTP 403 oder 429 und einem error_code.
    HTTP 403 ohne Inhalt ist laut Anbieter eine Sperre des Anschlusses an seiner Firewall."""
    code = daten.get("error_code") if isinstance(daten, dict) else None
    if status in (403, 429) and code in _IPAPI_ABWEISUNG:
        return "fehler", _IPAPI_ABWEISUNG[code] + quelle_sagt(daten, text)
    if status == 403 and not daten and not (text or "").strip():
        return "fehler", ("ipapi.is weist diesen Anschluss ohne Begründung ab (HTTP 403 ohne Inhalt). Laut Anbieter ist das eine Sperre an "
                          "seiner Firewall: Sie trifft Anschlüsse, die nach Abweisungen weitergefragt haben. Nicht wiederholen.")
    if status == 200 and isinstance(daten, dict) and daten.get("error") and "ip" not in daten:
        return "fehler", f"ipapi.is meldet: «{saeubern(str(daten['error']), 200)}»"
    return None


async def _ipapi(v: Vorgang, ip: str) -> dict:
    key = einstellung("IPAPI_API_KEY")
    if not key:
        # Ohne Schlüssel antwortet der Dienst seit dem 1.9.2026 nur noch gekürzt (30 Abfragen am Tag, keine Merkmale für VPN,
        # Proxy und Tor) und sperrt einen Anschluss, der nach einer Abweisung weiterfragt, für 24 Stunden. Das lohnt die Abfrage nicht.
        return _stimme("ipapi.is", grund=kern.ohne_grund("IPAPI_API_KEY", "IPAPI_API_KEY fehlt (ohne Schlüssel liefert der Dienst keine Merkmale für VPN, Proxy und Tor)"))
    async with _ipapi_sperre():
        # Als POST: So steht der Schlüssel im Körper der Anfrage und nicht in der Adresse. Nach einer Abweisung nicht wiederholen.
        a = await v.hole("ipapi.is", ip, "ip", "https://api.ipapi.is", schritt="Art des Anschlusses, zweite Stimme", methode="POST",
                         json_koerper={"q": ip, "key": key}, geheim=("key",), deutung=_ipapi_deutung, cache_h=1, nochmal=False,
                         aussetzen=_ipapi_halt(v.fall))
        _ipapi_aussetzen(a, a.daten.get("error_code") if isinstance(a.daten, dict) else None, v.fall)
    s = _stimme("ipapi.is", a)
    return ipapi_lesen(a.daten, s) if a.ergebnis == "ok" and isinstance(a.daten, dict) else s


def _ipapi_konto_deutung(status: int, daten: Any, text: str | None) -> tuple[str, str | None] | None:
    """Die Kontoabfrage in der am 28.11.2026 gesehenen Form nennt dailyLimit und usedToday auf der obersten Ebene. Fehlt
    beides, hat die Antwort eine andere Form: Das ist ein Fehlschlag, kein Stand."""
    urteil = _ipapi_deutung(status, daten, text)
    if urteil:
        return urteil
    if status == 200 and not (isinstance(daten, dict) and ("dailyLimit" in daten or "usedToday" in daten)):
        return "fehler", ("ipapi.is hat die Kontoangaben in einer unbekannten Form geliefert (dailyLimit und usedToday fehlen auf der "
                          "obersten Ebene). Details in den Rohdaten.")
    return None


@werkzeug
async def ipapi_kontingent(fall: Fall, zweck: Zweck) -> dict:
    """ipapi.is: Paket und Tageskontingent des eigenen Schlüssels lesen (Kontoabfrage): Grenze je Tag und Verbrauch von heute.
    Verbraucht selbst keine Abfrage (gesehen am 28.11.2026). Sinnvoll vor einer Ermittlung mit vielen IP-Adressen: Jede
    ip_einordnung kostet bei ipapi.is eine Abfrage je Adresse. Die Felder kommen unverändert von ipapi.is. Passiv."""
    # Diese Abfrage kennt der Anbieter nur als GET: Der Schlüssel steht dabei in der Adresse und wird im Protokoll ersetzt. Die
    # Antwort nennt die E-Mail-Adresse des Kontos: Sie wird in der Rohdatei ersetzt (eigene_angaben), in jeder Tiefe
    async with _ipapi_sperre():
        a = await abfrage(fall, zweck, werkzeug="ipapi_kontingent", quelle="ipapi.is", ziel="Kontingent", ziel_typ="konto",
                          url="https://ipapi.is/app/api/account", params={"key": schluessel("IPAPI_API_KEY", "ipapi.is")}, geheim=("key",),
                          eigene_angaben=("**.email",), cache_h=0, kein_treffer=(), deutung=_ipapi_konto_deutung, aussetzen=_ipapi_halt(fall, konto=True))
        _ipapi_aussetzen(a, None, fall, konto=True)
    if a.ergebnis != "ok" or not isinstance(a.daten, dict):
        return a.als_dict()
    stand = nimm(a.daten, "plan", "planName", "dailyLimit", "usedToday", "credits", "creditsUsed", "suspended")
    verbraucht, grenze = stand.get("usedToday"), stand.get("dailyLimit")
    zahlen = all(isinstance(w, (int, float)) and not isinstance(w, bool) for w in (verbraucht, grenze))
    return a.als_dict({**stand, "kurz": (f"heute {verbraucht} von {grenze} Abfragen verbraucht" if zahlen else
                                        "Verbrauch und Grenze nennt die Quelle nicht beide als Zahl (siehe Felder)")
                                       + f" (Paket {stand.get('plan') or 'nicht genannt'}, Angaben von ipapi.is)"})


# --------------------------------------------------------------------------- AbuseIPDB, Spur

async def _abuseipdb(v: Vorgang, ip: str) -> dict:
    key = einstellung("ABUSEIPDB_API_KEY")
    if not key:
        return _stimme("AbuseIPDB", grund=kern.ohne_grund("ABUSEIPDB_API_KEY"))
    a = await v.hole("AbuseIPDB", ip, "ip", "https://api.abuseipdb.com/api/v2/check", schritt="Nutzungsart des Anschlusses",
                     params={"ipAddress": ip, "maxAgeInDays": 90}, kopf={"Key": key}, kontingent=True, nicht_wiederholen=(429,))
    s = _stimme("AbuseIPDB", a)
    d = (a.daten or {}).get("data") if a.ergebnis == "ok" and isinstance(a.daten, dict) else None
    if not isinstance(d, dict):
        return s
    s.update(anschlussart=saeubern(d.get("usageType"), 60) or None,
             netz={k: w for k, w in {"betreiber": saeubern(d.get("isp"), 80), "land": d.get("countryCode")}.items() if w})
    if d.get("isTor") is True:          # AbuseIPDB äussert sich nur zu Tor. Ein «nein» dort ist keine Aussage über VPN und Proxy
        s.update(fuehrt=True, arten=["Tor"], heute="geführt")
    s["meldungen_90_tage"] = d.get("totalReports")
    return s


SPUR_404 = ("Spur hat für diesen Tag keinen Stand gespeichert (HTTP 404). Das heisst nicht, dass die Adresse damals unauffällig war. "
            "Die Historie reicht laut Spur rund zwei Jahre zurück.")
SPUR_429 = ("Spur: Kontingent der Abrechnungsperiode oder Limit des Tokens aufgebraucht (HTTP 429). Nicht wiederholen: Es kommt mit dem "
            "Abrechnungszyklus des Kontos zurück. Den Stand zeigt spur_kontingent.")
SPUR_RECHT = (" Abfragen mit Datum brauchen bei Spur den Plan Pro oder höher (bei Enterprise als Zusatz) und am Token die Berechtigung "
              "«Context API Historical Query». Ohne sie: SPUR_HISTORISCH=0 einstellen, dann fragt ip_einordnung den heutigen Stand.")
_SPUR_ART = {"VPN": "VPN", "PROXY": "Proxy", "TOR": "Tor"}


def spur_historisch() -> bool:
    """Ob ip_einordnung Spur mit dem Tag der Tat fragt. Das braucht einen Plan und eine Berechtigung, die nicht jedes Konto hat.
    SPUR_HISTORISCH=0 stellt es ab: Dann kommt der heutige Stand, und das Ergebnis sagt es."""
    return einstellung("SPUR_HISTORISCH", "1").strip().lower() not in ("0", "nein", "aus", "false", "no", "off")


def spur_deutung(mit_datum: bool):
    """Was Spur mit dem Status sagt (docs.spur.us/context-api/endpoints, gelesen am 28.11.2026): 429 heisst «This token, or your
    account, has no queries left for this billing period», nicht «zu dicht gefragt». Ein zweiter Versuch bringt nichts."""
    def deutung(status: int, daten: Any, text: str | None) -> tuple[str, str | None] | None:
        if status == 429:
            return "fehler", SPUR_429
        if status in (401, 403) and mit_datum:
            return "fehler", kern._http_fehler("Spur", status) + SPUR_RECHT + kern.quelle_sagt(daten, text)
        return None
    return deutung


def _tag(jjjjmmtt: str | None) -> str:
    return f"{jjjjmmtt[6:8]}.{jjjjmmtt[4:6]}.{jjjjmmtt[:4]}" if jjjjmmtt and len(jjjjmmtt) == 8 and jjjjmmtt.isdigit() else str(jjjjmmtt)


_SPUR_FELDER = ("ip", "as", "infrastructure", "tunnels", "client", "risks", "organization", "location", "services")


def spur_form(d: Any, ip: str | None = None) -> str | None:
    """Prüft, ob eine Antwort die Form der Context API hat (docs.spur.us, gelesen am 28.11.2026) und zur abgefragten Adresse
    gehört. Gibt den Grund zurück, wenn nicht. Eine leere oder fremde Antwort darf nicht als «führt die Adresse nicht» gelesen
    werden: Die Lesart ist nie am echten Dienst geprüft."""
    if not isinstance(d, dict) or not any(feld in d for feld in _SPUR_FELDER):
        return "Die Antwort von Spur hat eine unbekannte Form (keines der bekannten Felder). Rohdaten prüfen."
    if ip and d.get("ip") != ip:
        # Die Antwort nennt die Adresse, zu der sie gilt (docs.spur.us). Fehlt sie oder ist sie eine andere, ist das keine Auskunft
        # zur abgefragten Adresse. Bis zum 30.11.2026 zählte eine Antwort ohne Adresse ({"ip": null}) als «kein Hinweis»
        return ("Die Antwort von Spur nennt die abgefragte Adresse nicht. Rohdaten prüfen." if d.get("ip") in (None, "") else
                "Die Antwort von Spur nennt eine andere Adresse als die abgefragte. Rohdaten prüfen.")
    if not any(d.get(feld) not in (None, "", [], {}) for feld in _SPUR_FELDER if feld != "ip"):
        # Nur die Adresse, sonst nichts (auch keine Angabe zum Netz): Eine echte Antwort nennt mindestens AS oder Standort
        return "Die Antwort von Spur enthält ausser der Adresse keine Angabe. Rohdaten prüfen."
    if d.get("tunnels") is not None and not isinstance(d.get("tunnels"), list):
        return "Die Antwort von Spur hat eine unbekannte Form (tunnels ist keine Liste). Rohdaten prüfen."
    return None


def spur_lesen(d: dict, s: dict, tat: datetime | None, verlangt: str | None = None, stand_vom: str | None = None,
               ohne_uhrzeit: bool = False) -> dict:
    """Liest die Antwort der Context API von Spur (Form laut docs.spur.us, gelesen am 28.11.2026).

    tunnels[].anonymous trennt den Anonymisierungsdienst (true) vom Tunnel eines Firmenzugangs (false, «corporate or ZTNA
    infrastructure attributed as a tunnel but not anonymizing»). Bis zum 28.11.2026 zählte jeder Tunnel als Anonymisierungsdienst.
    Jeder andere Wert als true und false zählt wie ein fehlendes Feld: als Anonymisierungsdienst, mit Hinweis.
    tunnels[].exits und tunnels[].entries nennen das andere Ende: Stehen dort Ausgänge, ist die abgefragte Adresse ein Eingang.
    Verkehr von einem Eingang stammt laut Spur nicht zwingend aus dem Dienst. Die Rolle gilt für die Adresse nur, wenn jeder
    gezählte Tunnel sie nennt und nichts ausserhalb der Tunnel dazukommt. Sonst steht sie je Tunnel in den Hinweisen.
    Das Merkmal CALLBACK_PROXY ohne beobachtetes Proxy-Netz ist ein Hinweis, kein Eintrag: Laut Spur kann das Netz solchen
    Verkehr leiten, eine Beobachtung an dieser Adresse ist das nicht.
    ``verlangt`` ist der Tag, mit dem gefragt wurde (JJJJMMTT, in UTC), ``stand_vom`` der Tag, den Spur zur Antwort nennt
    (x-result-dt). Nennt Spur einen anderen Tag, ist die Antwort für diese Abfrage nicht verwertbar: Sie gilt weder für heute
    noch für die Tatzeit. ``ohne_uhrzeit``: Die Tatzeit war nur als Tag angegeben."""
    tunnel = [t for t in d.get("tunnels") or [] if isinstance(t, dict)]
    kunde = d.get("client") if isinstance(d.get("client"), dict) else {}
    risiken = [str(r) for r in d.get("risks") or []] if isinstance(d.get("risks"), list) else []
    infrastruktur = str(d.get("infrastructure") or "")
    arten: list[str] = []
    dienste: list[str] = []
    hinweise: list[str] = []
    firmen: list[dict] = []
    je_tunnel: list[tuple[str, str | None]] = []       # je gezähltem Tunnel: Bezeichnung und Rolle der abgefragten Adresse
    for t in tunnel:
        typ = str(t.get("type") or "").strip()
        art = (_SPUR_ART.get(typ.upper()) or saeubern(typ, 30)) if typ else "Tunnel (Art nicht genannt)"
        betreiber = saeubern(str(t["operator"]), 60) if t.get("operator") else ""
        if t.get("anonymous") is False:
            firmen.append({"betreiber": betreiber or None, "art": art})
            hinweise.append(f"Spur führt die Adresse als Tunnel eines Firmenzugangs ({betreiber or 'Betreiber nicht genannt'}, {art}), "
                            "nicht als Anonymisierungsdienst (anonymous: false).")
            continue
        if art not in arten:
            arten.append(art)
        if betreiber and betreiber not in dienste:
            dienste.append(betreiber)
        if t.get("anonymous") is not True:
            was = "fehlt" if t.get("anonymous") is None else f"trägt den Wert «{saeubern(str(t.get('anonymous')), 20)}»"
            hinweise.append(f"Spur nennt für den Tunnel ({betreiber or art}) nicht eindeutig, ob er anonymisiert (Feld anonymous {was}). "
                            "Er zählt hier als Anonymisierungsdienst.")
        je_tunnel.append((betreiber or art, "Eingang und Ausgang" if t.get("exits") and t.get("entries") else
                          "Eingang" if t.get("exits") else "Ausgang" if t.get("entries") else None))
    tunnel_arten = list(arten)
    proxys = [saeubern(str(p), 40) for p in kunde.get("proxies") or []] if isinstance(kunde.get("proxies"), list) else []
    if proxys:
        arten.append("Residential Proxy")
        hinweise.append(f"Spur hat von dieser Adresse aus Verkehr des Proxy-Netzes {', '.join(proxys[:3])} beobachtet. Das sagt nicht, wem die "
                        "Adresse gehört: Dieselbe Adresse kann daneben gewöhnlichen Verkehr tragen.")
    elif "CALLBACK_PROXY" in risiken:
        # docs.spur.us, gelesen am 23.11.2026: «the network can route traffic for residential or malware proxies». Bis zum
        # 29.11.2026 zählte das Merkmal allein als Residential Proxy: Erklärung und Ansatzpunkt nannten dann einen Dienst und
        # dessen Betreiber, wo die Quelle nur eine Eigenschaft des Netzes nennt
        s["proxy_netz"] = True
        hinweise.append("Spur nennt das Merkmal CALLBACK_PROXY, aber kein beobachtetes Proxy-Netz: Belegt ist damit, dass über das Netz der "
                        "Adresse Verkehr von Residential Proxies laufen kann, nicht, dass solcher Verkehr von dieser Adresse ausging. Das "
                        "Merkmal zählt deshalb nicht als Eintrag.")
    s.update(fuehrt=bool(arten), arten=arten, anschlussart=saeubern(infrastruktur, 40) or None,
             netz={k: w for k, w in {"as": f"AS{(d.get('as') or {}).get('number')}" if isinstance(d.get("as"), dict) and d["as"].get("number") else None,
                                     "betreiber": saeubern((d.get("as") or {}).get("organization"), 80) if isinstance(d.get("as"), dict) else None,
                                     "organisation": saeubern(d.get("organization"), 80),
                                     "land": (d.get("location") or {}).get("country") if isinstance(d.get("location"), dict) else None}.items() if w})
    if firmen:
        s["firmenzugang"] = firmen
    if s["fuehrt"]:
        s["heute"] = "geführt" if not verlangt else None
        alle = list(dict.fromkeys(dienste + proxys))
        s["dienst"] = alle[0] if alle else None
        if len(alle) > 1:
            s["dienste"] = alle
        # Als Anschluss eines Unbeteiligten gilt die Adresse nur, wenn Spur sie selbst einem Privat- oder Mobilfunkanschluss
        # zuordnet. Die möglichen Werte von infrastructure nennt die Dokumentation nicht: Es zählt nur, was das im Wort trägt.
        s["residential"] = "Residential Proxy" in arten and any(w in infrastruktur.upper() for w in ("RESIDENTIAL", "MOBILE"))
        if "Residential Proxy" in arten and not s["residential"]:
            hinweise.append("Ob die Adresse zu einem Privat- oder Mobilfunkanschluss gehört, sagt Spur nicht ausdrücklich (infrastructure: "
                            f"«{saeubern(infrastruktur, 40) or 'ohne Angabe'}»).")
        rollen = {r for _, r in je_tunnel}
        einheitlich = len(rollen) == 1 and None not in rollen and "Residential Proxy" not in arten
        if einheitlich:
            s["rolle"], s["rolle_arten"] = next(iter(rollen)), tunnel_arten     # die Rolle gilt für die Art der Tunnel, nicht für jede Art
            if s["rolle"] == "Eingang":
                hinweise.append("Spur führt die Adresse als Eingang des Dienstes (die Antwort nennt Ausgänge am anderen Ende). Verkehr von einem "
                                "Eingang stammt nicht zwingend aus dem Dienst.")
        elif rollen - {None}:
            hinweise.append("Spur nennt die Rolle der Adresse je Tunnel: " + "; ".join(
                f"{name}: {rolle or 'nicht genannt'}" for name, rolle in je_tunnel[:6]) + ". Für die Adresse als Ganzes gilt damit keine einzelne Rolle.")
    if verlangt:
        s["stand_tag"], s["stand_bestaetigt"] = verlangt, stand_vom == verlangt
        ortstag = tat.astimezone(kern.zeitzone()).strftime("%Y%m%d") if tat else verlangt
        if ohne_uhrzeit:
            hinweise.append(f"Die Tatzeit ist nur als Tag angegeben. Spur wurde nach dem Stand dieses Tages gefragt ({_tag(verlangt)}). Auf welche "
                            "Zeitzone Spur den Tag bezieht, ist nicht belegt: Am Rand des Tages kann der Stand des Nachbartags gelten.")
        elif ortstag != verlangt:
            hinweise.append(f"Spur wurde nach dem Tag der Tat in UTC gefragt ({_tag(verlangt)}). In der Zeitzone des Arbeitsplatzes lag die Tat am "
                            f"{_tag(ortstag)}. Auf welche Zeitzone Spur den Tag bezieht, ist nicht belegt.")
    if tat and not verlangt:
        s["zur_tatzeit"] = "Stand von heute, nicht der Tatzeit (historische Abfragen bei Spur sind ausgeschaltet: SPUR_HISTORISCH=0)."
    elif tat and stand_vom == verlangt:
        if s["fuehrt"]:
            s["zur_tatzeit"], s["tatzeit_gedeckt"] = f"Stand der Quelle am {_tag(verlangt)} (Tag in UTC, historische Abfrage).", True
        else:
            s["zur_tatzeit"], s["tatzeit_gedeckt"] = (f"Im Stand der Quelle vom {_tag(verlangt)} (Tag in UTC, historische Abfrage) ist die Adresse "
                                                      "nicht als Anonymisierungsdienst geführt."), True
        if ohne_uhrzeit:
            # Der Tag am Ort beginnt und endet nicht mit dem UTC-Tag, nach dem gefragt wurde: Die Antwort deckt die Tatspanne nicht
            # ganz. Der Text zur Tatzeit nennt den Tag der Quelle, der Hinweis oben sagt, was am Rand offen ist
            s.pop("tatzeit_gedeckt")
    elif tat and stand_vom:
        # Spur nennt in der Kopfzeile x-result-dt einen anderen Tag als den verlangten. Die Antwort gilt dann weder für heute noch
        # für die Tatzeit: Sie ist für diese Abfrage keine Auskunft. Weder der Wert noch Netz, Anschlussart oder Ansatzpunkt stützen
        # sich auf sie. Was sie enthält, bleibt in den Rohdaten.
        gefuehrt = f" Die Antwort führt die Adresse für jenen Tag ({', '.join(arten)})." if s["fuehrt"] else ""
        s["zur_tatzeit"] = (f"Verlangt war der Stand vom {_tag(verlangt)}. Die Antwort gilt laut Spur für den {_tag(stand_vom)}: "
                            f"Für die Tatzeit ist sie kein Beleg.{gefuehrt}")
        s["grund"] = (f"Spur hat für einen anderen Tag geantwortet als verlangt (verlangt: {_tag(verlangt)}, Antwort: {_tag(stand_vom)}). "
                      "Die Antwort zählt weder für heute noch für die Tatzeit.")
        s.update(geantwortet=False, fuehrt=None, arten=[], netz={}, anschlussart=None)
        for feld in ("heute", "dienst", "dienste", "residential", "rolle", "rolle_arten", "firmenzugang", "proxy_netz"):
            s.pop(feld, None)
        hinweise.clear()        # was die Antwort für den anderen Tag sagt, gehört nicht unter die Hinweise zur Adresse
    elif tat:
        # Ohne die Kopfzeile ist nur belegt, was verlangt war. Die Antwort zählt, der Text bindet sie an den verlangten Tag
        s["zur_tatzeit"] = (f"Verlangt war der Stand vom {_tag(verlangt)}. Spur nennt den Tag der Antwort nicht (Kopfzeile x-result-dt fehlt): "
                            "Dass sie für die Tatzeit gilt, ist nicht belegt.")
    if hinweise:
        s.setdefault("hinweise", []).extend(hinweise)
    return s


async def _spur(v: Vorgang, ip: str, tat: datetime | None, ohne_uhrzeit: bool = False) -> dict:
    token = einstellung("SPUR_TOKEN")
    if not token:
        return _stimme("Spur", grund=kern.ohne_grund("SPUR_TOKEN"))
    verlangt = tat.strftime("%Y%m%d") if tat and spur_historisch() else None
    a = await v.hole("Spur", ip, "ip", f"https://api.spur.us/v2/context/{ip}", schritt="Anonymisierungsdienst und Nutzerverhalten",
                     params={"dt": verlangt}, kopf={"Token": token}, kontingent=True, merke_kopf=("x-result-dt",),
                     # 404 dokumentiert Spur nur für die Abfrage mit Datum. 429 heisst «Kontingent leer»: kein zweiter Versuch
                     kein_treffer=(404,) if verlangt else (), deutung=spur_deutung(bool(verlangt)), nicht_wiederholen=(429,))
    if a.ergebnis == "kein_treffer":
        return _stimme("Spur", a, grund=SPUR_404)
    s = _stimme("Spur", a)
    if a.ergebnis != "ok":
        return s
    unbekannt = spur_form(a.daten, ip)
    if unbekannt:           # eine leere, fremde oder anders gebaute Antwort ist keine Auskunft: «nicht geprüft», nie «kein Hinweis»
        s.update(geantwortet=False, grund=unbekannt)
        return s
    return spur_lesen(a.daten, s, tat, verlangt, (a.kopf or {}).get("x-result-dt"), ohne_uhrzeit)


# --------------------------------------------------------------------------- RIPEstat

RIPESTAT = "https://stat.ripe.net/data"


def _ripe_deutung(status: int, daten: Any, text: str | None) -> tuple[str, str | None] | None:
    if status == 200 and isinstance(daten, dict) and daten.get("status") not in (None, "ok"):
        meldung = "; ".join(saeubern(str(m[1] if isinstance(m, list) and len(m) > 1 else m), 120) for m in (daten.get("messages") or [])[:2])
        return "fehler", f"RIPEstat meldet «{daten.get('status')}»" + (f": {meldung}" if meldung else "")
    return None


async def _ripe(v: Vorgang, call: str, ziel: str, schritt: str, **params: Any) -> tuple[Antwort, dict]:
    """Ein Aufruf von RIPEstat. ``sourceapp`` nennt die Anwendung, wie es die Nutzungsregeln des Dienstes verlangen."""
    a = await v.hole("RIPEstat", f"{ziel} ({call})", "ip", f"{RIPESTAT}/{call}/data.json", schritt=schritt,
                     params={**params, "sourceapp": einstellung("OSINT_RIPESTAT_APP", "osint-gateway")}, deutung=_ripe_deutung, cache_h=24)
    daten = (a.daten or {}).get("data") if a.ergebnis == "ok" and isinstance(a.daten, dict) else None
    return a, daten if isinstance(daten, dict) else {}


# Register nennen dieselbe Angabe verschieden (RIPE: inetnum, netname, country. ARIN: NetRange, NetName, Country).
_WHOIS_FELDER = {"bereich": ("inetnum", "inet6num", "netrange", "cidr"), "netzname": ("netname",),
                 # «owner» (LACNIC) und «descr» sind freie Felder: Dort steht bei kleinen Netzen der Name eines Menschen.
                 # Als Inhaber zählt nur, was das Register als Organisation führt.
                 "inhaber": ("org-name", "orgname", "organization"), "organisation": ("org", "orgid"),
                 "land": ("country",), "status": ("status", "nettype"), "registriert": ("created", "regdate"),
                 "geaendert": ("last-modified", "updated")}
_WHOIS_KONTAKT = ("person", "role", "admin-c", "tech-c", "abuse-c", "phone", "address", "e-mail", "nic-hdl")


def whois_lesen(saetze: list) -> dict:
    """Angaben zum Netz aus den Whois-Sätzen. Sätze zu Kontaktpersonen (person, role, OrgTech, OrgAbuse) bleiben draussen:
    Gebraucht wird, wem das Netz gehört, nicht wer dort arbeitet."""
    ergebnis: dict[str, str] = {}
    for satz in saetze or []:
        felder = [(str(f.get("key") or "").lower(), str(f.get("value") or "").strip()) for f in satz if isinstance(f, dict)]
        namen = {k for k, _ in felder}
        if namen & {"person", "role", "nic-hdl"} or any(k.startswith(("orgtech", "orgabuse", "orgnoc", "rtech", "rabuse", "rnoc")) for k in namen):
            continue
        for ziel, quellen in _WHOIS_FELDER.items():
            if ziel not in ergebnis:
                wert = next((w for k, w in felder if k in quellen and w), None)
                if wert:
                    ergebnis[ziel] = saeubern(wert, 100)
    return ergebnis


async def _ripestat(v: Vorgang, ip: str, tat: datetime | None) -> dict:
    a, info = await _ripe(v, "network-info", ip, "Präfix und AS", resource=ip)
    s = _stimme("RIPEstat", a)
    if a.ergebnis != "ok":
        return s
    s["belege"] = [a.id]
    praefix = info.get("prefix")
    netz: dict[str, Any] = {k: w for k, w in {"praefix": praefix, "as": ", ".join(f"AS{x}" for x in info.get("asns") or []) or None}.items() if w}
    b, ueber = await _ripe(v, "prefix-overview", ip, "Inhaber des AS", resource=praefix or ip)
    if b.ergebnis == "ok":
        s["belege"].append(b.id)
        netz.update({k: w for k, w in {"as_inhaber": "; ".join(saeubern(x.get("holder"), 80) for x in ueber.get("asns") or [] if isinstance(x, dict)) or None,
                                       "angekuendigt": ueber.get("announced")}.items() if w is not None})
    c, whois = await _ripe(v, "whois", ip, "Registereintrag", resource=ip)
    register: list[str] = []
    if c.ergebnis == "ok":
        s["belege"].append(c.id)
        register = [str(x).lower() for x in whois.get("authorities") or []]
        netz.update(whois_lesen(whois.get("records") or []))
        if register:
            netz["register"] = ", ".join(r.upper() for r in register)
    d, missbrauch = await _ripe(v, "abuse-contact-finder", ip, "Meldestelle für Missbrauch", resource=ip)
    if d.ergebnis == "ok":
        s["belege"].append(d.id)
        stellen = [saeubern(str(x), 100) for x in missbrauch.get("abuse_contacts") or []][:3]
        if stellen:
            netz["meldestelle"] = stellen
    s["netz"] = netz
    if tat:
        s["zur_tatzeit"] = await _ripe_damals(v, s, ip, netz, register, tat)
    return s


async def _ripe_damals(v: Vorgang, s: dict, ip: str, netz: dict, register: list[str], tat: datetime) -> dict:
    """Wer das Netz zur Tatzeit ankündigte (Routing-Daten von RIPE RIS, für alle Register) und wem es zugeteilt war
    (frühere Fassungen des Registereintrags gibt es nur für die RIPE-Datenbank)."""
    damals: dict[str, Any] = {"tatzeit": _iso(tat)}
    a, weg = await _ripe(v, "routing-history", ip, "Wer kündigte das Netz zur Tatzeit an?", resource=ip,
                         starttime=(tat - timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%S"),
                         endtime=(tat + timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%S"))
    if a.ergebnis == "ok":
        s["belege"].append(a.id)
        damals["angekuendigt_von"] = [{"as": f"AS{o.get('origin')}", "praefix": p.get("prefix"),
                                       "von": (p.get("timelines") or [{}])[0].get("starttime"), "bis": (p.get("timelines") or [{}])[-1].get("endtime")}
                                      for o in (weg.get("by_origin") or [])[:5] if isinstance(o, dict)
                                      for p in (o.get("prefixes") or [])[:3] if isinstance(p, dict)]
        if not damals["angekuendigt_von"]:
            damals["hinweis_routing"] = "Für den Tag der Tat zeigen die Routing-Daten keine Ankündigung des Netzes."
    else:
        damals["hinweis_routing"] = f"Routing-Geschichte nicht abrufbar: {a.fehler or 'keine Daten'}"
    bereich = netz.get("bereich")
    if "ripe" not in register or not bereich:
        damals["zuteilung"] = ("Die frühere Zuteilung gibt es nur für die RIPE-Datenbank. Dieses Netz führt "
                               f"{netz.get('register') or 'ein anderes Register'}: Dort ist der heutige Eintrag der einzige, den die Quelle kennt.")
        return damals
    b, alt = await _ripe(v, "historical-whois", bereich, "Fassungen des Registereintrags", resource=bereich)
    if b.ergebnis != "ok":
        damals["zuteilung"] = f"Frühere Fassungen des Registereintrags nicht abrufbar: {b.fehler or 'keine Daten'}"
        return damals
    s["belege"].append(b.id)
    tatzeit = tat.strftime("%Y-%m-%dT%H:%M:%S")
    fassung = next((x for x in alt.get("versions") or [] if isinstance(x, dict) and str(x.get("from_time") or "") <= tatzeit < str(x.get("to_time") or "9")), None)
    if not fassung:
        damals["zuteilung"] = "Für die Tatzeit kennt die RIPE-Datenbank keine Fassung dieses Eintrags: Er entstand später."
        return damals
    objekt = next((o for o in alt.get("objects") or [] if isinstance(o, dict)), {})
    if objekt.get("version") != fassung.get("version"):        # die Fassung von damals eigens holen
        c, alt2 = await _ripe(v, "historical-whois", bereich, "Registereintrag zur Tatzeit", resource=bereich, version=fassung.get("version"))
        if c.ergebnis == "ok":
            s["belege"].append(c.id)
            objekt = next((o for o in alt2.get("objects") or [] if isinstance(o, dict)), objekt)
    attribute = {str(x.get("attribute") or "").lower(): str(x.get("value") or "") for x in objekt.get("attributes") or [] if isinstance(x, dict)}
    damals["zuteilung"] = {k: w for k, w in {"gueltig_von": fassung.get("from_time"), "gueltig_bis": fassung.get("to_time"),
                                             "fassung": fassung.get("version"), "fassungen_gesamt": alt.get("num_versions"),
                                             "netzname": saeubern(attribute.get("netname"), 60), "organisation": saeubern(attribute.get("org"), 60),
                                             "land": attribute.get("country"), "status": attribute.get("status")}.items() if w}
    return damals


# --------------------------------------------------------------------------- Zusammenführung

def urteil(stimmen: list[dict]) -> dict:
    """Führt die Stimmen zum Wert zusammen. Eine Quelle zählt für die Frage nur, wenn sie sich dazu äussert (fuehrt True oder False)."""
    mit = [s for s in stimmen if s["geantwortet"] and s["fuehrt"] is not None]
    ja, nein = [s for s in mit if s["fuehrt"]], [s for s in mit if not s["fuehrt"]]
    offen = [{"quelle": s["quelle"], "grund": s.get("grund") or "äussert sich zu dieser Frage nicht"}
             for s in stimmen if not (s["geantwortet"] and s["fuehrt"] is not None) and s["quelle"] != "RIPEstat"]
    wert = "ja" if ja else "kein Hinweis" if nein else "nicht geprüft"
    ergebnis: dict[str, Any] = {"wert": wert, "geantwortet": [s["quelle"] for s in mit], "nicht_geantwortet": offen}
    if ja and nein:
        # Uneinig sind Quellen nur, wenn sie für denselben Zeitpunkt sprechen. Führt eine Quelle die Adresse im Stand des Tattags
        # und eine andere heute nicht, ist das kein Widerspruch
        if {bool(s.get("stand_tag")) for s in ja} & {bool(s.get("stand_tag")) for s in nein}:
            ergebnis["vermerk"] = "Quellen uneinig"
        else:
            ergebnis["verschiedene_zeitpunkte"] = True
    if ja:
        ergebnis["aussagen"] = [{k: s[k] for k in ("quelle", "arten", "dienst", "dienste", "rolle", "angebote", "weitere_dienste", "zuerst", "zuletzt",
                                                   "sichtungen", "heute", "geloescht_am", "austrag_geplant", "residential", "stand_tag",
                                                   "stand_bestaetigt", "hinweise", "beleg") if s.get(k) not in (None, [], "")}
                                for s in ja]
        # Die Rolle steht bei der Quelle, die sie nennt, und gilt für die Art, zu der die Quelle sie nennt. Für die Adresse gilt
        # «Eingang» nur, wenn jede Quelle, die sie führt, sie als Eingang führt: Dann ist sie kein belegter Ausgang
        rollen = {s["quelle"]: s["rolle"] for s in ja if s.get("rolle")}
        if rollen:
            ergebnis["rollen"] = rollen
            ergebnis["rollen_arten"] = {s["quelle"]: list(s.get("rolle_arten") or s["arten"]) for s in ja if s.get("rolle")}
        if all(s.get("rolle") == "Eingang" for s in ja):
            ergebnis["rolle"] = "Eingang"
        if all(s.get("heute") == "gelöscht" for s in ja):
            ergebnis["nur_geloescht"] = True        # keine Quelle führt die Adresse heute: Der Eintrag ist gelöscht
        ergebnis["residential"] = any(s.get("residential") for s in ja)
        lage = [s["quelle"] for s in ja if s.get("zugangsnetz")]
        if lage and not ergebnis["residential"]:
            ergebnis["zugangsnetz"] = lage
        ergebnis["dienste"] = list(dict.fromkeys(d for s in ja for d in (s.get("dienste") or ([s["dienst"]] if s.get("dienst") else []))))
        ergebnis["arten"] = list(dict.fromkeys(a for s in ja for a in s["arten"]))
    if nein:
        ergebnis["ohne_eintrag"] = [{"quelle": s["quelle"], "beleg": s["beleg"]} for s in nein]
    firmen = [{"quelle": s["quelle"], **f} for s in stimmen if s["geantwortet"] for f in s.get("firmenzugang") or []]
    if firmen:
        ergebnis["firmenzugang"] = firmen
    merkmal = [s["quelle"] for s in stimmen if s["geantwortet"] and s.get("proxy_netz")]
    if merkmal:
        ergebnis["proxy_netz"] = merkmal
    return ergebnis


def _aufzaehlung(namen: list[str]) -> str:
    return namen[0] if len(namen) == 1 else ", ".join(namen[:-1]) + " und " + namen[-1] if namen else ""


def _rollensatz(u: dict) -> str:
    """Welche Quelle welche Rolle nennt. Die Rolle steht nur bei den Quellen, die sie nennen. Führen die Quellen mehrere Arten,
    steht dabei, für welche die Rolle gilt: Ein Ausgang eines VPN ist kein Ausgang des Tor-Netzes."""
    rollen = u.get("rollen") or {}
    if not rollen:
        return ""
    mehrere = len(u.get("arten") or []) > 1
    je: dict[str, list[str]] = {}
    for quelle, rolle in rollen.items():
        wofuer = f" ({', '.join((u.get('rollen_arten') or {}).get(quelle) or [])})" if mehrere and (u.get("rollen_arten") or {}).get(quelle) else ""
        je.setdefault(rolle + wofuer, []).append(quelle)
    teile = [f"als {rolle} {'führt' if len(q) == 1 else 'führen'} sie {_aufzaehlung(q)}" for rolle, q in je.items()]
    uebrige = [a["quelle"] for a in u["aussagen"] if a["quelle"] not in rollen]
    if uebrige:
        teile.append(f"{_aufzaehlung(uebrige)} {'nennt' if len(uebrige) == 1 else 'nennen'} die Rolle nicht")
    return " A" + teile[0][1:] + "".join(f", {t}" for t in teile[1:]) + "."      # der Satz beginnt mit «Als», nie mit dem Namen einer Quelle


def _ausgang_belegt(u: dict, art: str | None = None) -> list[str]:
    """Die Quellen, die die Adresse ausdrücklich als Ausgang führen. Mit ``art``: nur die, die das für diese Art sagen."""
    arten = u.get("rollen_arten") or {}
    return [q for q, rolle in (u.get("rollen") or {}).items() if "Ausgang" in rolle and (art is None or art in (arten.get(q) or []))]


def _tag_zeigen(iso: Any) -> str:
    d = _zeit(iso)
    return d.astimezone(kern.zeitzone()).strftime("%d.%m.%Y") if d else ""


def _firmensatz(u: dict) -> str:
    firmen = u.get("firmenzugang") or []
    if not firmen:
        return ""
    f = firmen[0]
    return (f" {f['quelle']} führt die Adresse als Zugang einer Firma ({f['art']}, Betreiber: {f.get('betreiber') or 'nicht genannt'}), nicht als "
            "Anonymisierungsdienst: Über sie gehen die Verbindungen der Nutzer dieses Zugangs, nicht die eines einzelnen Kunden.")


def _merkmalsatz(u: dict) -> str:
    """Spur nennt für das Netz der Adresse das Merkmal CALLBACK_PROXY, ohne beobachteten Verkehr: Das steht in jeder Erklärung."""
    if not u.get("proxy_netz"):
        return ""
    return (f" {_aufzaehlung(u['proxy_netz'])} nennt für das Netz der Adresse ein Merkmal für Residential Proxies (CALLBACK_PROXY): Über das "
            "Netz kann solcher Verkehr laufen. Eine Beobachtung an dieser Adresse ist das nicht, als Eintrag zählt es deshalb nicht.")


def _geltung(u: dict, stimmen: list[dict], jetzt: datetime) -> str:
    """Für welchen Zeitpunkt die Auskunft gilt. Eine Quelle, die nach dem Stand eines Tages gefragt wurde (Spur), gilt für diesen
    Tag. Eine Antwort aus dem Fall-Cache gilt für die Abfrage von damals, nicht für jetzt."""
    lokal = lambda d: d.astimezone(kern.zeitzone()).strftime("%d.%m.%Y, %H:%M")      # noqa: E731
    gezaehlt = [s for s in stimmen if s["quelle"] in u["geantwortet"]]
    damals_q = [s for s in gezaehlt if s.get("stand_tag")]
    heute_q = [s for s in gezaehlt if not s.get("stand_tag")]
    zeiten = {s["quelle"]: _zeit(s.get("abgefragt")) or jetzt for s in heute_q}
    alt = [q for q, z in zeiten.items() if (jetzt - z).total_seconds() > 300]
    if not heute_q or not alt:
        wann_heute = f"den Abfragezeitpunkt ({lokal(jetzt)})"
    else:
        # Ein Teil der Antworten stammt aus dem Fall-Cache: Dann steht je Quelle da, wann sie gefragt wurde
        wann_heute = ("den Zeitpunkt der jeweiligen Abfrage (" + ", ".join(f"{q}: {lokal(z)}" for q, z in zeiten.items())
                      + "; frühere Antworten stammen aus dem Fall-Cache)")
    if not damals_q:
        return f" Die Auskunft gilt für {wann_heute}."
    s = damals_q[0]
    wann = (f"den {_tag(s['stand_tag'])} (Tag in UTC)" if s.get("stand_bestaetigt") else
            f"einen Tag, den die Quelle nicht bestätigt hat (verlangt war der {_tag(s['stand_tag'])})")
    if heute_q:
        return f" Die Auskunft von {_aufzaehlung([x['quelle'] for x in heute_q])} gilt für {wann_heute}, die von {s['quelle']} für {wann}."
    return f" Die Auskunft von {s['quelle']} gilt für {wann}, nicht für den Abfragezeitpunkt ({lokal(jetzt)})."


def erklaerung(ip: str, u: dict, stimmen: list[dict], tat: datetime | None, jetzt: datetime, tatzeit: Any = None) -> str:
    """Die Einordnung in einfachen Worten. Nie eine Person: Eine IP-Adresse identifiziert niemanden. ``tatzeit`` ist die
    Angabe, wie sie kam: Daran zeigt sich, ob eine Uhrzeit angegeben war."""
    if u["wert"] == "ja":
        wer = _aufzaehlung([a["quelle"] for a in u["aussagen"]])
        mehrere = len(u["aussagen"]) > 1
        arten = u.get("arten") or []
        was = ", ".join(arten)
        dienst = f" Als Dienst genannt: {', '.join(u['dienste'])}." if u.get("dienste") else ""
        schluss = ""
        if u.get("nur_geloescht"):
            am = next((_tag_zeigen(a.get("geloescht_am")) for a in u["aussagen"] if a.get("geloescht_am")), "")
            t = (f"{wer} {'haben' if mehrere else 'hat'} die Adresse {ip} früher {f'als Anonymisierungsdienst ({was})' if was else 'als anonym'} "
                 f"geführt und den Eintrag gelöscht{f' (am {am})' if am else ''}.{dienst} Zum Abfragezeitpunkt führt "
                 f"{'keine dieser Quellen' if mehrere else 'die Quelle'} sie nicht mehr. Fiel die Tat in die Zeit des Eintrags, gingen über die "
                 "Adresse damals die Verbindungen vieler Unbekannter.")
        elif not was and not dienst:    # geführt, aber ohne Art und ohne Dienst: genau so wiedergeben, nicht ausschmücken
            t = (f"{wer} führt die Adresse {ip} als anonym, nennt aber weder die Art noch einen Dienst. Mehr sagt die Quelle nicht. "
                 "Trifft der Eintrag zu, gehen über die Adresse die Verbindungen vieler Unbekannter.")
        elif u.get("rolle") == "Eingang":
            t = (f"Die Adresse {ip} ist laut {wer} ein Eingang eines Anonymisierungsdienstes ({was or 'ohne Angabe der Art'}).{dienst} "
                 "Über einen Eingang verbinden sich Nutzer mit dem Dienst. Verkehr, der von dieser Adresse ausgeht, stammt nicht "
                 "zwingend aus dem Dienst: Als Ausgang führt sie keine Quelle.")
        else:
            t = f"Die Adresse {ip} gehört laut {wer} zu einem Anonymisierungsdienst ({was or 'ohne Angabe der Art'}).{dienst}{_rollensatz(u)}"
            if "Tor" in arten and _ausgang_belegt(u, "Tor"):
                schluss = (" Über einen Ausgang des Tor-Netzes gehen die Verbindungen vieler Unbekannter. Auch der Betreiber des Ausgangs kennt "
                           "ihre Herkunft nicht: Sie laufen über mehrere Stationen, von denen jede nur die nächste kennt.")
            elif "Tor" in arten:
                schluss = (" Ob die Adresse ein Ausgang des Tor-Netzes ist oder ein anderes Relay, nennen die Quellen nicht. Über einen Ausgang "
                           "gehen die Verbindungen vieler Unbekannter, und auch sein Betreiber kennt ihre Herkunft nicht: Sie laufen über "
                           "mehrere Stationen, von denen jede nur die nächste kennt. Ein Relay, das kein Ausgang ist, reicht Verkehr nur "
                           "innerhalb des Tor-Netzes weiter.")
            else:
                schluss = (" Über die Adressen eines solchen Dienstes gehen die Verbindungen vieler Unbekannter. Wer zur Tatzeit über diese "
                           "Adresse kam, weiss nur der Betreiber des Dienstes, wenn überhaupt.")
        t += schluss
        if u.get("residential"):
            t += (" Die Adresse gehört zu einem Privat- oder Mobilfunkanschluss: Bei einem Residential Proxy läuft der Dienst über das Gerät "
                  "eines Anschlussinhabers, der davon in der Regel nichts weiss. Er ist voraussichtlich unbeteiligt.")
        elif "Residential Proxy" in arten:
            # Die Art ist genannt, die Anschlussart nicht: Was ein Residential Proxy bedeutet, gehört trotzdem in die Erklärung
            t += (" Bei einem Residential Proxy läuft der Dienst über das Gerät eines Anschlussinhabers, der davon in der Regel nichts "
                  "weiss. Dass die Adresse zu einem Privat- oder Mobilfunkanschluss gehört, sagt die Quelle nicht ausdrücklich.")
        elif u.get("zugangsnetz"):
            # Die Quelle nennt keinen Residential Proxy, die Adresse liegt aber bei einem Zugangsanbieter oder an einem Anschluss
            t += (f" Laut {_aufzaehlung(u['zugangsnetz'])} liegt die Adresse im Netz eines Zugangsanbieters oder an einem Privat- oder "
                  "Mobilfunkanschluss. Ob hinter ihr ein Unbeteiligter steht, über dessen Gerät der Dienst läuft, sagt die Quelle nicht.")
        ohne = _aufzaehlung([s["quelle"] for s in u.get("ohne_eintrag") or []])
        if u.get("vermerk"):
            t += f" Die Quellen sind uneinig: {ohne} {'führen' if len(u['ohne_eintrag']) > 1 else 'führt'} die Adresse nicht."
        elif u.get("verschiedene_zeitpunkte"):
            t += (f" {ohne} {'führen' if len(u['ohne_eintrag']) > 1 else 'führt'} die Adresse nicht. Das ist kein Widerspruch: Die Auskünfte "
                  "gelten für verschiedene Zeitpunkte.")
        t += _firmensatz(u)
    elif u["wert"] == "kein Hinweis":
        t = (f"Keine der befragten Quellen ({', '.join(u['geantwortet'])}) führt die Adresse {ip} als VPN, als Proxy oder als Knoten des "
             f"Tor-Netzes. Das ist kein «nein». {VORBEHALT}{_firmensatz(u)}")
    else:
        gruende = "; ".join(f"{o['quelle']}: {o['grund']}" for o in u["nicht_geantwortet"]) or "keine Quelle zu dieser Frage befragt"
        t = (f"Ob die Adresse {ip} zu einem Anonymisierungsdienst gehört, ist nicht geprüft ({gruende}). {VORBEHALT} "
             "Die Abklärung lässt sich nachholen: mit einem eingerichteten Schlüssel, oder von Hand über tools/beleg.py.")
    t += _merkmalsatz(u)
    t += _geltung(u, stimmen, jetzt)
    if tat:
        damals = [f"{s['quelle']}: {s['zur_tatzeit']}" for s in stimmen if isinstance(s.get("zur_tatzeit"), str)]
        t += f" Die Tat lag früher ({tat_zeigen(tatzeit, tat)}). "
        t += " ".join(damals) if damals else "Für die Tatzeit selbst sagen die Quellen zum Anonymisierungsdienst nichts."
    return t + " Eine IP-Adresse identifiziert niemanden."


def _netzbetreiber(netz: dict) -> str:
    """Name des Netzinhabers für den Ansatzpunkt. Ein blosses Kürzel des Registers (ORG-…) ist kein Name."""
    for feld in ("as_inhaber", "inhaber", "betreiber", "organisation", "netzname"):       # zuerst der Inhaber des AS: immer eine Organisation
        wert = str(netz.get(feld) or "")
        if wert and not wert.upper().startswith("ORG-"):
            return wert
    return "Inhaber des Netzes laut Register"


_RECHENZENTRUM = ("rechenzentrum", "datacenter", "data center", "hosting")
_ANSCHLUSS = ("privatanschluss", "mobilfunk", "zugangsanbieter", "isp", "residential", "mobile")


def ansatz(ip: str, u: dict, netz: dict, anschlussart: list[dict] | None = None) -> str:
    """Wo ein Editionsbegehren ansetzen kann, mit dem Vorbehalt, der zum Wert gehört. Der Ansatzpunkt sagt nie mehr, als die
    Erklärung belegt: Ohne benannte Art und ohne Dienst gibt es keinen «Betreiber des Dienstes», ohne belegten Ausgang des
    Tor-Netzes keinen Rat gegen das Editionsbegehren."""
    anbieter = _netzbetreiber(netz)
    firmen = u.get("firmenzugang") or []
    merkmal = (f" {_aufzaehlung(u['proxy_netz'])} nennt für das Netz der Adresse ein Merkmal für Residential Proxies (CALLBACK_PROXY), ohne "
               "beobachteten Verkehr von dieser Adresse. Das gehört ins Begehren und in die Würdigung der Antwort." if u.get("proxy_netz") else "")
    if u["wert"] == "ja":
        arten, dienste = u.get("arten") or [], u.get("dienste") or []
        benannt = ", ".join(dienste)
        tor_ausgang = _ausgang_belegt(u, "Tor")
        if u.get("nur_geloescht"):
            t = (f"Editionsbegehren an den Netzbetreiber ({anbieter}) zur Adresse {ip} und zur Tatzeit. Vorbehalt: Eine Quelle hat die Adresse "
                 "früher als Anonymisierungsdienst geführt und den Eintrag gelöscht. Fiel die Tat in die Zeit des Eintrags, nennt der "
                 "Netzbetreiber nur den Kunden, dem die Adresse zugeteilt war, nicht den Nutzer"
                 + (f": Dann ist der Betreiber {benannt} der zweite Ansatzpunkt." if benannt else "."))
        elif not arten and not dienste:
            t = (f"Editionsbegehren an den Netzbetreiber ({anbieter}) zur Adresse {ip} und zur Tatzeit. Vorbehalt: Eine Quelle führt die Adresse "
                 "als anonym, ohne Art und ohne Dienst. Trifft der Eintrag zu, nennt der Netzbetreiber nur den Kunden, dem die Adresse "
                 "zugeteilt ist, nicht den Nutzer. Einen Betreiber, an den sich ein Begehren richten liesse, nennt die Quelle nicht.")
        elif u.get("rolle") == "Eingang" and "Tor" in arten:
            t = (f"Die Quellen führen die Adresse {ip} nur als Eingang des Tor-Netzes, nicht als Ausgang: Verkehr von dieser Adresse stammt "
                 f"nicht zwingend aus dem Tor-Netz. Ansatzpunkt ist ein Editionsbegehren an den Netzbetreiber ({anbieter}): Er nennt den "
                 "Kunden, dem die Adresse zugeteilt ist.")
        elif "Tor" in arten and tor_ausgang:
            t = (f"Die Adresse {ip} ist laut {_aufzaehlung(tor_ausgang)} ein Ausgang des Tor-Netzes. Ein Editionsbegehren an den "
                 f"Netzbetreiber ({anbieter}) oder an den Betreiber des Ausgangs führt nicht zum Nutzer: Der Ausgang kennt die Herkunft der "
                 "Verbindungen nicht.")
        elif "Tor" in arten:
            t = (f"Die Quellen führen die Adresse {ip} als Knoten des Tor-Netzes, ohne zu sagen, ob sie ein Ausgang ist. Ist sie ein Ausgang, "
                 f"führt ein Editionsbegehren an den Netzbetreiber ({anbieter}) oder an den Betreiber des Knotens nicht zum Nutzer: Der Ausgang "
                 "kennt die Herkunft der Verbindungen nicht. Ist sie kein Ausgang, stammt Verkehr von dieser Adresse nicht aus dem Tor-Netz, "
                 "und der Netzbetreiber nennt den Kunden, dem sie zugeteilt ist. Das vorher klären: Das Tor-Projekt führt ein öffentliches "
                 "Archiv (ExoneraTor), das für einen Tag zeigt, ob eine Adresse ein Knoten des Tor-Netzes war und ob sie Ausgang war. Die "
                 "Abklärung von Hand erfasst der Sachbearbeiter mit tools/beleg.py.")
        else:
            wen = benannt or "des Dienstes (von den Quellen nicht benannt)"
            t = (f"Zuerst an den Betreiber {wen}: Nur er kann wissen, wer zur Tatzeit über die Adresse {ip} kam. "
                 f"Ein Editionsbegehren an den Netzbetreiber ({anbieter}) nennt nur den Kunden, dem die Adresse zugeteilt ist.")
            eingang = [q for q, rolle in (u.get("rollen") or {}).items() if rolle == "Eingang"]
            if u.get("rolle") == "Eingang":
                t += (" Die Quellen führen die Adresse nur als Eingang des Dienstes: Verkehr von dieser Adresse stammt nicht zwingend aus dem "
                      f"Dienst. Ein Editionsbegehren an den Netzbetreiber ({anbieter}) kommt deshalb ebenso in Frage.")
            elif eingang and not _ausgang_belegt(u):
                # Eine Quelle führt die Adresse als Eingang, die anderen nennen keine Rolle: Als Ausgang ist sie dann nicht belegt
                t += (f" {_aufzaehlung(eingang)} {'führt' if len(eingang) == 1 else 'führen'} die Adresse als Eingang des Dienstes, die übrigen "
                      "Quellen nennen die Rolle nicht: Verkehr von dieser Adresse stammt nicht zwingend aus dem Dienst. Ein Editionsbegehren an "
                      f"den Netzbetreiber ({anbieter}) kommt deshalb ebenso in Frage.")
        if "Tor" in arten and not u.get("nur_geloescht") and u.get("rolle") != "Eingang":
            # Dieselbe Adresse als Knoten des Tor-Netzes und als anderer Dienst (so möglich bei ipapi.is: Tor und beobachteter Ausgang
            # eines VPN). proxycheck.io nennt als Betreiber eines Tor-Knotens «TOR»: Das ist kein Dienst, an den sich ein Begehren richtet
            andere = [d for d in dienste if d.strip().upper() != "TOR"]
            if andere:
                t += (f" Daneben nennen die Quellen den Dienst {', '.join(andere)} ({', '.join(a for a in arten if a != 'Tor')}): Auch dessen "
                      "Betreiber kann wissen, wer zur Tatzeit über die Adresse kam.")
        if u.get("residential"):
            t += " Bei einem Residential Proxy ist der Anschlussinhaber voraussichtlich unbeteiligt. Das gehört ins Begehren und in die Würdigung der Antwort."
        if u.get("vermerk"):
            t += " Die Quellen sind uneinig, siehe Einordnung."
        elif u.get("verschiedene_zeitpunkte"):
            t += " Die Quellen sprechen für verschiedene Zeitpunkte, siehe Einordnung."
        if firmen:
            f = firmen[0]
            t += (f" {f['quelle']} führt die Adresse daneben als Zugang einer Firma ({f['art']}, Betreiber: {f.get('betreiber') or 'nicht genannt'}): "
                  "Auch dessen Betreiber kann wissen, wer über die Adresse kam.")
        return t + merkmal
    if firmen:
        f = firmen[0]
        t = (f"{f['quelle']} führt die Adresse {ip} als Zugang einer Firma ({f['art']}, Betreiber: {f.get('betreiber') or 'nicht genannt'}): "
             "Über sie gehen die Verbindungen der Nutzer dieses Zugangs. Ansatzpunkt ist der Betreiber des Zugangs: Er kann wissen, wer zur "
             f"Tatzeit über die Adresse kam. Ein Editionsbegehren an den Netzbetreiber ({anbieter}) nennt nur den Kunden, dem die Adresse "
             "zugeteilt ist.")
        if u["wert"] == "nicht geprüft":
            t += " Die Abklärung, ob die Adresse zu einem Anonymisierungsdienst gehört, vorher nachholen."
        return t + merkmal
    arten = [str(a.get("art") or "").lower() for a in anschlussart or []]
    im_rechenzentrum = any(w in a for a in arten for w in _RECHENZENTRUM) and not any(w in a for a in arten for w in _ANSCHLUSS)
    if im_rechenzentrum:
        # Eine Adresse im Rechenzentrum gehört keinem Privatanschluss. Der Betreiber des Netzes kennt den Kunden, der sie gemietet hat
        t = (f"Editionsbegehren an den Betreiber des Netzes ({anbieter}) zur Adresse {ip} und zur Tatzeit: Die Adresse liegt laut den "
             "Quellen in einem Rechenzentrum, der Betreiber kennt den Kunden, dem sie zugeteilt war. Vorbehalt: Auch ein gemieteter "
             "Server kann als Weiterleitung dienen (VPN, Proxy), ohne dass eine Quelle ihn führt.")
    else:
        t = f"Editionsbegehren an den Zugangsanbieter ({anbieter}) zur Adresse {ip} und zur Tatzeit. Vorbehalt: {VORBEHALT}"
    if u["wert"] == "nicht geprüft":
        t += " Die Abklärung, ob die Adresse zu einem Anonymisierungsdienst gehört, vorher nachholen."
    return t + merkmal


_NETZ_VORRANG = ("RIPEstat", "ipapi.is", "proxycheck.io", "Spur", "AbuseIPDB")


@werkzeug
async def ip_einordnung(fall: Fall, zweck: Zweck, ip: str,
                        tatzeit: Annotated[str | None, Field(description=(
                            "Zeitpunkt der Tat, z. B. 2026-10-02T14:10:00Z oder 2026-10-02 (ohne Uhrzeit gilt der ganze Tag). Mit Tatzeit: "
                            "wer das Netz damals ankündigte und hielt, erste und letzte Sichtung bei proxycheck.io (Fenster 60 Tage), und "
                            "bei Spur der Stand des Tages, wenn Spur ihn bestätigt. Ob eine Quelle die Adresse genau zur Tatzeit führte, "
                            "sagt nur Spur."))] = None,
                        quellen: Annotated[list[str] | None, Field(description=(
                            f"Nur diese Quellen fragen ({', '.join(QUELLEN)}). Ohne Angabe alle eingerichteten."))] = None) -> dict:
    """Ordnet eine IP-Adresse ein: Netz (Präfix, AS, Inhaber, Land, Meldestelle), Art des Anschlusses je Quelle, und ob die
    Adresse zu einem Anonymisierungsdienst gehört (VPN, Proxy, Tor, Residential Proxy). Ob als Ausgang oder als Eingang, steht
    nur bei den Quellen, die es nennen. Der Wert ist genau einer
    von: «ja», «kein Hinweis» (kein «nein»!), «nicht geprüft». Für jede IP eines Falls aufrufen, bevor sie einem Anschluss
    zugeschrieben wird: Hinter einem Privatanschluss kann ein Unbeteiligter stehen, über dessen Gerät ein Residential Proxy
    läuft. Der Abschlussrapport verlangt den Wert für jede IP. Bündelt mehrere Abfragen: 'protokoll_id' belegt die Auswertung."""
    ip = pruef_ip(ip)
    tat = zeit_lesen(tatzeit)
    jetzt = kern.uhr()
    spanne = tatspanne(tatzeit, tat)
    if spanne and spanne[0] > jetzt + timedelta(minutes=5):      # ohne Uhrzeit zählt der Beginn des Tages: Eine Tat von heute liegt nicht in der Zukunft
        raise Abbruch("Die Tatzeit liegt in der Zukunft.")
    nur = {q.strip().lower() for q in quellen or [] if q and q.strip()}
    if nur - set(QUELLEN):
        raise Abbruch(f"Unbekannte Quelle(n): {', '.join(sorted(nur - set(QUELLEN)))}. Möglich: {', '.join(QUELLEN)}.")
    tat_angabe = _tagtext(tatzeit) if tat and nur_tag(tatzeit) else _iso(tat)           # ohne Uhrzeit bleibt es beim Tag: keine erfundene Uhrzeit
    v = Vorgang(fall, zweck, "ip_einordnung", abruf=ABRUF)
    stimmen: list[dict] = []
    for name, aufruf in (("proxycheck", lambda: _proxycheck(v, ip, tat, spanne)), ("ipapi", lambda: _ipapi(v, ip)),
                         ("ripestat", lambda: _ripestat(v, ip, tat)), ("abuseipdb", lambda: _abuseipdb(v, ip)),
                         ("spur", lambda: _spur(v, ip, tat, nur_tag(tatzeit)))):
        if not nur or name in nur:
            stimmen.append(await aufruf())
    # Wann jede Quelle gefragt wurde: bei einer Antwort aus dem Fall-Cache die Zeit der ursprünglichen Abfrage. Der Eintrag von
    # jetzt trägt die Zeit von jetzt, die Auskunft ist so alt wie die Abfrage von damals
    eintraege = {e.get("id"): e for e in kern.protokoll_lesen(v.akte.protokoll)}
    for s in stimmen:
        e = eintraege.get(s.get("beleg")) or {}
        ursprung = eintraege.get((e.get("antwort") or {}).get("aus_cache")) or e
        if s["geantwortet"] and ursprung.get("zeit_utc"):
            s["abgefragt"] = ursprung["zeit_utc"]
    u = urteil(stimmen)
    je = {s["quelle"]: s for s in stimmen}
    netz: dict[str, Any] = {}
    for quelle in _NETZ_VORRANG:                       # die Register zuerst, dann die übrigen Stimmen für das, was fehlt
        for feld, wert in (je.get(quelle, {}).get("netz") or {}).items():
            netz.setdefault(feld, wert)
    damals = (je.get("RIPEstat") or {}).get("zur_tatzeit")
    if isinstance(damals, dict) and tat and nur_tag(tatzeit):
        damals["tatzeit"] = tat_angabe
        damals["hinweis_zeit"] = "Die Tatzeit ist nur als Tag angegeben. Für Routing und Registereintrag ist mit 12:00 UTC dieses Tages gerechnet."
    aelteste = min((s["abgefragt"] for s in stimmen if s.get("abgefragt")), default=None)
    befund = {
        "ip": ip, "abfragezeit": _iso(jetzt), **({"tatzeit": tat_angabe} if tat else {}),
        # Stammt ein Teil der Antworten aus dem Fall-Cache, steht hier, von wann die älteste ist: Für sie gilt die Auskunft
        **({"aelteste_antwort": aelteste} if aelteste and (jetzt - (_zeit(aelteste) or jetzt)).total_seconds() > 300 else {}),
        "netz": {**netz, **({"zur_tatzeit": damals} if isinstance(damals, dict) else {})},
        "anschlussart": [{"quelle": s["quelle"], "art": s["anschlussart"], **({"merkmale": s["merkmale"]} if s.get("merkmale") else {})}
                         for s in stimmen if s.get("anschlussart")],
        "anonymisierung": u,
        "erklaerung": erklaerung(ip, u, stimmen, tat, jetzt, tatzeit),
        "ansatzpunkt": ansatz(ip, u, netz, [{"art": s["anschlussart"]} for s in stimmen if s.get("anschlussart")]),
        "quellenstand": {s["quelle"]: ({"ergebnis": "ok", "beleg": s["beleg"]} if s["geantwortet"]
                                       else {"ergebnis": "aus" if "fehlt" in str(s.get("grund")) or s.get("grund") == kern.AUSGESCHALTET else "fehler", "hinweis": s.get("grund"),
                                             **({"beleg": s["beleg"]} if s.get("beleg") else {})}) for s in stimmen},
    }
    hinweise = [f"{s['quelle']}: {h}" for s in stimmen for h in s.get("hinweise") or []]
    if hinweise:
        befund["hinweise"] = hinweise
    return v.abschluss(ip, "ip", befund, quellen=[s["quelle"] for s in stimmen if s["geantwortet"]],
                       parameter={"ip": ip, "tatzeit": tat_angabe if tat else None, "quellen": sorted(nur) or None},
                       details={"stimmen": stimmen}, hinweis=FREMD)

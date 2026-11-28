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
    AbuseIPDB       Nutzungsart des Anschlusses, Tor-Ausgang ja oder nein. Mit Schlüssel.
    Spur            falls ein Token eingetragen ist. Gelesen nach der Dokumentation (docs.spur.us, 28.11.2026), nie gegen
                    den echten Dienst geprüft. Mit Tatzeit fragt das Werkzeug den Stand des Tages (SPUR_HISTORISCH=0 stellt das ab).

Das Ergebnis nennt für den Anonymisierungsdienst genau einen von drei Werten:

    ja              Mindestens eine Quelle führt die Adresse. Sind die Quellen uneinig, steht das dabei.
    kein Hinweis    Mindestens eine Quelle hat geantwortet, keine führt die Adresse. Das ist kein «nein».
    nicht geprüft   Keine Quelle eingerichtet, oder keine hat geantwortet.

Jede Teilabfrage steht einzeln im Protokoll (Werkzeug ``ip_abruf``), die Auswertung als eigener Eintrag mit
Verweis darauf. Die Auskunft gilt für den Abfragezeitpunkt. Die Tat lag früher: Liegt die Tatzeit im Fenster der
Historie von proxycheck.io, zählt die Historie für diesen Zeitraum, sonst sagt das Ergebnis, dass es nur den
heutigen Stand kennt. Eine Person benennt das Werkzeug nie: Eine IP-Adresse identifiziert niemanden.
"""
from __future__ import annotations

import math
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
RESIDENTIAL_NETZ = ("Residential", "Wireless")
_ART_IPAPI = {"isp": "Zugangsanbieter", "hosting": "Rechenzentrum", "business": "Firma", "education": "Bildungseinrichtung",
              "government": "Behörde", "banking": "Bank"}
_ART_PC = {"Residential": "Privatanschluss", "Wireless": "Mobilfunk", "Business": "Firma", "Hosting": "Rechenzentrum"}


# --------------------------------------------------------------------------- Zeit

def zeit_lesen(text: str | None) -> datetime | None:
    """Tatzeit als UTC. Erlaubt: 2026-10-02, 2026-10-02T14:10:00Z, mit Zeitzone. Ohne Zeitzone gilt UTC."""
    if not text or not str(text).strip():
        return None
    t = str(text).strip().replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(t + "T12:00:00+00:00" if len(t) == 10 else t)
    except ValueError as e:
        raise Abbruch(f"'{text}' ist keine lesbare Zeit. Format: 2026-10-02 oder 2026-10-02T14:10:00Z.") from e
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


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


def pc_lesen(ip: str, daten: dict, s: dict, tat: datetime | None, im_fenster: bool) -> dict:
    """Liest die Antwort von proxycheck.io (Schnittstelle v3, Form gesehen am 16.11.2026). Die Erkennungen stehen unter
    detections, das Risiko ebenfalls dort. detection_history nennt, ob und wann der Eintrag gelöscht wurde oder wird."""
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
        # Ein Privat- oder Mobilfunkanschluss, den die Quelle als Proxy führt: Der Inhaber ist voraussichtlich unbeteiligt.
        s["residential"] = netz.get("type") in RESIDENTIAL_NETZ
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
            if erst_ and erst_ == letzt_ and erk.get("times_seen") is None and 0 <= (kern.uhr() - erst_).total_seconds() <= 3900:
                # Gesehen am 28.11.2026 für 8.8.8.8 (öffentlicher DNS-Dienst): anonymous true, Risiko 100, keine Art, kein Dienst,
                # erste und letzte Sichtung gleich der Abfragezeit. Was «anonym» dann heisst, dokumentiert der Anbieter nicht.
                s["hinweise"].append("Als erste und letzte Sichtung nennt die Quelle den Zeitpunkt dieser Abfrage, eine Zahl von Sichtungen "
                                     "nennt sie nicht: Der Eintrag beruht nicht auf einer früheren Beobachtung. Was «anonym» hier heisst, "
                                     "sagt die Quelle nicht. Ohne zweite Quelle ist das kein Beleg für einen Anonymisierungsdienst.")
        if aktuell and frueher:
            s.setdefault("hinweise", []).append(f"Die Quelle nennt zugleich eine Löschung des Eintrags am {_iso(geloescht)}. Beides steht so in der Antwort.")
        if frueher and not aktuell:
            s.setdefault("hinweise", []).append(f"Die Quelle hat die Adresse früher geführt und den Eintrag am {_iso(geloescht)} gelöscht. "
                                                "Art und Dienst nennt sie für gelöschte Einträge nur, wenn die Tatzeit im Fenster der Historie liegt.")
    angriffe = e.get("attack_history") if isinstance(e.get("attack_history"), dict) else {}
    if angriffe:
        s["angriffsmeldungen"] = {saeubern(str(k), 40): v for k, v in list(angriffe.items())[:12] if isinstance(v, int)}
    if tat:
        if not im_fenster:
            s["zur_tatzeit"] = (f"Die Tatzeit liegt vor dem Fenster der Historie ({PC_FENSTER} Tage). Die Auskunft gilt für heute.")
        else:
            erst, letzt = _zeit(erk.get("first_seen")), _zeit(erk.get("last_seen"))
            if fuehrt and erst and letzt and erst <= tat <= letzt:
                # Kein «war zur Tatzeit geführt»: Einträge laufen bei dieser Quelle zum Teil nach kurzer Zeit ab und werden bei einer
                # neuen Sichtung wieder aufgenommen (Blog des Anbieters vom 10.10.2026). Belegt sind nur die beiden Zeitpunkte.
                s["zur_tatzeit"] = (f"Die Tatzeit liegt zwischen der ersten ({_iso(erst)}) und der letzten Sichtung ({_iso(letzt)}). "
                                    "Die Quelle nennt nur diese beiden Zeitpunkte: Ob sie die Adresse genau zur Tatzeit führte, sagt sie nicht.")
            elif fuehrt and erst and tat < erst:
                s["zur_tatzeit"] = f"Die Quelle hat die Adresse erst nach der Tatzeit zuerst gesehen ({_iso(erst)}). Für die Tatzeit sagt sie nichts."
            elif fuehrt:
                s["zur_tatzeit"] = "Die Quelle führt die Adresse im abgefragten Zeitraum, nennt aber keine Sichtung, die die Tatzeit einschliesst."
            else:
                s["zur_tatzeit"], s["tatzeit_gedeckt"] = (f"Im abgefragten Zeitraum, der die Tatzeit einschliesst, führt die Quelle die Adresse nicht, "
                                                           "auch nicht als inzwischen gelöschten Eintrag."), True
    return s


async def _proxycheck(v: Vorgang, ip: str, tat: datetime | None) -> dict:
    key = einstellung("PROXYCHECK_API_KEY")
    if not key:
        return _stimme("proxycheck.io", grund=kern.ohne_grund("PROXYCHECK_API_KEY"))
    # tag=0: Die Quelle soll die Abfrage nicht in ihrem Erkennungslog des Kontos ablegen. Ohne das bliebe eine Adresse mit
    # Treffer dort 180 Tage lang stehen. Mit Tatzeit im Fenster: days und history, damit auch gelöschte Einträge erscheinen.
    params: dict[str, Any] = {"key": key, "tag": "0", "ver": PC_FASSUNG}
    im_fenster = False
    if tat:
        tage = math.ceil((kern.uhr() - tat).total_seconds() / 86400) + 1
        if 0 < tage <= PC_FENSTER:
            params.update(days=tage, history=1)
            im_fenster = True
    a = await v.hole("proxycheck.io", ip, "ip", f"https://proxycheck.io/v3/{ip}", schritt="Erkennungen und Betreiber", params=params,
                     geheim=("key",), deutung=_pc_deutung, cache_h=1, nicht_wiederholen=(429,))
    s = _stimme("proxycheck.io", a)
    if a.ergebnis != "ok" or not isinstance(a.daten, dict) or not isinstance(a.daten.get(ip), dict):
        if a.ergebnis == "ok":
            s.update(geantwortet=False, grund="Die Antwort enthält keinen Eintrag zur Adresse.")
        return s
    erkennungen = a.daten[ip].get("detections")
    if not isinstance(erkennungen, dict) or not isinstance(erkennungen.get("anonymous"), bool):
        # Ohne die Erkennungen läse pc_lesen die Adresse als «nicht geführt». Eine unbekannte Form ist keine Auskunft
        s.update(geantwortet=False, grund="Die Antwort von proxycheck.io hat eine unbekannte Form (die Erkennungen fehlen). Rohdaten prüfen.")
        return s
    if a.daten.get("status") == "warning" and a.daten.get("message"):
        s.setdefault("hinweise", []).append(f"Hinweis der Quelle: «{saeubern(str(a.daten['message']), 160)}»")
    return pc_lesen(ip, a.daten, s, tat, im_fenster)


# --------------------------------------------------------------------------- ipapi.is

def ipapi_lesen(daten: dict, s: dict) -> dict:
    """Liest die Antwort von ipapi.is (Form gesehen am 16.11.2026). Die Merkmale is_* gibt es nur mit Schlüssel. Die Kontaktperson
    der Meldestelle (abuse.name, address, phone) wird nicht weitergegeben: Sie ist eine Person, keine Angabe zum Netz."""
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
    if ausgang:
        arten.append("Relay- oder Gateway-Dienst")
    art = firma.get("type") or asn.get("type")
    s.update(fuehrt=bool(arten), arten=arten, anschlussart=_ART_IPAPI.get(art, art))
    if vpn or ausgang:
        s["dienst"] = saeubern(vpn.get("service") or ausgang.get("provider") or ausgang.get("type"), 60)
        s["zuletzt"] = _iso(_zeit(vpn.get("last_seen_str") or vpn.get("last_seen")))
    if s["fuehrt"]:
        s["heute"] = "geführt"
        s["residential"] = art == "isp" or daten.get("is_mobile") is True      # ein Anschluss beim Zugangsanbieter, der als Proxy geführt ist
    merkmale = [text for feld, text in (("is_datacenter", "Rechenzentrum"), ("is_mobile", "Mobilfunk"), ("is_satellite", "Satellit"),
                                        ("is_anycast", "Anycast: dieselbe Adresse an vielen Standorten"),
                                        ("is_abuser", "als missbräuchlich aufgefallen")) if daten.get(feld) is True]
    if daten.get("is_crawler"):
        merkmale.append(f"Suchmaschinen-Bot ({saeubern(str(daten['is_crawler']), 40)})")
    if merkmale:
        s["merkmale"] = merkmale
    return s


# Abweisungen von ipapi.is laut Dokumentation des Anbieters (ipapi.is/developers.html, gelesen am 23.11.2026): seit dem 1.9.2026
# mit HTTP-Status und den Feldern error und error_code. In der Prüfung war keine davon zu sehen.
_IPAPI_ABWEISUNG = {
    "ERR_QUOTA_EXCEEDED": "Das Tageskontingent bei ipapi.is ist aufgebraucht. Nicht wiederholen. Den Stand zeigt ipapi_kontingent.",
    "ERR_FORBIDDEN_INVALID_API_KEY": "ipapi.is nimmt den Schlüssel nicht an. IPAPI_API_KEY prüfen.",
    "ERR_FORBIDDEN_NOT_ALLOWED": "ipapi.is lässt dieses Konto nicht zu (gesperrt oder ausgesetzt). Im Konto bei ipapi.is nachsehen.",
}
# Grund, aus dem ipapi.is bis zum Neustart des Gateways nicht mehr gefragt wird. Der Anbieter sperrt Anschlüsse, die nach einer
# Abweisung weiterfragen: Nach der ersten Abweisung (HTTP 403 oder 429) geht deshalb keine weitere Abfrage hinaus.
_IPAPI_AUS = ""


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
    global _IPAPI_AUS
    if _IPAPI_AUS:
        return _stimme("ipapi.is", grund=_IPAPI_AUS)
    # Als POST: So steht der Schlüssel im Körper der Anfrage und nicht in der Adresse. Nach einer Abweisung nicht wiederholen.
    a = await v.hole("ipapi.is", ip, "ip", "https://api.ipapi.is", schritt="Art des Anschlusses, zweite Stimme", methode="POST",
                     json_koerper={"q": ip, "key": key}, geheim=("key",), deutung=_ipapi_deutung, cache_h=1, nochmal=False)
    if a.status in (403, 429):
        _IPAPI_AUS = (f"ipapi.is hat in dieser Sitzung eine Abfrage abgewiesen (HTTP {a.status}, Beleg {a.id}): {a.fehler} Danach wurde "
                      "ipapi.is nicht mehr gefragt, bis das Gateway neu startet: Der Anbieter sperrt Anschlüsse, die nach einer Abweisung "
                      "weiterfragen.")
    s = _stimme("ipapi.is", a)
    return ipapi_lesen(a.daten, s) if a.ergebnis == "ok" and isinstance(a.daten, dict) else s


@werkzeug
async def ipapi_kontingent(fall: Fall, zweck: Zweck) -> dict:
    """ipapi.is: Paket und Tageskontingent des eigenen Schlüssels lesen (Kontoabfrage): Grenze je Tag und Verbrauch von heute.
    Verbraucht selbst keine Abfrage (gesehen am 28.11.2026). Sinnvoll vor einer Ermittlung mit vielen IP-Adressen: Jede
    ip_einordnung kostet bei ipapi.is eine Abfrage je Adresse. Die Felder kommen unverändert von ipapi.is. Passiv."""
    # Diese Abfrage kennt der Anbieter nur als GET: Der Schlüssel steht dabei in der Adresse und wird im Protokoll ersetzt. Die
    # Antwort nennt die E-Mail-Adresse des Kontos: Sie wird in der Rohdatei ersetzt (eigene_angaben)
    a = await abfrage(fall, zweck, werkzeug="ipapi_kontingent", quelle="ipapi.is", ziel="Kontingent", ziel_typ="konto",
                      url="https://ipapi.is/app/api/account", params={"key": schluessel("IPAPI_API_KEY", "ipapi.is")}, geheim=("key",),
                      eigene_angaben=("email",), cache_h=0, kein_treffer=(), deutung=_ipapi_deutung)
    if a.ergebnis != "ok" or not isinstance(a.daten, dict):
        return a.als_dict()
    stand = nimm(a.daten, "plan", "planName", "dailyLimit", "usedToday", "credits", "creditsUsed", "suspended")
    return a.als_dict({**stand, "kurz": f"heute {stand.get('usedToday')} von {stand.get('dailyLimit')} Abfragen verbraucht "
                                        f"(Paket {stand.get('plan')}, Angaben von ipapi.is)"})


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


def spur_lesen(d: dict, s: dict, tat: datetime | None, verlangt: str | None = None, stand_vom: str | None = None) -> dict:
    """Liest die Antwort der Context API von Spur (Form laut docs.spur.us, gelesen am 28.11.2026).

    tunnels[].anonymous trennt den Anonymisierungsdienst (true) vom Tunnel eines Firmenzugangs (false, «corporate or ZTNA
    infrastructure attributed as a tunnel but not anonymizing»). Bis zum 28.11.2026 zählte jeder Tunnel als Anonymisierungsdienst.
    Fehlt das Feld, zählt der Tunnel weiter, mit Hinweis. tunnels[].exits und tunnels[].entries nennen das andere Ende: Stehen
    dort Ausgänge, ist die abgefragte Adresse ein Eingang. Verkehr von einem Eingang stammt laut Spur nicht zwingend aus dem Dienst.
    ``verlangt`` ist der Tag, mit dem gefragt wurde (JJJJMMTT), ``stand_vom`` der Tag, den Spur zur Antwort nennt (x-result-dt)."""
    tunnel = [t for t in d.get("tunnels") or [] if isinstance(t, dict)]
    kunde = d.get("client") if isinstance(d.get("client"), dict) else {}
    risiken = [str(r) for r in d.get("risks") or []]
    arten: list[str] = []
    dienste: list[str] = []
    hinweise: list[str] = []
    rollen: set[str] = set()
    for t in tunnel:
        art = _SPUR_ART.get(str(t.get("type")).upper(), saeubern(str(t.get("type")), 30))
        betreiber = saeubern(str(t["operator"]), 60) if t.get("operator") else ""
        if t.get("anonymous") is False:
            hinweise.append(f"Spur führt die Adresse als Tunnel eines Firmenzugangs ({betreiber or 'Betreiber nicht genannt'}, {art}), "
                            "nicht als Anonymisierungsdienst (anonymous: false).")
            continue
        if art not in arten:
            arten.append(art)
        if betreiber and betreiber not in dienste:
            dienste.append(betreiber)
        if t.get("anonymous") is None:
            hinweise.append(f"Spur nennt für den Tunnel ({betreiber or art}) nicht, ob er anonymisiert (Feld anonymous fehlt). "
                            "Er zählt hier als Anonymisierungsdienst.")
        if t.get("exits"):
            rollen.add("Eingang")
        if t.get("entries"):
            rollen.add("Ausgang")
    proxys = [saeubern(str(p), 40) for p in kunde.get("proxies") or []]
    if proxys or "CALLBACK_PROXY" in risiken:
        arten.append("Residential Proxy")
    if proxys:
        hinweise.append(f"Spur hat von dieser Adresse aus Verkehr des Proxy-Netzes {', '.join(proxys[:3])} beobachtet. Das sagt nicht, wem die "
                        "Adresse gehört: Dieselbe Adresse kann daneben gewöhnlichen Verkehr tragen.")
    s.update(fuehrt=bool(arten), arten=arten, anschlussart=saeubern(d.get("infrastructure"), 40) or None,
             netz={k: w for k, w in {"as": f"AS{(d.get('as') or {}).get('number')}" if (d.get("as") or {}).get("number") else None,
                                     "betreiber": saeubern((d.get("as") or {}).get("organization"), 80),
                                     "organisation": saeubern(d.get("organization"), 80),
                                     "land": (d.get("location") or {}).get("country")}.items() if w})
    if s["fuehrt"]:
        s["heute"] = "geführt" if not verlangt else None
        s["dienst"] = dienste[0] if dienste else (proxys[0] if proxys else None)
        # Als Anschluss eines Unbeteiligten gilt die Adresse nur, wenn Spur sie nicht selbst einem Rechenzentrum zuordnet
        s["residential"] = "Residential Proxy" in arten and str(d.get("infrastructure") or "").upper() != "DATACENTER"
        rolle = "Eingang" if rollen == {"Eingang"} else "Ausgang" if rollen == {"Ausgang"} else "Eingang und Ausgang" if rollen else None
        if rolle:
            s["rolle"] = rolle
        if rolle == "Eingang":
            hinweise.append("Spur führt die Adresse als Eingang des Dienstes (die Antwort nennt Ausgänge am anderen Ende). Verkehr von einem "
                            "Eingang stammt nicht zwingend aus dem Dienst.")
    if tat and not verlangt:
        s["zur_tatzeit"] = "Stand von heute, nicht der Tatzeit (historische Abfragen bei Spur sind ausgeschaltet: SPUR_HISTORISCH=0)."
    elif tat and stand_vom == verlangt:
        if s["fuehrt"]:
            s["zur_tatzeit"], s["tatzeit_gedeckt"] = f"Stand der Quelle am {tat.strftime('%d.%m.%Y')} (historische Abfrage).", True
        else:
            s["zur_tatzeit"], s["tatzeit_gedeckt"] = (f"Im Stand der Quelle vom {tat.strftime('%d.%m.%Y')} (historische Abfrage) ist die Adresse "
                                                      "nicht als Anonymisierungsdienst geführt."), True
    elif tat:
        # Spur nennt den Tag, für den die Antwort gilt, in der Kopfzeile x-result-dt. Ohne diese Bestätigung ist nur belegt, was verlangt war
        s["zur_tatzeit"] = (f"Verlangt war der Stand vom {_tag(verlangt)}. " + (
            f"Die Antwort gilt laut Spur für den {_tag(stand_vom)}: Für die Tatzeit ist sie kein Beleg." if stand_vom else
            "Spur nennt den Tag der Antwort nicht (Kopfzeile x-result-dt fehlt): Dass sie für die Tatzeit gilt, ist nicht belegt."))
    if hinweise:
        s.setdefault("hinweise", []).extend(hinweise)
    return s


async def _spur(v: Vorgang, ip: str, tat: datetime | None) -> dict:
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
    d = a.daten if a.ergebnis == "ok" and isinstance(a.daten, dict) else None
    if d is None:
        return s
    return spur_lesen(d, s, tat, verlangt, (a.kopf or {}).get("x-result-dt"))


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
        ergebnis["vermerk"] = "Quellen uneinig"
    if ja:
        ergebnis["aussagen"] = [{k: s[k] for k in ("quelle", "arten", "dienst", "rolle", "angebote", "weitere_dienste", "zuerst", "zuletzt", "sichtungen", "heute",
                                                   "geloescht_am", "austrag_geplant", "residential", "hinweise", "beleg") if s.get(k) not in (None, [], "")}
                                for s in ja]
        # Nennt jede Quelle, die die Adresse führt, sie nur als Eingang eines Dienstes, ist sie kein belegter Ausgang
        if all(s.get("rolle") == "Eingang" for s in ja):
            ergebnis["rolle"] = "Eingang"
        ergebnis["residential"] = any(s.get("residential") for s in ja)
        ergebnis["dienste"] = list(dict.fromkeys(s["dienst"] for s in ja if s.get("dienst")))
        ergebnis["arten"] = list(dict.fromkeys(a for s in ja for a in s["arten"]))
    if nein:
        ergebnis["ohne_eintrag"] = [{"quelle": s["quelle"], "beleg": s["beleg"]} for s in nein]
    return ergebnis


def _aufzaehlung(namen: list[str]) -> str:
    return namen[0] if len(namen) == 1 else ", ".join(namen[:-1]) + " und " + namen[-1] if namen else ""


def erklaerung(ip: str, u: dict, stimmen: list[dict], tat: datetime | None, jetzt: datetime) -> str:
    """Die Einordnung in einfachen Worten. Nie eine Person: Eine IP-Adresse identifiziert niemanden."""
    zeit = jetzt.astimezone(kern.zeitzone()).strftime("%d.%m.%Y, %H:%M")
    if u["wert"] == "ja":
        wer = _aufzaehlung([a["quelle"] for a in u["aussagen"]])
        was = ", ".join(u.get("arten") or [])
        dienst = f" Als Dienst genannt: {', '.join(u['dienste'])}." if u.get("dienste") else ""
        if not was and not dienst:      # geführt, aber ohne Art und ohne Dienst: genau so wiedergeben, nicht ausschmücken
            t = (f"{wer} führt die Adresse {ip} als anonym, nennt aber weder die Art noch einen Dienst. Mehr sagt die Quelle nicht. "
                 "Trifft der Eintrag zu, gehen über die Adresse die Verbindungen vieler Unbekannter.")
        elif u.get("rolle") == "Eingang":
            t = (f"Die Adresse {ip} ist laut {wer} ein Eingang eines Anonymisierungsdienstes ({was or 'ohne Angabe der Art'}).{dienst} "
                 "Über einen Eingang verbinden sich Nutzer mit dem Dienst. Verkehr, der von dieser Adresse ausgeht, stammt nicht "
                 "zwingend aus dem Dienst: Als Ausgang führt sie keine Quelle.")
        else:
            t = (f"Die Adresse {ip} ist laut {wer} der Ausgang eines Anonymisierungsdienstes ({was or 'ohne Angabe der Art'}).{dienst} "
                 "Über einen solchen Ausgang gehen die Verbindungen vieler Unbekannter.")
        if (not was and not dienst) or u.get("rolle") == "Eingang":
            pass
        elif "Tor" in (u.get("arten") or []):
            t += (" Beim Tor-Netz kennt auch der Betreiber des Ausgangs die Herkunft einer Verbindung nicht: Sie läuft über mehrere "
                  "Stationen, von denen jede nur die nächste kennt.")
        else:
            t += " Wer zur Tatzeit über diese Adresse kam, weiss nur der Betreiber des Dienstes, wenn überhaupt."
        if u.get("residential"):
            t += (" Die Adresse gehört zu einem Privat- oder Mobilfunkanschluss: Bei einem Residential Proxy läuft der Dienst über das Gerät "
                  "eines Anschlussinhabers, der davon in der Regel nichts weiss. Er ist voraussichtlich unbeteiligt.")
        if u.get("vermerk"):
            ohne = _aufzaehlung([s["quelle"] for s in u["ohne_eintrag"]])
            t += f" Die Quellen sind uneinig: {ohne} {'führen' if len(u['ohne_eintrag']) > 1 else 'führt'} die Adresse nicht."
    elif u["wert"] == "kein Hinweis":
        t = (f"Keine der befragten Quellen ({', '.join(u['geantwortet'])}) führt die Adresse {ip} als Ausgang eines VPN, eines Proxys oder des "
             f"Tor-Netzes. Das ist kein «nein». {VORBEHALT}")
    else:
        gruende = "; ".join(f"{o['quelle']}: {o['grund']}" for o in u["nicht_geantwortet"]) or "keine Quelle zu dieser Frage befragt"
        t = (f"Ob die Adresse {ip} zu einem Anonymisierungsdienst gehört, ist nicht geprüft ({gruende}). {VORBEHALT} "
             "Die Abklärung lässt sich nachholen: mit einem eingerichteten Schlüssel, oder von Hand über tools/beleg.py.")
    t += f" Die Auskunft gilt für den Abfragezeitpunkt ({zeit})."
    if tat:
        damals = [f"{s['quelle']}: {s['zur_tatzeit']}" for s in stimmen if isinstance(s.get("zur_tatzeit"), str)]
        t += f" Die Tat lag früher ({tat.astimezone(kern.zeitzone()).strftime('%d.%m.%Y, %H:%M')}). "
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
    """Wo ein Editionsbegehren ansetzen kann, mit dem Vorbehalt, der zum Wert gehört."""
    anbieter = _netzbetreiber(netz)
    if u["wert"] == "ja":
        if "Tor" in (u.get("arten") or []):
            t = (f"Die Adresse {ip} ist ein Ausgang des Tor-Netzes. Ein Editionsbegehren an den Netzbetreiber ({anbieter}) oder an den "
                 "Betreiber des Ausgangs führt nicht zum Nutzer: Der Ausgang kennt die Herkunft der Verbindungen nicht.")
        else:
            dienste = ", ".join(u.get("dienste") or []) or "des Dienstes (von den Quellen nicht benannt)"
            t = (f"Zuerst an den Betreiber {dienste}: Nur er kann wissen, wer zur Tatzeit über die Adresse {ip} kam. "
                 f"Ein Editionsbegehren an den Netzbetreiber ({anbieter}) nennt nur den Kunden, dem die Adresse zugeteilt ist.")
        if u.get("rolle") == "Eingang" and "Tor" not in (u.get("arten") or []):
            t += (" Die Quellen führen die Adresse nur als Eingang des Dienstes: Verkehr von dieser Adresse stammt nicht zwingend aus dem Dienst. "
                  f"Ein Editionsbegehren an den Netzbetreiber ({anbieter}) kommt deshalb ebenso in Frage.")
        if u.get("residential"):
            t += " Bei einem Residential Proxy ist der Anschlussinhaber voraussichtlich unbeteiligt. Das gehört ins Begehren und in die Würdigung der Antwort."
        if u.get("vermerk"):
            t += " Die Quellen sind uneinig, siehe Einordnung."
        return t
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
    return t


_NETZ_VORRANG = ("RIPEstat", "ipapi.is", "proxycheck.io", "Spur", "AbuseIPDB")


@werkzeug
async def ip_einordnung(fall: Fall, zweck: Zweck, ip: str,
                        tatzeit: Annotated[str | None, Field(description=(
                            "Zeitpunkt der Tat, z. B. 2026-10-02T14:10:00Z oder 2026-10-02. Mit Tatzeit: wer das Netz damals ankündigte "
                            "und hielt, und ob die Adresse damals als Anonymisierungsdienst geführt war (Fenster: 60 Tage)."))] = None,
                        quellen: Annotated[list[str] | None, Field(description=(
                            f"Nur diese Quellen fragen ({', '.join(QUELLEN)}). Ohne Angabe alle eingerichteten."))] = None) -> dict:
    """Ordnet eine IP-Adresse ein: Netz (Präfix, AS, Inhaber, Land, Meldestelle), Art des Anschlusses je Quelle, und ob die
    Adresse der Ausgang eines Anonymisierungsdienstes ist (VPN, Proxy, Tor, Residential Proxy). Der Wert dazu ist genau einer
    von: «ja», «kein Hinweis» (kein «nein»!), «nicht geprüft». Für jede IP eines Falls aufrufen, bevor sie einem Anschluss
    zugeschrieben wird: Hinter einem Privatanschluss kann ein Unbeteiligter stehen, über dessen Gerät ein Residential Proxy
    läuft. Der Abschlussrapport verlangt den Wert für jede IP. Bündelt mehrere Abfragen: 'protokoll_id' belegt die Auswertung."""
    ip = pruef_ip(ip)
    tat = zeit_lesen(tatzeit)
    jetzt = kern.uhr()
    if tat and tat > jetzt + timedelta(minutes=5):
        raise Abbruch("Die Tatzeit liegt in der Zukunft.")
    nur = {q.strip().lower() for q in quellen or [] if q and q.strip()}
    if nur - set(QUELLEN):
        raise Abbruch(f"Unbekannte Quelle(n): {', '.join(sorted(nur - set(QUELLEN)))}. Möglich: {', '.join(QUELLEN)}.")
    v = Vorgang(fall, zweck, "ip_einordnung", abruf=ABRUF)
    stimmen: list[dict] = []
    for name, aufruf in (("proxycheck", lambda: _proxycheck(v, ip, tat)), ("ipapi", lambda: _ipapi(v, ip)),
                         ("ripestat", lambda: _ripestat(v, ip, tat)), ("abuseipdb", lambda: _abuseipdb(v, ip)),
                         ("spur", lambda: _spur(v, ip, tat))):
        if not nur or name in nur:
            stimmen.append(await aufruf())
    u = urteil(stimmen)
    je = {s["quelle"]: s for s in stimmen}
    netz: dict[str, Any] = {}
    for quelle in _NETZ_VORRANG:                       # die Register zuerst, dann die übrigen Stimmen für das, was fehlt
        for feld, wert in (je.get(quelle, {}).get("netz") or {}).items():
            netz.setdefault(feld, wert)
    damals = (je.get("RIPEstat") or {}).get("zur_tatzeit")
    befund = {
        "ip": ip, "abfragezeit": _iso(jetzt), **({"tatzeit": _iso(tat)} if tat else {}),
        "netz": {**netz, **({"zur_tatzeit": damals} if isinstance(damals, dict) else {})},
        "anschlussart": [{"quelle": s["quelle"], "art": s["anschlussart"], **({"merkmale": s["merkmale"]} if s.get("merkmale") else {})}
                         for s in stimmen if s.get("anschlussart")],
        "anonymisierung": u,
        "erklaerung": erklaerung(ip, u, stimmen, tat, jetzt),
        "ansatzpunkt": ansatz(ip, u, netz, [{"art": s["anschlussart"]} for s in stimmen if s.get("anschlussart")]),
        "quellenstand": {s["quelle"]: ({"ergebnis": "ok", "beleg": s["beleg"]} if s["geantwortet"]
                                       else {"ergebnis": "aus" if "fehlt" in str(s.get("grund")) or s.get("grund") == kern.AUSGESCHALTET else "fehler", "hinweis": s.get("grund"),
                                             **({"beleg": s["beleg"]} if s.get("beleg") else {})}) for s in stimmen},
    }
    hinweise = [f"{s['quelle']}: {h}" for s in stimmen for h in s.get("hinweise") or []]
    if hinweise:
        befund["hinweise"] = hinweise
    return v.abschluss(ip, "ip", befund, quellen=[s["quelle"] for s in stimmen if s["geantwortet"]],
                       parameter={"ip": ip, "tatzeit": _iso(tat), "quellen": sorted(nur) or None},
                       details={"stimmen": stimmen}, hinweis=FREMD)

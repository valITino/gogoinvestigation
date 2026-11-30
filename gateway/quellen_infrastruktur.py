"""Infrastruktur-Quellen: Shodan, Spur, AbuseIPDB, VirusTotal. Alle passiv.

Passiv heisst: Wir fragen die Datenbank eines Dritten ab und berühren das Ziel nicht selbst.
Der Anbieter sieht aber den abgefragten Indikator. Was er damit tut, bestimmt er: VirusTotal
schreibt bei IP-Adressen und Domains, dass jeder abgefragte Indikator gescannt und in den
Datenbestand aufgenommen wird (docs.virustotal.com/reference/ip-info und …/domain-info, gesehen
am 23.11.2026). «Das Ziel merkt nichts» lässt sich dort deshalb nicht zusichern.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Annotated

from urllib.parse import quote

from pydantic import Field

from . import kern
from .kern import (Abbruch, Antwort, Fall, Zweck, abfrage, nimm, pruef_domain, pruef_hash, pruef_ip,
                   pruef_muster, pruef_url, saeubern, schluessel, werkzeug)

# --------------------------------------------------------------------------- Shodan

SHODAN = "https://api.shodan.io"


_quelle_sagt = kern.quelle_sagt


def _shodan_deutung(status: int, daten: object, text: str | None) -> tuple[str, str | None] | None:
    """Was Shodan mit dem Status sagt (book.shodan.io/changelog/2025-11-10 und …/2026-10-shodan-update, gesehen am 28.11.2026):
    429 heisst «mehr als eine Anfrage je Sekunde», nicht «Kontingent leer». Shodan verwirft dann nur die überzählige Anfrage.
    400 ist ein fehlerhafter Suchausdruck, 503 eine Zeitüberschreitung bei Shodan."""
    if status == 429:
        return "fehler", ("Shodan: mehr als eine Anfrage je Sekunde (HTTP 429). Shodan verwirft nur die überzählige Anfrage, "
                          "die Query-Credits sind davon nicht berührt." + _quelle_sagt(daten, text))
    if status == 400:
        return "fehler", ("Shodan weist die Anfrage zurück (HTTP 400): Suchausdruck oder Angabe berichtigen, nicht unverändert "
                          "wiederholen." + _quelle_sagt(daten, text))
    if status == 503:
        return "fehler", "Shodan hat die Anfrage nicht rechtzeitig beantwortet (HTTP 503). Später erneut versuchen, bei einer Suche den Ausdruck enger fassen."
    return None


async def _shodan(fall: str, zweck: str, **angaben: object) -> Antwort:
    """Eine Abfrage bei Shodan. Auf HTTP 429 folgt nach einer Pause genau ein zweiter Versuch: Die Rate ist eine Anfrage je
    Sekunde, und eine Sekunde später geht dieselbe Anfrage durch. Beide Versuche stehen im Protokoll."""
    a = await abfrage(fall, zweck, quelle="Shodan", deutung=_shodan_deutung, **angaben)
    # Nennt Shodan eine längere Wartezeit oder eine unlesbare, käme der zweite Versuch zu früh: Dann bleibt es bei der Meldung
    if a.status == 429 and not a.aus_cache and not a.warten_unklar and (a.warten or 0) <= kern.HOECHSTWARTEZEIT:
        await kern.schlaf(min(max(a.warten or 1.5, 1.5), kern.HOECHSTWARTEZEIT))
        a = await abfrage(fall, " ".join(zweck.split()) + " (zweiter Versuch)", quelle="Shodan", deutung=_shodan_deutung, **angaben)
    return a


def _shodan_host(d: dict) -> dict:
    dienste = []
    banner = [s for s in (d.get("data") or []) if isinstance(s, dict)]
    zeiten = sorted(str(s["timestamp"]) for s in banner if s.get("timestamp"))
    for s in banner[:30]:
        e = nimm(s, "port", "transport", "product", "version", "timestamp")
        http = s.get("http") or {}
        if http:
            e["http"] = nimm(http, "title", "server", "host", "status")
            if (http.get("favicon") or {}).get("hash") is not None:
                e["http"]["favicon_hash"] = http["favicon"]["hash"]
        cert = (s.get("ssl") or {}).get("cert") or {}
        if cert:
            e["tls"] = {"subject_cn": (cert.get("subject") or {}).get("CN"),
                        "issuer_cn": (cert.get("issuer") or {}).get("CN"),
                        "sha256": (cert.get("fingerprint") or {}).get("sha256"),
                        "gueltig_bis": cert.get("expires")}
        if (s.get("ssh") or {}).get("fingerprint"):
            e["ssh_fingerprint"] = s["ssh"]["fingerprint"]
        dienste.append(e)
    # Der Befund zeigt höchstens 30 Banner. Wie viele Shodan lieferte und welche Zeitspanne sie decken, steht daneben:
    # Sonst läse sich eine gekürzte Liste als vollständig. Die Reihenfolge ist die von Shodan (nicht dokumentiert).
    return {**nimm(d, "ip_str", "org", "isp", "asn", "os", "country_code", "country_name", "city",
                   "hostnames", "domains", "ports", "tags", "last_update"),
            "vulns": sorted(d.get("vulns") or [])[:40], "dienste": dienste,
            "banner_gesamt": len(banner), "banner_gezeigt": len(dienste),
            **({"banner_von": zeiten[0], "banner_bis": zeiten[-1]} if zeiten else {})}


@werkzeug
async def shodan_host(fall: Fall, zweck: Zweck, ip: str,
                      verlauf: Annotated[bool, Field(description=(
                          "Auch frühere Banner liefern. Laut Shodan reicht der Verlauf höchstens 90 Tage zurück und "
                          "umfasst höchstens 1'000 Banner. Für ältere Stände taugt er nicht."))] = False) -> dict:
    """Shodan: offene Ports, Dienste, TLS-Zertifikate, Hostnamen und Betreiber einer IP.
    Zeigt, was auf dem Server läuft. Verbraucht keine Query-Credits. Der Befund zeigt höchstens 30 Banner:
    banner_gesamt nennt, wie viele Shodan lieferte, banner_von und banner_bis die Zeitspanne."""
    ip = pruef_ip(ip)
    a = await _shodan(fall, zweck, werkzeug="shodan_host", ziel=ip, ziel_typ="ip",
                      url=f"{SHODAN}/shodan/host/{ip}",
                      params={"key": schluessel("SHODAN_API_KEY", "Shodan"),
                              "history": "true" if verlauf else None}, geheim=("key",))
    return a.als_dict(_shodan_host(a.daten) if a.ergebnis == "ok" else None)


@werkzeug
async def shodan_internetdb(fall: Fall, zweck: Zweck, ip: str) -> dict:
    """Shodan InternetDB: Schnellübersicht einer IP (Ports, Hostnamen, CPEs, Tags, bekannte
    Schwachstellen). Kein Schlüssel nötig, wöchentlich aktualisiert. Gut für die erste Sichtung."""
    ip = pruef_ip(ip)
    a = await abfrage(fall, zweck, werkzeug="shodan_internetdb", quelle="Shodan InternetDB", ziel=ip,
                      ziel_typ="ip", url=f"https://internetdb.shodan.io/{ip}")
    return a.als_dict(a.daten if a.ergebnis == "ok" else None)


@werkzeug
async def shodan_dns(fall: Fall, zweck: Zweck, domain: str,
                     seite: Annotated[int, Field(ge=1, le=50, description=(
                         "Seite der DNS-Einträge, je 100 (Vorgabe 1). Jede Seite kostet laut Shodan einen Query-Credit: "
                         "nur weiterblättern, wenn weitere_eintraege gesetzt ist und die Einträge gebraucht werden."))] = 1) -> dict:
    """Shodan: bekannte Subdomains und DNS-Einträge einer Domain, die Einträge seitenweise zu 100. Verbraucht 1 Query-Credit
    (laut Shodan seit Oktober 2026 nur bei Erfolg und wenn die Antwort nicht aus Shodans Zwischenspeicher kommt). Braucht die
    Membership. weitere_eintraege gibt an, was Shodan im Feld «more» meldet: Dann zeigt der Befund nicht alles."""
    domain = pruef_domain(domain)
    a = await _shodan(fall, zweck, werkzeug="shodan_dns", ziel=domain, ziel_typ="domain",
                      url=f"{SHODAN}/dns/domain/{domain}",
                      # Seite 1 geht ohne den Parameter hinaus: Adresse und Fall-Cache bleiben, wie sie waren
                      params={"key": schluessel("SHODAN_API_KEY", "Shodan"), "page": seite if seite > 1 else None}, geheim=("key",))
    if a.ergebnis != "ok":
        return a.als_dict()
    d = a.daten
    alle, subdomains = d.get("data") or [], d.get("subdomains") or []
    eintraege = [nimm(e, "subdomain", "type", "value", "last_seen") for e in alle[:120]]
    return a.als_dict({"domain": d.get("domain"), "subdomains": subdomains[:200], "subdomains_gesamt": len(subdomains),
                       "tags": d.get("tags"), "eintraege": eintraege, "eintraege_gesamt": len(alle), "seite": seite,
                       "weitere_eintraege": d.get("more")})


@werkzeug
async def shodan_suche(fall: Fall, zweck: Zweck,
                       abfrage_text: Annotated[str, Field(description=(
                           "Shodan-Suchausdruck, z. B. 'ssl.cert.fingerprint:<sha1>', "
                           "'http.favicon.hash:<zahl>' oder 'hostname:beispiel.ch'"))],
                       nur_zaehlen: Annotated[bool, Field(description=(
                           "true: nur Trefferzahl und Verteilung (kostet nichts). "
                           "false: Trefferliste (kostet Query-Credits)"))] = True) -> dict:
    """Shodan-Suche über alle Hosts. Für Pivots: Wo taucht dasselbe Zertifikat, Favicon oder
    Banner noch auf? Immer zuerst mit nur_zaehlen=true prüfen, wie viele Treffer es gibt."""
    q = " ".join(abfrage_text.split())
    if len(q) < 4:
        raise Abbruch("Suchausdruck zu kurz.")
    pfad = "count" if nur_zaehlen else "search"
    a = await _shodan(fall, zweck, werkzeug="shodan_suche", ziel=q, ziel_typ="suchausdruck",
                      url=f"{SHODAN}/shodan/host/{pfad}",
                      params={"key": schluessel("SHODAN_API_KEY", "Shodan"), "query": q,
                              "facets": "org:10,country:10,port:10" if nur_zaehlen else None},
                      geheim=("key",))
    if a.ergebnis != "ok":
        return a.als_dict()
    d = a.daten
    treffer = [nimm(m, "ip_str", "port", "org", "hostnames", "timestamp", "product")
               | {"land": (m.get("location") or {}).get("country_code")}
               for m in (d.get("matches") or [])[:50]]
    return a.als_dict({"gesamt": d.get("total"), "verteilung": d.get("facets"), "treffer": treffer})


@werkzeug
async def shodan_kontingent(fall: Fall, zweck: Zweck) -> dict:
    """Shodan: Paket und Query-Credits des eigenen Schlüssels lesen (Endpunkt api-info). Sinnvoll vor shodan_dns und vor einer
    Trefferliste von shodan_suche: Beide kosten Query-Credits (Membership: 100 im Monat, zurückgesetzt am Monatsanfang).
    Die Felder kommen unverändert von Shodan. Passiv. Einen Verbrauch nennt Shodan für diese Abfrage nicht."""
    a = await _shodan(fall, zweck, werkzeug="shodan_kontingent", ziel="Kontingent", ziel_typ="konto", url=f"{SHODAN}/api-info",
                      params={"key": schluessel("SHODAN_API_KEY", "Shodan")}, geheim=("key",), cache_h=0)
    if a.ergebnis != "ok" or not isinstance(a.daten, dict):
        return a.als_dict()
    stand = nimm(a.daten, "plan", "query_credits", "scan_credits", "monitored_ips", "usage_limits")
    if "plan" not in stand and "query_credits" not in stand:
        return a.als_dict(stand or None, hinweis="Shodan hat geantwortet, aber weder Paket noch Query-Credits genannt. Die Antwort liegt in den Rohdaten.")
    return a.als_dict({**stand, "kurz": f"Paket {stand.get('plan', 'nicht genannt')}: query_credits {stand.get('query_credits', 'nicht genannt')}, "
                                        f"scan_credits {stand.get('scan_credits', 'nicht genannt')} (Angaben von Shodan)"})


# --------------------------------------------------------------------------- Spur

@werkzeug
async def spur_kontext(fall: Fall, zweck: Zweck, ip: str,
                       datum: Annotated[str | None, Field(description=(
                           "Optional JJJJMMTT für den Stand an einem früheren Tag. Braucht bei Spur den Plan Pro oder höher "
                           "(bei Enterprise als Zusatz) und am Token die Berechtigung «Context API Historical Query». "
                           "Die Historie reicht laut Spur rund zwei Jahre zurück."))] = None) -> dict:
    """Spur: Ist die IP ein VPN-, Proxy- oder Tor-Ausgang, ein Rechenzentrum oder ein
    Privatanschluss? Nennt Anonymisierungsdienst, Betreiber und beobachtetes Nutzerverhalten.
    Entscheidend für die Frage, ob eine IP einer Person zugeordnet werden kann.
    Lesehilfe: Unter tunnels heisst anonymous false «Tunnel eines Firmenzugangs, kein Anonymisierungsdienst». Nennt ein Tunnel
    exits, ist die Adresse ein Eingang des Dienstes, nennt er entries, ein Ausgang. client.proxies nennt Proxy-Netze, deren
    Verkehr Spur von der Adresse aus beobachtet hat: Das sagt nicht, wem die Adresse gehört. Der Ort ist gemessen, nicht aus
    dem Register. Jede Abfrage zählt gegen das Kontingent der Abrechnungsperiode (Stand: spur_kontingent)."""
    from .quellen_ip import SPUR_404, spur_deutung
    ip = pruef_ip(ip)
    if datum:
        datum = pruef_muster(datum, r"20\d{6}", "datum (JJJJMMTT)")
        try:
            datetime.strptime(datum, "%Y%m%d")
        except ValueError as e:         # vor der Abfrage: Sie zählte sonst gegen das Kontingent
            raise Abbruch(f"'{datum}' ist kein Datum (JJJJMMTT).") from e
    a = await abfrage(fall, zweck, werkzeug="spur_kontext", quelle="Spur", ziel=ip, ziel_typ="ip",
                      url=f"https://api.spur.us/v2/context/{ip}", params={"dt": datum},
                      kopf={"Token": schluessel("SPUR_TOKEN", "Spur")}, kontingent=True, merke_kopf=("x-result-dt",),
                      # 404 dokumentiert Spur nur für die Abfrage mit Datum («kein Stand für diesen Tag gespeichert»)
                      kein_treffer=(404,) if datum else (), deutung=spur_deutung(bool(datum)))
    if a.ergebnis == "kein_treffer":
        return a.als_dict(erklaerung=SPUR_404)
    if a.ergebnis != "ok":
        return a.als_dict()
    d = a.daten
    stand = (a.kopf or {}).get("x-result-dt")
    return a.als_dict({**nimm(d, "ip", "as", "organization", "infrastructure", "location", "risks",
                              "services", "tunnels"),
                       "client": nimm(d.get("client"), "behaviors", "types", "proxies", "count",
                                      "countries", "spread", "concentration"),
                       # Der Tag, für den die Antwort laut Spur gilt. Bei einer Abfrage mit Datum muss er dem verlangten entsprechen
                       **({"stand_vom": stand} if stand else {}),
                       **({"hinweis_datum": f"Verlangt war der Stand vom {datum}. Spur nennt für die Antwort "
                                            + (f"den {stand}." if stand else "keinen Tag (Kopfzeile x-result-dt fehlt).")}
                          if datum and stand != datum else {})})


def _spur_status_deutung(status: int, daten: object, text: str | None) -> tuple[str, str | None] | None:
    """Der Endpunkt status selbst: Eine Abweisung mit 429 verweist nicht auf dieses Werkzeug zurück."""
    if status == 429:
        return "fehler", ("Spur weist auch die Abfrage des Kontingents ab (HTTP 429). Der Stand ist nicht lesbar: im Konto bei Spur "
                          "nachsehen, nicht wiederholen." + _quelle_sagt(daten, text))
    return None


@werkzeug
async def spur_kontingent(fall: Fall, zweck: Zweck) -> dict:
    """Spur: Wie viele Abfragen bleiben dem Token in dieser Abrechnungsperiode (Endpunkt status)? Verbraucht laut Spur selbst
    keine Abfrage. HTTP 429 bei spur_kontext oder ip_einordnung heisst bei Spur «Kontingent leer»: Dann zeigt dieses Werkzeug
    den Stand. Braucht am Token die Berechtigung «Context API»."""
    a = await abfrage(fall, zweck, werkzeug="spur_kontingent", quelle="Spur", ziel="Kontingent", ziel_typ="konto",
                      url="https://api.spur.us/status", kopf={"Token": schluessel("SPUR_TOKEN", "Spur")}, cache_h=0,
                      kein_treffer=(), deutung=_spur_status_deutung)
    if a.ergebnis != "ok" or not isinstance(a.daten, dict):
        return a.als_dict()
    stand = nimm(a.daten, "active", "queriesRemaining", "serviceTier")
    if "queriesRemaining" not in stand:
        return a.als_dict(stand or None, hinweis="Spur hat geantwortet, aber keinen Stand des Kontingents genannt. Die Antwort liegt in den Rohdaten.")
    return a.als_dict({**stand, "kurz": f"Abfragen übrig in dieser Abrechnungsperiode: {stand['queriesRemaining']}"
                                        + (". Spur führt das Konto als nicht aktiv." if stand.get("active") is False else "")})


# --------------------------------------------------------------------------- AbuseIPDB

ABUSE = "https://api.abuseipdb.com/api/v2"
# Kategorienummern laut AbuseIPDB
_KAT = {1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force",
        6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam",
        11: "Email Spam", 12: "Blog Spam", 13: "VPN IP", 14: "Port Scan", 15: "Hacking",
        16: "SQL Injection", 17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
        21: "Web App Attack", 22: "SSH", 23: "IoT Targeted"}


def _meldungen(liste: list | None, n: int) -> list:
    """Die jüngsten n Meldungen. In welcher Reihenfolge AbuseIPDB die Liste liefert, ist nicht dokumentiert: Deshalb wird hier
    nach dem Zeitpunkt der Meldung geordnet, bevor gekürzt wird."""
    geordnet = sorted((m for m in liste or [] if isinstance(m, dict)), key=lambda m: str(m.get("reportedAt") or ""), reverse=True)
    return [{"zeit": m.get("reportedAt"), "kategorien": [_KAT.get(k, k) for k in m.get("categories") or []],
             "kommentar": saeubern(m.get("comment"), 200), "melder_land": m.get("reporterCountryCode")}
            for m in geordnet[:n]]


def _reports_deutung(status: int, daten: object, text: str | None) -> tuple[str, str | None] | None:
    """Der Endpunkt reports ist laut AbuseIPDB eine offene Beta («It may change without notice», docs.abuseipdb.com, gelesen am
    28.11.2026). Eine geänderte Form der Antwort soll nicht aussehen wie «keine Meldungen»."""
    if status == 200:
        d = daten.get("data") if isinstance(daten, dict) else None
        if not isinstance(d, dict) or not isinstance(d.get("results"), list):
            return "fehler", ("AbuseIPDB hat die Meldungen nicht in der erwarteten Form geliefert (data.results fehlt). Der Endpunkt ist "
                              "laut Anbieter eine offene Beta. Details in den Rohdaten.")
    return None


@werkzeug
async def abuseipdb_pruefen(fall: Fall, zweck: Zweck, ip: str,
                            tage: Annotated[int, Field(ge=1, le=365, description="Betrachteter Zeitraum in Tagen")] = 90,
                            meldungen: Annotated[int, Field(ge=0, le=100, description=(
                                "Wie viele der jüngsten Einzelmeldungen der Befund zeigt (Vorgabe 10, höchstens 100). Die Antwort "
                                "enthält alle Meldungen des Zeitraums: Für eine Zeitachse hier mehr verlangen, statt abuseipdb_meldungen "
                                "zu rufen. Das schont das knappere Kontingent."))] = 10) -> dict:
    """AbuseIPDB: Wurde die IP als missbräuchlich gemeldet? Liefert den Abuse-Score (0–100),
    Anzahl und Art der Meldungen, Provider und Nutzungsart. Der Score beruht auf Meldungen
    Dritter und ist ein Hinweis, kein Beweis. Anbieter, Nutzungsart, Domain und Land bezieht AbuseIPDB
    laut eigener Dokumentation von IPinfo: Sie bestätigen den Netzinhaber nicht als eigene Stimme.
    Kostet eine Abfrage «check» (kostenloses Konto: 1'000 am Tag, Rücksetzung 00:00 UTC). Die Rohdatei enthält
    alle Meldungen des Zeitraums (laut Anbieter bis 10'000) und kann gross werden."""
    ip = pruef_ip(ip)
    a = await abfrage(fall, zweck, werkzeug="abuseipdb_pruefen", quelle="AbuseIPDB", ziel=ip, ziel_typ="ip",
                      url=f"{ABUSE}/check", params={"ipAddress": ip, "maxAgeInDays": tage, "verbose": ""},
                      kopf={"Key": schluessel("ABUSEIPDB_API_KEY", "AbuseIPDB")}, kontingent=True)
    if a.ergebnis != "ok":
        return a.als_dict()
    d = (a.daten or {}).get("data") or {}
    einzeln = d.get("reports") if isinstance(d.get("reports"), list) else []
    return a.als_dict({**nimm(d, "ipAddress", "abuseConfidenceScore", "totalReports", "numDistinctUsers",
                              "lastReportedAt", "isp", "usageType", "domain", "countryCode", "hostnames",
                              "isTor", "isWhitelisted", "isPublic"),
                       "zeitraum_tage": tage,       # Zahl und Score gelten für diesen Zeitraum, nicht für immer
                       "letzte_meldungen": _meldungen(einzeln, meldungen),
                       # Wie viele Einzelmeldungen die Antwort trägt: Der Befund zeigt davon die jüngsten
                       **({"meldungen_in_der_antwort": len(einzeln)} if len(einzeln) > meldungen else {})})


@werkzeug
async def abuseipdb_meldungen(fall: Fall, zweck: Zweck, ip: str,
                              tage: Annotated[int, Field(ge=1, le=365)] = 30,
                              seite: Annotated[int, Field(ge=1)] = 1) -> dict:
    """AbuseIPDB: einzelne Missbrauchsmeldungen zu einer IP mit Zeit, Kategorie und Kommentar, seitenweise zu 100.
    Für die Zeitachse: Wann fiel die IP womit auf? Knappes Kontingent: im kostenlosen Konto 100 Abfragen am Tag, je Seite eine
    (Rücksetzung 00:00 UTC). Zuerst abuseipdb_pruefen mit mehr Meldungen versuchen: Dessen Antwort enthält die Einzelmeldungen
    schon. Der Endpunkt ist laut Anbieter eine offene Beta. «total» gilt für den Zeitraum zeitraum_tage (Vorgabe 30, bei
    abuseipdb_pruefen 90): Die Zahlen der beiden Werkzeuge lassen sich nur bei gleichem Zeitraum vergleichen."""
    ip = pruef_ip(ip)
    a = await abfrage(fall, zweck, werkzeug="abuseipdb_meldungen", quelle="AbuseIPDB", ziel=ip, ziel_typ="ip",
                      url=f"{ABUSE}/reports",
                      params={"ipAddress": ip, "maxAgeInDays": tage, "page": seite, "perPage": 100},
                      kopf={"Key": schluessel("ABUSEIPDB_API_KEY", "AbuseIPDB")}, kontingent=True, deutung=_reports_deutung)
    if a.ergebnis != "ok":
        return a.als_dict()
    d = (a.daten or {}).get("data") or {}
    return a.als_dict({**nimm(d, "total", "page", "lastPage"), "zeitraum_tage": tage, "meldungen": _meldungen(d.get("results"), 100)})


# --------------------------------------------------------------------------- VirusTotal

VT = "https://www.virustotal.com/api/v3"


def _lesbar(befund: dict) -> dict:
    """Wandelt VirusTotals Unix-Zeitstempel in ISO-Zeit (UTC), damit niemand rechnen muss."""
    for k, v in list(befund.items()):
        if (k == "date" or k.endswith("_date")) and isinstance(v, int) and v > 0:
            befund[k] = datetime.fromtimestamp(v, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return befund


def _vt_kopf() -> dict:
    return {"x-apikey": schluessel("VIRUSTOTAL_API_KEY", "VirusTotal")}


def _vt_deutung(status: int, daten: object, text: str | None) -> tuple[str, str | None] | None:
    """VirusTotal antwortet bei HTTP 429 mit einem von zwei Codes (docs.virustotal.com/reference/errors, gesehen am 23.11.2026):
    QuotaExceededError («You have exceeded one of your quotas (minute, daily or monthly).») und TooManyRequestsError.
    Welches Fenster leer ist, sagt nur der Stand des Kontingents. Wiederholt wird nie von selbst."""
    if status != 429:
        return None
    fehler = daten.get("error") if isinstance(daten, dict) else None
    code = fehler.get("code") if isinstance(fehler, dict) else None
    if code == "QuotaExceededError":
        return "fehler", ("VirusTotal: Kontingent des Schlüssels erschöpft (HTTP 429, QuotaExceededError): Minute, Tag oder Monat. "
                          "Ob Tag oder Monat leer sind, zeigt virustotal_kontingent (frühestens nach einer Minute: Die Abfrage zählt "
                          "selbst zur Minutenrate). Sind beide nicht leer, war es die Minute. Das Tageskontingent kommt um 00:00 UTC "
                          "zurück. Nicht wiederholen, mit anderen Quellen weiterarbeiten." + _quelle_sagt(daten, text))
    if code == "TooManyRequestsError":
        return "fehler", ("VirusTotal: zu viele Anfragen in kurzer Zeit (HTTP 429, TooManyRequestsError). Nicht sofort wiederholen, "
                          "frühestens nach einer Minute weiterfragen." + _quelle_sagt(daten, text))
    return None


def _vt_basis(d: dict) -> tuple[dict, dict]:
    daten = (d or {}).get("data") or {}
    return daten, daten.get("attributes") or {}


def _vt_urteil(attr: dict) -> dict:
    stats = attr.get("last_analysis_stats") or {}
    benannt = sorted({r.get("result") for r in (attr.get("last_analysis_results") or {}).values()
                      if r.get("category") in ("malicious", "suspicious") and r.get("result")})
    return {"erkennungen": stats, "gesamt_scanner": sum(v for v in stats.values() if isinstance(v, int)),
            "bezeichnungen": benannt[:15], **nimm(attr, "reputation", "tags", "last_analysis_date")}


@werkzeug
async def virustotal_ip(fall: Fall, zweck: Zweck, ip: str) -> dict:
    """VirusTotal: Einschätzung einer IP durch Sicherheitsanbieter, dazu Netz, AS und Land.
    Laut VirusTotal wird jede abgefragte IP-Adresse gescannt und in den Datenbestand aufgenommen, den die Nutzer des
    Dienstes einsehen. Eine Adresse, die nur die Ermittlung kennt, deshalb zuerst bei Quellen ohne diese Folge prüfen.
    «0 Erkennungen» entlastet nicht: Der Eintrag kann erst durch die Abfrage entstanden sein (last_analysis_date beachten)."""
    ip = pruef_ip(ip)
    a = await abfrage(fall, zweck, werkzeug="virustotal_ip", quelle="VirusTotal", ziel=ip, ziel_typ="ip",
                      url=f"{VT}/ip_addresses/{ip}", kopf=_vt_kopf(), deutung=_vt_deutung)
    if a.ergebnis != "ok":
        return a.als_dict()
    _, attr = _vt_basis(a.daten)
    return a.als_dict(_lesbar({**_vt_urteil(attr), **nimm(attr, "as_owner", "asn", "country", "network",
                                                          "regional_internet_registry")}))


@werkzeug
async def virustotal_domain(fall: Fall, zweck: Zweck, domain: str) -> dict:
    """VirusTotal: Einschätzung einer Domain, Registrar, Erstelldatum, letzte DNS-Einträge,
    Kategorien. Das Erstelldatum zeigt, ob eine Domain eigens für die Tat registriert wurde.
    Laut VirusTotal wird jede abgefragte Domain gescannt und in den Datenbestand aufgenommen, den die Nutzer des
    Dienstes einsehen. Eine Domain, die nur die Ermittlung kennt, deshalb zuerst bei Quellen ohne diese Folge prüfen.
    «0 Erkennungen» entlastet nicht: Der Eintrag kann erst durch die Abfrage entstanden sein (last_analysis_date beachten)."""
    domain = pruef_domain(domain)
    a = await abfrage(fall, zweck, werkzeug="virustotal_domain", quelle="VirusTotal", ziel=domain,
                      ziel_typ="domain", url=f"{VT}/domains/{domain}", kopf=_vt_kopf(), deutung=_vt_deutung)
    if a.ergebnis != "ok":
        return a.als_dict()
    _, attr = _vt_basis(a.daten)
    dns = [nimm(r, "type", "value", "ttl") for r in (attr.get("last_dns_records") or [])[:40]]
    cert = attr.get("last_https_certificate") or {}
    return a.als_dict(_lesbar({
        **_vt_urteil(attr),
        **nimm(attr, "registrar", "creation_date", "last_update_date", "categories", "tld"),
        "dns": dns,
        "zertifikat": {"sha256": cert.get("thumbprint_sha256"),
                       "subject_cn": (cert.get("subject") or {}).get("CN"),
                       "issuer": (cert.get("issuer") or {}).get("O")} if cert else None}))


@werkzeug
async def virustotal_datei(fall: Fall, zweck: Zweck,
                           hashwert: Annotated[str, Field(description="MD5, SHA-1 oder SHA-256 der Datei")]) -> dict:
    """VirusTotal: Ist eine Datei mit diesem Hash als Schadsoftware bekannt? Liefert
    Erkennungsrate, Malware-Familie, Dateityp, Namen und das Datum der Ersteinreichung.
    Es wird nur der Hash abgefragt. Dateien werden nie hochgeladen."""
    h = pruef_hash(hashwert)
    a = await abfrage(fall, zweck, werkzeug="virustotal_datei", quelle="VirusTotal", ziel=h, ziel_typ="hash",
                      url=f"{VT}/files/{h}", kopf=_vt_kopf(), deutung=_vt_deutung)
    if a.ergebnis != "ok":
        return a.als_dict()
    _, attr = _vt_basis(a.daten)
    klass = attr.get("popular_threat_classification") or {}
    return a.als_dict(_lesbar({
        **_vt_urteil(attr),
        **nimm(attr, "sha256", "sha1", "md5", "type_description", "size", "meaningful_name",
               "first_submission_date", "last_submission_date", "times_submitted"),
        "namen": (attr.get("names") or [])[:10],
        "familie": klass.get("suggested_threat_label"),
        "kategorien": [k.get("value") for k in klass.get("popular_threat_category") or []]}))


@werkzeug
async def virustotal_url(fall: Fall, zweck: Zweck, url: str) -> dict:
    """VirusTotal: vorhandene Analyse zu einer URL abrufen. Es wird kein neuer Scan ausgelöst,
    die Zielseite wird nicht kontaktiert. Unbekannte URLs ergeben 'kein_treffer'."""
    u = pruef_url(url)
    url_id = base64.urlsafe_b64encode(u.encode()).decode().rstrip("=")
    a = await abfrage(fall, zweck, werkzeug="virustotal_url", quelle="VirusTotal", ziel=u, ziel_typ="url",
                      url=f"{VT}/urls/{url_id}", kopf=_vt_kopf(), deutung=_vt_deutung)
    if a.ergebnis != "ok":
        return a.als_dict()
    _, attr = _vt_basis(a.daten)
    return a.als_dict(_lesbar({
        **_vt_urteil(attr),
        **nimm(attr, "url", "last_final_url", "title", "categories", "first_submission_date",
               "last_http_response_code", "threat_names")}))


def _vt_kontingent(daten: object) -> dict:
    """Je Kontingent (api_requests_daily, …_hourly, …_monthly und weitere) und je Träger (user, group): erlaubt, verbraucht, Rest.
    Die Kennung der Gruppe (inherited_from) gehört nicht in die Fallakte: Sie steht nicht im Befund, und in der Rohdatei
    ersetzt sie der Kern (eigene_angaben im Aufruf)."""
    aus: dict[str, dict] = {}
    for name, wert in ((daten.get("data") if isinstance(daten, dict) else None) or {}).items():
        for traeger, zahlen in (wert.items() if isinstance(wert, dict) else ()):
            if isinstance(zahlen, dict) and isinstance(zahlen.get("allowed"), int) and isinstance(zahlen.get("used"), int):
                aus.setdefault(name, {})[traeger] = {"erlaubt": zahlen["allowed"], "verbraucht": zahlen["used"],
                                                     "rest": zahlen["allowed"] - zahlen["used"]}
    return aus


@werkzeug
async def virustotal_kontingent(fall: Fall, zweck: Zweck) -> dict:
    """VirusTotal: Kontingent des eigenen Schlüssels lesen: je Fenster (Stunde, Tag, Monat) erlaubt, verbraucht und Rest.
    Verbraucht laut VirusTotal selbst kein Kontingent, zählt aber zu den 4 Anfragen je Minute. Sinnvoll zu Beginn einer
    Ermittlung mit vielen Indikatoren und nach einem HTTP 429. Der öffentliche Schlüssel hat 500 Anfragen je Tag,
    zurückgesetzt um 00:00 UTC."""
    key = schluessel("VIRUSTOTAL_API_KEY", "VirusTotal")
    im_pfad = quote(key, safe="")
    a = await abfrage(fall, zweck, werkzeug="virustotal_kontingent", quelle="VirusTotal", ziel="Kontingent", ziel_typ="konto",
                      url=f"{VT}/users/{im_pfad}/overall_quotas", kopf=_vt_kopf(), cache_h=0, pfad_geheim=(im_pfad, key),
                      eigene_angaben=("**.inherited_from",), deutung=_vt_deutung)
    if a.ergebnis != "ok":
        return a.als_dict()
    alle = _vt_kontingent(a.daten)
    if not alle:
        return a.als_dict(None, hinweis="VirusTotal hat geantwortet, aber kein Kontingent genannt. Die Antwort liegt in den Rohdaten.")
    # Der Befund nennt die Kontingente für Abfragen und alle, die der Schlüssel überhaupt hat. Der Rest (Kontingente bezahlter
    # Zusatzdienste mit dem Wert 0) steht in den Rohdaten.
    stand = {name: wer for name, wer in alle.items()
             if name.startswith("api_requests_") or any(z["erlaubt"] > 0 for z in wer.values())}

    def satz(name: str, wort: str) -> str:
        z = (alle.get(name) or {}).get("user")
        return f"{wort} {z['verbraucht']} von {z['erlaubt']}" if z else ""
    kurz = ", ".join(s for s in (satz("api_requests_daily", "heute"), satz("api_requests_hourly", "diese Stunde"),
                                 satz("api_requests_monthly", "diesen Monat")) if s)
    return a.als_dict({"stand": stand, "kurz": ("Anfragen verbraucht: " + kurz) if kurz else "Kontingent für Anfragen nicht genannt",
                       "ohne_kontingent": len(alle) - len(stand),
                       "ruecksetzung": "Tag um 00:00 UTC, Monat am 1. um 00:00 UTC (laut VirusTotal)"})


_VT_SAMMLUNG = {"ip": "ip_addresses", "domain": "domains", "datei": "files", "url": "urls"}


@werkzeug
async def virustotal_beziehungen(fall: Fall, zweck: Zweck,
                                 typ: Annotated[str, Field(description="ip | domain | datei | url")],
                                 wert: str,
                                 beziehung: Annotated[str, Field(description=(
                                     "Je Typ, mit jedem Schlüssel zugänglich (Stand der Dokumentation 23.11.2026). "
                                     "ip: resolutions (IP↔Domain über die Zeit), communicating_files, referrer_files, "
                                     "historical_whois, historical_ssl_certificates. domain: dieselben, dazu subdomains, "
                                     "siblings, parent. datei: contacted_domains, contacted_ips, contacted_urls, "
                                     "dropped_files, execution_parents, bundled_files. url: last_serving_ip_address, "
                                     "network_location. Andere Beziehungen verlangen laut VirusTotal VT Enterprise und "
                                     "werden mit dem öffentlichen Schlüssel abgelehnt."))],
                                 limit: Annotated[int, Field(ge=1, le=40)] = 20) -> dict:
    """VirusTotal: Verknüpfungen eines Indikators. Wichtigstes Pivot-Werkzeug: Welche Domains
    zeigten wann auf diese IP? Welche Dateien sprechen mit dieser Domain? Für typ ip und domain gilt dasselbe wie bei
    virustotal_ip und virustotal_domain: VirusTotal nimmt den abgefragten Indikator in seinen Datenbestand auf. Jede
    Beziehung ist eine eigene Abfrage aus dem Kontingent."""
    if typ not in _VT_SAMMLUNG:
        raise Abbruch("typ muss ip, domain, datei oder url sein.")
    pruef_muster(beziehung, r"[a-z_]{3,40}", "beziehung")
    if typ == "ip":
        ident = pruef_ip(wert)
    elif typ == "domain":
        ident = pruef_domain(wert)
    elif typ == "datei":
        ident = pruef_hash(wert)
    else:
        ident = base64.urlsafe_b64encode(pruef_url(wert).encode()).decode().rstrip("=")
    a = await abfrage(fall, zweck, werkzeug="virustotal_beziehungen", quelle="VirusTotal",
                      ziel=f"{wert} → {beziehung}", ziel_typ=typ,
                      url=f"{VT}/{_VT_SAMMLUNG[typ]}/{ident}/{beziehung}", params={"limit": limit},
                      kopf=_vt_kopf(), deutung=_vt_deutung)
    if a.ergebnis != "ok":
        return a.als_dict()
    eintraege = []
    for e in (a.daten or {}).get("data") or []:
        attr = e.get("attributes") or {}
        eintraege.append(_lesbar({"id": e.get("id"), "typ": e.get("type"),
                                  **nimm(attr, "ip_address", "host_name", "date", "meaningful_name",
                                         "type_description", "last_analysis_stats", "creation_date")}))
    # «gesamt» ist die Zahl, die VirusTotal nennt (meta.count). «anzahl» sind die gelieferten Einträge, höchstens limit.
    gesamt = ((a.daten or {}).get("meta") or {}).get("count")
    return a.als_dict({**({"gesamt": gesamt} if isinstance(gesamt, int) else {}), "anzahl": len(eintraege),
                       "eintraege": eintraege})

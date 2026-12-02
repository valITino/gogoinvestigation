#!/usr/bin/env python3
"""Baut den Musterfall MUSTER-2026-001 komplett ohne Netz und ohne Schlüssel.

    python3 tools/musterfall.py

Der Musterfall zeigt, was am Ende einer Ermittlung in der Fallakte liegt, und dient zugleich als
Durchlauftest: Er ruft dieselben Gateway-Werkzeuge auf wie eine echte Ermittlung. Nur die
Antworten der Quellen sind vorgefertigt. Alle Daten sind erfunden (Dokumentations-IP-Bereiche
nach RFC 5737, Domains unter .example). Die Bitcoin-Adressen und Transaktionen stammen aus einer erfundenen
Kette (tools/_kryptowelt.py): Sie haben gültige Prüfsummen, gehören aber niemandem.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

PROJEKT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJEKT))

from gateway import plattform  # noqa: E402

if __name__ == "__main__":
    plattform.start(venv=True)      # braucht die Pakete des Gateways (httpx, pydantic)

os.environ.setdefault("OSINT_PROJEKT", str(PROJEKT))
for _name in ("SHODAN_API_KEY", "VIRUSTOTAL_API_KEY", "SPUR_TOKEN", "ABUSEIPDB_API_KEY", "URLQUERY_API_KEY",
              "RANSOMWARE_LIVE_API_KEY", "PROXYCHECK_API_KEY", "IPAPI_API_KEY", "URLSCAN_API_KEY"):
    os.environ[_name] = "MUSTER-SCHLUESSEL-0000"
for _name in ("OSINT_PROXY", "ETHERSCAN_API_KEY", "TRONSCAN_API_KEY", "TRONGRID_API_KEY", "CHAINABUSE_API_KEY", "IKNAIO_API_KEY",
              "BLOCKSCOUT_API_KEY", "KRYPTO_BITCOIN_API"):
    os.environ.pop(_name, None)         # der Musterfall läuft ohne die Zusatzschlüssel der Blockchain-Analyse
os.environ.pop("OSINT_RIPESTAT_APP", None)
os.environ["OSINT_LISTEN"] = str(PROJEKT / "faelle" / "MUSTER-ohne-massenlisten")      # nur der Kern der Etikettenliste aus dem Repo, auf jedem Rechner gleich
os.environ["OSINT_ZEITZONE"] = "Europe/Zurich"     # der Musterfall soll auf jedem Rechner identisch ausfallen
# Er zeigt den Abgleich mit seiner eigenen, vorübergehenden Fall-DB (unten), auch wo der Sachbearbeiter die Fall-DB des Arbeitsplatzes
# ausgeschaltet hat (OSINT_FALL_DB=aus): Dessen db/ berührt er nie
os.environ["OSINT_FALL_DB"] = "an"

try:
    import httpx
    from gateway import (falldb, kern, quellen_falldb as falldbwerkzeuge, quellen_infrastruktur as infra, quellen_ip as ipq,
                         quellen_krypto as krypto, quellen_szene as szene, quellen_urlscan as us, quellen_web as web, robin)
    from tools import _kryptowelt as kw, _vorlagen as vorlagen
except ModuleNotFoundError as e:
    sys.exit(f"Paket '{e.name}' fehlt. Bitte zuerst {plattform.SETUP} ausführen.")

from gateway.akte import FAELLE, SITZUNGEN  # noqa: E402
from tools import anhang, fall as fallwerkzeug, protokoll, rapport  # noqa: E402
from tools._html import zahl_ch  # noqa: E402

FALL = "MUSTER-2026-001"
SITZUNG = "muster-sitzung-0001"
DOMAIN, DOMAIN2 = "kundenportal-sicher.example", "rechnung-portal.example"
URL = f"https://{DOMAIN}/login"
IP_SERVER, IP_LOGIN = "203.0.113.7", "198.51.100.23"
ZEIT_MAIL, ZEIT_LOGIN = "2026-09-29T07:14:00Z", "2026-09-29T07:31:00Z"       # Tatzeiten laut Rapport Ziff. 2 und 3 (09:14 und 09:31 Uhr Ortszeit)
DATEI = hashlib.sha256(b"MUSTER-Schadsoftware, erfunden").hexdigest()
ONION = base64.b32encode(hashlib.sha256(b"musterlocker").digest() + b"\x00\x00\x03").decode().lower()[:56] + ".onion"
GRUPPE = "musterlocker"

# Lösegeld in einer erfundenen Bitcoin-Kette: Zahlung der Geschädigten, Weiterleitung in zwei Teilen, der grössere an
# eine Börse, vom kleineren bleibt die Hälfte liegen, die andere geht durch einen Mischdienst.
LOESEGELD, ZAHLUNG = kw.btc("musterlocker-loesegeld"), kw.txid("zahlung")
EINZAHLUNG, LIEGT = kw.btc("einzahlung-boerse"), kw.btc("zwischenlager")


def _zeitpunkt(text: str) -> int:
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).timestamp())


def kette() -> kw.Welt:
    w = kw.Welt()
    w.kurse["coingecko:bitcoin"] = 98_400.0
    w.btc_zahlung("zahlung", [("extern", "handelsplattform-geschaedigte", 60_000_000)],
                  [("musterlocker-loesegeld", 50_000_000), ("handelsplattform-wechsel", 9_990_000)], _zeitpunkt("2026-10-03 13:42"))
    w.btc_zahlung("aufteilung", [("zahlung", 0)], [("einzahlung-boerse", 30_000_000), ("durchgang", 19_950_000)], _zeitpunkt("2026-10-03 21:05"))
    w.btc_zahlung("sammlung", [("aufteilung", 0)] + [("extern", f"kunde-{i}", 4_000_000 + 250_000 * i) for i in range(11)],
                  [("boerse-sammeladresse", 87_700_000)], _zeitpunkt("2026-10-04 02:30"))
    w.btc_zahlung("zusammenlegung", [("aufteilung", 1), ("extern", "fremdes-guthaben", 30_000_000)],
                  [("zwischenlager", 25_000_000), ("vor-mischdienst", 24_900_000)], _zeitpunkt("2026-10-04 09:17"))
    w.btc_zahlung("mischung", [("zusammenlegung", 1)] + [("extern", f"teilnehmer-{i}", 10_000_000) for i in range(5)],
                  [(f"mischausgang-{i}", 10_000_000) for i in range(7)] + [("mischrest", 4_800_000)], _zeitpunkt("2026-10-05 18:44"))
    w.walletexplorer[EINZAHLUNG] = "Beispielboerse.example"
    w.ransomwhere[LOESEGELD] = "MusterLocker"
    return w


KETTE = kette()

EINGANG = f"""# Polizeirapport (pseudonymisierte Fassung) – MUSTER, frei erfunden

## Sachverhalt

1. Am 02.10.2026 meldete [PERSON_01], Leiterin Finanzen der [ORG_01], einen Betrugsverdacht.
2. Am 29.09.2026 um 09:14 Uhr erhielt [PERSON_02], Sachbearbeiter der [ORG_01], eine E-Mail mit dem
   Absender rechnung@kundenportal-sicher[.]example und dem Link hxxps://kundenportal-sicher[.]example/login.
3. [PERSON_02] gab auf der verlinkten Seite die Zugangsdaten zum Kundenportal der [ORG_01] ein. Laut
   Serverprotokoll der [ORG_01] erfolgte am 29.09.2026 um 09:31 Uhr eine Anmeldung mit diesen Zugangsdaten
   von der IP-Adresse 198.51.100.23.
4. Der E-Mail war die Datei «Rechnung_Q3.pdf.exe» angehängt. SHA-256: {DATEI}
5. Laut Kopfzeilen wurde die E-Mail vom Host 203.0.113.7 eingeliefert.
6. Am 01.10.2026 ging bei der [ORG_01] ein Erpresserschreiben ein, unterzeichnet mit «MusterLocker». Es
   verweist auf die Adresse {ONION}
7. Das Schreiben verlangt 0.5 Bitcoin an die Adresse {LOESEGELD}. Die [ORG_01] hat den Betrag am 03.10.2026
   über ihre Handelsplattform bezahlt. Transaktions-ID laut Auszug: {ZAHLUNG}

## Auftrag

Infrastruktur hinter der Phishing-Seite und der Anmeldung klären, die angehängte Datei einordnen, prüfen,
ob ein Bezug zur genannten Gruppe besteht, und den Verbleib der Lösegeldzahlung klären.
"""

# --------------------------------------------------------------------------- vorgefertigte Antworten

SHODAN_HOST = {
    "ip_str": IP_SERVER, "org": "Beispiel Hosting AG", "isp": "Beispiel Hosting AG", "asn": "AS64500",
    "country_code": "NL", "country_name": "Netherlands", "city": "Amsterdam", "os": "Linux",
    "hostnames": [DOMAIN, f"mail.{DOMAIN}"], "domains": [DOMAIN], "ports": [22, 25, 80, 443],
    "tags": ["self-signed"], "last_update": "2026-10-04T03:12:44.120000", "vulns": [],
    "data": [
        {"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "9.2p1", "timestamp": "2026-10-03T22:01:10",
         "ssh": {"fingerprint": "5a:1c:9e:20:77:af:31:0d:44:b2:9c:e1:6f:08:d3:aa"}},
        {"port": 25, "transport": "tcp", "product": "Postfix smtpd", "timestamp": "2026-10-04T01:40:02"},
        {"port": 80, "transport": "tcp", "product": "nginx", "version": "1.24.0", "timestamp": "2026-10-04T03:12:44",
         "http": {"title": "301 Moved Permanently", "server": "nginx/1.24.0", "status": 301}},
        {"port": 443, "transport": "tcp", "product": "nginx", "version": "1.24.0", "timestamp": "2026-10-04T03:12:44",
         "http": {"title": "Kundenportal – Anmeldung", "server": "nginx/1.24.0", "status": 200, "favicon": {"hash": -1293847561}},
         "ssl": {"cert": {"subject": {"CN": DOMAIN}, "issuer": {"CN": "R11"}, "expires": "20261225093000Z",
                          "fingerprint": {"sha256": hashlib.sha256(b"muster-zertifikat").hexdigest()}}}}]}

VT_STATS = lambda boese, gesamt: {"malicious": boese, "suspicious": 1, "undetected": gesamt - boese - 1 - 20, "harmless": 20, "timeout": 0}  # noqa: E731


def _zeit(text: str) -> int:
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())


def _uq_adresse(adresse: str, schema: str = "https") -> dict:
    host = adresse.split("/", 1)[0]
    return {"schema": schema, "addr": adresse, "fqdn": host, "domain": host, "tld": host.rsplit(".", 1)[-1]}


def UQ_AUFRUF(adresse: str, methode: str, art: str, mime: str, groesse: int) -> dict:
    """Ein Aufruf aus einem Sandbox-Bericht von urlquery, in der Form des echten Dienstes."""
    return {"date": "2026-09-30T06:17:42.118Z", "timestamp": 1790749062118, "http_version": "HTTP/2", "url": _uq_adresse(adresse),
            "ip": {"addr": IP_SERVER, "port": 443, "asn": 64500, "as": "BEISPIEL-HOSTING", "country": "Netherlands", "country_code": "NL"},
            "is_navigation_request": art == "document", "requested_by": URL, "resource_type": art,
            "request": {"method": methode, "headers": [], "cookies": [], "raw": f"{methode} /{adresse.split('/', 1)[1]} HTTP/2\r\nHost: {DOMAIN}\r\n"},
            "response": {"status_code": "200", "status_text": "OK", "headers": [], "cookies": [], "fingerprints": [], "raw": "HTTP/2 200 OK\r\n",
                         "data": {"size": groesse, "size_decoded": groesse, "mime_type": mime, "magic": "HTML document, UTF-8 Unicode text" if "html" in mime else "JSON data",
                                  "md5": hashlib.md5(adresse.encode()).hexdigest(), "sha1": hashlib.sha1(adresse.encode()).hexdigest(),
                                  "sha256": hashlib.sha256(adresse.encode()).hexdigest()}},
            "alerts": {"ids": [], "analyzer": [], "urlquery": []}, "security_state": "secure", "security_info": None,
            "time_used": 0.184, "timings": None}


def _uq_alarm(sensor: str, art: str, alarm: str, urteil: str, schwere: str, ausloeser: str, kommentar: str) -> dict:
    return {"sensor_name": sensor, "sensor_type": art, "title": alarm, "description": alarm, "scan_date": "2026-09-30", "alert": alarm,
            "trigger": ausloeser, "verdict": urteil, "severity": schwere, "comment": kommentar, "link": "", "meta": None}


_UQ_IP = {"addr": IP_SERVER, "asn": 64500, "as": "Beispiel Hosting AG", "country": "Netherlands", "country_code": "NL"}
UQ_KOPF = {"report_id": "0f6c2b1e-5d1a-4c7e-9a3b-7e2d5c9b1a44", "version": 0, "status": "done", "tags": ["phishing"],
           "date": "2026-09-30T06:18:00Z", "url": _uq_adresse(URL.split("://", 1)[1]), "ip": _UQ_IP,
           "final": {"url": _uq_adresse(URL.split("://", 1)[1]), "title": "Kundenportal – Anmeldung"},
           "submit": {"url": _uq_adresse(URL.split("://", 1)[1]), "ip": _UQ_IP, "tags": [], "meta": None},
           "settings": {"access": "public", "device_type": "desktop", "expires_at": "2027-11-04T06:18:00Z",
                        "useragent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0",
                        "referer": "", "cookies": None, "exit_node": "musterknoten01"}}
UQ_ALARME = {"ids": [],
             "urlquery": [_uq_alarm("urlquery", "Phishing", "Phishing-Seite", "phishing", "high", URL,
                                    "Nachbau einer Anmeldemaske, Formular sendet an /gate.php"),
                          _uq_alarm("urlquery", "Domain", "Junge Domain", "suspicious", "medium", DOMAIN, "Domain jünger als 7 Tage")],
             "analyzer": [_uq_alarm("phishing-kit", "Kit", "Phishing-Kit", "phishing", "high", "gate.php", "Bekanntes Formular-Sammelskript")]}
UQ_HOSTS = [{"fqdn": DOMAIN, "ips": [{"addr": IP_SERVER, "asn": 64500, "as": "BEISPIEL-HOSTING", "country": "Netherlands", "country_code": "NL"}],
             "domain_rank": 0, "domain_registered": "2026-09-26", "first_seen": "2026-09-30T06:17:41.469637Z",
             "last_seen": "2026-09-30T06:17:58.967125Z", "request_count": 14, "sent_data": 9120, "received_data": 184211, "fingerprints": []}]

ANTWORTEN: dict[tuple[str, str], tuple[int, object]] = {
    ("api.shodan.io", f"/shodan/host/{IP_SERVER}"): (200, SHODAN_HOST),
    ("internetdb.shodan.io", f"/{IP_LOGIN}"): (200, {"ip": IP_LOGIN, "ports": [443, 1194], "hostnames": [], "cpes": [],
                                                    "tags": ["vpn"], "vulns": []}),
    ("api.spur.us", f"/v2/context/{IP_LOGIN}"): (200, {
        "ip": IP_LOGIN, "as": {"number": 64501, "organization": "Beispiel Transit BV"}, "infrastructure": "DATACENTER",
        "organization": "Beispiel Transit BV", "location": {"city": "Frankfurt am Main", "country": "DE", "state": "Hessen"},
        "risks": ["TUNNEL"], "services": ["OPENVPN", "WIREGUARD"],
        "client": {"behaviors": ["TOR_PROXY_USER"], "count": 214, "countries": 31, "types": ["DESKTOP", "MOBILE"]},
        "tunnels": [{"anonymous": True, "operator": "BEISPIEL_VPN", "type": "VPN", "entries": ["198.51.100.20"]}]}),
    ("api.spur.us", f"/v2/context/{IP_SERVER}"): (200, {
        "ip": IP_SERVER, "as": {"number": 64500, "organization": "Beispiel Hosting AG"}, "infrastructure": "DATACENTER",
        "organization": "Beispiel Hosting AG", "location": {"city": "Amsterdam", "country": "NL"}, "risks": [], "services": []}),
    ("www.virustotal.com", f"/api/v3/domains/{DOMAIN}"): (200, {"data": {"type": "domain", "id": DOMAIN, "attributes": {
        "last_analysis_stats": VT_STATS(14, 93), "reputation": -38, "tags": [], "registrar": "Beispiel Registrar Ltd.",
        "creation_date": _zeit("2026-09-26T07:41:00"), "last_update_date": _zeit("2026-09-26T07:41:05"), "tld": "example",
        "categories": {"Beispiel-Scanner A": "phishing", "Beispiel-Scanner B": "phishing and fraud"},
        "last_analysis_date": _zeit("2026-10-04T10:00:00"),
        "last_analysis_results": {"Scanner A": {"category": "malicious", "result": "phishing"},
                                  "Scanner B": {"category": "malicious", "result": "phishing"}},
        "last_dns_records": [{"type": "A", "value": IP_SERVER, "ttl": 300}, {"type": "MX", "value": f"mail.{DOMAIN}", "ttl": 300},
                             {"type": "NS", "value": "ns1.beispiel-dns.example", "ttl": 3600}],
        "last_https_certificate": {"thumbprint_sha256": hashlib.sha256(b"muster-zertifikat").hexdigest(),
                                   "subject": {"CN": DOMAIN}, "issuer": {"O": "Let's Encrypt"}}}}}),
    ("www.virustotal.com", f"/api/v3/ip_addresses/{IP_SERVER}"): (200, {"data": {"type": "ip_address", "id": IP_SERVER, "attributes": {
        "last_analysis_stats": VT_STATS(9, 93), "reputation": -21, "as_owner": "Beispiel Hosting AG", "asn": 64500,
        "country": "NL", "network": "203.0.113.0/24", "last_analysis_date": _zeit("2026-10-04T10:05:00"),
        "last_analysis_results": {"Scanner A": {"category": "malicious", "result": "phishing"}}}}}),
    ("www.virustotal.com", f"/api/v3/ip_addresses/{IP_SERVER}/resolutions"): (200, {"data": [
        {"type": "resolution", "id": f"{IP_SERVER}{DOMAIN}", "attributes": {"ip_address": IP_SERVER, "host_name": DOMAIN, "date": _zeit("2026-09-26T08:10:00")}},
        {"type": "resolution", "id": f"{IP_SERVER}{DOMAIN2}", "attributes": {"ip_address": IP_SERVER, "host_name": DOMAIN2, "date": _zeit("2026-09-19T15:22:00")}}]}),
    ("www.virustotal.com", f"/api/v3/files/{DATEI}"): (200, {"data": {"type": "file", "id": DATEI, "attributes": {
        "last_analysis_stats": {"malicious": 41, "suspicious": 2, "undetected": 29, "harmless": 0}, "sha256": DATEI,
        "type_description": "Win32 EXE", "size": 482816, "meaningful_name": "Rechnung_Q3.pdf.exe",
        "names": ["Rechnung_Q3.pdf.exe", "invoice.exe"], "times_submitted": 6,
        "first_submission_date": _zeit("2026-09-27T11:02:00"), "last_analysis_date": _zeit("2026-10-03T19:30:00"),
        "popular_threat_classification": {"suggested_threat_label": "trojan.musterstealer/stealer",
                                          "popular_threat_category": [{"value": "trojan", "count": 22}, {"value": "stealer", "count": 9}]},
        "last_analysis_results": {"Scanner A": {"category": "malicious", "result": "Trojan.MusterStealer"},
                                  "Scanner C": {"category": "malicious", "result": "Stealer/Muster.A"}}}}}),
    ("www.virustotal.com", f"/api/v3/files/{DATEI}/contacted_ips"): (200, {"data": [
        {"type": "ip_address", "id": IP_SERVER, "attributes": {"last_analysis_stats": VT_STATS(9, 93)}}]}),
    # urlquery in der Form des echten Dienstes (gesehen am 16.11.2026): Adressen ohne Schema unter addr, Alarme je
    # Sensorgruppe unter detection, je Aufruf ein Eintrag unter http, Dateien unter artifacts.files.
    ("api.urlquery.net", "/public/v1/search/reports/"): (200, {
        "query": web.uq_abfrage(DOMAIN)[0], "total_hits": 1, "time_used": "0.412s", "limit": 10, "offset": 0,
        "reports": [{**UQ_KOPF, "detection": UQ_ALARME, "summary": [], "hosts": UQ_HOSTS}]}),
    ("api.urlquery.net", "/public/v1/report/0f6c2b1e-5d1a-4c7e-9a3b-7e2d5c9b1a44"): (200, {
        **UQ_KOPF, "detection": UQ_ALARME,
        "summary": [{"fqdn": DOMAIN, "ip": {"addr": IP_SERVER, "port": 443, "asn": 64500, "as": "BEISPIEL-HOSTING", "country": "Netherlands", "country_code": "NL"},
                     "domain_registered": "2026-09-26", "domain_rank": 0, "first_seen": "2026-09-30T06:17:41Z", "last_seen": "2026-09-30T06:17:58Z",
                     "alert_count": 3, "request_count": 14, "received_data": 184211, "sent_data": 9120, "comment": "", "tags": ["phishing"],
                     "fingerprints": [{"name": "Nginx", "description": "Webserver", "website": "https://nginx.org/en", "categories": ["Web servers"],
                                       "common_platform_enumeration": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "icon": "Nginx.svg"}]}],
        "hosts": UQ_HOSTS,
        "http": [UQ_AUFRUF(URL.split("://", 1)[1], "GET", "document", "text/html", 5121),
                 UQ_AUFRUF(f"{DOMAIN}/gate.php", "POST", "xhr", "application/json", 34)],
        "javascript": {"script": [], "eval": [], "write": [], "console": []},
        "artifacts": {"windows_shortcuts": [], "files": [], "telegram": [], "pdfs": [], "clipboard": []}}),
    ("web.archive.org", "/cdx/search/cdx"): (200, [
        ["timestamp", "original", "statuscode", "mimetype", "digest", "length"],
        ["20260928101500", URL, "200", "text/html", "K4JQ2WFT6ZL3ZC7E5N2DQGZ4H3PXMUST", "5121"],
        ["20261001174233", URL, "200", "text/html", "Q7LB6ZC7E5N2DQGZ4H3PK4JQ2WFTMUST", "5388"]]),
    ("api-pro.ransomware.live", f"/groups/{GRUPPE}"): (200, {
        "name": GRUPPE, "description": "Erfundene Gruppe für den Musterfall. Betreibt laut Eigendarstellung eine Leak-Seite und droht mit Veröffentlichung.",
        "locations": [{"fqdn": ONION, "title": "MusterLocker Blog", "available": True, "updated": "2026-10-03T21:00:00"}]}),
    ("api-pro.ransomware.live", "/victims/"): (200, {"victims": [
        {"victim": "Beispiel Logistik GmbH", "group": GRUPPE, "discovered": "2026-09-12 08:30:11", "attackdate": "2026-09-09",
         "country": "DE", "activity": "Transportation/Logistics", "domain": "beispiel-logistik.example",
         "description": "Erfundener Eintrag für den Musterfall.", "claim_url": f"http://{ONION}/post/17"},
        {"victim": "Muster Treuhand AG", "group": GRUPPE, "discovered": "2026-08-30 19:02:45", "attackdate": "2026-08-27",
         "country": "CH", "activity": "Business Services", "domain": "muster-treuhand.example",
         "description": "Erfundener Eintrag für den Musterfall.", "claim_url": f"http://{ONION}/post/16"}]}),
    ("ahmia.fi", "/blacklist/banned/"): (200, "\n".join(hashlib.md5(f"gesperrt{i}.onion".encode()).hexdigest() for i in range(40))),
    ("t.me", "/s/breachdetect"): (200, """<html><body>
<div class="tgme_widget_message_wrap"><div class="tgme_widget_message" data-post="breachdetect/4411">
<div class="tgme_widget_message_text">Neuer Datensatz im Umlauf: Beispiel Versand GmbH, 120k Kundendaten<br>
<a href="https://beispiel-quelle.example/leak/4411">Details</a></div>
<a class="tgme_widget_message_date"><time datetime="2026-10-02T18:04:11+00:00">18:04</time></a></div></div>
<div class="tgme_widget_message_wrap"><div class="tgme_widget_message" data-post="breachdetect/4412">
<div class="tgme_widget_message_text">Forum-Angebot: Zugangsdaten Muster-Bank, ungeprüft</div>
<a class="tgme_widget_message_date"><time datetime="2026-10-03T07:40:52+00:00">07:40</time></a></div></div>
</body></html>"""),
    # Web-Check in der Form des echten Dienstes (gesehen am 16.11.2026 im Workflow «Web-Check live»): A als Liste von Adressen
    ("127.0.0.1", "/api/dns"): (200, {"A": [IP_SERVER], "AAAA": [], "MX": [{"exchange": f"mail.{DOMAIN}", "priority": 10}],
                                    "TXT": [["v=spf1 ip4:203.0.113.7 -all"]], "NS": ["ns1.beispiel-dns.example", "ns2.beispiel-dns.example"],
                                    "CNAME": [], "SOA": {"nsname": "ns1.beispiel-dns.example", "hostmaster": "hostmaster.beispiel-dns.example",
                                                         "serial": 2026092601, "refresh": 10000, "retry": 2400, "expire": 604800, "minttl": 1800},
                                    "SRV": [], "PTR": []}),
    ("127.0.0.1", "/api/whois"): (200, {"domain": DOMAIN.upper(), "registrar": "Beispiel Registrar AG", "registrarUrl": "http://registrar.example.net",
                                      "registrarIanaId": "9999", "registrarWhoisServer": "whois.registrar.example.net",
                                      "registryDomainId": "D-2026-0926-EXAMPLE", "created": "2026-09-26T07:41:00.000Z", "updated": "2026-09-26T07:41:05.000Z",
                                      "expires": "2027-09-26T07:41:00.000Z", "nameservers": ["ns1.beispiel-dns.example", "ns2.beispiel-dns.example"],
                                      "status": ["clientTransferProhibited https://icann.org/epp#clientTransferProhibited"], "dnssec": "unsigned"}),
    ("127.0.0.1", "/api/block-lists"): (200, {"blocklists": [{"server": "AdGuard", "serverIp": "176.103.130.130", "isBlocked": False},
                                                            {"server": "CloudFlare", "serverIp": "1.1.1.1", "isBlocked": False},
                                                            {"server": "Quad9", "serverIp": "9.9.9.9", "isBlocked": True}]}),
}


def _bildschirmfoto(breite: int = 240, hoehe: int = 150) -> bytes:
    """Ein erfundenes Bildschirmfoto der Phishing-Seite: Kopfbalken, Formular mit zwei Feldern und einem Knopf.
    Unkomprimiert geschrieben, damit die Datei auf jedem System Byte für Byte gleich ausfällt."""
    farben = [(249, 249, 247), (42, 120, 214), (225, 224, 217), (82, 81, 78), (255, 255, 255)]
    bild = [[0] * breite for _ in range(hoehe)]
    for x, y, b, h, farbe in ((0, 0, breite, 20, 1), (60, 36, 120, 96, 4), (70, 46, 60, 6, 3), (70, 62, 100, 12, 2), (70, 82, 100, 12, 2), (70, 104, 50, 14, 1)):
        for zeile in bild[y:y + h]:
            zeile[x:x + b] = [farbe] * b
    roh = b"".join(b"\x00" + bytes(zeile) for zeile in bild)
    bloecke = b"".join(bytes([1 if i + 65535 >= len(roh) else 0]) + struct.pack("<HH", len(roh[i:i + 65535]), len(roh[i:i + 65535]) ^ 0xFFFF) + roh[i:i + 65535]
                       for i in range(0, len(roh), 65535))

    def stueck(art: bytes, inhalt: bytes) -> bytes:
        return struct.pack(">I", len(inhalt)) + art + inhalt + struct.pack(">I", zlib.crc32(art + inhalt))
    return (b"\x89PNG\r\n\x1a\n" + stueck(b"IHDR", struct.pack(">IIBBBBB", breite, hoehe, 8, 3, 0, 0, 0)) + stueck(b"PLTE", bytes(c for f in farben for c in f))
            + stueck(b"IDAT", b"\x78\x01" + bloecke + struct.pack(">I", zlib.adler32(roh))) + stueck(b"IEND", b""))


_US_ZEITEN = {"2026-11-16": "2026-09-30", "2026-11-15": "2026-09-29", "2026-11-14": "2026-09-28", "2026-11-13": "2026-09-26"}


def _us_muster(wert: object) -> object:
    """Die Vorlage von urlscan.io (tools/_vorlagen.py) auf den Musterfall umgeschrieben: seine Domain, sein Server, seine Zeit."""
    if isinstance(wert, dict):
        return {k: (v - 48 * 86400 if k in ("validFrom", "validTo") and isinstance(v, int) else _us_muster(v)) for k, v in wert.items()}
    if isinstance(wert, list):
        return [_us_muster(v) for v in wert]
    if isinstance(wert, str):
        wert = wert.replace("kundenportal.example.org", DOMAIN).replace("203.0.113.10", IP_SERVER).replace("MUSTER-AS - Musternetz AG, CH", "BEISPIEL-HOSTING - Beispiel Hosting AG, NL")
        for alt, neu in _US_ZEITEN.items():
            wert = wert.replace(alt, neu)
        return DOMAIN if wert == "example.org" else "NL" if wert == "CH" else "Amsterdam" if wert == "Zurich" else wert
    return wert


def _urlscan(anfrage: httpx.Request, frage: dict) -> httpx.Response:
    pfad = anfrage.url.path
    kopf = {k: _us_muster(v) for k, v in vorlagen._us_kopf("retrieve" if "result" in pfad else "search").items()}
    if pfad == "/api/v1/search/":
        return httpx.Response(200, content=json.dumps(_us_muster(vorlagen.us_suche(frage.get("q", ""), int(frage.get("size", 3)))), ensure_ascii=False,
                                                      separators=(",", ":")).encode(), headers={"content-type": "application/json", **kopf})
    if pfad.startswith("/api/v1/result/"):
        return httpx.Response(200, content=json.dumps(_us_muster(vorlagen.us_ergebnis(pfad.strip("/").rsplit("/", 1)[1])), ensure_ascii=False,
                                                      separators=(",", ":")).encode(), headers={"content-type": "application/json", **kopf})
    if pfad.startswith("/dom/"):
        return httpx.Response(200, content=vorlagen.US_DOM.encode(), headers={"content-type": "text/plain; charset=utf-8"})
    if pfad.startswith("/screenshots/"):
        return httpx.Response(200, content=_bildschirmfoto(), headers={"content-type": "image/png"})
    return vorlagen.us_antwort(anfrage, frage)


# Einordnung der beiden IP-Adressen: Antworten in der Form der echten Dienste (tools/_vorlagen.py), mit den Netzen des Musterfalls
NETZE = {
    IP_SERVER: {**vorlagen.NETZ, "asn": 64500, "as_name": "BEISPIEL-HOSTING", "inhaber": "Beispiel Hosting AG", "netzname": "BEISPIEL-HOSTING-NL",
                "org": "ORG-BH1-RIPE", "land": "NL", "landname": "Netherlands", "ort": "Amsterdam", "region": ("North Holland", "NH"), "plz": "1012",
                "lage": (52.37, 4.89), "zeitzone": "Europe/Amsterdam", "waehrung": ("Euro", "EUR", "€"), "domain": "beispiel-hosting.example",
                "erstellt": "2019-03-11T09:00:00Z"},
    IP_LOGIN: {**vorlagen.NETZ, "asn": 64501, "as_name": "BEISPIEL-TRANSIT", "inhaber": "Beispiel Transit BV", "netzname": "BEISPIEL-TRANSIT-DE",
               "org": "ORG-BT1-RIPE", "land": "DE", "landname": "Germany", "ort": "Frankfurt am Main", "region": ("Hesse", "HE"), "plz": "60313",
               "lage": (50.11, 8.68), "zeitzone": "Europe/Berlin", "waehrung": ("Euro", "EUR", "€"), "domain": "beispiel-transit.example",
               "block": "198.0.0.0/8", "erstellt": "2020-01-14T10:30:00Z", "vpn_gesehen": "2026-11-11T21:40:00"}}
PROXYCHECK = {       # Art des Netzes, Anbieter, Erkennungen, Löschung, Dienst, Angriffsmeldungen
    IP_SERVER: ("Hosting", "Beispiel Hosting AG", {"hosting": True, "risk": 66}, None, None, {"comment_spam": 12, "login_attempt": 3}),
    IP_LOGIN: ("Hosting", "Beispiel Transit BV", {"vpn": True, "hosting": True, "anonymous": True, "risk": 66, "first_seen": "2026-03-02T10:15:00Z",
                                                  "last_seen": "2026-11-11T21:40:00Z", "times_seen": 5120},
               {"delisted": False, "delist_datetime": "2026-11-18T21:40:00Z"}, ("Beispiel VPN", ["datacenter_vpns"], []), None)}
IPAPI = {IP_SERVER: (False, False, False, "hosting", True), IP_LOGIN: (True, False, False, "hosting", True, "Beispiel VPN")}
FASSUNGEN = [{"from_time": "2024-05-06T08:00:00", "to_time": "2026-11-12T08:00:00", "version": 2},
             {"from_time": "2019-03-11T09:00:00", "to_time": "2024-05-06T08:00:00", "version": 1}]


def _json(status: int, inhalt: object) -> httpx.Response:
    """Antwort mit festgelegter Bytefolge, unabhängig von der httpx-Version."""
    return httpx.Response(status, content=json.dumps(inhalt, ensure_ascii=False, separators=(",", ":")).encode(),
                          headers={"content-type": "application/json"})


KETTENDIENSTE = ("mempool.space", "blockstream.info", "www.walletexplorer.com", "sanctionslistservice.ofac.treas.gov", "api.ransomwhe.re",
                 "api.trmlabs.com", "coins.llama.fi", "data-api.ecb.europa.eu")


def antworten(anfrage: httpx.Request) -> httpx.Response:
    host, pfad = anfrage.url.host, anfrage.url.path
    if host == "api.abuseipdb.com" and pfad.endswith("/check"):
        ip = parse_qs(anfrage.url.query.decode()).get("ipAddress", [""])[0]
        server = ip == IP_SERVER
        return _json(200, {"data": {
            "ipAddress": ip, "isPublic": True, "isWhitelisted": False, "abuseConfidenceScore": 87 if server else 12,
            "countryCode": "NL" if server else "DE", "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Beispiel Hosting AG" if server else "Beispiel Transit BV", "domain": "beispiel-hosting.example" if server else "beispiel-transit.example",
            "hostnames": [DOMAIN] if server else [], "isTor": False, "totalReports": 64 if server else 3,
            "numDistinctUsers": 23 if server else 2, "lastReportedAt": "2026-10-05T04:11:00+00:00" if server else "2026-08-14T09:00:00+00:00",
            "reports": [{"reportedAt": "2026-10-05T04:11:00+00:00", "comment": "Phishing-Seite, Nachbau eines Kundenportals", "categories": [7, 21], "reporterCountryCode": "CH"},
                        {"reportedAt": "2026-09-30T12:02:00+00:00", "comment": "Spam mit Link auf Phishing", "categories": [11, 7], "reporterCountryCode": "DE"}] if server else []}})
    if host == "api.abuseipdb.com" and pfad.endswith("/reports"):
        return _json(429, {"errors": [{"detail": "Daily rate limit of 100 requests exceeded for this endpoint.", "status": 429}]})
    if host == "www.virustotal.com" and pfad.startswith("/api/v3/urls/"):
        return _json(404, {"error": {"code": "NotFoundError", "message": "URL not found"}})
    if host in KETTENDIENSTE:
        return KETTE.antwort(anfrage)
    frage = {k: v[0] for k, v in parse_qs(anfrage.url.query.decode()).items()}
    if host == "urlscan.io":
        return _urlscan(anfrage, frage)
    if host == "proxycheck.io":
        ip = pfad.rsplit("/", 1)[1]
        return vorlagen.pc_antwort(ip, frage, PROXYCHECK, NETZE.get(ip), "MUSTER-SCHLUESSEL-0000")
    if host == "api.ipapi.is":
        koerper = json.loads(anfrage.content or b"{}")
        return vorlagen.ipapi_antwort(koerper, IPAPI, NETZE.get(str(koerper.get("q"))), "MUSTER-SCHLUESSEL-0000")
    if host == "stat.ripe.net":
        netz = next((n for ip, n in NETZE.items() if frage.get("resource", "").startswith(ip.rsplit(".", 1)[0] + ".")), None)
        return vorlagen.ripe_antwort(pfad.split("/")[2], frage, netz, FASSUNGEN)
    inhalt = ANTWORTEN.get((host, pfad))
    if inhalt is None:
        return _json(404, {"fehler": "im Musterfall nicht vorgesehen", "host": host, "pfad": pfad})
    status, koerper = inhalt
    antwort = httpx.Response(status, content=koerper.encode()) if isinstance(koerper, str) else _json(status, koerper)
    if host == "api.spur.us" and frage.get("dt"):       # Spur nennt den Tag, für den eine historische Antwort gilt, in dieser Kopfzeile
        antwort.headers["x-result-dt"] = frage["dt"]
    return antwort


# --------------------------------------------------------------------------- Ablauf

class Uhr:
    def __init__(self, start: datetime) -> None:
        self.jetzt = start

    def __call__(self) -> datetime:
        return self.jetzt

    def weiter(self, sekunden: int) -> str:
        self.jetzt += timedelta(seconds=sekunden)
        return self.jetzt.strftime("%Y-%m-%dT%H:%M:%SZ")


def hook(ereignis: dict, zeit: str) -> None:
    """Spielt dem Sitzungs-Hook ein Ereignis zu, so wie Claude Code es tun würde."""
    r = subprocess.run([sys.executable, str(PROJEKT / ".claude/hooks/protokoll_hook.py")],
                       input=json.dumps({"session_id": SITZUNG, "cwd": str(PROJEKT), **ereignis}), text=True,
                       encoding="utf-8", capture_output=True, env={**os.environ, "CLAUDE_PROJECT_DIR": str(PROJEKT), "OSINT_TESTZEIT": zeit})
    if r.returncode != 0:
        raise RuntimeError(f"Sitzungs-Hook fehlgeschlagen: {r.stderr}")


# Modelle und Effort im Musterfall: Die Führung und die Analysten arbeiten auf Mythos 5.2, die Gegenprüfung auf Opus 5.5, der Rapport
# auf Fable 5.2 (Zuteilung in .claude/modelle.json). Der erste Lauf des blockchain-analyst bricht am Nutzungslimit von Mythos ab, die
# Führung startet ihn auf Fable 5.2 neu. So zeigt das Ermittlungsprotokoll (Abschnitt 6) auch einen Rückfall. Alle Angaben sind erfunden.
MYTHOS, FABLE, OPUS = "claude-mythos-5-2", "claude-fable-5-2", "claude-opus-5-5"
LIMIT = "You've hit your session limit · resets 1pm (Europe/Zurich). Switch to another model to continue."
HAUPT: dict = {}                # was Claude Code bei jedem Schritt der Hauptsitzung meldet: ihr Verlauf und ihr Effort (gesetzt in main)
AUFTRAEGE: dict[int, dict] = {}
VERLAEUFE: list[Path] = []      # der Ordner der erfundenen Verläufe, am Ende gelöscht


def verlauf(name: str, modell: str, effort: str, abbruch: str | None = None) -> str:
    """Ein erfundener Verlauf eines Agenten in der Form, die Claude Code 2.1.332 schreibt (gesehen am 30.11.2026): je Antwort das
    Modell, das geantwortet hat, das verlangte Modell und der Effort. ``abbruch``: Der Verlauf endet mit der Meldung eines erschöpften
    Kontingents, so wie Claude Code sie als Fehlerzeile ablegt."""
    if not VERLAEUFE:
        VERLAEUFE.append(Path(tempfile.mkdtemp(prefix="osint-muster-verlauf-")))
    zeilen = [{"type": "user", "message": {"role": "user", "content": "Auftrag"}},
              {"type": "assistant", "requestedModel": modell, "effort": effort, "perTurnEffort": effort,
               "message": {"role": "assistant", "model": modell, "content": [{"type": "text", "text": "…"}]}}]
    if abbruch:
        zeilen.append({"type": "assistant", "isApiErrorMessage": True, "error": "rate_limit", "apiError": "usage_limit_reached",
                       "apiErrorStatus": 429, "perTurnEffort": effort,
                       "message": {"role": "assistant", "model": "<synthetic>", "content": [{"type": "text", "text": abbruch}]}})
    datei = VERLAEUFE[0] / f"{name}.jsonl"
    datei.write_text("\n".join(json.dumps(z) for z in zeilen) + "\n", encoding="utf-8")
    return str(datei)


def auftrag(nr: int, zeit: str, agent: str, beschreibung: str, prompt: str, **angaben) -> None:
    """Die Führung startet einen Subagenten mit dem Agent-Werkzeug, so wie Claude Code es dem Hook meldet."""
    AUFTRAEGE[nr] = {"subagent_type": agent, "description": beschreibung, "prompt": prompt, **angaben}
    hook({"hook_event_name": "PreToolUse", "tool_name": "Agent", "tool_use_id": f"toolu_muster_a{nr:02d}", **HAUPT,
          "tool_input": AUFTRAEGE[nr]}, zeit)


def auftrag_ende(nr: int, zeit: str, agent_id: str, modell: str, text: str = "Befundmeldung abgelegt.") -> None:
    """Die Antwort des Agent-Werkzeugs: Kennung des Subagenten, Modell laut Claude Code, Text der Antwort."""
    hook({"hook_event_name": "PostToolUse", "tool_name": "Agent", "tool_use_id": f"toolu_muster_a{nr:02d}", **HAUPT,
          "tool_input": AUFTRAEGE[nr], "duration_ms": 1200,
          "tool_response": {"status": "completed", "agentId": agent_id, "resolvedModel": modell, "content": [{"type": "text", "text": text}]}}, zeit)


def subagent_ende(zeit: str, agent: str, agent_id: str, modell: str, effort: str, abbruch: str | None = None) -> None:
    hook({"hook_event_name": "SubagentStop", "agent_type": agent, "agent_id": agent_id, "stop_hook_active": False,
          "agent_transcript_path": verlauf(agent_id, modell, effort, abbruch)}, zeit)


async def ermitteln(uhr: Uhr) -> tuple[dict[str, str], dict[str, dict]]:
    """Führt die Abfragen des Musterfalls aus. Rückgabe: Protokoll-IDs je Schritt und die Ergebnisse der
    Blockchain-Werkzeuge, aus denen die Befunde ihre Zahlen nehmen."""
    ids: dict[str, str] = {}
    ergebnisse: dict[str, dict] = {}

    async def schritt(name: str, agent: str, fn, sekunden: int = 7, **argumente) -> dict:
        zeit = uhr.weiter(sekunden)
        # Wie Claude Code: ein Ereignis vor dem Aufruf (was verlangt wurde), eines danach (was zurückkam), mit derselben Kennung
        # Ohne agent ruft die leitende Sitzung selbst auf: Claude Code meldet dann ihren Verlauf und ihren Effort (HAUPT)
        aufruf = {"tool_name": f"mcp__osint__{fn.__name__}",
                  **({"agent_type": agent, "agent_id": f"agent-{agent}", "effort": {"level": "high"}} if agent else HAUPT),
                  "tool_use_id": f"toolu_muster_{len(ids) + 1:03d}", "tool_input": {"fall": FALL, **argumente}}
        hook({"hook_event_name": "PreToolUse", **aufruf}, zeit)
        ergebnis = await fn(FALL, **argumente)
        ids[name] = ergebnis["protokoll_id"]
        ergebnisse[name] = ergebnis
        hook({"hook_event_name": "PostToolUse", **aufruf, "duration_ms": 400 + 37 * len(ids),
              "tool_response": [{"type": "text", "text": json.dumps(ergebnis, ensure_ascii=False)}]}, zeit)
        return ergebnis

    async def versuch(nr: int, agent: str, fn, sekunden: int = 4, **argumente) -> None:
        """Ein Aufruf, den das Gateway zurückweist, ohne etwas abzufragen. Er bekommt keine Nummer im Abfrageprotokoll und steht im
        Ermittlungsprotokoll unter «Aufrufe, die nicht ausgeführt wurden»."""
        zeit = uhr.weiter(sekunden)
        aufruf = {"tool_name": f"mcp__osint__{fn.__name__}", "agent_type": agent, "agent_id": f"agent-{agent}", "tool_use_id": f"toolu_muster_v{nr:02d}",
                  "tool_input": {"fall": FALL, **argumente}, "effort": {"level": "high"}}
        hook({"hook_event_name": "PreToolUse", **aufruf}, zeit)
        ergebnis = await fn(FALL, **argumente)
        if ergebnis.get("ergebnis") != "nicht_ausgefuehrt" or ergebnis.get("protokoll_id"):
            raise RuntimeError(f"Der Musterfall erwartet hier eine Absage des Gateways ohne Protokolleintrag: {ergebnis}")
        hook({"hook_event_name": "PostToolUse", **aufruf, "duration_ms": 3,
              "tool_response": [{"type": "text", "text": json.dumps(ergebnis, ensure_ascii=False)}]}, zeit)

    A, M, D, B = "infrastruktur-analyst", "malware-url-analyst", "darkweb-analyst", "blockchain-analyst"
    # Die Führung startet die vier Analysten gleichzeitig, mit dem Effort aus dem Plan. Ohne model gilt der Kopf der Agentendatei:
    # Mythos 5.2. Start, Abbruch und Neustart teilen sich die acht Sekunden bis zur ersten Abfrage (zusammen weiter(8)): So bleiben alle
    # Zeiten im Abfrageprotokoll, wie sie waren, und jeder Schritt hat trotzdem seine eigene Zeit. Bis zum 30.11.2026 standen erster
    # Start, Abbruch und Neustart des blockchain-analyst in derselben Sekunde.
    for nr, agent in enumerate((A, M, D, B), 1):
        auftrag(nr, uhr.weiter(0), agent, f"{agent}, Runde 1", f"Fall: {FALL}\nAuftrag: Infrastruktur, Phishing, Erpressung und Lösegeld klären "
                "(Ausschnitt).\nGrenzen: nur passive Abfragen.", effort="high")
    hook({"hook_event_name": "SubagentStart", "agent_type": A, "agent_id": f"agent-{A}"}, uhr.weiter(1))
    hook({"hook_event_name": "SubagentStart", "agent_type": B, "agent_id": f"agent-{B}-1"}, uhr.weiter(0))
    hook({"hook_event_name": "SubagentStart", "agent_type": M, "agent_id": f"agent-{M}"}, uhr.weiter(1))
    hook({"hook_event_name": "SubagentStart", "agent_type": D, "agent_id": f"agent-{D}"}, uhr.weiter(1))
    # Der erste Lauf des blockchain-analyst endet gleich am Nutzungslimit von Mythos 5.2. Die Führung fragt das nächste Modell der Reihe ab
    # und startet denselben Auftrag auf Fable 5.2 neu, mit dem Grund in der ersten Zeile.
    subagent_ende(uhr.weiter(1), B, f"agent-{B}-1", MYTHOS, "high", abbruch=LIMIT)
    auftrag_ende(4, uhr.weiter(0), f"agent-{B}-1", MYTHOS, LIMIT)
    befehl = {"command": "python3 tools/modelle.py naechstes blockchain-analyst --nach claude-mythos-5-2", "description": "Nächstes Modell der Reihe"}
    hook({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "toolu_muster_b01", "tool_input": befehl, **HAUPT}, uhr.weiter(1))
    hook({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "toolu_muster_b01", "tool_input": befehl, **HAUPT, "duration_ms": 80,
          "tool_response": {"stdout": '{"aufgabe": "blockchain-analyst", "modell": "claude-fable-5-2", "agent_model": "fable", "agent_effort": "high"}',
                            "stderr": "", "interrupted": False}}, uhr.weiter(0))
    auftrag(5, uhr.weiter(1), B, f"{B}, Runde 1, Neustart", f"Modellwechsel: Mythos 5.2 → Fable 5.2. Grund: {LIMIT}\nFall: {FALL}\n"
            "Auftrag: Lösegeldzahlung und Geldfluss klären (Ausschnitt).\nGrenzen: nur passive Abfragen.", model="fable", effort="high")
    hook({"hook_event_name": "SubagentStart", "agent_type": B, "agent_id": f"agent-{B}"}, uhr.weiter(2))

    # Der erste Versuch nennt keinen brauchbaren Zweck: Das Gateway fragt nichts ab und sagt, weshalb. Danach folgt die Abfrage mit Zweck.
    # Die beiden teilen sich die sieben Sekunden, die der erste Schritt sonst braucht: So bleibt jede Zeit im Abfrageprotokoll, wie sie war
    await versuch(1, A, infra.shodan_host, sekunden=3, ip=IP_SERVER, zweck="Hosting")
    await schritt("shodan_server", A, infra.shodan_host, sekunden=4, ip=IP_SERVER, zweck="Einliefernder Host aus Rapport Ziff. 5: Dienste und Betreiber klären")
    await schritt("abuse_server", A, infra.abuseipdb_pruefen, ip=IP_SERVER, zweck="Einliefernder Host aus Rapport Ziff. 5: frühere Missbrauchsmeldungen prüfen")
    await schritt("vt_ip_server", A, infra.virustotal_ip, ip=IP_SERVER, zweck="Einliefernder Host aus Rapport Ziff. 5: Einschätzung der Sicherheitsanbieter")
    await schritt("spur_server", A, infra.spur_kontext, ip=IP_SERVER, zweck="Einliefernder Host aus Rapport Ziff. 5: Rechenzentrum oder Anonymisierungsdienst?")
    await schritt("spur_login", A, infra.spur_kontext, ip=IP_LOGIN, zweck="Anmelde-IP aus Rapport Ziff. 3: VPN, Proxy oder Privatanschluss?")
    await schritt("abuse_login", A, infra.abuseipdb_pruefen, ip=IP_LOGIN, zweck="Anmelde-IP aus Rapport Ziff. 3: frühere Missbrauchsmeldungen prüfen")
    await schritt("internetdb_login", A, infra.shodan_internetdb, ip=IP_LOGIN, zweck="Anmelde-IP aus Rapport Ziff. 3: offene Dienste als Hinweis auf VPN-Knoten")
    await schritt("ip_server", A, ipq.ip_einordnung, ip=IP_SERVER, tatzeit=ZEIT_MAIL, sekunden=12,
                  zweck="Einliefernder Host aus Rapport Ziff. 5: Netz und Inhaber zur Tatzeit, Anonymisierungsdienst ja oder kein Hinweis")
    await schritt("ip_login", A, ipq.ip_einordnung, ip=IP_LOGIN, tatzeit=ZEIT_LOGIN, sekunden=12,
                  zweck="Anmelde-IP aus Rapport Ziff. 3: Lässt sie sich einem Anschluss zuschreiben, oder ist sie Ausgang eines Anonymisierungsdienstes?")
    await schritt("abuse_meldungen", A, infra.abuseipdb_meldungen, ip=IP_SERVER, zweck="Einzelmeldungen zum Server für die Zeitachse abrufen")
    await schritt("vt_aufloesungen", A, infra.virustotal_beziehungen, typ="ip", wert=IP_SERVER, beziehung="resolutions",
                  zweck="Pivot: Welche weiteren Domains zeigten auf den Server aus Ziff. 5?")
    await schritt("webcheck_dns", A, web.webcheck_passiv, ziel=DOMAIN, pruefung="dns", zweck="DNS-Einträge der Phishing-Domain aus Rapport Ziff. 2 festhalten")

    await schritt("vt_domain", M, infra.virustotal_domain, domain=DOMAIN, zweck="Absender- und Linkdomain aus Rapport Ziff. 2: Alter und Einschätzung")
    await schritt("vt_url", M, infra.virustotal_url, url=URL, zweck="Phishing-Link aus Rapport Ziff. 2: vorhandene Analyse abrufen")
    await schritt("uq_suche", M, web.urlquery_suche, suchtext=DOMAIN, zweck="Phishing-Domain aus Rapport Ziff. 2: Gibt es bereits Sandbox-Berichte?")
    await schritt("uq_bericht", M, web.urlquery_bericht, bericht_id="0f6c2b1e-5d1a-4c7e-9a3b-7e2d5c9b1a44",
                  zweck="Sandbox-Bericht zur Phishing-Seite lesen: Verhalten und Formularziel")
    await schritt("wayback", M, web.wayback_verlauf, url=URL, zweck="Seit wann existiert die Phishing-Seite aus Rapport Ziff. 2?")
    await schritt("vt_datei", M, infra.virustotal_datei, hashwert=DATEI, zweck="Mailanhang aus Rapport Ziff. 4: Ist die Datei als Schadsoftware bekannt?")
    await schritt("vt_datei_ips", M, infra.virustotal_beziehungen, typ="datei", wert=DATEI, beziehung="contacted_ips",
                  zweck="Mailanhang aus Rapport Ziff. 4: Mit welchen Servern spricht die Datei?")
    await schritt("shodan_server_cache", M, infra.shodan_host, ip=IP_SERVER, zweck="Zertifikat des Servers mit jenem der Phishing-Domain vergleichen")
    await schritt("uq_einreichen", M, web.urlquery_einreichen, url=URL, zweck="Aktuellen Stand der Phishing-Seite in der Sandbox prüfen lassen")

    await schritt("rl_gruppe", D, szene.ransomware_gruppe, gruppe=GRUPPE, zweck="Gruppe aus dem Erpresserschreiben, Rapport Ziff. 6: bekannt, und mit welcher Leak-Seite?")
    await schritt("rl_opfer", D, szene.ransomware_opfer, gruppe=GRUPPE, zweck="Opferliste der Gruppe aus Rapport Ziff. 6 sichern, zum Abgleich mit der geschädigten Organisation im Haus")
    await schritt("onion_liste", D, szene.onion_sperrliste, onion_adresse=ONION, zweck="Onion-Adresse aus Rapport Ziff. 6 vor weiterer Verwendung gegen die Sperrliste prüfen")
    await schritt("telegram", D, szene.telegram_kanal, kanal="breachdetect", stichwort="kundenportal",
                  zweck="Breach-Feed nach Hinweisen auf die Phishing-Domain durchsehen")

    await schritt("k_pruefen", B, krypto.krypto_adresse_pruefen, wert=LOESEGELD,
                  zweck="Zahlungsadresse aus Rapport Ziff. 7: Schreibweise und Prüfsumme prüfen, bevor sie abgefragt wird")
    await schritt("k_zahlung", B, krypto.krypto_transaktion, tx=ZAHLUNG, gegenpruefen=True, sekunden=9,
                  zweck="Lösegeldzahlung aus Rapport Ziff. 7: Ist sie so in der Blockchain verzeichnet, bei zwei Quellen?")
    await schritt("k_fluss", B, krypto.krypto_geldfluss, start=ZAHLUNG, adresse=LOESEGELD, sekunden=14,
                  zweck="Lösegeldzahlung aus Rapport Ziff. 7: Wohin ging der Betrag nach dem Eingang bei den Erpressern?")
    await schritt("k_adresse", B, krypto.krypto_adresse, adresse=LOESEGELD, sekunden=11,
                  zweck="Zahlungsadresse aus Rapport Ziff. 7: weitere Eingänge und bekannte Einordnung")

    # Nachträge, damit jede Ansicht der Oberfläche am Musterfall etwas zeigt: Registrierung, Sperrlisten, Aussehen der Seite
    await schritt("webcheck_whois", A, web.webcheck_passiv, ziel=DOMAIN, pruefung="whois", zweck="Registrierung der Phishing-Domain aus Rapport Ziff. 2 festhalten")
    await schritt("webcheck_sperrlisten", A, web.webcheck_passiv, ziel=DOMAIN, pruefung="block-lists",
                  zweck="Phishing-Domain aus Rapport Ziff. 2: Führen DNS-Sperrlisten sie bereits?")
    await schritt("us_suche", M, us.urlscan_suche, suchtext=DOMAIN, anzahl=3, zweck="Phishing-Domain aus Rapport Ziff. 2: Gibt es vorhandene Scans mit Bildschirmfoto?")
    await schritt("us_ergebnis", M, us.urlscan_ergebnis, uuid=vorlagen.US_UUID, sekunden=9,
                  zweck="Vorhandenen Scan der Phishing-Seite lesen: Aussehen, Formular und kontaktierte Server, ohne die Seite selbst aufzurufen")

    # Pivots und Stationen des Geldflusses kommen in die Indikatorliste (Phase 4). Der Pivot zur zweiten Domain wird in der Fall-DB gesucht
    indikatorliste(ids)
    await schritt("db_suche", A, falldbwerkzeuge.fall_suche, wert=DOMAIN2,
                  zweck=f"Pivot I-09 aus {ids['vt_aufloesungen']}: Kam die zweite Domain auf dem Server schon in einem früheren Fall vor?")

    for agent in (A, M, D, B):
        subagent_ende(uhr.weiter(3), agent, f"agent-{agent}", FABLE if agent == B else MYTHOS, "high")
    for nr, agent in ((1, A), (2, M), (3, D), (5, B)):
        auftrag_ende(nr, uhr.weiter(0), f"agent-{agent}", FABLE if agent == B else MYTHOS)
    # Vor dem Rapport gleicht die leitende Sitzung alle Indikatoren mit den früheren Fällen des Arbeitsplatzes ab (Fall-DB). Den ersten
    # Abgleich nach der Extraktion lässt der Musterfall aus: Er stünde vor allen anderen Einträgen, und jede Nummer im Protokoll verschöbe sich
    await schritt("db_bezuege", None, falldbwerkzeuge.fall_bezuege, sekunden=4,
                  zweck="Abgleich aller Indikatoren mit den früheren Fällen des Arbeitsplatzes vor dem Rapport")
    return ids, ergebnisse


# Ein früherer, ebenso erfundener Fall in der Fall-DB, damit der Musterfall zeigt, wie Bezüge aussehen: dieselbe Server-IP (stark),
# eine URL auf der zweiten Domain (abgeleitet) und eine Adresse im selben Netz und AS wie die Anmelde-IP (schwach)
FRUEHER = "MUSTER-2025-017"


def frueherer_fall() -> dict:
    eigene, ausgelassen = falldb.vergleichbar([
        {"id": "I-01", "typ": "domain", "wert": "webmail-konto-sicher.example", "rolle": "Phishing-Domain", "bewertung": "boesartig", "belege": ["P-0003"]},
        {"id": "I-02", "typ": "ip", "wert": IP_SERVER, "rolle": "Server der Phishing-Seite", "bewertung": "boesartig", "belege": ["P-0001", "P-0009"]},
        {"id": "I-03", "typ": "email", "wert": "support@webmail-konto-sicher.example", "rolle": "Absender der Phishing-Mail", "bewertung": "verdaechtig"},
        {"id": "I-04", "typ": "url", "wert": f"https://{DOMAIN2}/zahlung", "rolle": "Link in einer zweiten Welle", "bewertung": "verdaechtig", "belege": ["P-0011"]},
        {"id": "I-05", "typ": "ip", "wert": "198.51.100.77", "rolle": "Anmeldung mit erbeuteten Zugangsdaten", "bewertung": "verdaechtig", "belege": ["P-0014"]}],
        {IP_SERVER: ("AS64500", "P-0009"), "198.51.100.77": ("AS64501", "P-0014")})
    return {"format": falldb.FORMAT, "fall_id": FRUEHER, "titel": "Phishing gegen Webmail-Kunden der [ORG_01] (Musterfall, erfunden)",
            "eroeffnet": "2025-11-03T09:12:00+01:00", "aufgenommen": "2025-11-20T16:40:00+01:00", "rapport": "geprueft",
            "befunde_stand": "2025-11-20T15:58:00Z", "indikatoren": eigene, "ausgelassen": ausgelassen}


def indikatorliste(p: dict[str, str] | None = None) -> None:
    """Die Liste der IOC-Extraktion (arbeitsstand/indikatoren.json): zuerst aus dem Eingangsdokument, mit ``p`` dazu die Pivots und
    die Stationen des Geldflusses, wie die Ermittlung sie in Phase 4 einträgt."""
    liste = [
        {"id": "I-01", "typ": "domain", "wert": DOMAIN, "herkunft": "Rapport Ziff. 2", "rolle": "Phishing-Domain", "abfragen": True},
        {"id": "I-02", "typ": "url", "wert": URL, "herkunft": "Rapport Ziff. 2", "rolle": "Phishing-Seite", "abfragen": True},
        {"id": "I-03", "typ": "ip", "wert": IP_SERVER, "herkunft": "Rapport Ziff. 5", "rolle": "Server der Täter", "abfragen": True},
        {"id": "I-04", "typ": "ip", "wert": IP_LOGIN, "herkunft": "Rapport Ziff. 3", "rolle": "Anmeldung mit erbeuteten Zugangsdaten", "abfragen": True},
        {"id": "I-05", "typ": "hash", "wert": DATEI, "herkunft": "Rapport Ziff. 4", "rolle": "Mailanhang", "abfragen": True,
         "anmerkung": "Dateiname «Rechnung_Q3.pdf.exe»"},
        {"id": "I-06", "typ": "email", "wert": f"rechnung@{DOMAIN}", "herkunft": "Rapport Ziff. 2", "rolle": "Absender der Phishing-Mail", "abfragen": True},
        {"id": "I-07", "typ": "gruppe", "wert": "MusterLocker", "herkunft": "Rapport Ziff. 6", "rolle": "Unterzeichner des Erpresserschreibens", "abfragen": True},
        {"id": "I-08", "typ": "onion", "wert": ONION, "herkunft": "Rapport Ziff. 6", "rolle": "Im Erpresserschreiben genannte Adresse", "abfragen": True},
        {"id": "I-10", "typ": "wallet", "wert": LOESEGELD, "herkunft": "Rapport Ziff. 7", "rolle": "Zahlungsadresse aus dem Erpresserschreiben (Bitcoin)",
         "abfragen": True, "anmerkung": "Bitcoin, 0.5 BTC laut Erpresserschreiben"},
        {"id": "I-11", "typ": "transaktion", "wert": ZAHLUNG, "herkunft": "Rapport Ziff. 7", "rolle": "Lösegeldzahlung der [ORG_01] (Bitcoin)",
         "abfragen": True, "anmerkung": "Bitcoin, Zahlung vom 03.10.2026 laut Auszug"}]
    if p:
        liste += [
            {"id": "I-09", "typ": "domain", "wert": DOMAIN2, "herkunft": f"Pivot aus {p['vt_aufloesungen']} (frühere Namensauflösungen von I-03)",
             "rolle": "Weitere Domain auf demselben Server", "abfragen": True},
            {"id": "I-12", "typ": "wallet", "wert": EINZAHLUNG, "herkunft": f"Geldfluss {p['k_fluss']} (erste Station nach der Zahlungsadresse)",
             "rolle": "Mutmassliche Einzahlungsadresse bei einer Börse", "abfragen": True},
            {"id": "I-13", "typ": "wallet", "wert": LIEGT, "herkunft": f"Geldfluss {p['k_fluss']} (zweite Station)",
             "rolle": "Adresse, auf der ein Teil des Lösegelds unbewegt liegt", "abfragen": True}]
    plattform.text_schreiben(FAELLE / FALL / "arbeitsstand" / "indikatoren.json", json.dumps(
        {"fall_id": FALL, "quelle_dokumente": ["rapport_pseudonymisiert.md"], "indikatoren": sorted(liste, key=lambda i: i["id"]),
         "nur_im_haus_abfragbar": ["Name der [ORG_01] auf der Opferliste der Gruppe (ransomware.live)"],
         "fragen_aus_dem_auftrag": ["Wer betreibt die Phishing-Seite?", "Wer meldete sich mit den erbeuteten Zugangsdaten an?",
                                    "Was ist der Mailanhang?", "Besteht ein Bezug zur genannten Gruppe?", "Wohin ging das Lösegeld?"]},
        ensure_ascii=False, indent=2) + "\n")


def befunde(p: dict[str, str], k: dict[str, dict], stand: str) -> dict:
    # Zahlen zur Lösegeldzahlung kommen aus den Ergebnissen der Werkzeuge, nicht aus diesem Skript
    zahlung, fluss, adresse = k["k_zahlung"]["befund"], k["k_fluss"]["befund"], k["k_adresse"]["befund"]
    anteil = {e["art"]: e for e in fluss["verteilung"]}
    boerse = next(e for e in fluss["enden"] if e["art"] == "dienst")
    start = fluss["start"]
    chf = lambda wert: "CHF " + zahl_ch(wert["chf"])      # noqa: E731
    tag = lambda iso: rapport.zeit_zeigen(iso)             # noqa: E731
    # Ob eine IP der Ausgang eines Anonymisierungsdienstes ist, steht im Ergebnis von ip_einordnung. Von dort kommt der Wert
    ein_server, ein_login = k["ip_server"]["befund"], k["ip_login"]["befund"]
    vpn = ein_login["anonymisierung"]
    # Der Bezug zum früheren Fall: Fall, Titel und Datum der Aufnahme aus dem Ergebnis von fall_bezuege
    frueher = next(b["dort"] for b in k["db_bezuege"]["befund"]["bezuege"] if b["staerke"] == "stark")
    schwach = next(b for b in k["db_bezuege"]["befund"]["bezuege"] if b["staerke"] == "schwach")
    return {
        "fall_id": FALL, "stand": stand,
        "zusammenfassung": [
            "Die Phishing-Seite, über die am 29.09.2026 Zugangsdaten der [ORG_01] abgegriffen wurden, lag auf einem gemieteten "
            "Server in den Niederlanden. Die Domain wurde drei Tage vor der Tat registriert. Derselbe Server lieferte die "
            "Phishing-E-Mail ein und ist das Ziel der angehängten Schadsoftware.",
            "Die Anmeldung mit den erbeuteten Zugangsdaten kam über einen kommerziellen VPN-Dienst. Die Adresse führt deshalb "
            "nicht zu einem Anschlussinhaber. Die im Erpresserschreiben genannte Gruppe ist bekannt und betreibt die genannte "
            "Leak-Seite. Ein technischer Zusammenhang zwischen Phishing und Erpressung ist bisher nicht belegt.",
            f"Die Lösegeldzahlung über {start['betrag']} BTC ({chf(start['gegenwert'])} zum Kurs am Tag der Zahlung) ist in der Blockchain "
            f"verzeichnet. Rund {anteil['dienst']['anteil']:.0f} % davon gingen noch am selben Tag an eine Adresse, die einer Börse "
            f"zugeordnet wird. Die Börse kann sagen, welchem Kunden diese Einzahlung gutgeschrieben wurde. Rund "
            f"{anteil['liegt']['anteil']:.0f} % liegen unbewegt auf einer weiteren Adresse, der Rest ging durch einen Mischdienst."],
        "kernaussagen": [
            {"text": "Phishing-Domain, Mailversand und Schadsoftware laufen auf demselben Server zusammen.", "sicherheit": "hoch", "befunde": ["B-01", "B-05", "B-06"]},
            {"text": "Die Domain wurde eigens für die Tat eingerichtet.", "sicherheit": "hoch", "befunde": ["B-02"]},
            {"text": "Die Anmelde-IP ist ein VPN-Ausgang und identifiziert keine Person.", "sicherheit": "hoch", "befunde": ["B-04"]},
            {"text": "Ob Phishing und Erpressung vom selben Täter stammen, ist offen.", "sicherheit": "tief", "befunde": ["B-08"]},
            {"text": f"Rund {anteil['dienst']['anteil']:.0f} % des Lösegelds landeten bei einer Börse. Dort ist ein Editionsbegehren möglich.",
             "sicherheit": "mittel", "befunde": ["B-11"]},
            {"text": "Der Server kam schon in einem früheren Fall dieses Arbeitsplatzes vor. Das ist ein Ansatz, kein Beleg für dieselben Täter.",
             "sicherheit": "mittel", "befunde": ["B-14"]}],
        "indikatoren": [
            {"id": "I-01", "typ": "domain", "wert": DOMAIN, "herkunft": "Rapport Ziff. 2", "rolle": "Phishing-Domain", "bewertung": "boesartig",
             "kennzahlen": {"vt_boesartig": 14, "vt_gesamt": 93},
             "belege": [p["vt_domain"], p["uq_suche"], p["wayback"], p["webcheck_whois"], p["webcheck_sperrlisten"], p["us_suche"]]},
            {"id": "I-02", "typ": "url", "wert": URL, "herkunft": "Rapport Ziff. 2", "rolle": "Phishing-Seite", "bewertung": "boesartig",
             "belege": [p["uq_bericht"], p["vt_url"], p["us_ergebnis"]]},
            {"id": "I-03", "typ": "ip", "wert": IP_SERVER, "herkunft": "Rapport Ziff. 5", "rolle": "Server der Täter", "bewertung": "boesartig",
             "kennzahlen": {"abuse_score": 87, "vt_boesartig": 9, "vt_gesamt": 93, "offene_ports": [22, 25, 80, 443]},
             "belege": [p["shodan_server"], p["abuse_server"], p["vt_ip_server"], p["spur_server"], p["ip_server"]],
             "anonymisierung": {"wert": ein_server["anonymisierung"]["wert"], "belege": [p["ip_server"]]}},
            {"id": "I-04", "typ": "ip", "wert": IP_LOGIN, "herkunft": "Rapport Ziff. 3", "rolle": "Anmeldung mit erbeuteten Zugangsdaten", "bewertung": "verdaechtig",
             "kennzahlen": {"abuse_score": 12}, "belege": [p["spur_login"], p["abuse_login"], p["internetdb_login"], p["ip_login"]],
             "anonymisierung": {"wert": vpn["wert"], "belege": [p["ip_login"]]}},
            {"id": "I-05", "typ": "hash", "wert": DATEI, "herkunft": "Rapport Ziff. 4", "rolle": "Mailanhang", "bewertung": "boesartig",
             "kennzahlen": {"vt_boesartig": 41, "vt_gesamt": 72}, "belege": [p["vt_datei"], p["vt_datei_ips"]]},
            {"id": "I-06", "typ": "email", "wert": f"rechnung@{DOMAIN}", "herkunft": "Rapport Ziff. 2", "rolle": "Absender der Phishing-Mail", "bewertung": "verdaechtig",
             "belege": [p["vt_domain"], p["webcheck_dns"]]},
            {"id": "I-07", "typ": "gruppe", "wert": "MusterLocker", "herkunft": "Rapport Ziff. 6", "rolle": "Unterzeichner des Erpresserschreibens", "bewertung": "boesartig",
             "belege": [p["rl_gruppe"]]},
            {"id": "I-08", "typ": "onion", "wert": ONION, "herkunft": "Rapport Ziff. 6", "rolle": "Im Erpresserschreiben genannte Adresse", "bewertung": "verdaechtig",
             "belege": [p["rl_gruppe"], p["onion_liste"]]},
            {"id": "I-09", "typ": "domain", "wert": DOMAIN2, "herkunft": f"Pivot aus {p['vt_aufloesungen']} (frühere Namensauflösungen von I-03)",
             "rolle": "Weitere Domain auf demselben Server", "bewertung": "verdaechtig", "belege": [p["vt_aufloesungen"]]},
            {"id": "I-10", "typ": "wallet", "wert": LOESEGELD, "herkunft": "Rapport Ziff. 7", "rolle": "Zahlungsadresse aus dem Erpresserschreiben (Bitcoin)",
             "bewertung": "boesartig", "kennzahlen": {"erhalten": f"{adresse['erhalten']} BTC", "guthaben": f"{adresse['guthaben']['betrag']} BTC",
                                                      "transaktionen": adresse["transaktionen"]},
             "belege": [p["k_pruefen"], p["k_adresse"]]},
            {"id": "I-11", "typ": "transaktion", "wert": ZAHLUNG, "herkunft": "Rapport Ziff. 7", "rolle": "Lösegeldzahlung der [ORG_01] (Bitcoin)",
             "bewertung": "unauffaellig", "belege": [p["k_zahlung"]]},
            {"id": "I-12", "typ": "wallet", "wert": EINZAHLUNG, "herkunft": f"Geldfluss {p['k_fluss']} (erste Station nach der Zahlungsadresse)",
             "rolle": "Mutmassliche Einzahlungsadresse bei einer Börse", "bewertung": "verdaechtig", "belege": [p["k_fluss"]]},
            {"id": "I-13", "typ": "wallet", "wert": LIEGT, "herkunft": f"Geldfluss {p['k_fluss']} (zweite Station)",
             "rolle": "Adresse, auf der ein Teil des Lösegelds unbewegt liegt", "bewertung": "verdaechtig", "belege": [p["k_fluss"]]}],
        "befunde": [
            {"id": "B-01", "titel": "Die Phishing-Domain zeigt auf den Server 203.0.113.7", "art": "feststellung", "sicherheit": "hoch", "quellenbewertung": "B1",
             "text": f"Der DNS-Eintrag der Domain {DOMAIN} verweist auf {IP_SERVER}. Der Server meldet unter dieser Adresse den Hostnamen "
                     "der Domain und liefert auf Port 443 ein TLS-Zertifikat aus, das auf die Domain ausgestellt ist. Die DNS-Abfrage über die "
                     "eigene Web-Check-Instanz bestätigt die Zuordnung.",
             "erlaeuterung": "Eine Domain ist wie ein Name im Telefonbuch, die IP-Adresse die Nummer dahinter. Drei voneinander unabhängige "
                             "Stellen nennen für diesen Namen dieselbe Nummer. Die Phishing-Seite lag also auf diesem Server.",
             "indikatoren": ["I-01", "I-03"], "belege": [p["vt_domain"], p["shodan_server"], p["webcheck_dns"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-02", "titel": "Die Domain wurde drei Tage vor der Tat registriert", "art": "bewertung", "sicherheit": "hoch", "quellenbewertung": "B2",
             "text": "Die Domain wurde am 26.09.2026 registriert, so steht es bei VirusTotal und in den Registrierungsdaten (Whois). Die erste Archivaufnahme der Anmeldeseite stammt vom 28.09.2026, die "
                     "Phishing-E-Mail vom 29.09.2026. Der Sandbox-Dienst stuft die Domain als jünger als sieben Tage ein. Eine frühere, "
                     "unverdächtige Nutzung ist nicht ersichtlich.",
             "erlaeuterung": "Die Internetadresse gab es vor der Tat praktisch nicht. Sie wurde kurz davor angelegt und sofort mit der gefälschten "
                             "Anmeldeseite bestückt. Das spricht dafür, dass sie eigens für diesen Zweck eingerichtet wurde und nicht einer "
                             "gehackten, sonst harmlosen Website gehört.",
             "indikatoren": ["I-01", "I-02"], "belege": [p["vt_domain"], p["wayback"], p["uq_bericht"], p["webcheck_whois"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-03", "titel": "Der Server steht bei einem Hosting-Anbieter und ist mehrfach als missbräuchlich gemeldet", "art": "feststellung",
             "sicherheit": "hoch", "quellenbewertung": "B2",
             "text": f"{IP_SERVER} gehört zum Netz der Beispiel Hosting AG ({ein_server['netz']['as']}, Niederlande) und wird übereinstimmend als "
                     f"Rechenzentrumsadresse geführt. Auf einen Anonymisierungsdienst gibt es keinen Hinweis (befragt: "
                     f"{', '.join(ein_server['anonymisierung']['geantwortet'])}). Bei AbuseIPDB liegen 64 Meldungen von 23 Meldern vor, "
                     "Abuse-Score 87 von 100, zuletzt am 05.10.2026 wegen Phishing. Offen sind die Ports 22, 25, 80 und 443.",
             "erlaeuterung": "Der Server ist ein gemieteter Rechner in einem Rechenzentrum. Der Vermieter kennt seinen Kunden. Über ihn führt der "
                             "direkteste Weg zum Betreiber. Der Server ist auch anderen schon negativ aufgefallen, was gegen einen Zufall spricht.",
             "indikatoren": ["I-03"], "belege": [p["shodan_server"], p["abuse_server"], p["spur_server"], p["vt_ip_server"], p["ip_server"]],
             "gegenpruefung": "bestaetigt"},
            {"id": "B-04", "titel": "Die Anmelde-IP ist der Ausgang eines VPN-Dienstes", "art": "bewertung", "sicherheit": "hoch", "quellenbewertung": "B2",
             "text": f"{IP_LOGIN} gehört laut {len(vpn['aussagen'])} Quellen zu einem VPN-Dienst ({', '.join(a['quelle'] for a in vpn['aussagen'])}; "
                     f"als Dienst genannt: {', '.join(vpn['dienste'])}). Als Ausgang des Dienstes führen sie "
                     f"{' und '.join(q for q, rolle in vpn['rollen'].items() if 'Ausgang' in rolle)}. proxycheck.io sah die Adresse erstmals vor "
                     "der Tat und zuletzt danach und nennt keine Rolle. Ob sie genau zur Tatzeit geführt war, sagt diese Quelle nicht. Spur "
                     "führt sie im Stand vom Tag der Tat als VPN-Ausgang. Spur beobachtete rund 214 Geräte aus 31 Ländern hinter der "
                     "Adresse. Offen sind die Ports 443 und 1194, wie für VPN-Knoten üblich. Missbrauchsmeldungen gibt es wenige (Score 12 "
                     "von 100).",
             "erlaeuterung": "Wer über einen VPN-Dienst ins Internet geht, tritt nach aussen mit der Adresse des Dienstes auf, zusammen mit "
                             "Hunderten anderer Kunden. Die Adresse aus dem Serverprotokoll gehört also dem VPN-Anbieter und nicht dem Täter. "
                             "Eine Anfrage beim Anschlussanbieter würde ins Leere laufen.",
             "indikatoren": ["I-04"], "belege": [p["ip_login"], p["spur_login"], p["internetdb_login"], p["abuse_login"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-05", "titel": "Der Mailanhang ist als Schadsoftware bekannt und kontaktiert denselben Server", "art": "feststellung",
             "sicherheit": "mittel", "quellenbewertung": "B2",
             "text": "41 von 72 Sicherheitsprodukten erkennen die Datei als bösartig, überwiegend als Trojaner der Familie «MusterStealer», "
                     "einer Software zum Abgreifen gespeicherter Zugangsdaten. Die Datei wurde erstmals am 27.09.2026 bei VirusTotal "
                     f"eingereicht. Als kontaktierte Adresse ist {IP_SERVER} verzeichnet.",
             "erlaeuterung": "Die Datei tarnt sich als Rechnung, ist aber ein Programm, das auf dem Rechner gespeicherte Passwörter sammelt und "
                             "an die Täter schickt. Sie meldet sich bei demselben Server, auf dem auch die gefälschte Anmeldeseite lag.",
             "indikatoren": ["I-05", "I-03"], "belege": [p["vt_datei"], p["vt_datei_ips"]], "gegenpruefung": "eingeschraenkt",
             "gegenpruefung_notiz": "Die Zuordnung zur Familie beruht auf den Bezeichnungen der Scanner, nicht auf einer eigenen Analyse der Datei. "
                                    "Erkennungsrate und kontaktierte Adresse sind in den Rohdaten nachvollziehbar."},
            {"id": "B-06", "titel": "Die Seite ahmt eine Anmeldemaske nach und sendet Eingaben an ein Sammelskript", "art": "feststellung",
             "sicherheit": "mittel", "quellenbewertung": "B2",
             "text": "Der Sandbox-Bericht vom 30.09.2026 zeigt eine Seite mit dem Titel «Kundenportal – Anmeldung». Das Formular sendet die "
                     f"Eingaben an /gate.php auf {IP_SERVER}. Das Skript ist als Bestandteil eines bekannten Phishing-Baukastens erkannt. "
                     "Bei VirusTotal lag zur genauen URL keine Analyse vor. Ein vorhandener Scan bei urlscan.io vom 30.09.2026 nennt denselben "
                     "Seitentitel und stuft die Seite als Phishing ein. Das Bildschirmfoto des Scans liegt in den Rohdaten.",
             "erlaeuterung": "Die Seite sah aus wie das echte Kundenportal. Was dort eingetippt wurde, ging aber nicht an die [ORG_01], sondern "
                             "an ein kleines Programm der Täter, das Benutzername und Passwort einsammelt.",
             "indikatoren": ["I-02", "I-03"], "belege": [p["uq_bericht"], p["uq_suche"], p["vt_url"], p["us_suche"], p["us_ergebnis"]],
             "gegenpruefung": "bestaetigt"},
            {"id": "B-07", "titel": "Die Gruppe MusterLocker ist bekannt und führt die genannte Onion-Adresse als Leak-Seite", "art": "feststellung",
             "sicherheit": "mittel", "quellenbewertung": "C2",
             "text": "ransomware.live führt eine Gruppe dieses Namens. Als deren Leak-Seite ist genau die Onion-Adresse verzeichnet, die im "
                     "Erpresserschreiben steht. Die Gruppe nennt dort derzeit zwei Opfer, zuletzt am 12.09.2026. Die Onion-Adresse steht "
                     "nicht auf der Sperrliste von Ahmia. Im Breach-Feed fand sich kein Hinweis auf die Phishing-Domain.",
             "erlaeuterung": "Die Absender des Erpresserschreibens verwenden den Namen und die Adresse einer Gruppe, die es tatsächlich gibt. "
                             "Ob das Schreiben wirklich von dieser Gruppe stammt oder jemand nur deren Namen benutzt, lässt sich daraus "
                             "nicht ablesen. Ob die [ORG_01] auf der Opferliste steht, muss im Haus mit dem echten Namen geprüft werden.",
             "indikatoren": ["I-07", "I-08"], "belege": [p["rl_gruppe"], p["rl_opfer"], p["onion_liste"], p["telegram"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-08", "titel": "Phishing und Erpressung könnten vom selben Akteur stammen", "art": "hypothese", "sicherheit": "tief",
             "text": "Zwischen dem Abgriff der Zugangsdaten (29.09.2026) und dem Erpresserschreiben (01.10.2026) liegen zwei Tage. Ein "
                     "technischer Zusammenhang ist nicht belegt: Weder der Server noch die Domains tauchen im Umfeld der Gruppe auf.",
             "erlaeuterung": "Es liegt nahe, dass dieselben Täter erst die Zugangsdaten gestohlen und dann erpresst haben. Bewiesen ist das nicht. "
                             "Die zeitliche Nähe ist das einzige Indiz. Denkbar ist auch, dass die Zugangsdaten weiterverkauft wurden.",
             "indikatoren": ["I-03", "I-07"], "belege": [], "gegenpruefung": "bestaetigt"},
            {"id": "B-09", "titel": "Auf demselben Server lag eine zweite, ähnlich benannte Domain", "art": "feststellung", "sicherheit": "mittel",
             "quellenbewertung": "B3",
             "text": f"Laut den bei VirusTotal verzeichneten Namensauflösungen zeigte am 19.09.2026 auch die Domain {DOMAIN2} auf "
                     f"{IP_SERVER}, eine Woche vor der Registrierung der Phishing-Domain.",
             "erlaeuterung": "Die Täter haben auf demselben Server vermutlich schon vorher eine ähnliche Falle betrieben. Das kann auf weitere "
                             "Geschädigte hinweisen und ist ein zusätzlicher Ansatzpunkt beim Hosting-Anbieter.",
             "indikatoren": ["I-09", "I-03"], "belege": [p["vt_aufloesungen"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-10", "titel": f"Die Lösegeldzahlung über {start['betrag']} BTC ist in der Blockchain verzeichnet", "art": "feststellung",
             "sicherheit": "hoch", "quellenbewertung": "A1",
             "text": f"Die Transaktion aus Rapport Ziff. 7 wurde am {tag(zahlung['zeit'])} in Block {zahlung['block']} bestätigt. Sie überträgt "
                     f"{start['betrag']} BTC an die im Erpresserschreiben genannte Adresse. Der Gegenwert am Tag der Zahlung betrug "
                     f"{chf(start['gegenwert'])} (Kurs laut DefiLlama, umgerechnet zum Referenzkurs der Europäischen Zentralbank). "
                     f"mempool.space und {zahlung['gegenpruefung']['quelle']} zeigen Block, Zeit, Absender, Empfänger und Beträge übereinstimmend.",
             "erlaeuterung": "Eine Blockchain ist ein öffentliches Kassenbuch: Jede Zahlung steht für immer darin, aber ohne Namen. Die Zahlung "
                             "der [ORG_01] steht dort genau so, wie der Auszug der Handelsplattform sie nennt. Zwei unabhängige Auskunftsdienste "
                             "zeigen denselben Eintrag. Damit steht fest, wann, wie viel und an welche Adresse gezahlt wurde.",
             "indikatoren": ["I-11", "I-10"], "belege": [p["k_zahlung"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-11", "titel": f"Rund {anteil['dienst']['anteil']:.0f} % des Lösegelds gingen an eine Adresse, die einer Börse zugeordnet wird",
             "art": "bewertung", "sicherheit": "mittel", "quellenbewertung": "B3",
             "text": f"Die Zahlungsadresse leitete den Betrag am {tag(fluss['fluesse'][0]['zeit'])} in einer Transaktion an zwei Adressen weiter. "
                     f"{boerse['betrag']} BTC ({anteil['dienst']['anteil']} %, {chf(anteil['dienst']['gegenwert'])}) gingen an {EINZAHLUNG}. Von dort "
                     f"wurden sie in einer Sammeltransaktion mit Guthaben von elf weiteren Adressen zusammengelegt, wie es Börsen mit den "
                     f"Einzahlungen ihrer Kunden tun. WalletExplorer ordnet die Adresse dem Dienst «{boerse['name']}» zu. "
                     f"{anteil['liegt']['betrag']} BTC ({anteil['liegt']['anteil']} %) liegen unbewegt auf {LIEGT}, "
                     f"{anteil['mischer']['betrag']} BTC ({anteil['mischer']['anteil']} %) gingen in eine Transaktion mit dem Muster eines "
                     "Mischdienstes. Wo eine Transaktion mehrere Eingänge zusammenlegt, ist der verfolgte Betrag im Verhältnis der "
                     "Ausgänge aufgeteilt (anteilige Zuordnung).",
             "erlaeuterung": "Das Lösegeld blieb nicht bei den Erpressern liegen. Der grössere Teil wurde an eine Adresse überwiesen, die sich wie "
                             "das Einzahlungskonto eines Kunden bei einer Börse verhält. Eine Börse kennt ihre Kunden, so wie eine Bank ihre "
                             "Kontoinhaber kennt. Sie kann auf ein Editionsbegehren hin sagen, wem diese Einzahlung gutgeschrieben wurde. Das ist "
                             "der direkteste Weg vom Geld zu einer Person.",
             "indikatoren": ["I-10", "I-12", "I-13"], "belege": [p["k_fluss"]], "gegenpruefung": "eingeschraenkt",
             "gegenpruefung_notiz": "Die einzelnen Zahlungen stehen in den Rohdaten. Dass die Adresse zu einer Börse gehört, ist die Angabe eines "
                                    "einzelnen Dienstes (WalletExplorer) und stützt sich zusätzlich auf das Muster der Sammeltransaktion. "
                                    "Der Name der Börse ist erst mit ihrer Antwort gesichert."},
            {"id": "B-12", "titel": "Die Zahlungsadresse ist als Lösegeld-Adresse von MusterLocker verzeichnet", "art": "feststellung",
             "sicherheit": "mittel", "quellenbewertung": "C3",
             "text": f"Der Datensatz Ransomwhere führt die Adresse {LOESEGELD} unter der Familie «{adresse['etiketten'][0]['name']}». Auf den "
                     f"Sanktionslisten (OFAC, TRM Labs) steht sie nicht. Die Adresse hat bisher {adresse['zahlungseingaenge']} Eingang über "
                     f"{adresse['erhalten']} BTC erhalten und nichts mehr als Guthaben ({adresse['guthaben']['betrag']} BTC).",
             "erlaeuterung": "Freiwillige sammeln Adressen, an die Opfer von Erpressungssoftware gezahlt haben. Die Adresse aus dem "
                             "Erpresserschreiben steht in dieser Sammlung unter demselben Gruppennamen. Das stützt den Bezug zur Gruppe, "
                             "beweist ihn aber nicht: Die Einträge stammen von Dritten und sind ungeprüft.",
             "indikatoren": ["I-10", "I-07"], "belege": [p["k_adresse"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-13", "titel": "Eine von drei geprüften DNS-Sperrlisten führt die Phishing-Domain", "art": "feststellung", "sicherheit": "mittel",
             "quellenbewertung": "B2",
             "text": f"Die eigene Web-Check-Instanz fragte drei DNS-Dienste mit Schutzfilter nach {DOMAIN}. Quad9 sperrt die Domain, "
                     "AdGuard und Cloudflare sperren sie nicht.",
             "erlaeuterung": "Manche DNS-Dienste weigern sich, bekannte schädliche Namen aufzulösen. Einer von drei geprüften Diensten kennt die "
                             "Domain bereits als schädlich. Das stützt die Einordnung, sagt aber nichts über den Betreiber. Wer einen der beiden "
                             "anderen Dienste nutzt, erreicht die Seite weiterhin.",
             "indikatoren": ["I-01"], "belege": [p["webcheck_sperrlisten"]], "gegenpruefung": "bestaetigt"},
            {"id": "B-14", "titel": f"Der Server {IP_SERVER} kam schon im Fall {frueher['fall']} vor", "art": "feststellung", "sicherheit": "mittel",
             "text": f"Die Fall-DB dieses Arbeitsplatzes führt die IP-Adresse {IP_SERVER} auch im Fall {frueher['fall']} («{frueher['titel']}», "
                     f"aufgenommen am {tag(frueher['aufgenommen'])}), dort bewertet als {rapport.STATUS[frueher['bewertung']][0].lower()}. Im selben Fall "
                     f"steht eine URL auf der Domain {DOMAIN2} (abgeleiteter Bezug, auch in der Suche zu I-09).",
             "erlaeuterung": "Derselbe Server taucht in einem früheren Fall dieses Arbeitsplatzes auf. Das ist ein Ansatz, beide Fälle zusammen "
                             "anzusehen, etwa für ein gemeinsames Editionsbegehren beim Hosting-Anbieter. Es heisst nicht, dass dieselben "
                             "Täter dahinterstehen: Ein gemieteter Server kann den Mieter wechseln, und mehrere Gruppen können denselben "
                             "Anbieter nutzen.",
             "indikatoren": ["I-03", "I-09"], "belege": [p["db_bezuege"], p["db_suche"]], "gegenpruefung": "bestaetigt"},
            # Der schwache Bezug ist ein Hinweis, nie eine Feststellung: ein eigener Befund als Hypothese. Bis zum 30.11.2026 stand er in
            # B-14 (Befund der Gegenprüfung). Die Art des Bezugs (Netz, AS) kommt aus dem Ergebnis von fall_bezuege
            {"id": "B-15", "titel": f"Die Anmelde-IP {IP_LOGIN} liegt im selben Netz wie eine Anmelde-IP aus Fall {schwach['dort']['fall']}",
             "art": "hypothese", "sicherheit": "tief",
             "text": f"Laut Fall-DB liegt die Anmelde-IP {IP_LOGIN} nahe bei der Adresse {schwach['dort']['wert']} aus Fall "
                     f"{schwach['dort']['fall']}: {schwach['art']}. Das ist ein schwacher Bezug, also nur ein Hinweis.",
             "erlaeuterung": "Zwei Adressen im selben Netz gehören oft demselben Anbieter. Die Anmelde-IP dieses Falls ist der Ausgang eines "
                             "VPN-Dienstes (B-04), den viele Kunden zugleich nutzen. Dass die Täter beider Fälle über denselben Anbieter "
                             "kamen, ist möglich, aber nicht belegt. Für ein Editionsbegehren taugt der Hinweis nicht.",
             "indikatoren": ["I-04"], "belege": [p["db_bezuege"]], "gegenpruefung": "bestaetigt"}],
        "beziehungen": [
            {"von": "I-01", "nach": "I-03", "art": "zeigt auf", "sicherheit": "hoch", "belege": [p["vt_domain"], p["shodan_server"]]},
            {"von": "I-02", "nach": "I-01", "art": "liegt auf", "sicherheit": "hoch", "belege": [p["uq_bericht"]]},
            {"von": "I-06", "nach": "I-01", "art": "Absenderdomain", "sicherheit": "mittel", "quelle": "Rapport Ziff. 2"},
            {"von": "I-05", "nach": "I-03", "art": "kontaktiert", "sicherheit": "mittel", "belege": [p["vt_datei_ips"]]},
            {"von": "I-09", "nach": "I-03", "art": "zeigte auf", "sicherheit": "mittel", "belege": [p["vt_aufloesungen"]]},
            {"von": "I-04", "nach": "I-02", "art": "Anmeldung nach Abgriff", "sicherheit": "mittel", "quelle": "Rapport Ziff. 3"},
            {"von": "I-08", "nach": "I-07", "art": "Leak-Seite von", "sicherheit": "mittel", "belege": [p["rl_gruppe"]]},
            {"von": "I-07", "nach": "I-03", "art": "Betreiber?", "sicherheit": "tief"},
            {"von": "I-11", "nach": "I-10", "art": "zahlt an", "sicherheit": "hoch", "belege": [p["k_zahlung"]]},
            {"von": "I-10", "nach": "I-12", "art": "leitet weiter an", "sicherheit": "mittel", "belege": [p["k_fluss"]]},
            {"von": "I-10", "nach": "I-13", "art": "leitet anteilig weiter an", "sicherheit": "mittel", "belege": [p["k_fluss"]]},
            {"von": "I-10", "nach": "I-07", "art": "Zahlungsadresse von", "sicherheit": "mittel", "belege": [p["k_adresse"]]}],
        "geldfluesse": [
            {"beleg": p["k_fluss"], "titel": f"Verbleib der Lösegeldzahlung vom {tag(zahlung['zeit'])[:10]}", "befunde": ["B-11"],
             "text": "Das Bild folgt dem bezahlten Betrag von der Adresse der Erpresser bis dorthin, wo sich die Spur mit offenen Quellen "
                     "nicht weiter verfolgen lässt."}],
        "zeitachse": [
            {"zeit": "2026-09-19T15:22:00Z", "ereignis": f"{DOMAIN2} zeigt auf den Server {IP_SERVER}.", "belege": [p["vt_aufloesungen"]]},
            {"zeit": "2026-09-26T07:41:00Z", "ereignis": f"Registrierung der Domain {DOMAIN}.", "belege": [p["vt_domain"]]},
            {"zeit": "2026-09-27T11:02:00Z", "ereignis": "Die Schaddatei wird erstmals bei VirusTotal eingereicht.", "belege": [p["vt_datei"]]},
            {"zeit": "2026-09-28T10:15:00Z", "ereignis": "Erste Archivaufnahme der gefälschten Anmeldeseite.", "belege": [p["wayback"]]},
            {"zeit": "2026-09-29T07:14:00Z", "ereignis": "[PERSON_02] erhält die Phishing-E-Mail.", "quelle": "Rapport Ziff. 2"},
            {"zeit": "2026-09-29T07:31:00Z", "ereignis": f"Anmeldung am Kundenportal von {IP_LOGIN} (VPN).", "quelle": "Rapport Ziff. 3"},
            {"zeit": "2026-09-30T06:18:00Z", "ereignis": "Sandbox-Bericht von urlquery stuft die Seite als Phishing ein.", "belege": [p["uq_bericht"]]},
            {"zeit": "2026-09-30T11:32:10Z", "ereignis": "Öffentlicher Scan der Phishing-Seite bei urlscan.io, Einstufung als Phishing.", "belege": [p["us_ergebnis"]]},
            {"zeit": "2026-10-01", "ereignis": "Erpresserschreiben im Namen von «MusterLocker» trifft ein.", "quelle": "Rapport Ziff. 6"},
            {"zeit": "2026-10-02", "ereignis": "[PERSON_01] meldet den Vorfall.", "quelle": "Rapport Ziff. 1"},
            {"zeit": zahlung["zeit"], "ereignis": f"Die [ORG_01] zahlt {start['betrag']} BTC an die Adresse aus dem Erpresserschreiben.", "belege": [p["k_zahlung"]]},
            {"zeit": fluss["fluesse"][0]["zeit"], "ereignis": "Das Lösegeld wird in zwei Teilen weitergeleitet, der grössere an eine Börse.", "belege": [p["k_fluss"]]},
            {"zeit": "2026-10-05T04:11:00Z", "ereignis": "Jüngste Missbrauchsmeldung zum Server bei AbuseIPDB (Phishing).", "belege": [p["abuse_server"]]}],
        "luecken": [
            "Wer den Server gemietet hat, ist aus offenen Quellen nicht ersichtlich. Das weiss nur der Hosting-Anbieter.",
            "Hinter der Anmelde-IP steht ein VPN-Dienst. Ob er Verbindungsdaten führt, ist nicht bekannt.",
            f"Der aktuelle Zustand der Phishing-Seite wurde nicht geprüft. Die Freigabe für aktive Massnahmen fehlte, eine Einreichung bei urlquery wurde deshalb abgelehnt ({p['uq_einreichen']}).",
            f"Die Einzelmeldungen von AbuseIPDB waren wegen des Tageskontingents nicht abrufbar ({p['abuse_meldungen']}). Die Zeitachse stützt sich auf die Kurzübersicht.",
            "Die Schaddatei wurde nicht selbst untersucht. Die Einordnung beruht auf den Angaben von VirusTotal.",
            f"Ob die [ORG_01] auf der Leak-Seite genannt ist, liess sich nicht prüfen, weil ihr Name pseudonymisiert ist. Die Opferliste der Gruppe liegt in den Rohdaten ({p['rl_opfer']}) und ist im Haus mit dem Klarnamen abzugleichen.",
            "Eine Recherche auf der Leak-Seite selbst fand nicht statt (Freigabe darkweb nicht erteilt).",
            "Wem die Einzahlungsadresse bei der Börse gehört, steht nicht in der Blockchain. Das weiss nur die Börse.",
            f"{anteil['mischer']['betrag']} BTC gingen durch eine Transaktion mit dem Muster eines Mischdienstes. Dahinter ist die Zuordnung mit "
            "offenen Quellen nicht belastbar.",
            "Ob weitere Geschädigte an dieselbe Adresse gezahlt haben, ist nicht ersichtlich: Sie hat bisher nur diesen einen Eingang."],
        "empfehlungen": [
            {"text": "Editionsbegehren an die Beispiel Hosting AG zu Kundendaten, Zahlungsmitteln und Zugriffsprotokollen des Servers 203.0.113.7, über den Rechtshilfeweg.", "prioritaet": "hoch"},
            {"text": f"Registrar um Sperrung von {DOMAIN} und {DOMAIN2} ersuchen und Registrierungsdaten sichern.", "prioritaet": "hoch"},
            {"text": "Zur Anmeldung vom 29.09.2026, 09:31 Uhr: Verbindungsdaten sichern lassen, soweit der Betreiber des Dienstes welche führt.",
             "indikatoren": ["I-04"], "prioritaet": "mittel"},
            {"text": f"Editionsbegehren an die Börse «{boerse['name']}»: Welchem Kundenkonto wurde die Einzahlung von {boerse['betrag']} BTC auf "
                     f"{EINZAHLUNG} gutgeschrieben (Sammeltransaktion {boerse['tx']})? Kundendaten, Anmeldeprotokolle und Auszahlungen sichern lassen.",
             "prioritaet": "hoch"},
            {"text": f"Die Adresse {LIEGT} beobachten. Bewegt sich das dort liegende Guthaben, die Verfolgung fortsetzen.", "prioritaet": "mittel"},
            {"text": "Zugangsdaten des Kundenportals zurücksetzen und die Anmeldungen seit dem 29.09.2026 auswerten. Rechner von [PERSON_02] forensisch sichern, falls der Anhang geöffnet wurde.", "prioritaet": "hoch"},
            {"text": f"Abklären, ob zu {DOMAIN2} weitere Anzeigen vorliegen.", "prioritaet": "mittel"},
            {"text": f"Fall {frueher['fall']} beiziehen und prüfen, ob sich die Editionsbegehren an den Hosting-Anbieter zusammenlegen lassen.",
             "prioritaet": "mittel"},
            {"text": "Freigabe für aktive Massnahmen und Dark-Web-Recherche prüfen, um den Stand der Phishing-Seite und der Leak-Seite zu dokumentieren.", "prioritaet": "mittel"},
            {"text": "Indikatoren (Anhang indikatoren.csv) an die zuständige Meldestelle und die IT-Sicherheit der [ORG_01] weitergeben.", "prioritaet": "tief"}],
        "glossar": [
            {"begriff": "AS / ASN", "erklaerung": "Autonomes System: das Netz eines Anbieters. Die Nummer zeigt, wem ein Adressbereich gehört."},
            {"begriff": "Abuse-Score", "erklaerung": "Kennzahl von AbuseIPDB von 0 bis 100. Je höher, desto häufiger und aktueller wurde eine IP-Adresse als missbräuchlich gemeldet."},
            {"begriff": "Anteilige Zuordnung", "erklaerung": "Verfahren beim Verfolgen von Bitcoin: Legt eine Transaktion mehrere Beträge zusammen, wird der verfolgte Betrag im Verhältnis der Ausgänge aufgeteilt."},
            {"begriff": "Bitcoin-Adresse (Wallet)", "erklaerung": "Kontonummer in der Blockchain. Sie nennt keinen Inhaber. Wer den zugehörigen geheimen Schlüssel hat, verfügt über das Guthaben."},
            {"begriff": "Blockchain", "erklaerung": "Öffentliches, unveränderliches Kassenbuch einer Kryptowährung. Jede Zahlung ist für alle einsehbar, aber ohne Namen."},
            {"begriff": "Börse (Handelsplattform)", "erklaerung": "Unternehmen, bei dem Kunden Kryptowährungen kaufen, verkaufen und verwahren. Es kennt seine Kunden und führt für jeden eigene Einzahlungsadressen."},
            {"begriff": "Anonymisierungsdienst", "erklaerung": "Dienst, der die eigene Internetadresse verbirgt: VPN, Proxy, das Tor-Netz. Bei einem Residential Proxy läuft der Verkehr über den Anschluss eines Dritten, meist ohne dessen Wissen."},
            {"begriff": "Editionsbegehren", "erklaerung": "Aufforderung einer Behörde an ein Unternehmen, bestimmte Unterlagen oder Daten herauszugeben."},
            {"begriff": "Fall-DB", "erklaerung": "Verzeichnis der technischen Indikatoren früherer Fälle dieses Arbeitsplatzes. Der Abgleich zeigt, ob ein "
                                                 "Wert schon in einem anderen Fall vorkam. Platzhalter werden nie verglichen."},
            {"begriff": "Hash (SHA-256)", "erklaerung": "Digitaler Fingerabdruck einer Datei. Gleicher Hash bedeutet gleiche Datei, unabhängig vom Dateinamen."},
            {"begriff": "Infostealer", "erklaerung": "Schadsoftware, die gespeicherte Passwörter, Sitzungsdaten und Ähnliches vom Rechner sammelt und an die Täter schickt."},
            {"begriff": "Mischdienst", "erklaerung": "Dienst oder Verfahren, bei dem viele Beteiligte gleich hohe Beträge zusammenlegen und neu verteilen, damit sich nicht mehr sagen lässt, welches Geld von wem kam."},
            {"begriff": "Leak-Seite", "erklaerung": "Website einer Erpressergruppe, auf der sie Opfer nennt und gestohlene Daten veröffentlicht, um Druck aufzubauen."},
            {"begriff": "Onion-Adresse", "erklaerung": "Adresse einer Website im Tor-Netz. Betreiber und Standort des Servers sind dabei verschleiert."},
            {"begriff": "Phishing", "erklaerung": "Täuschung mit nachgebauten Websites oder E-Mails, um Zugangsdaten zu erbeuten."},
            {"begriff": "Sandbox", "erklaerung": "Abgeschottete Umgebung, in der eine verdächtige Seite oder Datei gefahrlos geöffnet und beobachtet wird."},
            {"begriff": "Sammeltransaktion", "erklaerung": "Zahlung, mit der ein Dienst die Einzahlungen vieler Kunden auf eine eigene Adresse zusammenzieht."},
            {"begriff": "TLS-Zertifikat", "erklaerung": "Digitaler Ausweis einer Website für verschlüsselte Verbindungen. Er nennt, für welchen Namen er ausgestellt wurde."},
            {"begriff": "Transaktions-ID", "erklaerung": "Eindeutige Kennung einer Zahlung in der Blockchain, vergleichbar mit einer Buchungsnummer."},
            {"begriff": "VPN", "erklaerung": "Dienst, der den Datenverkehr über eigene Server umleitet. Nach aussen ist nur die Adresse des Dienstes sichtbar."}]}


def main() -> int:
    pfad = FAELLE / FALL
    plattform.baum_loeschen(pfad)       # die Rohdaten des vorigen Laufs sind schreibgeschützt
    for alt in list(SITZUNGEN.glob(f"{SITZUNG}*")) if SITZUNGEN.is_dir() else []:
        plattform.baum_loeschen(alt) if alt.is_dir() else alt.unlink()
    pfad.mkdir(parents=True)

    # 1. Fallakte anlegen und das Eingangsdokument durch die PII-Prüfung schicken
    for name in fallwerkzeug.UNTERORDNER:
        (pfad / name).mkdir()
    fallwerkzeug.schreiben(pfad / "fall.json", {
        "fall_id": FALL, "muster": True, "titel": "Phishing gegen Kundenportal mit anschliessender Erpressung (Musterfall)",
        "auftrag": "Infrastruktur hinter der Phishing-Seite und der Anmeldung klären, die angehängte Datei einordnen, prüfen, "
                   "ob ein Bezug zur im Erpresserschreiben genannten Gruppe besteht, und den Verbleib der Lösegeldzahlung klären.",
        "sachbearbeiter": "MUS", "klassifizierung": "MUSTER", "eroeffnet": "2026-11-12T08:55:00+01:00",
        "sitzungen": [SITZUNG],     # nur diese Sitzung gehört zum Musterfall, siehe tools/protokoll.py
        "freigaben": {n: {"erteilt": False, "durch": "", "am": "", "vermerk": ""} for n in ("aktiv", "darkweb", "personenbezug")}})
    fallwerkzeug.jetzt = lambda: "2026-11-12T08:56:00+01:00"
    quelle = pfad / "eingang" / "rapport_pseudonymisiert.md"
    plattform.text_schreiben(quelle, EINGANG)
    if not fallwerkzeug.aufnehmen(FALL, [str(quelle)], None, None):
        print("FEHLER: Das Musterdokument besteht die PII-Prüfung nicht.", file=sys.stderr)
        return 1
    indikatorliste()        # Phase 1: die Indikatoren aus dem Eingangsdokument

    # Eine eigene Fall-DB nur für diesen Lauf, mit einem erfundenen früheren Fall: Die Fall-DB des Arbeitsplatzes bleibt unberührt,
    # und der Musterfall fällt auf jedem Rechner gleich aus
    db_ordner = Path(tempfile.mkdtemp(prefix="musterfall-db-"))
    os.environ["OSINT_DB"] = str(db_ordner)
    # Die Frist dieser Fall-DB (Entscheid des Eigentümers vom 02.12.2026) rechnet mit der gestellten Uhr des Musterfalls und der längsten
    # Frist: Der frühere Fall (aufgenommen am 20.11.2025) bleibt so in jedem Jahr und an jedem Arbeitsplatz drin, auch wo dort eine kürzere gilt
    os.environ[falldb.FRIST_EINSTELLUNG] = str(falldb.FRIST_HOECHSTENS)
    falldb.jetzt = lambda: datetime(2026, 11, 12, 8, 2, 0, tzinfo=timezone.utc)
    try:
        falldb.eintrag_schreiben(frueherer_fall())
        return _ermitteln_und_erzeugen(pfad)
    finally:
        os.environ.pop("OSINT_DB", None)
        plattform.baum_loeschen(db_ordner)


def _ermitteln_und_erzeugen(pfad: Path) -> int:
    # 2. Ermitteln, mit vorgefertigten Antworten und gestellter Uhr
    uhr = Uhr(datetime(2026, 11, 12, 8, 2, 0, tzinfo=timezone.utc))
    kern.uhr, kern.transport = uhr, httpx.MockTransport(antworten)
    # Die gestellte Sperrliste hat 40 erfundene Einträge, die echte rund 60'000. Die Untergrenze des Gateways gilt der echten Quelle
    # (gateway/robin.py). Für diesen Lauf liegt sie beim Umfang der gestellten Liste: So bleibt der Musterfall, wie er im Repo liegt.
    robin.SPERRLISTE_MINDESTENS = 40
    zufall, stand = random.Random(7), [0.0]

    def stoppuhr() -> float:      # gestellte Antwortzeiten, bei jedem Lauf dieselben
        stand[0] += zufall.uniform(0.09, 0.42)
        return stand[0]
    kern.stoppuhr = stoppuhr
    try:
        # Die Sitzung startet auf ihrem Modell (Fable 5.2). /ermittlung schaltet die Führung auf Mythos 5.2, Effort high (Kopf des Skills)
        hook({"hook_event_name": "SessionStart", "source": "startup", "model": FABLE}, uhr.weiter(0))
        HAUPT.update({"transcript_path": verlauf("hauptsitzung", MYTHOS, "high"), "effort": {"level": "high"}})
        hook({"hook_event_name": "UserPromptSubmit", "prompt": f"/ermittlung {FALL}"}, uhr.weiter(5))
        ids, ergebnisse = asyncio.run(ermitteln(uhr))

        # 3. Befunde schreiben (rapportfuehrer, Fable 5.2), gegenprüfen (gegenpruefer, Opus 5.5), Rapport und Protokoll erzeugen.
        # Die Führung nennt dem rapportfuehrer die protokoll_id des jüngsten Abgleichs mit der Fall-DB (Skill ermittlung, Phase 6). Bis zum
        # 30.11.2026 fehlte sie im Auftrag
        auftrag(6, uhr.weiter(0), "rapportfuehrer", "Befunde schreiben",
                f"Fall: {FALL}\nBefunde aus dem Arbeitsstand schreiben.\nJüngster Abgleich mit der Fall-DB (fall_bezuege): {ids['db_bezuege']}.",
                effort="high")
        hook({"hook_event_name": "SubagentStart", "agent_type": "rapportfuehrer", "agent_id": "agent-rapportfuehrer"}, uhr.weiter(0))
        plattform.text_schreiben(pfad / "befunde.json", json.dumps(befunde(ids, ergebnisse, uhr.weiter(240)), ensure_ascii=False, indent=2) + "\n")
        hook({"hook_event_name": "PostToolUse", "tool_name": "Write", "agent_type": "rapportfuehrer", "agent_id": "agent-rapportfuehrer",
              "tool_use_id": "toolu_muster_900", "tool_input": {"file_path": f"faelle/{FALL}/befunde.json", "content": "…"},
              "tool_response": {"type": "create"}, "duration_ms": 12, "effort": {"level": "high"}}, uhr.weiter(1))
        subagent_ende(uhr.weiter(0), "rapportfuehrer", "agent-rapportfuehrer", FABLE, "high")
        auftrag_ende(6, uhr.weiter(0), "agent-rapportfuehrer", FABLE)
        auftrag(7, uhr.weiter(0), "gegenpruefer", "Befunde gegenprüfen", FALL, effort="xhigh")
        hook({"hook_event_name": "SubagentStart", "agent_type": "gegenpruefer", "agent_id": "agent-gegenpruefer"}, uhr.weiter(0))
        subagent_ende(uhr.weiter(0), "gegenpruefer", "agent-gegenpruefer", OPUS, "xhigh")
        auftrag_ende(7, uhr.weiter(0), "agent-gegenpruefer", OPUS, "Urteile je Befund abgelegt.")
        os.environ["OSINT_TESTZEIT"] = uhr.weiter(45)
        print()
        code = rapport.main([FALL])
        code = protokoll.main([FALL]) or code
        anhang.schreiben(FALL)      # die Datenblätter aller Indikatoren, wie sie auch die Oberfläche zeigt
    finally:
        for ordner in VERLAEUFE:
            plattform.baum_loeschen(ordner)
    print(f"Datenblätter:      faelle/{FALL}/rapport/Datenblaetter.html")
    print(f"\nMusterfall fertig: faelle/{FALL}/rapport/Abschlussrapport.html")
    return code


if __name__ == "__main__":
    sys.exit(main())

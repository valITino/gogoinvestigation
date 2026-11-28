"""Verzeichnis aller Quellen. Eine Stelle für Gateway, Einrichtung, Selbsttest und Doku.

Felder:
  name       Anzeigename, identisch mit 'quelle' im Abfrageprotokoll
  env        Name des Schlüssels in .env, oder None wenn kein Schlüssel nötig ist
  woher      Wo man den Schlüssel bekommt
  werkzeuge  Werkzeugnamen des Gateways
  zweck      Wozu die Quelle dient, in einem Satz
  test       Harmlose Testabfrage für 'tools/pruefen.py --live': (werkzeug, argumente). Sie geht jedes Mal hinaus, nie aus dem
             Fall-Cache. Wo der Anbieter den Stand des Kontingents ohne Verbrauch zeigt, ist das die Testabfrage.
  test_knapp Leer, oder der Grund, weshalb die Testabfrage nicht ungefragt läuft: Sie kostet ein knappes Kontingent.
  auch_ohne  Die Quelle läuft auch ohne Schlüssel, nur gedrosselt. Der Schlüssel ist eine Zugabe.

Die Blockchain-Werkzeuge fragen je nach Kette verschiedene Dienste. Im Abfrageprotokoll steht der Dienst,
der tatsächlich gefragt wurde (zum Beispiel mempool.space). Hier steht, wofür er gebraucht wird.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Quelle:
    name: str
    env: str | None
    woher: str
    werkzeuge: tuple[str, ...]
    zweck: str
    test: tuple[str, dict] | None = None
    hinweis: str = ""
    freigabe: dict = field(default_factory=dict)   # werkzeug -> nötige Freigabe
    auch_ohne: bool = False
    test_knapp: str = ""


QUELLEN: tuple[Quelle, ...] = (
    Quelle("Shodan", "SHODAN_API_KEY", "https://account.shodan.io",
           ("shodan_host", "shodan_dns", "shodan_suche", "shodan_kontingent"),
           "Offene Ports, Dienste, Zertifikate und Betreiber von IPs; Pivot über Zertifikat und Favicon.",
           ("shodan_host", {"ip": "8.8.8.8"}),
           "Eine Anfrage je Sekunde. shodan_dns und Trefferlisten von shodan_suche verbrauchen Query-Credits (Membership: 100 im "
           "Monat, zurückgesetzt am Monatsanfang), shodan_host und das Zählen nicht. shodan_dns verlangt die Membership: Mit einem "
           "kostenlosen Konto antwortet Shodan mit HTTP 403. Für IP-Abfragen nennt Shodan die Membership als Mindeststufe "
           "(einmalig 49 USD). Paket und Credits zeigt shodan_kontingent."),
    Quelle("Shodan InternetDB", None, "kein Schlüssel nötig", ("shodan_internetdb",),
           "Schnellübersicht einer IP ohne Schlüssel.", ("shodan_internetdb", {"ip": "8.8.8.8"}),
           "Laut Shodan kostenlos nur für nicht gewerblichen Gebrauch: Wer damit Geld verdient, braucht eine Enterprise-Lizenz. "
           "Kein Kontingent, wöchentlich aktualisiert."),
    Quelle("VirusTotal", "VIRUSTOTAL_API_KEY", "https://www.virustotal.com/gui/my-apikey",
           ("virustotal_ip", "virustotal_domain", "virustotal_datei", "virustotal_url",
            "virustotal_beziehungen", "virustotal_kontingent"),
           "Einschätzung von IPs, Domains, URLs und Datei-Hashes; Verknüpfungen zwischen Indikatoren.",
           ("virustotal_kontingent", {}),
           "Nur Abfragen, nie Uploads. Öffentlicher Schlüssel: 4 Anfragen je Minute und 500 je Tag (Rücksetzung 00:00 UTC), für "
           "alle Abfragen mit diesem Schlüssel zusammen. Er ist persönlich. Laut VirusTotal gilt er für nicht gewerblichen und "
           "akademischen Gebrauch, den Gebrauch durch Firmen und Behörden nennt es nur beim bezahlten Zugang: vor echten Fällen "
           "mit VirusTotal klären. Jede abgefragte IP-Adresse und Domain nimmt VirusTotal in seinen Datenbestand auf. "
           "Die Testabfrage liest nur das Kontingent. Drossel über VT_INTERVALL."),
    Quelle("Spur", "SPUR_TOKEN", "https://docs.spur.us/context-api",
           ("spur_kontext", "spur_kontingent"),
           "VPN-, Proxy- und Tor-Erkennung: Lässt sich eine IP überhaupt einem Anschluss zuordnen?",
           ("spur_kontingent", {}),
           "Kommerzieller Dienst, kein kostenloser Zugang zur Schnittstelle. Der Token braucht die Berechtigung «Context API», für "
           "Abfragen mit Datum und Tatzeit zusätzlich «Context API Historical Query» (Plan Pro oder höher, bei Enterprise als Zusatz; "
           "sonst SPUR_HISTORISCH=0). Kontingent je Abrechnungsperiode: HTTP 429 heisst leer. Die Testabfrage liest nur das Kontingent."),
    Quelle("AbuseIPDB", "ABUSEIPDB_API_KEY", "https://www.abuseipdb.com/account/api",
           ("abuseipdb_pruefen", "abuseipdb_meldungen"),
           "Missbrauchsmeldungen zu IPs mit Score, Kategorien und Zeitpunkten.",
           ("abuseipdb_pruefen", {"ip": "8.8.8.8"}),
           "Kostenloses Konto: 1'000 Abfragen check und 100 Abfragen reports am Tag (Rücksetzung 00:00 UTC), für alle Arbeitsplätze "
           "mit demselben Schlüssel zusammen. HTTP 429 heisst Tageskontingent leer. Kostenlose Pläne sind laut Nutzungsbedingungen "
           "nicht für gewerbliche Zwecke, Behörden nennt der Anbieter nicht, mehrere kostenlose Konten je Organisation sind untersagt: "
           "vor echten Fällen klären oder das Abo Basic lösen."),
    # ----- Einordnung einer IP: ein Werkzeug, mehrere Stimmen. Die Testabfrage fragt je Quelle nur diese eine
    Quelle("RIPEstat", None, "kein Schlüssel nötig", ("ip_einordnung",),
           "Was die Register über eine IP sagen: Präfix, AS, Inhaber, Meldestelle. Mit Tatzeit: wer das Netz damals ankündigte und hielt.",
           ("ip_einordnung", {"ip": "8.8.8.8", "quellen": ["ripestat"]}),
           "Betreiber RIPE NCC, Amsterdam. Die frühere Zuteilung gibt es nur für Netze der RIPE-Datenbank. "
           "Die Anwendung nennt sich im Parameter sourceapp (OSINT_RIPESTAT_APP)."),
    Quelle("proxycheck.io", "PROXYCHECK_API_KEY", "https://proxycheck.io/dashboard (kostenlos, 1000 Abfragen am Tag)", (),
           "Ist die IP der Ausgang eines VPN, Proxys oder des Tor-Netzes? Betreiber des Dienstes, erste und letzte Sichtung, 60 Tage Historie.",
           ("ip_einordnung", {"ip": "8.8.8.8", "quellen": ["proxycheck"]}),
           "Der Dienst nennt weder Firma noch Sitz. Residential Proxies erkennt er nur lückenhaft."),
    Quelle("ipapi.is", "IPAPI_API_KEY", "https://ipapi.is/app/signup (kostenlos, 1000 Abfragen am Tag)", (),
           "Zweite Stimme zur Einordnung einer IP: Art des Anschlusses (Zugangsanbieter, Rechenzentrum, Firma), VPN, Proxy, Tor.",
           ("ip_einordnung", {"ip": "8.8.8.8", "quellen": ["ipapi"]}),
           "Ohne Schlüssel liefert der Dienst die Merkmale nicht. Residential Proxies erkennt er laut eigener Doku meist nicht."),
    Quelle("urlquery", "URLQUERY_API_KEY", "https://urlquery.net",
           ("urlquery_suche", "urlquery_bericht", "urlquery_reputation", "urlquery_einreichen",
            "urlquery_status"),
           "Sandbox-Berichte zu URLs: Was tat die Seite beim Aufruf?",
           ("urlquery_reputation", {"url": "https://example.com/"}),
           freigabe={"urlquery_einreichen": "aktiv"}),
    Quelle("urlscan.io", "URLSCAN_API_KEY", "https://urlscan.io/user/profile (kostenlos)",
           ("urlscan_suche", "urlscan_ergebnis", "urlscan_kontingent", "urlscan_einreichen"),
           "Vorhandene Scans von Websites: Was lud die Seite, wohin verband sie sich, wie sah sie aus? Suche nach Domain, IP, URL, Hash, AS.",
           ("urlscan_kontingent", {}),
           "Betreiber urlscan GmbH, Deutschland. Die Testabfrage liest nur das Kontingent. Eingereicht wird ausschliesslich mit der "
           "Sichtbarkeit «private». Das kostenlose Konto durchsucht die Scans der letzten 365 Tage.",
           freigabe={"urlscan_einreichen": "aktiv"}),
    Quelle("Wayback Machine", None, "kein Schlüssel nötig",
           ("wayback_verlauf", "wayback_abruf", "wayback_sichern"),
           "Frühere Stände von Webseiten: Seit wann gibt es die Seite, was stand dort?",
           ("wayback_verlauf", {"url": "example.com", "limit": 3}),
           freigabe={"wayback_sichern": "aktiv"}),
    Quelle("Web-Check", None, "eigene Instanz per Docker (setup.sh startet sie)",
           ("webcheck_passiv", "webcheck_aktiv"),
           "Rundumblick auf eine Website: DNS, WHOIS, Subdomains, Sperrlisten; aktiv auch Header, TLS, Ports.",
           ("webcheck_passiv", {"ziel": "example.com", "pruefung": "dns"}),
           "Läuft lokal unter WEBCHECK_URL. Aktive Prüfungen verraten die IP der Instanz.",
           freigabe={"webcheck_aktiv": "aktiv"}),
    Quelle("ransomware.live", "RANSOMWARE_LIVE_API_KEY", "https://my.ransomware.live",
           ("ransomware_opfer", "ransomware_gruppe", "ransomware_iocs", "ransomware_aktuell"),
           "Leak-Seiten von Ransomware-Gruppen: Opfer, Gruppenprofile, veröffentlichte Indikatoren.",
           ("ransomware_aktuell", {}),
           "Kostenloser PRO-Schlüssel. Die schlüssellose API v2 ist laut Anbieter nur für private Nutzung."),
    Quelle("Ahmia", None, "kein Schlüssel nötig", ("onion_sperrliste",),
           "Sperrliste für Onion-Adressen. Pflichtprüfung vor dem Öffnen einer Onion-Seite.",
           ("onion_sperrliste", {"onion_adresse": "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"})),
    Quelle("Telegram (Web-Vorschau)", None, "kein Schlüssel nötig", ("telegram_kanal",),
           "Öffentliche Kanäle lesen, soweit Telegram für sie eine Web-Vorschau zeigt.",
           ("telegram_kanal", {"kanal": "telegram"}),
           "Getestet wird mit dem Kanal von Telegram selbst. Für 'breachdetect' zeigte Telegram am 16.11.2026 keine Vorschau mehr."),
    Quelle("RapidAPI Telegram", "RAPIDAPI_KEY", "https://rapidapi.com (APIs 'Telegram Channel' und 'Telegram Scraper API' abonnieren)",
           ("telegram_kanalinfo", "telegram_entitaet", "telegram_suche"),
           "Stammdaten zu Telegram-Kanälen und -Konten (Funktionen aus TeleGramSint).",
           None, "Drittanbieter unbekannter Herkunft: Vor dem Einsatz prüfen, ob Selektoren dorthin dürfen.",
           freigabe={"telegram_entitaet": "personenbezug", "telegram_suche": "personenbezug"}),
    Quelle("4chan", None, "kein Schlüssel nötig", ("chan_katalog", "chan_thread"),
           "Threads suchen und sichern (Funktionen aus OSINT-Chan).",
           ("chan_katalog", {"board": "g", "stichwort": "linux"})),
    Quelle("Mastodon", None, "kein Schlüssel nötig", ("mastodon_instanz", "mastodon_konto"),
           "Instanzen und Konten im Fediverse (Funktionen aus Masto).",
           ("mastodon_instanz", {"instanz": "mastodon.social"}),
           freigabe={"mastodon_konto": "personenbezug"}),
    # ----- Blockchain-Analyse. Testadressen: öffentlich bekannte Adressen (WannaCry, eine Börse, der USDT-Vertrag)
    Quelle("Bitcoin (mempool.space)", None, "kein Schlüssel nötig",
           ("krypto_adresse_pruefen", "krypto_adresse", "krypto_transaktionen", "krypto_transaktion", "krypto_geldfluss"),
           "Bitcoin: Guthaben, Zahlungen und Geldfluss über mehrere Stationen. Ausweichquelle Blockstream.",
           ("krypto_adresse", {"adresse": "12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"}),
           "Der Betreiber sieht, welche Adressen abgefragt werden. Eigene Instanz: KRYPTO_BITCOIN_API."),
    Quelle("Ethereum (Blockscout)", "BLOCKSCOUT_API_KEY", "https://dev.blockscout.com (kostenlos)", (),
           "Ethereum-Familie samt USDT und USDC: Guthaben, Zahlungen, Geldfluss, Etiketten von Börsen.",
           ("krypto_transaktion", {"tx": "0x55ae6a400fb41abe493f5f70bba0d6aa4386e2b082ad3ffc851bf22a3dfa7e9b", "kette": "ethereum"}),
           "Läuft auch ohne Schlüssel, dann gedrosselt. Mit dem kostenlosen Schlüssel auch Arbitrum und Gnosis. "
           "Für Polygon und Base verlangt Blockscout ein bezahltes Paket. "
           "Blockscout stellt den Zugang ohne Schlüssel nach eigener Angabe ein.",
           auch_ohne=True),
    Quelle("TRON (TronGrid)", "TRONGRID_API_KEY", "https://www.trongrid.io (kostenlos)", (),
           "TRON samt USDT: Guthaben, Zahlungen, Geldfluss, Sperrliste von Tether.",
           ("krypto_adresse", {"adresse": "TJmmqjb1DK9TTZbQXzRQ2AuA94z4gKAPFh"}),
           "Läuft auch ohne Schlüssel, dann stark gedrosselt. Für Geldflüsse über viele Stationen lohnt sich der Schlüssel.",
           auch_ohne=True),
    Quelle("Krypto-Zuordnung", None, "kein Schlüssel nötig", ("krypto_zuordnung",),
           "Wem gehört eine Adresse? Sanktionslisten (OFAC, TRM Labs), Lösegeld-Adressen (Ransomwhere), WalletExplorer.",
           ("krypto_zuordnung", {"adressen": ["12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"]})),
    Quelle("GraphSense TagPacks", None, "liegt im Repo (gateway/listen), fester Stand mit Prüfsumme", (),
           "Lokale Etikettenliste für Krypto-Adressen: Börsen, Mischdienste, Märkte, Betrugs- und Lösegeld-Adressen. Keine Adresse verlässt den Rechner.",
           ("krypto_zuordnung", {"adressen": ["12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"], "quellen": ["tagpacks"]}),
           "MIT-Lizenz (Iknaio, AIT). Die elf Massenlisten (rund 12 MB) lädt einmal: python3 tools/listen.py laden"),
    Quelle("Krypto-Kurse", None, "kein Schlüssel nötig", ("krypto_kurs",),
           "Gegenwert in CHF, EUR und USD am Tag der Zahlung (DefiLlama, Referenzkurse der EZB).",
           ("krypto_kurs", {"wert": "BTC", "datum": "2024-01-15", "betrag": "0.5"})),
    Quelle("Etherscan", "ETHERSCAN_API_KEY", "https://etherscan.io/apidashboard (kostenlos)", (),
           "Weitere Ketten der Ethereum-Familie (Polygon, Arbitrum) und Gegenprüfung von Ethereum-Transaktionen.",
           ("krypto_adresse", {"adresse": "0x28C6c06298d514Db089934071355E5743bf21d60", "kette": "polygon"}),
           "Gnosis, Base, BNB Smart Chain und Optimism verlangen bei Etherscan ein bezahltes Abo."),
    Quelle("Tronscan", "TRONSCAN_API_KEY", "https://docs.tronscan.org/getting-started/api-keys (kostenlos)", (),
           "Namen von Börsen und Diensten für TRON-Adressen, Risikohinweise.",
           ("krypto_zuordnung", {"adressen": ["TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"], "quellen": ["tronscan"]}),
           "Ohne diesen Schlüssel endet eine Verfolgung auf TRON bei «Sammeladresse, Dienst unbekannt»."),
    Quelle("Chainabuse", "CHAINABUSE_API_KEY", "https://www.chainabuse.com (Profil, API-Schlüssel)", (),
           "Betrugsmeldungen Geschädigter zu einer Adresse.",
           ("krypto_zuordnung", {"adressen": ["12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"], "quellen": ["chainabuse"], "meldungen": True}),
           "Das kostenlose Kontingent ist sehr klein: 10 Aufrufe im Monat, je Aufruf höchstens 50 Meldungen. Wird nur auf ausdrücklichen "
           "Wunsch gefragt.",
           test_knapp="kostet einen von 10 Aufrufen im Monat"),
    Quelle("Iknaio GraphSense", "IKNAIO_API_KEY", "https://www.ikna.io (Zugang für Behörden auf Anfrage)", (),
           "Etiketten und Cluster für Bitcoin, Ethereum und TRON aus der Analyseplattform GraphSense.",
           ("krypto_zuordnung", {"adressen": ["12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"], "quellen": ["iknaio"]})),
)

# Werkzeuge des separaten MCP-Servers Robin (Dark-Web-Suche über Tor im eigenen Container)
ROBIN_WERKZEUGE = ("robin_search", "robin_refine", "robin_filter", "robin_scrape", "robin_investigate",
                   "robin_list_models", "robin_health", "robin_list_investigations",
                   "robin_save_investigation")


# ----- Pflichtquellen: Was es heisst, wenn der Sachbearbeiter eine Quelle für einen Fall vorgibt (gateway/pflichtquellen.py)

@dataclass(frozen=True)
class Vorgabe:
    """Wofür eine Quelle als Pflichtquelle fällig wird und woran das Protokoll erkennt, dass sie gefragt wurde."""
    typen: tuple[str, ...] = ()         # Indikatortypen, für die sie fällig wird: je Indikator eine Abfrage
    einmal: bool = False                # Suchquelle, oder ihre Indikatoren sind Namen (Gruppe, Konto): Eine Abfrage im Fall genügt.
    #                                     Ohne Typen ist sie immer fällig, mit Typen nur, wenn der Fall einen solchen Indikator hat
    familie: str = ""                   # Blockchain: nur Adressen und Zahlungen dieser Familie (bitcoin, evm, tron)
    im_protokoll: tuple[str, ...] = ()  # weitere Namen, unter denen ihre Abfragen im Protokoll stehen
    freigabe: str = ""                  # ohne diese Freigabe des Falls lässt sie sich nicht vorgeben
    werkzeuge: tuple[str, ...] = ()     # nur diese Werkzeuge zählen als Abfrage (leer: alle)


ROBIN = "Robin (Dark Web)"              # so heisst der MCP-Server Robin unter den Pflichtquellen. Im Protokoll: «Robin (Tor)»

# Enger als die Abdeckung der Oberfläche (tools/ui/blaetter.py, QUELLE_TYPEN): Dort steht, wozu eine Quelle etwas sagen kann.
# Hier steht, wofür sie gefragt werden muss, wenn der Sachbearbeiter sie vorgibt. Deshalb fehlt, was nur mit einem
# bezahlten Zugang antwortet (Shodan zu Domains) oder das Ziel selbst aufruft (Mastodon zu einer Domain).
VORGABEN: dict[str, Vorgabe] = {
    "Shodan": Vorgabe(("ip",)),
    "Shodan InternetDB": Vorgabe(("ip",)),
    "VirusTotal": Vorgabe(("ip", "domain", "url", "hash")),
    "Spur": Vorgabe(("ip",)),
    "AbuseIPDB": Vorgabe(("ip",)),
    "RIPEstat": Vorgabe(("ip",)),
    "proxycheck.io": Vorgabe(("ip",)),
    "ipapi.is": Vorgabe(("ip",)),
    "urlquery": Vorgabe(("url", "domain")),
    "urlscan.io": Vorgabe(("url", "domain", "ip", "hash")),
    "Wayback Machine": Vorgabe(("url", "domain")),
    "Web-Check": Vorgabe(("domain",)),
    "ransomware.live": Vorgabe(("gruppe",), einmal=True),
    "Ahmia": Vorgabe(("onion",)),
    "Telegram (Web-Vorschau)": Vorgabe(einmal=True),
    "RapidAPI Telegram": Vorgabe(("konto",), einmal=True),
    "4chan": Vorgabe(einmal=True),
    "Mastodon": Vorgabe(("konto",), einmal=True),
    "Bitcoin (mempool.space)": Vorgabe(("wallet", "transaktion"), familie="bitcoin",
                                       im_protokoll=("mempool.space", "Blockstream", "Bitcoin-Explorer (eigene Instanz)")),
    "Ethereum (Blockscout)": Vorgabe(("wallet", "transaktion"), familie="evm", im_protokoll=("Blockscout", "Blockscout (eigene Instanz)")),
    "TRON (TronGrid)": Vorgabe(("wallet", "transaktion"), familie="tron", im_protokoll=("TronGrid", "TronGrid (eigene Instanz)")),
    "Krypto-Zuordnung": Vorgabe(("wallet",), im_protokoll=("OFAC", "TRM Labs", "Ransomwhere", "WalletExplorer")),
    "GraphSense TagPacks": Vorgabe(("wallet",)),
    "Krypto-Kurse": Vorgabe(("transaktion",), einmal=True, im_protokoll=("DefiLlama", "EZB")),
    "Etherscan": Vorgabe(("wallet", "transaktion"), familie="evm"),
    "Tronscan": Vorgabe(("wallet",), familie="tron"),
    "Chainabuse": Vorgabe(("wallet",)),
    "Iknaio GraphSense": Vorgabe(("wallet",), im_protokoll=("Iknaio",)),
    ROBIN: Vorgabe(einmal=True, im_protokoll=("Robin (Tor)",), freigabe="darkweb", werkzeuge=("robin_search", "robin_scrape")),
}


def alle_werkzeuge() -> set[str]:
    return {w for q in QUELLEN for w in q.werkzeuge}


# ----- Quellen ausschalten: Der Sachbearbeiter nimmt eine Quelle aus dem Spiel, ohne ihren Schlüssel zu entfernen

EINSTELLUNG_AUS = "OSINT_QUELLEN_AUS"       # in der Schlüsseldatei: die Namen ausgeschalteter Quellen, durch Komma getrennt
# Ausschalten lässt sich eine Quelle, wenn sich das durchsetzen lässt: Sie hat eigene Werkzeuge, die nur sie fragen (dann lehnt
# das Gateway diese Werkzeuge ab), oder sie läuft nur mit Schlüssel (dann gilt ihr Schlüssel als nicht vorhanden, und ein
# gebündeltes Werkzeug lässt sie aus). Für die übrigen steht hier der Grund.
NICHT_SCHALTBAR: dict[str, str] = {
    "RIPEstat": "Sie trägt das Werkzeug ip_einordnung, das auch proxycheck.io und ipapi.is fragt.",
    "Bitcoin (mempool.space)": "Sie trägt die Blockchain-Werkzeuge aller Ketten.",
    "Ethereum (Blockscout)": "Sie gehört zu den Blockchain-Werkzeugen und läuft auch ohne Schlüssel.",
    "TRON (TronGrid)": "Sie gehört zu den Blockchain-Werkzeugen und läuft auch ohne Schlüssel.",
    "Krypto-Zuordnung": "Sie trägt das Werkzeug krypto_zuordnung, das mehrere Listen und Dienste fragt.",
    "GraphSense TagPacks": "Das ist eine Liste im Projekt, keine Abfrage.",
    "Krypto-Kurse": "Die Blockchain-Werkzeuge rechnen mit ihr den Gegenwert einer Zahlung am Stichtag.",
    "Ahmia": "Das ist die Sperrliste, gegen die jede Onion-Adresse vor dem Öffnen geprüft wird.",
}


def schaltbar(name: str) -> bool:
    return name not in NICHT_SCHALTBAR


def aus_namen(wert: str | None) -> set[str]:
    """Die ausgeschalteten Quellen laut dem Wert der Einstellung. Was keine Quelle ist oder keinen Schalter hat, zählt nicht:
    Ein Tippfehler in der Schlüsseldatei schaltet nichts aus, und eine Schutzfunktion lässt sich so nicht abstellen."""
    genannt = {t.strip().casefold() for t in (wert or "").split(",") if t.strip()}
    return {q.name for q in QUELLEN if q.name.casefold() in genannt and schaltbar(q.name)}


def aus_wert(namen: set[str] | list[str]) -> str:
    """Der Wert der Einstellung für diese Quellen, in der Reihenfolge des Verzeichnisses."""
    return ",".join(q.name for q in QUELLEN if q.name in set(namen) and schaltbar(q.name))


def aus_werkzeuge(namen: set[str]) -> dict[str, str]:
    """Werkzeug -> Quelle, für die Werkzeuge ausgeschalteter Quellen: Das Gateway führt sie nicht aus."""
    return {w: q.name for q in QUELLEN if q.name in namen for w in q.werkzeuge}


def aus_schluessel(namen: set[str]) -> dict[str, str]:
    """Variable -> Quelle, für die Schlüssel ausgeschalteter Quellen: Sie gelten dem Gateway als nicht vorhanden."""
    return {q.env: q.name for q in QUELLEN if q.name in namen and q.env}


def freigabe_fuer(werkzeug: str) -> str | None:
    for q in QUELLEN:
        if werkzeug in q.freigabe:
            return q.freigabe[werkzeug]
    return None

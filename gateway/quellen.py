"""Verzeichnis aller Quellen. Eine Stelle für Gateway, Einrichtung, Selbsttest und Doku.

Felder:
  name       Anzeigename. Im Abfrageprotokoll steht unter 'quelle' dieser Name oder einer aus Vorgabe.im_protokoll
  env        Name des Schlüssels in .env, oder None wenn kein Schlüssel nötig ist
  woher      Wo man den Schlüssel bekommt
  werkzeuge  Werkzeugnamen des Gateways. Ein Name auf «_kontingent» liest nur den Stand des Kontingents. Ob eine Quelle eigene
             Werkzeuge zum Abfragen hat oder über ein gebündeltes gefragt wird, sagt abfrage_werkzeuge()
  zweck      Wozu die Quelle dient, in einem Satz
  test       Harmlose Testabfrage für 'tools/pruefen.py --live': (werkzeug, argumente). Sie geht jedes Mal hinaus, nie aus dem
             Fall-Cache. Wo der Anbieter den Stand des Kontingents ohne Verbrauch zeigt, ist das die Testabfrage.
  test_knapp Leer, oder der Grund, weshalb die Testabfrage nicht ungefragt läuft: Sie kostet ein knappes Kontingent.
  grenzen    Was der Schlüssel der Quelle kann und kostet (Grenzen): Rate, Kontingent, Kosten je Abfrage, wie man den Stand
             sieht, was HTTP 429 bei dieser Quelle heisst, Bedingungen des Anbieters. Mit Beleg und Datum. Von hier kommen die
             Tabelle in docs/QUELLEN.md (tools/quellen_doku.py) und der «haushalt» je Quelle in fall_status.
  auch_ohne  Die Quelle läuft auch ohne Schlüssel, nur gedrosselt. Der Schlüssel ist eine Zugabe.

Die Blockchain-Werkzeuge fragen je nach Kette verschiedene Dienste. Im Abfrageprotokoll steht der Dienst,
der tatsächlich gefragt wurde (zum Beispiel mempool.space). Hier steht, wofür er gebraucht wird.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Grenzen:
    """Was ein Schlüssel kann und kostet. Jede Angabe stammt aus den Unterlagen des Anbieters oder ist am echten Dienst gesehen:
    Woher und wann, steht in ``beleg``. Was sich nicht belegen liess, heisst «nicht belegt». Nichts aus dem Gedächtnis."""
    rate: str               # Anfragen je Sekunde oder Minute
    kontingent: str         # je Tag oder Monat, Einheit, Zeitpunkt des Zurücksetzens
    kosten: str             # was eine Abfrage der Werkzeuge kostet, und was nichts kostet
    stand: str              # wie man sieht, was noch frei ist
    bei_429: str            # was HTTP 429 bei dieser Quelle heisst, und was das Gateway dann tut
    bedingungen: str        # Bedingungen des Anbieters, die für den Einsatz zählen
    beleg: str              # Unterlagen des Anbieters mit Datum, dazu was am echten Dienst gesehen ist
    kurz: str               # ein Satz für die Ermittlung (fall_status): sparsam und richtig fragen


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
    grenzen: Grenzen | None = None
    # Quellenangabe (Wortlaut, Adresse), die der Anbieter verlangt, wo Ergebnisse aus seinen Daten weitergegeben werden
    nennung: tuple[str, str] | None = None


# Für Anbieter, deren Unterlagen sich in der Prüfung vom 28.11.2026 nicht lesen liessen. Was daraus käme, steht als «nicht belegt» da
_OFFEN = "Unterlagen des Anbieters: in dieser Prüfung nicht gelesen (Recherche offen)."

QUELLEN: tuple[Quelle, ...] = (
    Quelle("Shodan", "SHODAN_API_KEY", "https://account.shodan.io",
           ("shodan_host", "shodan_dns", "shodan_suche", "shodan_kontingent"),
           "Offene Ports, Dienste, Zertifikate und Betreiber von IPs; Pivot über Zertifikat und Favicon.",
           ("shodan_host", {"ip": "8.8.8.8"}),
           "Eine Anfrage je Sekunde. shodan_dns und Trefferlisten von shodan_suche verbrauchen Query-Credits (Membership: 100 im "
           "Monat, zurückgesetzt am Monatsanfang), shodan_host und das Zählen nicht. shodan_dns verlangt die Membership: Mit einem "
           "kostenlosen Konto antwortet Shodan mit HTTP 403. Für IP-Abfragen nennt Shodan die Membership als Mindeststufe "
           "(einmalig 49 USD). Paket und Credits zeigt shodan_kontingent.",
           grenzen=Grenzen(
               rate="1 Anfrage je Sekunde. Das Gateway hält 1,1 Sekunden Abstand.",
               kontingent="Query-Credits je Monat: Membership 100, API-Abos 10'000 bis unbegrenzt. Zurückgesetzt am Monatsanfang "
                          "(Uhrzeit und Zeitzone nennt Shodan nicht). Kostenloses Konto: nicht belegt, der Schlüssel der Prüfumgebung hatte 0.",
               kosten="shodan_host und das Zählen in shodan_suche kosten nichts. shodan_dns kostet 1 Query-Credit je erfolgreicher "
                      "Abfrage und je Seite. Eine Trefferliste kostet 1 Query-Credit, sobald der Ausdruck einen Filter enthält, und 1 je "
                      "weitere 100 Treffer.",
               stand="shodan_kontingent (Paket und Credits, wie Shodan sie nennt).",
               bei_429="Mehr als eine Anfrage je Sekunde, nicht «Kontingent leer»: Shodan verwirft nur die überzählige Anfrage. Das "
                       "Gateway wartet 1,5 Sekunden und versucht es genau einmal neu.",
               bedingungen="Für IP-Abfragen über die Schnittstelle nennt Shodan mindestens die Membership (einmalig 49 USD). Beobachtet am "
                           "16.11.2026: Mit kostenlosem Konto gingen shodan_host und das Zählen trotzdem, zugesichert ist das nicht. "
                           "Nutzungsbedingungen (static.shodan.io/legal/terms.html, §6.7): Angaben von Shodan in eigenen Unterlagen als "
                           "solche kennzeichnen. Query-Credits gelten je Konto: Wer im Browser Daten herunterlädt, verbraucht dieselben.",
               beleg="book.shodan.io (changelog/2025-11-10, changelog/2026-10-shodan-update, developer-apis/shodan-api, "
                     "behind-the-scenes/data-timeframes), developer.shodan.io/api, help.shodan.io: gelesen am 28.11.2026. "
                     "shodan_kontingent am 28.11.2026 am echten Dienst gesehen (Paket «oss», 0 Credits). Preisseite und "
                     "www.shodan.io/legal liessen sich nicht abrufen.",
               kurz="1 Anfrage je Sekunde. shodan_host und Zählen kosten nichts. shodan_dns und Trefferlisten kosten Query-Credits "
                    "(Membership: 100 im Monat): vorher shodan_kontingent, zuerst zählen. Verlauf höchstens 90 Tage.")),
    Quelle("Shodan InternetDB", None, "kein Schlüssel nötig", ("shodan_internetdb",),
           "Schnellübersicht einer IP ohne Schlüssel.", ("shodan_internetdb", {"ip": "8.8.8.8"}),
           "Laut Shodan kostenlos nur für nicht gewerblichen Gebrauch: Wer damit Geld verdient, braucht eine Enterprise-Lizenz. "
           "Kein Kontingent, wöchentlich aktualisiert.",
           grenzen=Grenzen(
               rate="Stösse bis 10'000 Anfragen je Sekunde. Eine Dauergrenze nennt Shodan nicht.",
               kontingent="Keines dokumentiert.",
               kosten="Nichts, kein Schlüssel.",
               stand="Entfällt.",
               bei_429="Nicht dokumentiert. Das Gateway meldet die Lücke und wiederholt nicht.",
               bedingungen="«It's free for non-commercial use!» Wer mit der InternetDB Geld verdient, braucht laut Shodan eine "
                           "Enterprise-Lizenz. Zu Behörden sagt keine gelesene Seite etwas: Ob der eigene Einsatz darunter fällt, "
                           "beurteilt der Betreiber des Arbeitsplatzes.",
               beleg="internetdb.shodan.io, book.shodan.io/developer-apis/internetdb: gelesen am 28.11.2026.",
               kurz="Kein Schlüssel, kein Kontingent, wöchentlich aktualisiert: für die erste Sichtung einer IP vor shodan_host.")),
    Quelle("VirusTotal", "VIRUSTOTAL_API_KEY", "https://www.virustotal.com/gui/my-apikey",
           ("virustotal_ip", "virustotal_domain", "virustotal_datei", "virustotal_url",
            "virustotal_beziehungen", "virustotal_kontingent"),
           "Einschätzung von IPs, Domains, URLs und Datei-Hashes; Verknüpfungen zwischen Indikatoren.",
           ("virustotal_kontingent", {}),
           "Nur Abfragen, nie Uploads. Öffentlicher Schlüssel: 4 Anfragen je Minute und 500 je Tag (Rücksetzung 00:00 UTC), für "
           "alle Abfragen mit diesem Schlüssel zusammen. Er ist persönlich. Laut VirusTotal gilt er für nicht gewerblichen und "
           "akademischen Gebrauch, den Gebrauch durch Firmen und Behörden nennt es nur beim bezahlten Zugang: vor echten Fällen "
           "mit VirusTotal klären. Jede abgefragte IP-Adresse und Domain nimmt VirusTotal in seinen Datenbestand auf. "
           "Die Testabfrage liest nur das Kontingent. Drossel über VT_INTERVALL.",
           grenzen=Grenzen(
               rate="Öffentlicher Schlüssel: 4 Anfragen je Minute, jede Art von Anfrage. Das Gateway hält 15,5 Sekunden Abstand "
                    "(VT_INTERVALL), je Gateway-Prozess: Mehrere Ermittlungen zugleich teilen die 4 je Minute.",
               kontingent="Öffentlicher Schlüssel: 500 Anfragen je Tag (zurückgesetzt um 00:00 UTC) und 15'500 je Monat (am 1. um "
                          "00:00 UTC). Bei Dauerabfrage ist der Tag nach gut zwei Stunden verbraucht. Bezahlter Zugang: nach Lizenz.",
               kosten="1 Anfrage je Aufruf, auch für jede Beziehung in virustotal_beziehungen. virustotal_kontingent verbraucht kein "
                      "Kontingent, zählt aber zur Minutenrate. Ob abgewiesene Anfragen zählen: nicht belegt.",
               stand="virustotal_kontingent (je Stunde, Tag und Monat: erlaubt, verbraucht, Rest).",
               bei_429="QuotaExceededError: Kontingent leer (Minute, Tag oder Monat), welches zeigt virustotal_kontingent. "
                       "TooManyRequestsError: zu dicht gefragt. Das Gateway wiederholt bei VirusTotal nie von selbst.",
               bedingungen="Der öffentliche Schlüssel ist persönlich und laut VirusTotal für nicht gewerblichen und akademischen "
                           "Gebrauch («must not be used in business workflows that do not contribute new files»). «Commercial or "
                           "Government use is allowed» steht nur beim bezahlten Zugang. Mehrere Konten zum Umgehen der Grenze sind "
                           "untersagt. Jede abgefragte IP-Adresse und Domain wird laut VirusTotal gescannt und in den Datenbestand "
                           "aufgenommen, den die Nutzer des Dienstes einsehen.",
               beleg="docs.virustotal.com (api-overview, reference/public-vs-premium-api, reference/errors, docs/quota-consumption, "
                     "reference/ip-info, reference/domain-info): gelesen am 23.11.2026. Kontingent am 28.11.2026 am echten Dienst "
                     "gesehen (240 je Stunde, 500 je Tag, 15'500 je Monat).",
               kurz="4 Anfragen je Minute, 500 je Tag: jede Abfrage zählt, auch jede Beziehung. Zuerst die Indikatoren aus dem "
                    "Eingangsdokument, Pivots nur gezielt. IP-Adressen und Domains, die nur die Ermittlung kennt, zuerst anderswo "
                    "prüfen. Nach HTTP 429: virustotal_kontingent, nicht wiederholen.")),
    Quelle("Spur", "SPUR_TOKEN", "https://docs.spur.us/context-api",
           ("spur_kontext", "spur_kontingent"),
           "VPN-, Proxy- und Tor-Erkennung: Lässt sich eine IP überhaupt einem Anschluss zuordnen?",
           ("spur_kontingent", {}),
           "Kommerzieller Dienst, kein kostenloser Zugang zur Schnittstelle. Der Token braucht die Berechtigung «Context API», für "
           "Abfragen mit Datum und Tatzeit zusätzlich «Context API Historical Query» (Plan Pro oder höher, bei Enterprise als Zusatz; "
           "sonst SPUR_HISTORISCH=0). Kontingent je Abrechnungsperiode: HTTP 429 heisst leer. Die Testabfrage liest nur das Kontingent.",
           grenzen=Grenzen(
               rate="Nicht dokumentiert. Das Gateway hält 0,3 Sekunden Abstand.",
               kontingent="Abfragen je Abrechnungsperiode des Kontos, wahlweise ein kleineres Limit je Token. Zurückgesetzt mit dem "
                          "Abrechnungszyklus des Kontos (Uhrzeit nicht genannt). Wie viele Abfragen ein Plan enthält: nicht belegt.",
               kosten="Jede Abfrage von spur_kontext und jede Spur-Abfrage in ip_einordnung zählt gegen das Kontingent. spur_kontingent "
                      "zählt nicht. Ob eine Abfrage mit Datum mehr kostet: nicht belegt.",
               stand="spur_kontingent. Dazu steht der Rest bei jeder Abfrage von spur_kontext und ip_einordnung im Protokoll "
                     "(Kopfzeile x-balance-remaining).",
               bei_429="Kontingent der Abrechnungsperiode oder Limit des Tokens leer, keine Drossel. Das Gateway wiederholt nicht. "
                       "Nachverrechnet wird laut Spur nicht: Bis zur Rücksetzung kommt nichts mehr.",
               bedingungen="Kein kostenloser Zugang zur Schnittstelle. Der Token braucht die Berechtigung «Context API», für Abfragen "
                           "mit Datum zusätzlich «Context API Historical Query» (Plan Pro oder höher, bei Enterprise als Zusatz). Die "
                           "Historie reicht rund zwei Jahre zurück.",
               beleg="docs.spur.us (context-api, context-api/endpoints, knowledgebase): gelesen am 28.11.2026. Nie am echten Dienst "
                     "geprüft: In der Prüfumgebung gibt es keinen Token. Preisseite spur.us liess sich nicht abrufen.",
               kurz="Jede Abfrage zählt gegen ein Kontingent je Abrechnungsperiode. Je IP einmal fragen (ip_einordnung fragt Spur "
                    "schon mit). Mit Tatzeit kommt der Stand jenes Tages. HTTP 429 heisst Kontingent leer: nicht wiederholen.")),
    Quelle("AbuseIPDB", "ABUSEIPDB_API_KEY", "https://www.abuseipdb.com/account/api",
           ("abuseipdb_pruefen", "abuseipdb_meldungen"),
           "Missbrauchsmeldungen zu IPs mit Score, Kategorien und Zeitpunkten.",
           ("abuseipdb_pruefen", {"ip": "8.8.8.8"}),
           "Kostenloses Konto: 1'000 Abfragen check und 100 Abfragen reports am Tag (Rücksetzung 00:00 UTC), für alle Arbeitsplätze "
           "mit demselben Schlüssel zusammen. HTTP 429 heisst Tageskontingent leer. Kostenlose Pläne sind laut Nutzungsbedingungen "
           "nicht für gewerbliche Zwecke, Behörden nennt der Anbieter nicht, mehrere kostenlose Konten je Organisation sind untersagt: "
           "vor echten Fällen klären oder das Abo Basic lösen.",
           grenzen=Grenzen(
               rate="Nicht dokumentiert (nur Tageskontingente). Das Gateway hält 0,3 Sekunden Abstand.",
               kontingent="Kostenloses Konto: 1'000 Abfragen check und 100 Abfragen reports je Tag, zurückgesetzt um 00:00 UTC. "
                          "Abo Basic: 10'000 und 5'000, Premium: 50'000 und 25'000.",
               kosten="abuseipdb_pruefen: 1 Abfrage check. abuseipdb_meldungen: 1 Abfrage reports je Seite (bis 100 Meldungen). "
                      "ip_einordnung: 1 weitere Abfrage check je IP. Ob abgewiesene Anfragen zählen: nicht belegt.",
               stand="Kein eigener Endpunkt. Grenze und Rest stehen bei jeder Abfrage im Protokoll (Kopfzeilen X-RateLimit-Limit, "
                     "X-RateLimit-Remaining, X-RateLimit-Reset).",
               bei_429="Tageskontingent des Endpunkts leer. Retry-After nennt die Zeit bis zur Rücksetzung (Stunden). Das Gateway "
                       "wiederholt nicht und nennt die Wartezeit.",
               bedingungen="Kostenlose Pläne sind laut Nutzungsbedingungen (Abschnitt 7, Stand 15.3.2023) nicht für gewerbliche "
                           "Zwecke. Behörden nennt der Anbieter nicht. Mehrere kostenlose Konten je Organisation sind untersagt. "
                           "Anbieter, Nutzungsart, Domain und Land bezieht AbuseIPDB von IPinfo. Der Endpunkt reports ist eine "
                           "offene Beta.",
               beleg="docs.abuseipdb.com, www.abuseipdb.com/faq.html, /legal, /pricing: gelesen am 28.11.2026. Kopfzeilen am "
                     "28.11.2026 am echten Dienst gesehen (Grenze 1000, Rücksetzung 00:00 UTC).",
               kurz="check: 1'000 je Tag, reports: nur 100 je Tag. Für die Zeitachse zuerst abuseipdb_pruefen mit mehr Meldungen "
                    "(meldungen bis 100), abuseipdb_meldungen nur wenn das nicht reicht. Anbieter und Land stammen von IPinfo: keine "
                    "eigene Stimme zum Netzinhaber.")),
    # ----- Einordnung einer IP: ein Werkzeug, mehrere Stimmen. Die Testabfrage fragt je Quelle nur diese eine
    Quelle("RIPEstat", None, "kein Schlüssel nötig", ("ip_einordnung",),
           "Was die Register über eine IP sagen: Präfix, AS, Inhaber, Meldestelle. Mit Tatzeit: wer das Netz damals ankündigte und hielt.",
           ("ip_einordnung", {"ip": "8.8.8.8", "quellen": ["ripestat"]}),
           "Betreiber RIPE NCC, Amsterdam. Die frühere Zuteilung gibt es nur für Netze der RIPE-Datenbank. "
           "Die Anwendung nennt sich im Parameter sourceapp (OSINT_RIPESTAT_APP)."),
    Quelle("proxycheck.io", "PROXYCHECK_API_KEY", "https://proxycheck.io/dashboard (kostenlos, 1000 Abfragen am Tag)", (),
           "Führt die Quelle die IP als VPN, Proxy oder Tor? Betreiber des Dienstes, erste und letzte Sichtung, 60 Tage Historie.",
           ("ip_einordnung", {"ip": "8.8.8.8", "quellen": ["proxycheck"]}),
           "Der Dienst nennt weder Firma noch Sitz. Residential Proxies erkennt er nur lückenhaft. Im Konto keine eigenen Regeln und "
           "Listen führen: Sie verändern die Antwort der Schnittstelle.",
           grenzen=Grenzen(
               rate="200 Anfragen je Sekunde und Knoten (Preisseite). Für das Gateway ohne Belang: Es hält 0,3 Sekunden Abstand.",
               kontingent="Kostenloses Konto: 1'000 Abfragen je Tag. Tageswechsel laut Preisseite um Mitternacht UTC-07:00 (07:00 UTC, "
                          "08:00 Schweizer Winterzeit). Ein Burst Token hebt einen Tag selbsttätig auf das Fünffache (kostenlos: 1 Token, "
                          "Nachschub am 1. des Monats).",
               kosten="1 Abfrage je geprüfter Adresse. Ein Aufpreis für die Historie ist nirgends genannt. Ob eine abgelehnte Anfrage "
                      "zählt: nicht belegt.",
               stand="Kein Werkzeug. Ab 90 Prozent des Tageskontingents meldet die Quelle es in der Antwort, das Gateway reicht den "
                     "Hinweis durch. Den Verbrauchs-Endpunkt nutzt das Gateway nicht: Er braucht im Konto den Schalter «Dashboard API», "
                     "der demselben Schlüssel auch Schreibrechte auf Listen und Regeln gibt.",
               bei_429="Tageskontingent leer («1,000 Free queries exhausted») oder harte Rate. Das Gateway wiederholt nicht.",
               bedingungen="Bedingungen vom 22.11.2026: Abgefragt wird direkt und mit dem eigenen Schlüssel des Nutzers. Ein zentraler "
                           "Dienst mit gemeinsamem Schlüssel für mehrere Stellen ist davon nicht gedeckt. Ein Gratiskonto je Kunde. Der "
                           "Anbieter speichert die abfragende Adresse bis 24 Stunden und Zähler über 90 Tage. Das Gateway bittet mit "
                           "tag=0 darum, die abgefragte Adresse nicht im Konto abzulegen.",
               beleg="proxycheck.io/api, /pricing, /terms, /gdpr, /privacy, Blog vom 11.2., 1.9. und 10.10.2026: gelesen am 28.11.2026. "
                     "Die festgelegte Fassung der Antwort (ver=24-June-2026) am 28.11.2026 am echten Dienst gesehen.",
               kurz="1'000 Abfragen je Tag, 1 je Adresse. Erste und letzte Sichtung rahmen eine Tatzeit nur ein: Ob die Adresse genau "
                    "dann geführt war, sagt die Quelle nicht. Historie nur 60 Tage zurück.")),
    Quelle("ipapi.is", "IPAPI_API_KEY", "https://ipapi.is/app/signup (kostenlos, 1000 Abfragen am Tag)", ("ipapi_kontingent",),
           "Zweite Stimme zur Einordnung einer IP: Art des Anschlusses (Zugangsanbieter, Rechenzentrum, Firma), VPN, Proxy, Tor.",
           ("ipapi_kontingent", {}),
           "Ohne Schlüssel liefert der Dienst die Merkmale nicht. Residential Proxies erkennt er laut eigener Doku meist nicht. "
           "Kostenloses Konto: 1'000 Abfragen am Tag, ein Konto je Person oder Organisation. Die Testabfrage liest nur das Kontingent "
           "(kostete in der Prüfung am 28.11.2026 nichts, der Anbieter sagt es nicht). Nach einer Abweisung (HTTP 403 oder 429) fragt das Gateway ipapi.is bis zum Neustart nicht mehr: Der "
           "Anbieter sperrt Anschlüsse, die weiterfragen. Nur ipapi_kontingent geht nach einem leeren Tageskontingent weiter hinaus "
           "und zeigt den Stand.",
           grenzen=Grenzen(
               rate="Für Abfragen mit Schlüssel nennt der Anbieter keine Grenze je Sekunde oder Minute (nicht belegt). Das Gateway "
                    "hält 0,3 Sekunden Abstand.",
               kontingent="Kostenloses Konto: 1'000 Abfragen je Tag. Bezahlt: 20'000 bis 2'000'000 je Tag oder Guthaben. "
                          "Zurückgesetzt um 00:00 UTC (laut ipapi.is/llms.txt, Dokumentation und Preisseite nennen keine Zeit).",
               kosten="ip_einordnung: 1 Abfrage je IP-Adresse (Fall-Cache eine Stunde). ipapi_kontingent: nichts (gesehen am "
                      "28.11.2026, der Anbieter sagt es nicht). Abgewiesene Anfragen zählen laut Anbieter nicht.",
               stand="ipapi_kontingent: Paket, Grenze je Tag und Verbrauch von heute.",
               bei_429="Tageskontingent aufgebraucht (error_code ERR_QUOTA_EXCEEDED). HTTP 403 heisst Schlüssel ungültig oder Konto "
                       "gesperrt, HTTP 403 ohne Inhalt eine Sperre des Anschlusses an der Firewall des Anbieters. Das Gateway "
                       "wiederholt nie. Nach einer Abweisung (HTTP 403 oder 429) fragt es ipapi.is bis zum Neustart nicht mehr: Für "
                       "jede Adresse, die danach gefragt werden sollte, steht ein Eintrag «nicht_ausgefuehrt» im Protokoll. Eine "
                       "gültige Antwort aus dem Fall-Cache gilt weiter. ipapi_kontingent geht nach einem leeren Tageskontingent "
                       "weiter hinaus und zeigt den Stand. Nach jeder anderen Abweisung (Schlüssel ungültig, Konto oder Anschluss "
                       "gesperrt) ruht auch ipapi_kontingent, ebenso, sobald es selbst abgewiesen wird.",
               bedingungen="Bedingungen vom 3.10.2026: nur interner Gebrauch, keine Weitergabe der Daten an Dritte, Berichte nach "
                           "aussen müssen die Daten mit anderen Quellen verbinden, kein alleiniges Beweismittel. Keine eigene Regel "
                           "für Behörden. Ohne anderen Rechnernamen kann die Abfrage ausserhalb des EWR verarbeitet werden.",
               beleg="ipapi.is/developers.html, /pricing.html, /terms.html, /dpa.html: gelesen am 23.11.2026, /llms.txt (die "
                     "Zusammenfassung des Anbieters, auf die developers.html verweist) am 30.11.2026. Am echten Dienst gesehen "
                     "am 28.11.2026: Kontoabfrage (Felder, Verbrauch vor und nach zwei Kontoabfragen unverändert), eine Abfrage zu "
                     "8.8.8.8. Nicht gesehen: jede Abweisung (403, 429).",
               kurz="ipapi.is: 1'000 Abfragen am Tag für alle Arbeitsplätze mit demselben Schlüssel, je IP-Adresse eine. Vor vielen "
                    "Adressen ipapi_kontingent ansehen (kostete in der Prüfung nichts).")),
    Quelle("urlquery", "URLQUERY_API_KEY", "https://urlquery.net",
           ("urlquery_suche", "urlquery_bericht", "urlquery_reputation", "urlquery_einreichen",
            "urlquery_status"),
           "Sandbox-Berichte zu URLs: Was tat die Seite beim Aufruf?",
           ("urlquery_reputation", {"url": "https://example.com/"}),
           "Kostenloses Konto, gesehen am 28.11.2026 an einer Suche: 50 Anfragen je Minute, 500 je Stunde und 500 je Tag. Ob diese "
           "Zahlen für alle Werkzeuge zusammen gelten, ist offen: Mit dem gemeinsamen Kontingent rechnen. Auch die Testabfrage zählt. Die Bedingungen nennen nur «personal, non-commercial purposes»: vor echten Fällen eine schriftliche Vereinbarung "
           "mit dem Anbieter einholen.",
           freigabe={"urlquery_einreichen": "aktiv"},
           grenzen=Grenzen(
               rate="Kostenloses Konto: 50 Anfragen je Minute (am echten Dienst gesehen am 28.11.2026, der Anbieter nennt keine "
                    "Zahlen je Stufe). Das Gateway hält 1,3 Sekunden Abstand.",
               kontingent="Kostenloses Konto: 500 Anfragen je Stunde und 500 je Tag (am echten Dienst gesehen am 28.11.2026 an einer "
                          "Suche). Laut Anbieter zählt jede Anfrage in v2 gegen die Klasse ihres Endpunkts und gegen das "
                          "Gesamtkontingent, die Kopfzeilen nennen das engste Fenster. Ob die 500 je Tag für alle Werkzeuge "
                          "zusammen gelten, ist offen. Für v1 beschreibt der Anbieter nichts. Das Tagesfenster endete am "
                          "28.11.2026 um 00:00 UTC des Folgetags. Ein Team teilt sich ein Kontingent.",
               kosten="Jeder angenommene Aufruf kostet 1 Anfrage: Suche, Bericht, Reputation, Einreichen, Stand der Einreichung. Die "
                      "Zahl der Treffer ändert nichts. Auch Anfragen mit Fehler (400, 404) zählen laut Anbieter, abgewiesene (429, "
                      "503) nicht. Ein Ergebnis aus dem Fall-Cache kostet nichts.",
               stand="Kein eigener Endpunkt. Bei der Suche stehen Grenze und Rest im Protokoll (Kopfzeilen X-RateLimit-Limit-… und "
                     "X-RateLimit-Remaining-… je Minute, Stunde und Tag). Die Reputationsabfrage trägt nur Zähler ohne Grenze "
                     "(X-ApiRate-…). Welche Kopfzeilen Bericht, Einreichung und Stand der Einreichung tragen, ist nicht gesehen: "
                     "Das Gateway schreibt mit, was kommt.",
               bei_429="Ein Fenster (Minute, Stunde oder Tag) ist voll. Das Gateway wiederholt nicht von selbst. Der Rest je "
                       "Fenster steht in den Kopfzeilen der letzten Suche im Protokoll, die Reputationsabfrage nennt nur Zähler.",
               bedingungen="Bedingungen vom 18.10.2026: Nutzung nur «for lawful, personal, non-commercial purposes, unless otherwise "
                           "agreed with us in writing». Behörden sind nicht erwähnt. Wiedergabe und Weitergabe von Daten nur mit "
                           "schriftlicher Erlaubnis. Die Dokumentation beschreibt nur noch die Fassung v2 der Schnittstelle und "
                           "nennt v1 abgekündigt, ohne Datum: Das Gateway nutzt v1.",
               beleg="docs.urlquery.net (api/overview, versioning, reports, submissions, reputation), "
                     "urlquery.net/terms-and-conditions: gelesen am 23.11.2026, nachgeprüft am 30.11.2026. Am echten Dienst gesehen am 28.11.2026: Kopfzeilen und Grenzen des Kontos an einer Suche über v1 "
                     "und an einer über v2 (RateLimit-Policy «50;w=60, 500;w=3600, 500;w=86400»), dazu die Reputationsabfrage "
                     "über v1 (nur Zähler). Nicht gesehen: HTTP 429, die Kopfzeilen von Bericht, Einreichung und Stand der "
                     "Einreichung.",
               kurz="urlquery: 500 Anfragen am Tag (gesehen an der Suche), mit einem Kontingent für alle Werkzeuge rechnen. Erst suchen, dann nur die Berichte holen, die den "
                    "Fall betreffen.")),
    Quelle("urlscan.io", "URLSCAN_API_KEY", "https://urlscan.io/user/profile (kostenlos)",
           ("urlscan_suche", "urlscan_ergebnis", "urlscan_kontingent", "urlscan_einreichen"),
           "Vorhandene Scans von Websites: Was lud die Seite, wohin verband sie sich, wie sah sie aus? Suche nach Domain, IP, URL, Hash, AS.",
           ("urlscan_kontingent", {}),
           "Betreiber urlscan GmbH, Deutschland. Die Testabfrage liest nur das Kontingent (zählte in der Prüfung am 28.11.2026 "
           "nicht, der Anbieter sagt es nicht). Eingereicht wird "
           "ausschliesslich mit der Sichtbarkeit «private». Wie weit die Suche zurückreicht, nennt die Antwort "
           "(search_date_limit_days), am 16.11.2026 mit dem kostenlosen Konto 365 Tage. Die Nutzungsbedingungen vom 22.7.2020 nennen nur «personal, non-commercial use»: vor echten Fällen beim Anbieter klären.",
           freigabe={"urlscan_einreichen": "aktiv"},
           grenzen=Grenzen(
               rate="Je Aktion feste Fenster je Minute, Stunde und Tag. Kostenloses Konto: 120 Suchen, 120 Abrufe und 5 private "
                    "Scans je Minute (laut Kontingentabfrage vom 28.11.2026). Das Gateway hält 1,1 Sekunden Abstand.",
               kontingent="Kostenloses Konto: 1'000 Suchen, 10'000 Abrufe und 50 private Scans je Tag (je Stunde 1'000, 5'000 und 50, "
                          "laut Kontingentabfrage vom 28.11.2026). "
                          "Das Tagesfenster endet um 00:00 UTC, das Stundenfenster zur vollen Stunde. Oberfläche und API zählen zusammen.",
               kosten="urlscan_suche: 1 Suche. urlscan_ergebnis: 1 Abruf. Seitentext, Bildschirmfoto "
                      "und urlscan_kontingent zählten in der Prüfung am 28.11.2026 nicht, der Anbieter sagt es nicht. urlscan_einreichen: 1 Suche und 1 privater Scan. Eine abgelehnte Suche (HTTP 400) "
                      "zählt nicht. Ein Ergebnis aus dem Fall-Cache kostet nichts (Suche 6 Stunden, fertiges Ergebnis 30 Tage).",
               stand="urlscan_kontingent: je Aktion und Fenster Grenze, Verbrauch, Rest und Ende des Fensters. Dazu steht bei jeder "
                     "Suche und jedem Abruf das knappste Fenster im Protokoll (Kopfzeilen X-Rate-Limit-…).",
               bei_429="Ein Fenster der Aktion ist voll. Die Sekunden bis zu seinem Ende nennt urlscan.io in X-Rate-Limit-Reset-After. "
                       "urlscan_suche wiederholt nicht. urlscan_ergebnis wartet bis 30 Sekunden und fragt einmal nach. Verlangt "
                       "die Quelle mehr, fragt es nicht nach. Die Meldung nennt die Wartezeit, wenn die Quelle eine nennt. Eine "
                       "Antwort 429 war in der Prüfung nie zu sehen.",
               bedingungen="Die Nutzungsbedingungen vom 22.7.2020 erlauben nur «personal, non-commercial use» und verbieten Weitergabe "
                           "und systematisches Sammeln. Die Hilfeseite nennt Untersuchungen und Berichte im Allgemeinen in Ordnung. Zu "
                           "Behörden steht nichts. Der Anbieter sieht je Schlüssel Zahl der Aufrufe, letzte IP-Adresse und letzten "
                           "User-Agent. Eine private Einreichung sieht das eigene Konto, sein Team nur, wenn es aktiv gesetzt "
                           "ist, und jeder, der die Kennung (UUID) des Scans kennt. Die Kennung gehört nicht in Unterlagen, "
                           "die den Kreis der Ermittlung verlassen.",
               beleg="docs.urlscan.io (api-rate-limits, quickstart, error-codes, visibility), urlscan.io/pricing, /terms: gelesen am "
                     "23.11.2026, visibility und FAQ nachgeprüft am 30.11.2026. Am echten Dienst gesehen am 16. und 28.11.2026: Fenster und Grenzen des Kontos, Kopfzeilen, "
                     "«has_more» (397 Treffer, einer gezeigt: false; total 10000: true), HTTP 400 auf einen unlesbaren Suchausdruck, "
                     "Verbrauch vor und nach Suche, Abruf und Kontingentabfrage. Nicht geprüft: Einreichung, HTTP 429, HTTP 410.",
               kurz="urlscan.io: 1'000 Suchen und 10'000 Abrufe am Tag. Zeigt eine Suche weniger Treffer als «gesamt», gibt es "
                    "weitere: enger suchen. Ein Ergebnis gleich nach der Einreichung fehlt noch (kein Treffer): später erneut abrufen.")),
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
           "Kostenloser PRO-Schlüssel: 60 Anfragen je Minute. Die schlüssellose API v2 ist laut Anbieter nur für private Nutzung. "
           "Die Bedingungen verlangen in jedem Bericht die Quellenangabe «Ransomware.live» mit Verweis auf ransomware.live.",
           nennung=("Ransomware.live", "https://www.ransomware.live"),
           grenzen=Grenzen(
               rate="60 Anfragen je Minute und Schlüssel. Das Gateway hält 1,1 Sekunden Abstand.",
               kontingent="Laut Anbieter 500'000 Anfragen je Monat und Schlüssel. Wann zurückgesetzt wird, ist nicht belegt.",
               kosten="Jeder Aufruf von ransomware_opfer, ransomware_gruppe und ransomware_aktuell: 1 Anfrage. ransomware_iocs ist "
                      "laut Anbieter nicht ratenbegrenzt. Ein Ergebnis aus dem Fall-Cache kostet nichts (6 Stunden, neueste Opfer "
                      "1 Stunde).",
               stand="Kein Endpunkt für den Monatsstand. Grenze und Rest der laufenden Minute stehen bei jeder Abfrage im Protokoll "
                     "(Kopfzeilen X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset).",
               bei_429="Mehr als 60 Anfragen in der Minute oder Monatskontingent aufgebraucht: Der Anbieter antwortet in beiden "
                       "Fällen mit 429. Das Gateway wiederholt nicht. Die Meldung nennt die Wartezeit, wenn die Quelle eine "
                       "nennt (Retry-After: am 28.11.2026 an einer Antwort mit HTTP 200 60 Sekunden). Eine Antwort 429 war in "
                       "der Prüfung nicht zu sehen.",
               bedingungen="Bedingungen vom 19.8.2026: Behörden und Strafverfolgung sind als nichtgewerblicher Gebrauch zugelassen, "
                           "sofern die Quelle genannt wird («Ransomware.live must be clearly named as the source, linking back to "
                           "ransomware.live») und der Gebrauch massvoll bleibt. Rohdaten dürfen nicht veröffentlicht oder als "
                           "eigener Feed weitergegeben werden. Mehrere Schlüssel zum Umgehen der Grenzen sind untersagt.",
               beleg="api-pro.ransomware.live (Referenz), www.ransomware.live/api, Bedingungen: gelesen am 28.11.2026. Am echten "
                     "Dienst gesehen am 28.11.2026: Schlüsselprüfung (GET /validate) mit den Kopfzeilen X-RateLimit-Limit 60, "
                     "X-RateLimit-Remaining 59, Rücksetzung nach 60 Sekunden, Retry-After 60. Nicht gesehen: HTTP 429.",
               kurz="ransomware.live: 60 Anfragen je Minute. Im Rapport steht die Quelle mit Verweis auf ransomware.live.")),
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
           None, "Drittanbieter unbekannter Herkunft: Vor dem Einsatz prüfen, ob Selektoren dorthin dürfen. Der Anbieter der "
                 "Schnittstelle erhält zu jeder Anfrage den Benutzernamen des RapidAPI-Kontos: ein neutrales Konto verwenden. Beim "
                 "Abonnieren einen Plan mit harter Grenze wählen, sonst kosten Aufrufe über dem Kontingent Geld. Vorher im Browser "
                 "prüfen, ob «Telegram Channel» noch angeboten wird: Ohne Browser liess sich das nicht prüfen.",
           freigabe={"telegram_entitaet": "personenbezug", "telegram_suche": "personenbezug"},
           grenzen=Grenzen(
               rate="Legt der Anbieter jeder Schnittstelle je Plan fest. Für die beiden Schnittstellen nicht belegt. Kostenlose Pläne "
                    "deckelt RapidAPI laut eigener Dokumentation bei 1'000 Anfragen je Stunde. Das Gateway hält 0,3 Sekunden Abstand.",
               kontingent="Je Abo, also getrennt je Schnittstelle und Plan, je Tag oder Monat. Zahlen der beiden Schnittstellen: "
                          "nicht belegt (die Preisseiten liessen sich nicht lesen).",
               kosten="Jeder Aufruf von telegram_kanalinfo, telegram_entitaet und telegram_suche: 1 Anfrage bei der jeweiligen "
                      "Schnittstelle. Bei einem Plan mit weicher Grenze laufen Aufrufe über dem Kontingent weiter und werden einzeln "
                      "verrechnet.",
               stand="Kein eigener Endpunkt belegt. Laut Dokumentation trägt jede Antwort die Kopfzeilen "
                     "x-ratelimit-requests-limit, -remaining und -reset: Das Gateway schreibt sie ins Protokoll.",
               bei_429="Laut RapidAPI die Obergrenze eines kostenlosen Plans überschritten. Für Rate und harte Grenze eines Plans "
                       "nennt die Dokumentation keinen Status (nicht belegt). Ist ein Endpunkt nicht im Plan, antwortet "
                       "RapidAPI laut Anbieter mit HTTP 401 («This endpoint is disabled for your subscription»). Das Gateway "
                       "wiederholt nicht. Bei weicher Grenze gibt es keinen Fehler: Die Aufrufe kosten dann Geld.",
               bedingungen="Bedingungen von RapidAPI und der beiden Anbieter: nicht belegt (nicht lesbar). Belegt ist: Der Anbieter "
                           "der Schnittstelle erhält den Benutzernamen des RapidAPI-Kontos, den Namen des Plans und die "
                           "Absenderadresse. Bei «Freemium» braucht schon der kostenlose Plan eine Kreditkarte.",
               beleg="docs.rapidapi.com (response-headers, additional-request-headers, api-pricing): gelesen am 28.11.2026, "
                     "monetizing-your-api-on-rapidapicom und hub-listing-monetize-tab am 30.11.2026. Am "
                     "echten Dienst nicht geprüft: kein Schlüssel in der Prüfumgebung. Ob «Telegram Channel» noch angeboten "
                     "wird, ist offen (am 28. und 30.11.2026 ohne Browser nicht prüfbar): vor dem Abonnieren im Browser "
                     "nachsehen.",
               kurz="RapidAPI Telegram: Kontingent je Schnittstelle unbekannt und möglicherweise klein. Nur gezielt fragen, jede "
                    "Antwort gilt im Fall 24 Stunden.")),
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
           "Läuft ohne Schlüssel nur über die öffentlichen Instanzen, gedrosselt oder abgewiesen (HTTP 403). Diesen Zugang "
           "hat Blockscout abgekündigt, ohne Abschaltdatum: Der Schlüssel ist der vorgesehene Weg. Mit dem kostenlosen "
           "Schlüssel auch Arbitrum und Gnosis. Für Polygon und Base verlangt Blockscout ein bezahltes Paket. "
           "Kostenlos: 5 Anfragen je Sekunde, 100'000 Credits am Tag (rund 5'000 Abfragen), Rücksetzung 00:00 UTC.",
           auch_ohne=True,
           grenzen=Grenzen(
               rate="Kostenloser Schlüssel: 5 Anfragen je Sekunde (bezahlt 15, 30 oder 50). Das Gateway hält 0,25 Sekunden Abstand "
                    "mit Schlüssel und 1 Sekunde ohne.",
               kontingent="Kostenloser Schlüssel: 100'000 Credits je Tag, zurückgesetzt um 00:00 UTC. Ist es aufgebraucht, weist "
                          "Blockscout laut eigener Angabe ab, statt zu drosseln.",
               kosten="Laut Anbieter 20 Credits je Abfrage und 30 für eine Seite Token-Zahlungen: rund 5'000 Abfragen am Tag. "
                      "Gesehen am 28.11.2026: fünf Abfragen zu je 20 Credits (Listenform und Schnittstelle v2). Eine Adresse braucht "
                      "mehrere Abfragen, ein Geldfluss über viele Stationen Hunderte. Abweisungen kosten laut Anbieter nichts, ein "
                      "«kein Treffer» der Kette kostet wie ein Treffer. Manche Ketten haben laut Anbieter einen Vervielfacher (nicht "
                      "geprüft). Was aus dem Fall-Cache kommt, kostet nichts.",
               stand="Kein Werkzeug. Der Rest steht bei jeder Abfrage mit Schlüssel im Protokoll (Kopfzeile X-Credits-Remaining).",
               bei_429="Mit Schlüssel: mehr als 5 Anfragen je Sekunde. Ohne Schlüssel: Drossel. Kann kein anderer Anbieter einspringen "
                       "(Etherscan, solange es die Kette nicht abgelehnt hat), wartet das Gateway einmal 6 Sekunden und fragt nach "
                       "(Blockscout nennt die Restzeit in x-ratelimit-reset, in Millisekunden: Das Gateway wertet sie nicht "
                       "aus, nur Retry-After): beim Stand einer Adresse, bei einer Transaktion und in der Listenform (älteste "
                       "Zahlungen einer Adresse mit über 200 Einträgen, weitere Seiten, Ersatz bei einer Störung der Schnittstelle v2). "
                       "Die Zahlungen über die Schnittstelle v2 fragt es nie nach: krypto_transaktionen meldet den Fehlschlag, bei "
                       "krypto_geldfluss steht die Station unter «Nicht weiterverfolgt», und der Lauf fragt danach keine weitere "
                       "Station. HTTP 402: Kette oder einzelner Abruf nicht im Paket. HTTP 404 mit «source: internal»: Kette oder Pfad am "
                       "Zugang unbekannt, kein «kein Treffer».",
               bedingungen="Allgemeine Bedingungen Version 1.1 vom 6.12.2024: keine Klausel zu Behörden, gewerblichem Gebrauch, "
                           "Speichern, Weitergabe oder Quellenangabe. Keine Gewähr für die Daten, Zugang jederzeit widerrufbar. "
                           "Der Anbieter sieht mit dem Schlüssel jede abgefragte Adresse und Transaktion, bei einem Geldfluss die "
                           "ganze Kette der Stationen.",
               beleg="docs.blockscout.com (rate-limits, pro-api-responses-and-routes), eaas.blockscout.com (Bedingungen, "
                     "Datenschutz): gelesen am 28.11.2026. docs.blockscout.com (apis, requests-and-limits, error-responses) "
                     "und api.blockscout.com/api/json/featured-chains: gelesen am 30.11.2026. Am echten Dienst gesehen am 16.11.2026 (Ketten im kostenlosen Paket, HTTP "
                     "402 für Polygon und Base) und am 28.11.2026: Kopfzeilen X-RateLimit-Limit 5 und X-Credits-Remaining, an fünf "
                     "Abfragen je 20 Credits weniger, HTTP 404 «Network not supported» für eine erfundene Kette ohne Abzug. Nicht "
                     "gesehen: HTTP 429 mit Schlüssel, leeres Tageskontingent.",
               kurz="Blockscout: 100'000 Credits am Tag, 20 je Abfrage (eine Seite Token-Zahlungen 30), 5 Anfragen je Sekunde. Tiefe und "
                    "Budget von krypto_geldfluss nicht ohne Grund erhöhen: Ein Lauf über viele Stationen kostet Hunderte Abfragen.")),
    Quelle("TRON (TronGrid)", "TRONGRID_API_KEY", "https://www.trongrid.io (Schlüssel in der Konsole, Preis nicht belegt)", (),
           "TRON samt USDT: Guthaben, Zahlungen, Geldfluss, Sperrliste von Tether.",
           ("krypto_adresse", {"adresse": "TJmmqjb1DK9TTZbQXzRQ2AuA94z4gKAPFh"}),
           "Läuft auch ohne Schlüssel, dann stark gedrosselt oder abgewiesen: Der Anbieter sichert den Zugang ohne Schlüssel nicht "
           "zu. Für Geldflüsse über viele Stationen braucht es den Schlüssel. Auch mit Schlüssel gelten eine Grenze je Sekunde und "
           "ein Tageskontingent.",
           auch_ohne=True,
           grenzen=Grenzen(
               rate="Der Anbieter nennt keine festen Zahlen. Beispiel auf einer älteren, im Verzeichnis nicht geführten Seite "
                    "(rate-limits-1, Stand 21.7.2026): 30 Anfragen je Sekunde, solange das Tageskontingent nicht erschöpft "
                    "ist. Ob mit oder ohne Schlüssel, sagt sie nicht. Ohne Schlüssel: 100 Credits je Sekunde, danach setzt der "
                    "Dienst 5 Sekunden aus (Wortlaut seiner Antwort vom 23.11.2026, die Seiten des Anbieters nennen keine "
                    "Zahl, die Grenze kann je IP-Adresse gelten). Das Gateway hält 0,12 Sekunden Abstand mit Schlüssel und 0,55 ohne.",
               kontingent="Tageskontingent. Die Einheit ist nicht belegt: Die Seiten sagen «daily quotas», die Antwort des "
                          "Dienstes ohne Schlüssel spricht von Credits. Höhe und Rücksetzung sind nicht belegt. Ist es aufgebraucht, bleibt laut "
                          "Anbieter nur eine sehr niedrige Rate (sein Beispiel: 1 Anfrage je Sekunde), darüber weist er ab.",
               kosten="Einheit nicht belegt (Antwort des Dienstes: Credits). Teure Endpunkte können laut Anbieter strenger "
                      "begrenzt sein. Abfragen des Gateways: krypto_adresse 2 bis 4. krypto_transaktion 2, dazu 2 je Token, "
                      "das nicht in der Liste bekannter Token steht (30 Tage im Cache). krypto_transaktionen 1 je Seite. "
                      "krypto_zuordnung 1 je TRON-Adresse (Sperrliste von Tether). krypto_geldfluss 2 bis 4 je Station, dazu "
                      "bis 8 Abfragen der Sperrliste für die wichtigsten Enden und 2 bei Start über eine Transaktion (dazu 2 "
                      "je Token dieser Transaktion, das nicht in der Liste bekannter Token steht). Was aus "
                      "dem Fall-Cache kommt, kostet nichts.",
               stand="Kein Endpunkt und keine Kopfzeilen: Die Antwort vom 28.11.2026 trägt keine Angabe zu Grenze oder Rest. Den "
                     "Stand zeigt nur die Konsole von TronGrid.",
               bei_429="Zu dicht gefragt, oder das Tageskontingent ist leer. Das Gateway wartet 6 Sekunden und fragt einmal nach. "
                       "HTTP 403 heisst Sperre oder Abweisung. Bleibt es bei HTTP 429, oder antwortet TronGrid mit HTTP 403, fragt "
                       "der Geldfluss im selben Lauf keine weitere Station und auch die Sperrliste von Tether nicht mehr: Die "
                       "Fortsetzungsstellen stehen unter «Nicht weiterverfolgt», die Adressen ohne Auskunft im Quellenstand. Ebenso "
                       "fragt krypto_zuordnung die Sperrliste im selben Aufruf für keine weitere Adresse.",
               bedingungen="Eigene Nutzungsbedingungen von TronGrid waren nicht auffindbar: nicht belegt, was für Behörden, "
                           "Speicherung und Weitergabe gilt. Vor echten Fällen die Bedingungen in der Konsole lesen. Der Anbieter "
                           "sieht mit dem Schlüssel jede abgefragte Adresse und Transaktion.",
               beleg="developers.tron.network: reference/rate-limits (Stand 14.10.2026), reference/rate-limits-1 (Stand "
                     "21.7.2026, im Verzeichnis nicht geführt), reference/select-network (8.9.2026), docs/trongrid "
                     "(20.10.2026): gelesen am 28. und 30.11.2026. www.trongrid.io und /price ohne Browser nicht lesbar. Am echten Dienst gesehen: ohne Schlüssel am "
                     "23.11.2026 (HTTP 429 mit dem genannten Wortlaut). Am 13.11.2026 ohne Schlüssel live geprüft, ein 429 ist dafür "
                     "nicht belegt. Mit Schlüssel am 16. und 28.11.2026 (Antworten ohne Kopfzeilen zu Drossel oder Kontingent, ein "
                     "gelungener Leseaufruf an den USDT-Vertrag). Nicht gesehen: HTTP 403, ein gescheiterter Leseaufruf.",
               kurz="TronGrid: Grenze je Sekunde und Tageskontingent, Zahlen nicht belegt. Meldet ein Lauf Drossel oder Abweisung, "
                    "nicht sofort wiederholen: später an derselben Stelle fortsetzen.")),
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
    Quelle("Etherscan", "ETHERSCAN_API_KEY", "https://etherscan.io/apidashboard (kostenlos)", ("etherscan_kontingent",),
           "Weitere Ketten der Ethereum-Familie (Polygon, Arbitrum) und Gegenprüfung von Ethereum-Transaktionen.",
           ("etherscan_kontingent", {}),
           "Kostenloser Schlüssel: 100'000 Credits am Tag, nur ausgewählte Ketten. Gnosis, Base, BNB Smart Chain und Optimism "
           "verlangen bei Etherscan ein bezahltes Abo. Die Testabfrage liest das Kontingent (1 Credit). Die Bedingungen lizenzieren die "
           "Pakete Free, Lite und Standard nur für «Personal & Research use» und verlangen bei jeder Weitergabe von Ergebnissen die "
           "Angabe «Powered by Etherscan.io APIs»: vor echten Fällen klären.",
           nennung=("Powered by Etherscan.io APIs", "https://etherscan.io"),
           grenzen=Grenzen(
               rate="Kostenloser Schlüssel laut Anbieter: 3 Anfragen je Sekunde, je Konto über alle seine Schlüssel. Das Gateway hält "
                    "0,4 Sekunden Abstand.",
               kontingent="Kostenloser Schlüssel: 100'000 Credits je Tag, zurückgesetzt um 00:00 UTC (am 28.11.2026 an der "
                          "Restzeit gesehen, vom Anbieter nicht genannt). Seit 3.11.2026 sperrt der "
                          "Anbieter laut eigener Angabe Anfragen über dem Tageskontingent. Auf Arbitrum teilen sich laut Anbieter "
                          "alle kostenlosen Schlüssel einen gemeinsamen Topf.",
               kosten="Was eine Abfrage kostet, nennt der Anbieter nicht: nicht belegt. Gesehen am 28.11.2026: etherscan_kontingent "
                      "kostet selbst 1 Credit (zwei Abfragen hintereinander: 1, dann 2 verbraucht). Nach einer abgelehnten "
                      "Abfrage auf Optimism, einer beantworteten auf Arbitrum und einer dritten Kontoabfrage standen 4 Credits da, "
                      "nicht 5: Welche Abfrage nichts kostete, ist nicht belegt. Eine Adresse oder Transaktion braucht mehrere "
                      "Abfragen. Was aus dem Fall-Cache kommt, kostet nichts.",
               stand="etherscan_kontingent: verbrauchte und freie Credits, Obergrenze, Zeit bis zur Rücksetzung.",
               bei_429="Etherscan meldet Abweisungen im Antwortkörper (status 0, NOTOK). Einen HTTP-Status nennt der Anbieter "
                       "nicht, gesehen ist HTTP 200 bei der Ablehnung einer Kette. «Max rate limit reached» (zu dicht "
                       "gefragt) und «timeout occurred or server too busy» (laut Anbieter meist eine zu grosse Abfrage, Abhilfe: "
                       "enger fragen, sonst Überlast) erkennt das Gateway nur in einer Antwort mit HTTP 200: Dann wartet es "
                       "1,5 Sekunden und fragt einmal nach (nicht bei etherscan_kontingent). Käme eine Abweisung mit HTTP "
                       "429, gilt der Weg wie bei anderen Quellen. Beginnt die Meldung mit «Free API access is not supported "
                       "for this chain», ist die "
                       "Kette nicht im Paket: Das Gateway fragt Etherscan für sie bis zum Neustart nicht mehr und hält die "
                       "ausgelassene Abfrage im Protokoll fest, wo Etherscan der einzige Weg ist (Gegenprüfung, Ketten ohne "
                       "Blockscout). Als blosser Ersatz für Blockscout wird es für diese Kette nicht mehr gefragt, ohne eigenen "
                       "Eintrag: Die Abfrage läuft über Blockscout, und war Blockscout im selben Abruf gestolpert, fragt das Gateway "
                       "es einmal neu. «Community Free API limit reached»: gemeinsamer Topf leer, nicht wiederholen.",
               bedingungen="API-Bedingungen vom 1.10.2026: Free, Lite und Standard nur für «Personal & Research use», nicht für oder "
                           "zugunsten einer Organisation. Behörden sind nicht genannt. Bei jeder Weitergabe von Daten oder daraus "
                           "abgeleiteten Ergebnissen (auch «report» und «analysis») ist die Angabe «Powered by Etherscan.io APIs» "
                           "Pflicht. Rohdaten dürfen nicht weiterverteilt werden.",
               beleg="docs.etherscan.io (rate-limits, getapilimit, common-error-messages, changelog), etherscan.io/api/pricing, "
                     "API-Bedingungen: gelesen am 28.11.2026, nachgeprüft am 30.11.2026. Am echten Dienst gesehen am 28.11.2026: getapilimit (100'000 Credits "
                     "je Tag, die Abfrage selbst kostet 1 Credit, Rücksetzung um 00:00 UTC), die Ablehnung für Optimism im "
                     "Wortlaut, eine Abfrage auf Arbitrum. Nicht gesehen: Drossel, Überlast, leerer Topf, leeres Tageskontingent.",
               kurz="Etherscan: 100'000 Credits am Tag, nur Ethereum, Polygon und Arbitrum im kostenlosen Paket. Lehnt Etherscan "
                    "eine Kette ab, sagt die Meldung, ob Blockscout sie bedient oder ob es eine Lücke ist.")),
    Quelle("Tronscan", "TRONSCAN_API_KEY", "https://docs.tronscan.org/getting-started/api-keys (kostenlos)", (),
           "Namen von Börsen und Diensten für TRON-Adressen, Risikohinweise.",
           ("krypto_zuordnung", {"adressen": ["TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"], "quellen": ["tronscan"]}),
           "Ohne diesen Schlüssel endet eine Verfolgung auf TRON bei «Sammeladresse, Dienst unbekannt». Grenzen und aktuelle "
           "Bedingungen des Anbieters liessen sich nicht lesen. Die Nutzungsbedingungen vom 4.1.2022 verlangen für fremde "
           "Anwendungen eine schriftliche Zustimmung: vor echten Fällen klären.",
           grenzen=Grenzen(
               rate="Nicht belegt: Die Seiten des Anbieters zur Schnittstelle liessen sich nicht lesen. Das Gateway hält 0,3 "
                    "Sekunden Abstand.",
               kontingent="Nicht belegt.",
               kosten="krypto_zuordnung, krypto_geldfluss und krypto_adresse: 2 Abfragen je neue TRON-Adresse (Name, "
                      "Risikohinweise). krypto_adresse fragt die Adresse selbst und, wo es eine gibt, die Adresse der "
                      "Erstfinanzierung: 2 bis 4 Abfragen. Was aus dem Fall-Cache kommt, kostet nichts (24 Stunden).",
               stand="Kein Endpunkt und keine Kopfzeilen: Die Antwort vom 28.11.2026 trug keine Angabe zu Grenze oder Rest.",
               bei_429="Nicht belegt. Das Gateway wartet 6 Sekunden und fragt einmal nach. Fallen die Risikohinweise aus, steht das "
                       "im Quellenstand («Tronscan (Risikohinweise)»).",
               bedingungen="Einzige lesbare Fassung: Terms of Service vom 4.1.2022. Sie verlangt für fremde Anwendungen eine "
                           "vorgängige schriftliche Zustimmung, erlaubt Auszüge nur mit Quellenangabe und Verweis auf das Original "
                           "und gibt keine Gewähr für die Angaben, also auch nicht für Etiketten. Keine Regel für Behörden.",
               beleg="static.tronscan.org (Terms of Service als PDF): gelesen am 28.11.2026. Nicht lesbar: docs.tronscan.org, "
                     "support.tronscan.org, tronscan.org. Am echten Dienst gesehen am 16.11.2026: Beide Endpunkte antworten mit "
                     "dem kostenlosen Schlüssel. Am 28.11.2026: eine Abfrage mit HTTP 200, ohne Kopfzeilen zu Drossel oder "
                     "Kontingent.",
               kurz="Tronscan: Grenzen unbekannt. Je TRON-Adresse zwei Abfragen, ein Etikett ist eine Angabe ohne Gewähr.")),
    Quelle("Chainabuse", "CHAINABUSE_API_KEY", "https://www.chainabuse.com (Profil, API-Schlüssel)", (),
           "Betrugsmeldungen Geschädigter zu einer Adresse.",
           ("krypto_zuordnung", {"adressen": ["12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"], "quellen": ["chainabuse"], "meldungen": True}),
           "Das kostenlose Kontingent ist laut Anbieter sehr klein: 10 Aufrufe im Monat, je Aufruf höchstens 50 Meldungen. Der "
           "Dienst meldete am 30.11.2026 in seinen Kopfzeilen einen anderen Stand, dessen Bedeutung er nicht dokumentiert. Wird "
           "nur auf ausdrücklichen Wunsch gefragt. Die Nutzungsbedingungen lizenzieren nur «personal, non-commercial use». Für Strafverfolgung gibt es "
           "einen eigenen Zugang auf Anfrage (chainabuse.com/partner-contact).",
           test_knapp="kostet einen der laut Anbieter 10 Aufrufe im Monat",
           grenzen=Grenzen(
               rate="Für den Schlüssel aus dem Profil nicht belegt. Das Gateway hält 1 Sekunde Abstand.",
               kontingent="Schlüssel aus dem Profil laut Dokumentation: 10 Aufrufe im Monat, je Aufruf höchstens 50 Meldungen. Am "
                          "30.11.2026 meldete der Dienst ratelimit-limit 750 und ratelimit-remaining 500, Rücksetzung am "
                          "16.12.2026 um 10:11:15 UTC (nicht am Monatsanfang). Was diese Zahlen zählen und nach welcher Regel "
                          "zurückgesetzt wird, sagt Chainabuse nicht: Bis das geklärt ist, mit 10 Aufrufen im Monat rechnen.",
               kosten="krypto_zuordnung mit meldungen: 1 Aufruf je Adresse. Eine Antwort gilt im Fall sieben Tage und kostet in "
                      "dieser Zeit nichts: Etikett und Quellenstand nennen dann, von wann sie stammt, ohne Meldung und damit ohne "
                      "Etikett die Zeile der Adresse (aus_fall_cache). Ob abgewiesene Aufrufe zählen, ist nicht belegt.",
               stand="Kein Endpunkt. Die Antwort vom 30.11.2026 trug ratelimit-limit, ratelimit-remaining, ratelimit-reset und "
                     "retry-after (Sekunden bis zur Rücksetzung, auch bei HTTP 200). Das Gateway schreibt sie ins Protokoll. "
                     "Ihre Einheit ist nicht dokumentiert.",
               bei_429="Laut Anbieter überschrittene Rate («You have exceeded your rate limit»). Welcher Status bei leerem "
                       "Kontingent kommt, ist nicht dokumentiert (403 oder 429). Das Gateway wiederholt nicht und fragt nach "
                       "einer Abweisung (HTTP 401, 403 oder 429) im selben Vorgang keine weitere Adresse: Sie gelten als nicht geprüft, stehen so im Protokoll "
                       "und im Ergebnis je Adresse unter nicht_geprueft. Antworten, die im Fall schon liegen, zeigt es trotzdem.",
               bedingungen="Nutzungsbedingungen vom 20.1.2025: Lizenz «solely for your personal, non-commercial use», keine Gewähr "
                           "für die Richtigkeit. Für Strafverfolgung nennt der Anbieter einen eigenen Zugang auf Anfrage. "
                           "Betreiber ist TRM Labs.",
               beleg="chainabuse.readme.io (Request limits and rate, Get Reports, Law Enforcement Partners), "
                     "docs.trmlabs.com/guides/chainabuse (Error handling, Authentication), Nutzungsbedingungen: gelesen am "
                     "30.11.2026, Datenschutzerklärung am 28.11.2026. Am echten Dienst gesehen am 30.11.2026 (eine Abfrage): "
                     "HTTP 200 mit ratelimit-limit 750, ratelimit-remaining 500, ratelimit-reset 16.12.2026 10:11:15 UTC, "
                     "retry-after 1389741. Nicht gesehen: HTTP 429, leeres Kontingent.",
               kurz="Chainabuse: laut Anbieter 10 Aufrufe im Monat, der Dienst meldet einen eigenen Stand (Kopfzeilen im "
                    "Protokoll). Einer je Adresse: nur die wichtigsten Adressen fragen, nie eine ganze Liste.")),
    Quelle("Iknaio GraphSense", "IKNAIO_API_KEY", "https://iknaio.com/packages (Antragsteller werden geprüft)", (),
           "Etiketten und Cluster für Bitcoin, Ethereum und TRON aus der Analyseplattform GraphSense.",
           ("krypto_zuordnung", {"adressen": ["12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"], "quellen": ["iknaio"]}),
           "Nicht geprüft: Für diesen Dienst lag nie ein Schlüssel vor. Drei Pakete (Free für geprüfte Nutzer, Professional, "
           "Institutional für Behörden), alle mit API-Zugang. Grenzen nennt der Anbieter nicht. Die Bedingungen untersagen, den "
           "Zugang Dritten zu geben und Daten zu veröffentlichen: vor echten Fällen klären, ob Fallakte und Rapport gedeckt sind.",
           grenzen=Grenzen(
               rate="Nicht dokumentiert. Das Gateway hält 0,3 Sekunden Abstand.",
               kontingent="Nicht dokumentiert.",
               kosten="krypto_zuordnung, krypto_geldfluss und krypto_adresse: je Adresse 1 Abfrage, bei Bitcoin 2 (Etiketten, "
                      "Cluster). krypto_adresse fragt die Adresse selbst und, auf Ethereum und TRON, die Adresse der Erstfinanzierung, "
                      "wo es eine gibt. Was aus dem Fall-Cache kommt, kostet nichts (24 Stunden). Was der Anbieter je Abfrage zählt, "
                      "ist nicht dokumentiert.",
               stand="Kein Endpunkt und keine Kopfzeilen dokumentiert.",
               bei_429="Nicht dokumentiert. Das Gateway wartet 6 Sekunden und fragt einmal nach. Bei Störung antwortet der Dienst "
                       "laut Anbieter mit HTTP 503 und Retry-After 5 oder 30: Das Gateway wartet so lange, wie Retry-After verlangt (mindestens 2, höchstens "
                       "30 Sekunden), und fragt einmal nach. Verlangt die Quelle mehr oder nennt sie eine unlesbare Zeit, fragt es nicht nach.",
               bedingungen="Terms & Conditions vom 18.6.2026, österreichisches Recht: automatischer Zugriff nur über die API. "
                           "Untersagt sind unter anderem das Veröffentlichen der Daten und der Zugang für Dritte. Ein Platz je "
                           "Person in den Paketen Free und Professional. Keine Klausel für Behörden, keine Pflicht zur "
                           "Quellenangabe. Der Schlüssel hängt an einem geprüften Konto.",
               beleg="iknaio.com/packages, iknaio.com/tcs, graphsense-lib auf GitHub (README, Client-Doku, CHANGELOG): gelesen am "
                     "28.11.2026. Am echten Dienst gesehen am 28.11.2026: GET /stats antwortet auf "
                     "beiden Rechnernamen (api.iknaio.com, api.ikna.io) ohne Schlüssel mit HTTP 401. Die Dokumentation "
                     "(/docs, /openapi.json) ist offen (30.11.2026). Nicht geprüft: jede Abfrage mit Schlüssel, auch der Pfad …/cluster.",
               kurz="Iknaio: Grenzen unbekannt, nie mit Schlüssel am echten Dienst geprüft. Antworten als ungeprüfte Angabe Dritter "
                    "behandeln."))
)

def abfrage_werkzeuge(werkzeuge) -> tuple[str, ...]:
    """Die Werkzeuge einer Quelle, die bei ihr etwas abfragen: alle ausser denen, die nur den Stand des Kontingents lesen. Leer
    heisst: Die Quelle hat kein eigenes Werkzeug zum Abfragen, sie wird über ein gebündeltes gefragt (ip_einordnung, krypto_…).
    Wer das wissen will, fragt hier und nicht «hat sie Werkzeuge?»: ipapi.is und Etherscan haben eines für den Stand und werden
    trotzdem gebündelt gefragt."""
    return tuple(w for w in werkzeuge if not w.endswith("_kontingent"))


def kontingent_werkzeuge(werkzeuge) -> tuple[str, ...]:
    """Die Werkzeuge einer Quelle, die nur den Stand ihres Kontingents lesen."""
    return tuple(w for w in werkzeuge if w.endswith("_kontingent"))


def nennungen(quellen) -> list[tuple[str, str, str]]:
    """Quellenangaben, die Anbieter verlangen, für die genannten Quellen eines Falls: (Quelle, Wortlaut, Adresse)."""
    namen = {str(q) for q in quellen if q}
    return [(q.name, *q.nennung) for q in QUELLEN if q.nennung and q.name in namen]


def nennungen_html(quellen) -> str:
    """Dieselben Angaben als Absatz für Rapport und Datenblätter. Leer, wenn keine der Quellen eine Angabe verlangt. Die Adresse
    steht als Text da, nicht als Verweis: Rapport und Datenblätter führen nirgends nach aussen, und das bleibt so."""
    from html import escape
    zeilen = [f"{escape(text)} ({escape(adresse.split('//', 1)[1])})" for _, text, adresse in nennungen(quellen)]
    return ("<p class='klein'><b>Quellenangaben nach den Bedingungen der Anbieter:</b> " + "; ".join(zeilen) + ".</p>") if zeilen else ""


# Ergebnisse, bei denen eine Quelle etwas geliefert hat: einen Treffer, oder die Auskunft, dass sie nichts führt
MIT_ERGEBNIS = ("ok", "kein_treffer")


def quellen_mit_ergebnis(eintraege) -> list[str]:
    """Die Quellen der Protokolleinträge, von denen etwas kam (Ergebnis ok oder kein_treffer), in der Reihenfolge der Einträge.
    Eine gescheiterte, abgelehnte oder nicht ausgeführte Abfrage hat nichts geliefert: Wer nur so gefragt wurde, ist keine
    Quelle des Dokuments."""
    return [str(e["quelle"]) for e in eintraege if isinstance(e, dict) and e.get("quelle") and e.get("ergebnis") in MIT_ERGEBNIS]


def nennungen_fuer(eintraege) -> str:
    """Der Absatz mit den Quellenangaben für ein Dokument, das auf diesen Protokolleinträgen beruht (Rapport, Datenblätter).
    Genannt wird ein Anbieter nur, wenn mindestens ein Eintrag von ihm ein Ergebnis hat: Ist jede Abfrage bei ihm gescheitert,
    stammt keine Angabe von ihm, und eine Herkunftsangabe träfe nicht zu."""
    return nennungen_html(quellen_mit_ergebnis(eintraege))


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
    # Im Protokoll stehen die beiden Schnittstellen mit eigenem Namen. Ohne sie blieb die Pflichtquelle bis zum 29.11.2026 nach jeder
    # gelungenen Abfrage «offen», und der Rapport meldete «im Fall nie abgefragt»
    "RapidAPI Telegram": Vorgabe(("konto",), einmal=True, im_protokoll=("RapidAPI Telegram Channel", "RapidAPI Telegram Scraper")),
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


# Werkzeuge des Gateways, die keine Quelle fragen, sondern die Fall-DB des Arbeitsplatzes (gateway/falldb.py): Abgleich mit
# anderen Fällen, ohne Abfrage nach aussen. Wie fall_status gehören sie zu keiner Quelle und haben keinen Schalter
EIGENE_WERKZEUGE = ("fall_bezuege", "fall_suche")


def alle_werkzeuge() -> set[str]:
    """Alle Werkzeuge des Gateways ausser fall_status: die der Quellen und die eigenen (Fall-DB)."""
    return {w for q in QUELLEN for w in q.werkzeuge} | set(EIGENE_WERKZEUGE)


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

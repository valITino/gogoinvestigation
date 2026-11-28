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
               stand="spur_kontingent. Dazu steht der Rest bei jeder Abfrage im Protokoll (Kopfzeile x-balance-remaining).",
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
           "Ist die IP der Ausgang eines VPN, Proxys oder des Tor-Netzes? Betreiber des Dienstes, erste und letzte Sichtung, 60 Tage Historie.",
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
           "Betreiber urlscan GmbH, Deutschland. Die Testabfrage liest nur das Kontingent und kostet nichts. Eingereicht wird "
           "ausschliesslich mit der Sichtbarkeit «private». Das kostenlose Konto durchsucht die Scans der letzten 365 Tage. Die "
           "Nutzungsbedingungen vom 22.7.2020 nennen nur «personal, non-commercial use»: vor echten Fällen beim Anbieter klären.",
           freigabe={"urlscan_einreichen": "aktiv"},
           grenzen=Grenzen(
               rate="Je Aktion feste Fenster je Minute, Stunde und Tag. Kostenloses Konto: 120 Suchen, 120 Abrufe und 5 private "
                    "Scans je Minute. Das Gateway hält 1,1 Sekunden Abstand.",
               kontingent="Kostenloses Konto: 1'000 Suchen, 10'000 Abrufe und 50 private Scans je Tag (je Stunde 1'000, 5'000 und 50). "
                          "Das Tagesfenster endet um 00:00 UTC, das Stundenfenster zur vollen Stunde. Oberfläche und API zählen zusammen.",
               kosten="urlscan_suche: 1 Suche. urlscan_ergebnis: 1 Abruf, Seitentext und Bildschirmfoto zählen nicht. "
                      "urlscan_kontingent: nichts. urlscan_einreichen: 1 Suche und 1 privater Scan. Eine abgelehnte Suche (HTTP 400) "
                      "zählt nicht. Ein Ergebnis aus dem Fall-Cache kostet nichts (Suche 6 Stunden, fertiges Ergebnis 30 Tage).",
               stand="urlscan_kontingent: je Aktion und Fenster Grenze, Verbrauch, Rest und Ende des Fensters. Dazu steht bei jeder "
                     "Suche und jedem Abruf das knappste Fenster im Protokoll (Kopfzeilen X-Rate-Limit-…).",
               bei_429="Ein Fenster der Aktion ist voll. Die Sekunden bis zu seinem Ende nennt urlscan.io in X-Rate-Limit-Reset-After. "
                       "urlscan_ergebnis wartet bis 30 Sekunden und fragt einmal nach, sonst nennt die Meldung die Wartezeit. Eine "
                       "Antwort 429 war in der Prüfung nie zu sehen.",
               bedingungen="Die Nutzungsbedingungen vom 22.7.2020 erlauben nur «personal, non-commercial use» und verbieten Weitergabe "
                           "und systematisches Sammeln. Die Hilfeseite nennt Untersuchungen und Berichte im Allgemeinen in Ordnung. Zu "
                           "Behörden steht nichts. Der Anbieter sieht je Schlüssel Zahl der Aufrufe, letzte IP-Adresse und letzten "
                           "User-Agent. Eine private Einreichung sehen nur das eigene Konto und sein Team.",
               beleg="docs.urlscan.io (api-rate-limits, quickstart, error-codes, visibility), urlscan.io/pricing, /terms: gelesen am "
                     "23.11.2026. Am echten Dienst gesehen am 16. und 28.11.2026: Fenster und Grenzen des Kontos, Kopfzeilen, "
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

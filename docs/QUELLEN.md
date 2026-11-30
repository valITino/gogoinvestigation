# Quellen im Einzelnen

Für jede Quelle: was abgefragt wird, was der Anbieter dabei erfährt, und worauf sich die Einbindung stützt.
Die Liste, aus der Gateway, Einrichtung und Selbsttest lesen, ist `gateway/quellen.py`.

**Zur Verlässlichkeit dieser Angaben.** Die Spalte «Stand» sagt, was gegen den echten Dienst gelaufen ist und
wann. «Geprüft» heisst: Das Werkzeug wurde über das Gateway aufgerufen, und die gekürzte Antwort wurde Feld für
Feld mit der Rohdatei verglichen (Fallakte `SELBSTTEST`). «Nicht geprüft» nennt den Grund. Die Antwortformen der
geprüften Dienste stehen als Vorlagen in `tools/_vorlagen.py`, die Selbsttests laufen dagegen.
`python3 tools/pruefen.py --live` prüft jede eingerichtete Quelle mit einem harmlosen Testwert. Schlägt eine fehl,
steht die Antwort des Anbieters in `faelle/SELBSTTEST/rohdaten/`, und der Endpunkt lässt sich in der genannten
Datei anpassen.

**Eine Quelle ausschalten.** Wer eine Quelle an seinem Arbeitsplatz nicht fragen will oder darf, schaltet sie aus: in
der Oberfläche auf der Seite «Quellen», oder mit `OSINT_QUELLEN_AUS` in `.env` (Namen aus der ersten Spalte, durch
Komma getrennt). Das Gateway führt ihre Werkzeuge dann nicht aus, ein gebündeltes Werkzeug lässt sie aus und sagt es,
und ihr Schlüssel bleibt stehen. Einen Schalter haben 20 der 28 Quellen. Welche acht keinen haben und warum, steht in
[docs/OBERFLAECHE.md](OBERFLAECHE.md#quellen-verwalten).

## Über das Gateway

| Quelle | Werkzeug | Abfrage | Stand |
|---|---|---|---|
| Shodan | `shodan_host` | `GET api.shodan.io/shodan/host/{ip}` | geprüft am 16.11.2026 (8.8.8.8, 1.1.1.1) |
| | `shodan_dns` | `GET api.shodan.io/dns/domain/{domain}`, ab Seite 2 mit `page` | nicht prüfbar mit einem kostenlosen Konto: HTTP 403 «Requires membership or higher to access». Die Antwortform ist nicht gesehen, sie steht nach der Referenz in der Vorlage (Seiten zu 100 Einträgen, Feld `more`). |
| | `shodan_suche` | `GET api.shodan.io/shodan/host/count` oder `/search` | Zählen mit Verteilung geprüft am 16.11.2026 (geht mit kostenlosem Konto). Die Trefferliste (`/search`) ist nicht geprüft, sie kostet Query-Credits. |
| | `shodan_kontingent` | `GET api.shodan.io/api-info` | geprüft am 28.11.2026 mit dem kostenlosen Konto der Prüfumgebung: Paket «oss», 0 Query-Credits. Mit einer Membership nicht gesehen. |
| Shodan InternetDB | `shodan_internetdb` | `GET internetdb.shodan.io/{ip}` | geprüft am 16.11.2026 |
| VirusTotal | `virustotal_ip`, `_domain`, `_datei`, `_url` | `GET www.virustotal.com/api/v3/{ip_addresses,domains,files,urls}/{id}` | geprüft am 16.11.2026 (8.8.8.8, example.com, Hash der EICAR-Testdatei, `https://example.com/`) |
| | `virustotal_beziehungen` | `GET …/{sammlung}/{id}/{beziehung}` | geprüft am 16.11.2026 mit `resolutions` einer Domain. Andere Beziehungen sind nicht geprüft. Welche jeder Schlüssel bekommt, nennt die Beschreibung des Werkzeugs je Typ (Stand der Dokumentation 23.11.2026), die übrigen verlangen VT Enterprise. |
| | `virustotal_kontingent` | `GET …/users/{Schlüssel}/overall_quotas`. Der Schlüssel steht im Pfad und im Protokoll als `***` | geprüft am 28.11.2026 mit dem öffentlichen Schlüssel: 240 je Stunde, 500 je Tag, 15'500 je Monat. |
| Spur | `spur_kontext` | `GET api.spur.us/v2/context/{ip}`, mit Datum `?dt=JJJJMMTT`, Kopfzeile `Token` | nicht geprüft, kein Schlüssel. Endpunkt und Lesart nach docs.spur.us (gelesen am 28.11.2026). |
| | `spur_kontingent` | `GET api.spur.us/status` | nicht geprüft, kein Schlüssel. Antwortform nach dem Beispiel der Dokumentation. |
| AbuseIPDB | `abuseipdb_pruefen`, `_meldungen` | `GET api.abuseipdb.com/api/v2/check` (mit `verbose`) und `/reports` (`perPage=100`), Kopfzeile `Key` | geprüft am 16.11.2026 (8.8.8.8, 1.1.1.1). Am 28.11.2026 gesehen: Grenze und Rest des Tageskontingents kommen bei jeder Antwort als Kopfzeilen. `/reports` ist laut Anbieter eine offene Beta, mit 100 je Seite nicht gesehen. |
| proxycheck.io | `ip_einordnung` | `GET proxycheck.io/v3/{ip}?key=…&tag=0&ver=24-June-2026`, mit Tatzeit in den letzten 60 Tagen zusätzlich `days` und `history=1` | geprüft am 16.11.2026 (8.8.8.8, 1.1.1.1, ein öffentlich gelisteter Tor-Ausgang), mit und ohne Historie. Am 28.11.2026 mit der festgelegten Fassung `ver` (8.8.8.8). Die Antwort weicht von der Dokumentation ab, siehe [Hinweise](#hinweise-je-quelle). Ein gelöschter Eintrag ohne heutige Erkennung ist nicht gesehen. |
| ipapi.is | `ip_einordnung` | `POST api.ipapi.is` mit `{"q": ip, "key": …}` | geprüft am 16.11.2026 mit Schlüssel (dieselben drei Adressen) und einmal ohne (gekürzte Antwort). Das Objekt `vpn` trug keine der Adressen: Es steht nach der Dokumentation in der Vorlage. |
| | `ipapi_kontingent` | `GET ipapi.is/app/api/account?key=…` | geprüft am 28.11.2026: Paket, Grenze je Tag (1'000), Verbrauch von heute. Zwei Abfragen hintereinander änderten den Verbrauch nicht. Der Schlüssel steht hier in der Adresse und die Antwort nennt die E-Mail-Adresse des Kontos: Im Protokoll und in der Rohdatei steht dafür `***`. |
| RIPEstat | `ip_einordnung` | `GET stat.ripe.net/data/{network-info, prefix-overview, whois, abuse-contact-finder}/data.json`, mit Tatzeit auch `routing-history` und `historical-whois` | alle sechs Aufrufe geprüft am 16.11.2026, an einem Netz der RIPE-Datenbank und an zweien bei ARIN und APNIC |
| urlscan.io | `urlscan_suche` | `GET urlscan.io/api/v1/search/?q=…&size=`, Kopfzeile `API-Key` | geprüft am 16.11.2026: Domain, URL, IP, AS, SHA-256 (fünf Suchen). Am 28.11.2026: 397 Treffer, einer gezeigt, `has_more: false`; ein unlesbarer Suchausdruck (HTTP 400, zählt nicht zum Kontingent) |
| | `urlscan_ergebnis` | `GET urlscan.io/api/v1/result/{uuid}/`, `/dom/{uuid}/`, `/screenshots/{uuid}.png` | geprüft am 16.11.2026 an einem öffentlichen Scan von example.com: Ergebnis, Seitentext, Bildschirmfoto (PNG, 1600 × 1200). Am 28.11.2026 an einem öffentlichen Scan von iana.org: Der Abruf kostet 1 «retrieve», Seitentext und Bildschirmfoto zählen nicht. Ein Scan mit Urteil «bösartig», einer, der noch läuft (HTTP 404), und ein gelöschter (HTTP 410) sind nicht gesehen. |
| | `urlscan_kontingent` | `GET urlscan.io/api/v1/quotas/` | geprüft am 16. und 28.11.2026: kostet nichts, nennt je Fenster das Ende (`reset`), sobald darin etwas verbraucht ist |
| | `urlscan_einreichen` | `POST urlscan.io/api/v1/scan/` mit `{"url": …, "visibility": "private"}` | nicht geprüft (aktive Massnahme). Antwortform nach der Dokumentation. |
| urlquery | `urlquery_suche`, `_reputation` | `GET api.urlquery.net/public/v1/search/reports/`, `/reputation/check/`, Kopfzeile `x-apikey` | geprüft am 16.11.2026. Die Suche fragt Felder ab, siehe [Hinweise](#hinweise-je-quelle). |
| | `urlquery_bericht` | `GET …/report/{id}` | geprüft am 16.11.2026 an einem öffentlichen Bericht: Alarme, Aufrufe, Hosts. Ein Bericht mit heruntergeladenen Dateien (`artifacts.files`) kam nicht vor. |
| | `urlquery_status`, `_einreichen` | `GET …/submit/status/{id}`, `POST …/submit/url` | nicht geprüft: Beides setzt eine Einreichung voraus, und die ist eine aktive Massnahme. Eine erfundene Kennung beantwortet der Dienst mit HTTP 400. |
| Wayback Machine | `wayback_verlauf` | `GET web.archive.org/cdx/search/cdx` | nicht prüfbar aus der Prüfumgebung vom 16.11.2026: Die Verbindung zu `web.archive.org` brach jedes Mal ab. Endpunkte nach der Dokumentation der CDX-Schnittstelle. |
| | `wayback_abruf` | `GET web.archive.org/web/{zeit}id_/{url}` | wie oben |
| | `wayback_sichern` | `GET web.archive.org/save/{url}` | nicht geprüft (aktive Massnahme) |
| Web-Check | `webcheck_passiv` | `GET {WEBCHECK_URL}/api/{prüfung}?url=` | geprüft am 16.11.2026 auf einem GitHub-Runner (Workflow «Web-Check live», Abbild vom 15.11.2026): Zwölf der 13 Prüfungen lieferten für example.com ein Ergebnis, `shodan` fehlt in der Instanz der Schlüssel. Hinter einem Proxy gesehen: Der Container startet, das Gateway erreicht die Instanz, die Prüfungen scheitern und das Gateway sagt es. Siehe [Hinweise](#hinweise-je-quelle). |
| | `webcheck_aktiv` | wie oben | nicht geprüft (aktive Massnahme) |
| ransomware.live | `ransomware_aktuell`, `_opfer`, `_gruppe`, `_iocs` | API PRO: `api-pro.ransomware.live/{victims/recent, victims/search?q=, victims/?group=, victims/?country=, groups/{g}, iocs/{g}}`, Kopfzeile `X-API-KEY` | alle sechs Pfade geprüft am 16.11.2026 |
| | | API v2: `api.ransomware.live/v2/{recentvictims, searchvictims/{x}, groupvictims/{g}, countryvictims/{cc}, group/{g}}` | nicht geprüft: laut Anbieter nur für private Nutzung |
| Ahmia | `onion_sperrliste` | `GET ahmia.fi/blacklist/banned/`, Vergleich lokal | geprüft am 16.11.2026: Die Liste enthielt 60'371 Zeilen, jede ein MD5-Wert. Am 20.11.2026 (60'394 Einträge): Sieben öffentlich gelistete Leak-Seiten zweier Ransomware-Gruppen standen nicht darauf. Ein Treffer ist seither gesehen, an zwei Adressen, die mit Missbrauch nichts zu tun haben (DuckDuckGo, ProPublica). |
| Telegram | `telegram_kanal` | `GET t.me/s/{kanal}` | geprüft am 16.11.2026 mit dem Kanal `telegram` (20 Beiträge gelesen). Für `breachdetect` zeigte Telegram keine Web-Vorschau mehr, siehe [Hinweise](#hinweise-je-quelle). |
| RapidAPI | `telegram_kanalinfo` | `GET telegram-channel.p.rapidapi.com/channel/info` | nicht geprüft, kein Schlüssel. Endpunkt aus dem Quellcode von TeleGramSint. |
| | `telegram_entitaet`, `telegram_suche` | `GET telegram-scraper-api.p.rapidapi.com/entity/{fetch,search}` | nicht geprüft, kein Schlüssel. Kontoabfragen. |
| 4chan | `chan_katalog`, `chan_thread` | `GET a.4cdn.org/{board}/catalog.json`, `/thread/{nr}.json` | geprüft am 16.11.2026 |
| Mastodon | `mastodon_instanz` | `GET {instanz}/api/v2/instance`, sonst `/api/v1/instance` | geprüft am 16.11.2026 (mastodon.social, Schnittstelle v2). Der Rückfall auf v1 ist nicht geprüft. |
| | `mastodon_konto` | `GET {instanz}/api/v2/search?type=accounts` oder `/api/v1/accounts/lookup` | nicht geprüft: Kontoabfrage zu einer Person |

Ohne Abfrage nach aussen: `tools/beleg.py` trägt eine Abklärung von Hand als Beleg `X-…` ein (Quelle, Zeitpunkt,
Wortlaut, wer). Das Gateway ist daran nicht beteiligt, der Eintrag steht in `protokoll/extern.jsonl`.

Was die Prüfung vom 16.11.2026 gezeigt hat und seither behoben ist, jeweils mit Selbsttest:

- Das MCP-SDK stellt das Logging des Gateways auf INFO. `httpx` schrieb damit jede Adresse ins Log des MCP-Servers,
  bei Shodan, Etherscan und Blockscout samt Schlüssel. Im Gateway schweigt `httpx` jetzt.
- Web-Check meldet eine gescheiterte Prüfung mit HTTP 200. Das Gateway wertete sie als Treffer.
- ransomware.live: Als Zahl der Opfer stand die Länge der gekürzten Liste da (60) statt der Zahl der Quelle
  (zum Beispiel 2016). Der Steckbrief einer Gruppe las Felder, die es in der API PRO nicht gibt. Die API PRO
  wiederholt in jeder Antwort die E-Mail-Adresse des eigenen Kontos: Sie ging an den Agenten und in die Rohdatei.
- VirusTotal: Bei Beziehungen stand nur die Zahl der gelieferten Einträge da, nicht die Gesamtzahl.
- Telegram und Wayback: «nichts da» stand im Protokoll als Treffer.
- urlquery: Die Suche lief im Volltext, und der Bericht las Alarme und Dateien aus Feldern, die es nicht gibt.
- Der Sitzungs-Hook legte die Antwort jedes MCP-Servers als Beleg `X-…` in den Fall, den die Sitzung zuletzt berührt
  hatte, auch die von GitHub. Belege sind jetzt nur noch Antworten von Quellen (Robin).
- Blockscout: siehe [Blockchain](#blockchain).

## Blockchain

Die Werkzeuge `krypto_…` fragen je nach Kette verschiedene Dienste. Im Abfrageprotokoll steht der Dienst, der
tatsächlich gefragt wurde, als Werkzeug der einzelnen Abfrage `krypto_abruf`, und darüber die Auswertung des
aufgerufenen Werkzeugs. «Live geprüft» heisst: Am 13.11.2026 in GitHub Actions gegen den echten Dienst gelaufen,
ohne Schlüssel, wiederholbar mit `python3 tools/krypto_live.py`. Die Zugänge mit Schlüssel (Blockscout, TronGrid,
Etherscan, Tronscan, Chainabuse) sind am 16.11.2026 mit kostenlosen Schlüsseln geprüft, das steht bei der Zeile.

| Dienst | Wofür | Abfrage | Stützt sich auf |
|---|---|---|---|
| mempool.space, Ausweichquelle Blockstream | Bitcoin: Adresse, Transaktionen, Verbleib der Ausgänge | `GET {mempool.space,blockstream.info}/api/address/{a}`, `/address/{a}/txs`, `/tx/{id}`, `/tx/{id}/outspends` | live geprüft |
| Blockscout | Ethereum, Optimism: Adresse, Zähler, Token-Guthaben, Transaktion | `GET eth.blockscout.com/api/v2/addresses/{a}`, `/counters`, `/token-balances`, `/api/v2/transactions/{id}` | live geprüft |
| | Zahlungen einer Adresse, jüngste zuerst, 50 je Abruf | `GET …/api/v2/addresses/{a}/transactions` und `/token-transfers` mit `filter`, `type=ERC-20`, `token`, weiter mit den Angaben aus `next_page_params` | live geprüft |
| | Älteste Zahlungen einer Adresse mit über 200 Einträgen, zweiter Versuch bei sehr grossen Adressen | `GET …/api?module=account&action={txlist,tokentx}` mit `startblock` und `sort=asc` | live geprüft. Ohne Schlüssel gedrosselt: zehn Abfragen, dann rund 40 Minuten HTTP 429 (Kopfzeilen `x-ratelimit-limit: 10`, `x-ratelimit-reset` in Millisekunden). |
| | Etiketten | `GET metadata.services.blockscout.com/api/v1/metadata?addresses=…&chainId=…` | live geprüft (Ethereum) |
| | Polygon, Arbitrum, Gnosis, Base | dieselben Pfade auf `{kette}.blockscout.com` | Aus dem Rechenzentrum der Prüfung mit HTTP 403 abgewiesen. Nicht geprüft. |
| | Zugang mit `BLOCKSCOUT_API_KEY` | dieselben Pfade auf `api.blockscout.com/{chain_id}/api/v2/…` und `api.blockscout.com/{chain_id}/api?module=…`, Schlüssel als `apikey`. Frei: 100'000 Credits am Tag. Laut Anbieter kostet eine Abfrage 20 Credits, eine Seite Token-Zahlungen 30. Am 28.11.2026 gesehen: fünf Abfragen zu je 20. | Geprüft am 16.11.2026 mit einem kostenlosen Schlüssel: Ethereum, Optimism, Arbitrum und Gnosis antworten. Polygon und Base weist der Dienst mit HTTP 402 ab («Featured chain 137 requires one of the following plans: Builder, Business, Pro»). Das Gateway nennt den Grund und fragt für diese Ketten die öffentliche Instanz der Kette, danach Etherscan. Ohne Schlüssel antwortet der Zugang mit HTTP 402 und der Aufforderung, einen anzugeben. |
| | Drossel | Antwort HTTP 429. Beim Stand einer Adresse, bei einer Transaktion und in der Listenform wartet das Gateway einmal (Kopfzeile `Retry-After`, sonst sechs Sekunden; verlangt die Quelle mehr als 30, gar nicht) und fragt nach, sofern kein anderer Anbieter einspringen kann. Beim Lesen der Zahlungen über die Schnittstelle v2 (`krypto_transaktionen`, jede Station von `krypto_geldfluss`) wartet es nie und fragt nicht nach: `krypto_transaktionen` meldet den Fehlschlag, bei `krypto_geldfluss` steht die Station unter «Nicht weiterverfolgt», und der Lauf fragt keine weitere. Die Angaben der Quelle zur Drossel stehen im Protokoll. Laut Anbieter wird der Zugang je Kette ohne Schlüssel eingestellt. | live gesehen |
| Etherscan | Ketten der Ethereum-Familie, Gegenprüfung | `GET api.etherscan.io/v2/api?chainid=…&module=…&action=…`, dazu `module=proxy` für Transaktion, Quittung und Blockzeit | Geprüft am 16.11.2026 mit einem kostenlosen Schlüssel: Gegenprüfung einer Ethereum-Transaktion («stimmt überein»), Adresse und Token-Guthaben auf Polygon und Arbitrum. Gnosis und Base lehnt der Dienst im kostenlosen Paket ab («Free API access is not supported for this chain», mit HTTP 200), am 28.11.2026 ebenso Optimism. Das Gateway nennt den Grund und fragt Etherscan für eine abgelehnte Kette bis zum Neustart nicht mehr. Wo es für die Kette Blockscout gibt, läuft die Abfrage dort, und eine Gegenprüfung heisst «nicht möglich». Wo nur Etherscan gefragt werden kann (Gegenprüfung, Ketten ohne Blockscout), steht die ausgelassene Abfrage als «nicht gefragt (ausgesetzt)» im Protokoll, mit dem Beleg der Ablehnung (steht die Ablehnung in einer anderen Fallakte desselben Laufs, nur mit diesem Hinweis, ohne Nummer). BNB Smart Chain ist nicht geprüft. |
| | Kontingent des Schlüssels (`etherscan_kontingent`) | `GET api.etherscan.io/v2/api?chainid=1&module=getapilimit&action=getapilimit` | Geprüft am 28.11.2026: 100'000 Credits je Tag, Rücksetzung um 00:00 UTC. Die Abfrage kostet selbst einen Credit (zwei Abfragen hintereinander: 1, dann 2 verbraucht). |
| TronGrid | TRON: Konto, Zahlungen in TRX und Token | `GET api.trongrid.io/v1/accounts/{a}`, `/transactions`, `/transactions/trc20` | live geprüft, ohne Schlüssel am 13.11.2026 und mit Schlüssel am 16.11.2026 |
| | Transaktion, Leseaufrufe an Verträge (Sperrliste von Tether, Kürzel und Dezimalstellen fremder Token) | `POST /wallet/gettransactionbyid`, `/wallet/gettransactioninfobyid`, `/wallet/triggerconstantcontract` | live geprüft |
| OFAC | Sanktionsliste SDN mit Krypto-Adressen | `GET sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV` und `SDN_COMMENTS.CSV`, Ausweichadresse `www.treasury.gov/ofac/downloads/` | live geprüft |
| TRM Labs | Sanktionsprüfung | `POST api.trmlabs.com/public/v1/sanctions/screening`. Ohne Schlüssel laut Anbieter eine Anfrage je Sekunde, 100 am Tag, höchstens 1 KB je Anfrage. Das Gateway teilt längere Listen auf (rund 15 Adressen je Anfrage). | live geprüft. Grössere Anfragen wies der Dienst mit HTTP 413 ab. |
| Ransomwhere | bekannte Lösegeld-Adressen (Bitcoin) | `GET api.ransomwhe.re/export` | live geprüft |
| WalletExplorer | Bitcoin: Zuordnung zu benannten Diensten | `GET www.walletexplorer.com/api/1/address-lookup` | live geprüft |
| Tronscan | TRON: Etiketten, Risikohinweise | `GET apilist.tronscanapi.com/api/accountv2`, `/api/security/account/data`, Kopfzeile `TRON-PRO-API-KEY` | Geprüft am 16.11.2026: Für die Adresse einer Börse stehen `publicTag` und `addressTag` in der Antwort («Binance-Hot 2»). Ohne Etikett fehlen beide Felder ganz. Das Feld `name` ist der Name, den sich der Inhaber selbst gegeben hat, und wird nicht als Etikett gewertet. Ein Geldfluss, der bei einem so benannten Dienst endet, ist in der Prüfung nicht vorgekommen. |
| Chainabuse | Betrugsmeldungen | `GET api.chainabuse.com/v0/reports?address=`, Basic-Anmeldung mit dem Schlüssel | Geprüft am 16.11.2026 mit einer Abfrage: `count`, je Meldung `scamCategory`, `createdAt`, `checked`, `trusted`. Am 30.11.2026 eine Abfrage über das Gateway: HTTP 200 mit den Kopfzeilen `ratelimit-limit` 750, `ratelimit-remaining` 500, `ratelimit-reset` (16.12.2026) und `retry-after`. Laut Anbieter erlaubt der Schlüssel aus dem Profil 10 Aufrufe im Monat, was die Kopfzeilen zählen, dokumentiert er nicht. |
| Iknaio | GraphSense: Etiketten, Cluster | `GET api.iknaio.com/{btc,eth,trx}/addresses/{a}/tag_summary`, `/cluster`, Kopfzeile `Authorization` | nicht geprüft, kein Schlüssel. Endpunkte nach der Dokumentation von GraphSense (graphsense-lib, gelesen am 28.11.2026): Der frühere Pfad `/entity` antwortet laut Anbieter seit dem 31.10.2026 mit 404, der Cluster kommt von `/cluster`. Am 28.11.2026 antworteten `api.iknaio.com/stats` und `api.ikna.io/stats` ohne Schlüssel beide mit HTTP 401. Die Dokumentation (`/docs`, `/openapi.json`) ist ohne Schlüssel offen (30.11.2026). |
| DefiLlama | Kurs in US-Dollar, aktuell und am Stichtag | `GET coins.llama.fi/prices/{current,historical/{zeit}}/{kennung}` | live geprüft |
| Europäische Zentralbank | Referenzkurse USD und CHF je EUR | `GET data-api.ecb.europa.eu/service/data/EXR/D.USD+CHF.EUR.SP00.A` | live geprüft |

**Was die Werkzeuge daraus rechnen.** `gateway/krypto_fluss.py` beschreibt die Verfahren am Kopf der Datei: bei
Bitcoin je Zahlungsausgang mit anteiliger Zuordnung, bei Konto-Ketten in der zeitlichen Reihenfolge der Abgänge.
Die Schwellen der Mustererkennung stehen dort als Konstanten (`SAMMEL_EINGAENGE`, `SAMMEL_AUSGAENGE`,
`MISCH_GLEICHE`, in `krypto_ketten.py` `SEITE`).

**Bekannte Token.** Ein Token wird am Vertrag erkannt, nie am Namen: Jeder kann einen Token «USDT» nennen. Die
eingebaute Liste (`_BEKANNT` in `gateway/krypto_ketten.py`) führt USDT, USDC, DAI und WETH auf sieben Ketten. Jeder
Eintrag ist gegen DefiLlama geprüft (Kürzel, Dezimalstellen). Andere Token werden mit den Angaben der Quelle
geführt und als unbestätigt gekennzeichnet.

**Sanktionsliste.** Die SDN-Liste wird je Fall höchstens einmal in 24 Stunden geladen und liegt als Rohdatei in
der Fallakte (rund 6 MB). Lange Bemerkungen setzt OFAC in einer zweiten Datei fort, mitten im Wort. Das Gateway
fügt beide zusammen, bevor es Adressen sucht. Findet es in der Liste keine einzige Krypto-Adresse, wertet es das
als Störung und meldet «nicht geprüft», nicht «kein Eintrag».

### Etikettenliste: GraphSense TagPacks

Eine lokale Liste, kein Dienst. Quelle ist das Repo [graphsense/graphsense-tagpacks](https://github.com/graphsense/graphsense-tagpacks)
der Iknaio Cryptoasset Analytics GmbH und des AIT Austrian Institute of Technology (Österreich), MIT-Lizenz.
Festgelegt ist der Commit `83754852bd65b697055ae03aceb7b655eefb4259` vom 5.11.2026. Das Verzeichnis
`gateway/listen/tagpacks.json` nennt jede der 87 Dateien mit Prüfsumme, die Zahl der übernommenen Einträge und bei
jeder ausgelassenen Datei den Grund.

| Teil | Inhalt | Wo |
|---|---|---|
| Kern | 31'718 Einträge aus 61 Dateien: Börsen und ihre Reserve-Adressen, Mischdienste, Märkte, DeFi-Protokolle, Glücksspiel, Lösegeld-, Betrugs- und Phishing-Adressen, Adressen aus Einbrüchen bei Diensten | im Repo, `gateway/listen/tagpacks.csv.gz` (680 KB) |
| Massenlisten | 481'322 Einträge aus elf Dateien: Reserve-Adressen der Börse BitMEX, Adressen aus Erpresser-Spam, Mining-Adressen, CoinJoin-Adressen von Samourai | nicht im Repo (rund 12 MB). `python3 tools/listen.py laden` holt die Dateien einzeln von raw.githubusercontent.com, prüft jede gegen das Verzeichnis und legt die Tabelle unter `listen/` ab |
| Ausgelassen | 15 Dateien: zwei mit natürlichen Personen (Sanktionslisten, OFAC lädt das Gateway selbst), sechs aus Etherscan-Etiketten abgeleitete (dessen Bedingungen untersagen die Wiedergabe), zwei mit politischen Zuschreibungen, eine mit Adressen von Privatpersonen, die Beispieldatei, drei ohne Adresse einer verfolgten Kette | |

Übernommen werden Bitcoin, Ethereum und TRON. Ein Eintrag für Ethereum gilt nur auf Ethereum, nicht auf den
verwandten Ketten. Zuordnung der Kategorien: «Dienst» (dort endet eine Verfolgung, ein Editionsbegehren kann
ansetzen) ist nur `exchange`, `payment_processor` und `wallet_service`. `mixing_service` und `coinjoin` sind
Mischdienste. Trägt ein Eintrag einen Missbrauch (`ransomware`, `scam`, `phishing`, `service_hack` und weitere),
ist die Adresse nie ein Dienst, auch wenn daneben eine Kategorie steht. Alles andere bleibt ein Name ohne Folge
für die Verfolgung. Geprüft am 16.11.2026: Bau der Tabelle aus allen Dateien, Laden der Massenlisten samt
Prüfsummen, Nachschlagen bekannter Adressen. Mit Massenlisten braucht das Gateway rund 85 MB Arbeitsspeicher und
zwei Sekunden zum Einlesen, ohne sie ist beides vernachlässigbar.

Nicht eingebaut ist die Sammlung «eth-labels» (MIT-Lizenz für den Code). Ihre Daten sind nach eigener Angabe aus
der Etikettenwolke von Etherscan ausgelesen, und die Bedingungen von Etherscan untersagen genau das und die
Wiedergabe der Etiketten. Iknaio als Abfragequelle bleibt, wie bisher, eine Zugabe mit eigenem Schlüssel.

## Schlüssel und Kontingente

Jeder Schlüssel hat Grenzen: wie dicht man fragen darf (Rate), wie viel je Tag oder Monat (Kontingent), und was der Anbieter
für den Einsatz verlangt. Wer sie kennt, fragt sparsam und liest eine Absage richtig. Die Angaben stehen an einer Stelle,
im Verzeichnis der Quellen (`gateway/quellen.py`, Feld `grenzen`). Von dort kommen dieser Abschnitt
(`python3 tools/quellen_doku.py --schreiben`) und der Satz `haushalt`, den `fall_status` der Ermittlung je Quelle mitgibt.

Wie die Angaben zu lesen sind:

- **Woher sie stammen.** Aus den Unterlagen der Anbieter, gelesen an dem Tag, den die Zeile «Beleg» nennt. Recherchiert haben
  Sprachmodelle, je Schlüssel ein Auftrag mit Zitat und Fundstelle. Ein zweiter, getrennter Auftrag hat die Angaben für
  Shodan, VirusTotal, Spur, AbuseIPDB, proxycheck.io und Tronscan am 28.11.2026 an den Seiten der Anbieter nachgeprüft:
  von 44 Aussagen 42 bestätigt, eine unklar (wie weit `history=1` bei proxycheck.io zurückreicht), eine Empfehlung
  verworfen (ein Verweis auf die Seite von Tronscan im Rapport). Für die übrigen zehn Schlüssel folgte die zweite
  Prüfung am 30.11.2026: von 186 Aussagen 147 bestätigt, 6 widerlegt (berichtigt), 27 unklar (als Beobachtung mit
  Datum oder als «nicht belegt» gekennzeichnet), 6 nicht prüfbar (fünf Seiten von RapidAPI und TronGrid ohne Browser nicht lesbar, dazu die Grenze von TronGrid
  ohne Schlüssel, die nur die Antwort des Dienstes nennt). «Am echten Dienst gesehen» heisst: Eine Abfrage über das Gateway hat es gezeigt.
  Was sich nicht belegen liess, heisst «nicht belegt».
- **Für wen ein Kontingent gilt.** Je Schlüssel oder je Konto, nie je Arbeitsplatz. Wer einen Schlüssel teilt, teilt sein
  Kontingent. Was aus dem Fall-Cache kommt, kostet nichts.
- **Was das Gateway bei einer Absage tut.** Es wiederholt nie in Schleife. Ob es nach HTTP 429 einmal neu fragt, steht je
  Quelle in der Zeile «HTTP 429 heisst». Einmal neu fragt es bei Shodan, bei Drossel und Überlast von Etherscan, bei `urlscan_ergebnis`,
  bei TronGrid, Tronscan und Iknaio, und bei Blockscout für den Stand einer Adresse, für eine Transaktion und in der Listenform,
  wenn kein anderer Anbieter einspringen kann (Zahlungen über die Schnittstelle v2 fragt es nie neu). Verlangt die Quelle
  dabei mehr als 30 Sekunden Wartezeit, fragt es nicht neu. Nie neu fragt es bei VirusTotal, Spur, AbuseIPDB, proxycheck.io,
  ipapi.is, urlquery, `urlscan_suche`, ransomware.live, RapidAPI Telegram und Chainabuse: Dort meldet es die Lücke.
- **Anbieter ändern ihre Grenzen.** Vor einem grossen Fall den Stand ansehen: mit dem Werkzeug, das die Zeile «Stand sehen»
  nennt, in der Oberfläche unter «Quellen», oder im Konto beim Anbieter. In der Oberfläche gibt es den Knopf «Kontingent» bei
  Shodan und urlscan.io. Bei VirusTotal, Spur, ipapi.is und Etherscan liest die «Testabfrage» den Stand.

<!-- kontingente:anfang -->
### Shodan (`SHODAN_API_KEY`)

Werkzeuge: `shodan_host`, `shodan_dns`, `shodan_suche`, `shodan_kontingent`. Für die Ermittlung in einem Satz: 1 Anfrage je Sekunde. shodan_host und Zählen kosten nichts. shodan_dns und Trefferlisten kosten Query-Credits (Membership: 100 im Monat): vorher shodan_kontingent, zuerst zählen. Verlauf höchstens 90 Tage.

| | |
|---|---|
| Rate | 1 Anfrage je Sekunde. Das Gateway hält 1,1 Sekunden Abstand. |
| Kontingent | Query-Credits je Monat: Membership 100, API-Abos 10'000 bis unbegrenzt. Zurückgesetzt am Monatsanfang (Uhrzeit und Zeitzone nennt Shodan nicht). Kostenloses Konto: nicht belegt, der Schlüssel der Prüfumgebung hatte 0. |
| Kosten je Abfrage | shodan_host und das Zählen in shodan_suche kosten nichts. shodan_dns kostet 1 Query-Credit je erfolgreicher Abfrage und je Seite. Eine Trefferliste kostet 1 Query-Credit, sobald der Ausdruck einen Filter enthält, und 1 je weitere 100 Treffer. |
| Stand sehen | shodan_kontingent (Paket und Credits, wie Shodan sie nennt). |
| HTTP 429 heisst | Mehr als eine Anfrage je Sekunde, nicht «Kontingent leer»: Shodan verwirft nur die überzählige Anfrage. Das Gateway wartet 1,5 Sekunden und versucht es genau einmal neu. |
| Bedingungen des Anbieters | Für IP-Abfragen über die Schnittstelle nennt Shodan mindestens die Membership (einmalig 49 USD). Beobachtet am 16.11.2026: Mit kostenlosem Konto gingen shodan_host und das Zählen trotzdem, zugesichert ist das nicht. Nutzungsbedingungen (static.shodan.io/legal/terms.html, §6.7): Angaben von Shodan in eigenen Unterlagen als solche kennzeichnen. Query-Credits gelten je Konto: Wer im Browser Daten herunterlädt, verbraucht dieselben. |
| Beleg | book.shodan.io (changelog/2025-11-10, changelog/2026-10-shodan-update, developer-apis/shodan-api, behind-the-scenes/data-timeframes), developer.shodan.io/api, help.shodan.io: gelesen am 28.11.2026. shodan_kontingent am 28.11.2026 am echten Dienst gesehen (Paket «oss», 0 Credits). Preisseite und www.shodan.io/legal liessen sich nicht abrufen. |

### Shodan InternetDB (ohne Schlüssel)

Werkzeuge: `shodan_internetdb`. Für die Ermittlung in einem Satz: Kein Schlüssel, kein Kontingent, wöchentlich aktualisiert: für die erste Sichtung einer IP vor shodan_host.

| | |
|---|---|
| Rate | Stösse bis 10'000 Anfragen je Sekunde. Eine Dauergrenze nennt Shodan nicht. |
| Kontingent | Keines dokumentiert. |
| Kosten je Abfrage | Nichts, kein Schlüssel. |
| Stand sehen | Entfällt. |
| HTTP 429 heisst | Nicht dokumentiert. Das Gateway meldet die Lücke und wiederholt nicht. |
| Bedingungen des Anbieters | «It's free for non-commercial use!» Wer mit der InternetDB Geld verdient, braucht laut Shodan eine Enterprise-Lizenz. Zu Behörden sagt keine gelesene Seite etwas: Ob der eigene Einsatz darunter fällt, beurteilt der Betreiber des Arbeitsplatzes. |
| Beleg | internetdb.shodan.io, book.shodan.io/developer-apis/internetdb: gelesen am 28.11.2026. |

### VirusTotal (`VIRUSTOTAL_API_KEY`)

Werkzeuge: `virustotal_ip`, `virustotal_domain`, `virustotal_datei`, `virustotal_url`, `virustotal_beziehungen`, `virustotal_kontingent`. Für die Ermittlung in einem Satz: 4 Anfragen je Minute, 500 je Tag: jede Abfrage zählt, auch jede Beziehung. Zuerst die Indikatoren aus dem Eingangsdokument, Pivots nur gezielt. IP-Adressen und Domains, die nur die Ermittlung kennt, zuerst anderswo prüfen. Nach HTTP 429: virustotal_kontingent, nicht wiederholen.

| | |
|---|---|
| Rate | Öffentlicher Schlüssel: 4 Anfragen je Minute, jede Art von Anfrage. Das Gateway hält 15,5 Sekunden Abstand (VT_INTERVALL), je Gateway-Prozess: Mehrere Ermittlungen zugleich teilen die 4 je Minute. |
| Kontingent | Öffentlicher Schlüssel: 500 Anfragen je Tag (zurückgesetzt um 00:00 UTC) und 15'500 je Monat (am 1. um 00:00 UTC). Bei Dauerabfrage ist der Tag nach gut zwei Stunden verbraucht. Bezahlter Zugang: nach Lizenz. |
| Kosten je Abfrage | 1 Anfrage je Aufruf, auch für jede Beziehung in virustotal_beziehungen. virustotal_kontingent verbraucht kein Kontingent, zählt aber zur Minutenrate. Ob abgewiesene Anfragen zählen: nicht belegt. |
| Stand sehen | virustotal_kontingent (je Stunde, Tag und Monat: erlaubt, verbraucht, Rest). |
| HTTP 429 heisst | QuotaExceededError: Kontingent leer (Minute, Tag oder Monat), welches zeigt virustotal_kontingent. TooManyRequestsError: zu dicht gefragt. Das Gateway wiederholt bei VirusTotal nie von selbst. |
| Bedingungen des Anbieters | Der öffentliche Schlüssel ist persönlich und laut VirusTotal für nicht gewerblichen und akademischen Gebrauch («must not be used in business workflows that do not contribute new files»). «Commercial or Government use is allowed» steht nur beim bezahlten Zugang. Mehrere Konten zum Umgehen der Grenze sind untersagt. Jede abgefragte IP-Adresse und Domain wird laut VirusTotal gescannt und in den Datenbestand aufgenommen, den die Nutzer des Dienstes einsehen. |
| Beleg | docs.virustotal.com (api-overview, reference/public-vs-premium-api, reference/errors, docs/quota-consumption, reference/ip-info, reference/domain-info): gelesen am 23.11.2026. Kontingent am 28.11.2026 am echten Dienst gesehen (240 je Stunde, 500 je Tag, 15'500 je Monat). |

### Spur (`SPUR_TOKEN`)

Werkzeuge: `spur_kontext`, `spur_kontingent`. Für die Ermittlung in einem Satz: Jede Abfrage zählt gegen ein Kontingent je Abrechnungsperiode. Je IP einmal fragen (ip_einordnung fragt Spur schon mit). Mit Tatzeit kommt der Stand jenes Tages. HTTP 429 heisst Kontingent leer: nicht wiederholen.

| | |
|---|---|
| Rate | Nicht dokumentiert. Das Gateway hält 0,3 Sekunden Abstand. |
| Kontingent | Abfragen je Abrechnungsperiode des Kontos, wahlweise ein kleineres Limit je Token. Zurückgesetzt mit dem Abrechnungszyklus des Kontos (Uhrzeit nicht genannt). Wie viele Abfragen ein Plan enthält: nicht belegt. |
| Kosten je Abfrage | Jede Abfrage von spur_kontext und jede Spur-Abfrage in ip_einordnung zählt gegen das Kontingent. spur_kontingent zählt nicht. Ob eine Abfrage mit Datum mehr kostet: nicht belegt. |
| Stand sehen | spur_kontingent. Dazu steht der Rest bei jeder Abfrage von spur_kontext und ip_einordnung im Protokoll (Kopfzeile x-balance-remaining). |
| HTTP 429 heisst | Kontingent der Abrechnungsperiode oder Limit des Tokens leer, keine Drossel. Das Gateway wiederholt nicht. Nachverrechnet wird laut Spur nicht: Bis zur Rücksetzung kommt nichts mehr. |
| Bedingungen des Anbieters | Kein kostenloser Zugang zur Schnittstelle. Der Token braucht die Berechtigung «Context API», für Abfragen mit Datum zusätzlich «Context API Historical Query» (Plan Pro oder höher, bei Enterprise als Zusatz). Die Historie reicht rund zwei Jahre zurück. |
| Beleg | docs.spur.us (context-api, context-api/endpoints, knowledgebase): gelesen am 28.11.2026. Nie am echten Dienst geprüft: In der Prüfumgebung gibt es keinen Token. Preisseite spur.us liess sich nicht abrufen. |

### AbuseIPDB (`ABUSEIPDB_API_KEY`)

Werkzeuge: `abuseipdb_pruefen`, `abuseipdb_meldungen`. Für die Ermittlung in einem Satz: check: 1'000 je Tag, reports: nur 100 je Tag. Für die Zeitachse zuerst abuseipdb_pruefen mit mehr Meldungen (meldungen bis 100), abuseipdb_meldungen nur wenn das nicht reicht. Anbieter und Land stammen von IPinfo: keine eigene Stimme zum Netzinhaber.

| | |
|---|---|
| Rate | Nicht dokumentiert (nur Tageskontingente). Das Gateway hält 0,3 Sekunden Abstand. |
| Kontingent | Kostenloses Konto: 1'000 Abfragen check und 100 Abfragen reports je Tag, zurückgesetzt um 00:00 UTC. Abo Basic: 10'000 und 5'000, Premium: 50'000 und 25'000. |
| Kosten je Abfrage | abuseipdb_pruefen: 1 Abfrage check. abuseipdb_meldungen: 1 Abfrage reports je Seite (bis 100 Meldungen). ip_einordnung: 1 weitere Abfrage check je IP. Ob abgewiesene Anfragen zählen: nicht belegt. |
| Stand sehen | Kein eigener Endpunkt. Grenze und Rest stehen bei jeder Abfrage im Protokoll (Kopfzeilen X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset). |
| HTTP 429 heisst | Tageskontingent des Endpunkts leer. Retry-After nennt die Zeit bis zur Rücksetzung (Stunden). Das Gateway wiederholt nicht und nennt die Wartezeit. |
| Bedingungen des Anbieters | Kostenlose Pläne sind laut Nutzungsbedingungen (Abschnitt 7, Stand 15.3.2023) nicht für gewerbliche Zwecke. Behörden nennt der Anbieter nicht. Mehrere kostenlose Konten je Organisation sind untersagt. Anbieter, Nutzungsart, Domain und Land bezieht AbuseIPDB von IPinfo. Der Endpunkt reports ist eine offene Beta. |
| Beleg | docs.abuseipdb.com, www.abuseipdb.com/faq.html, /legal, /pricing: gelesen am 28.11.2026. Kopfzeilen am 28.11.2026 am echten Dienst gesehen (Grenze 1000, Rücksetzung 00:00 UTC). |

### proxycheck.io (`PROXYCHECK_API_KEY`)

Werkzeuge: über das gebündelte Werkzeug `ip_einordnung`. Für die Ermittlung in einem Satz: 1'000 Abfragen je Tag, 1 je Adresse. Erste und letzte Sichtung rahmen eine Tatzeit nur ein: Ob die Adresse genau dann geführt war, sagt die Quelle nicht. Historie nur 60 Tage zurück.

| | |
|---|---|
| Rate | 200 Anfragen je Sekunde und Knoten (Preisseite). Für das Gateway ohne Belang: Es hält 0,3 Sekunden Abstand. |
| Kontingent | Kostenloses Konto: 1'000 Abfragen je Tag. Tageswechsel laut Preisseite um Mitternacht UTC-07:00 (07:00 UTC, 08:00 Schweizer Winterzeit). Ein Burst Token hebt einen Tag selbsttätig auf das Fünffache (kostenlos: 1 Token, Nachschub am 1. des Monats). |
| Kosten je Abfrage | 1 Abfrage je geprüfter Adresse. Ein Aufpreis für die Historie ist nirgends genannt. Ob eine abgelehnte Anfrage zählt: nicht belegt. |
| Stand sehen | Kein Werkzeug. Ab 90 Prozent des Tageskontingents meldet die Quelle es in der Antwort, das Gateway reicht den Hinweis durch. Den Verbrauchs-Endpunkt nutzt das Gateway nicht: Er braucht im Konto den Schalter «Dashboard API», der demselben Schlüssel auch Schreibrechte auf Listen und Regeln gibt. |
| HTTP 429 heisst | Tageskontingent leer («1,000 Free queries exhausted») oder harte Rate. Das Gateway wiederholt nicht. |
| Bedingungen des Anbieters | Bedingungen vom 22.11.2026: Abgefragt wird direkt und mit dem eigenen Schlüssel des Nutzers. Ein zentraler Dienst mit gemeinsamem Schlüssel für mehrere Stellen ist davon nicht gedeckt. Ein Gratiskonto je Kunde. Der Anbieter speichert die abfragende Adresse bis 24 Stunden und Zähler über 90 Tage. Das Gateway bittet mit tag=0 darum, die abgefragte Adresse nicht im Konto abzulegen. |
| Beleg | proxycheck.io/api, /pricing, /terms, /gdpr, /privacy, Blog vom 11.2., 1.9. und 10.10.2026: gelesen am 28.11.2026. Die festgelegte Fassung der Antwort (ver=24-June-2026) am 28.11.2026 am echten Dienst gesehen. |

### ipapi.is (`IPAPI_API_KEY`)

Werkzeuge: über das gebündelte Werkzeug `ip_einordnung`, den Stand des Kontingents liest `ipapi_kontingent`. Für die Ermittlung in einem Satz: ipapi.is: 1'000 Abfragen am Tag für alle Arbeitsplätze mit demselben Schlüssel, je IP-Adresse eine. Vor vielen Adressen ipapi_kontingent ansehen (kostete in der Prüfung nichts).

| | |
|---|---|
| Rate | Für Abfragen mit Schlüssel nennt der Anbieter keine Grenze je Sekunde oder Minute (nicht belegt). Das Gateway hält 0,3 Sekunden Abstand. |
| Kontingent | Kostenloses Konto: 1'000 Abfragen je Tag. Bezahlt: 20'000 bis 2'000'000 je Tag oder Guthaben. Zurückgesetzt um 00:00 UTC (laut ipapi.is/llms.txt, Dokumentation und Preisseite nennen keine Zeit). |
| Kosten je Abfrage | ip_einordnung: 1 Abfrage je IP-Adresse (Fall-Cache eine Stunde). ipapi_kontingent: nichts (gesehen am 28.11.2026, der Anbieter sagt es nicht). Abgewiesene Anfragen zählen laut Anbieter nicht. |
| Stand sehen | ipapi_kontingent: Paket, Grenze je Tag und Verbrauch von heute. |
| HTTP 429 heisst | Tageskontingent aufgebraucht (error_code ERR_QUOTA_EXCEEDED). HTTP 403 heisst Schlüssel ungültig oder Konto gesperrt, HTTP 403 ohne Inhalt eine Sperre des Anschlusses an der Firewall des Anbieters. Das Gateway wiederholt nie. Nach einer Abweisung (HTTP 403 oder 429) fragt es ipapi.is bis zum Neustart nicht mehr: Für jede Adresse, die danach gefragt werden sollte, steht ein Eintrag «nicht_ausgefuehrt» im Protokoll. Eine gültige Antwort aus dem Fall-Cache gilt weiter. ipapi_kontingent geht nach einem leeren Tageskontingent weiter hinaus und zeigt den Stand. Nach jeder anderen Abweisung (Schlüssel ungültig, Konto oder Anschluss gesperrt) ruht auch ipapi_kontingent, ebenso, sobald es selbst abgewiesen wird. |
| Bedingungen des Anbieters | Bedingungen vom 3.10.2026: nur interner Gebrauch, keine Weitergabe der Daten an Dritte, Berichte nach aussen müssen die Daten mit anderen Quellen verbinden, kein alleiniges Beweismittel. Keine eigene Regel für Behörden. Ohne anderen Rechnernamen kann die Abfrage ausserhalb des EWR verarbeitet werden. |
| Beleg | ipapi.is/developers.html, /pricing.html, /terms.html, /dpa.html: gelesen am 23.11.2026, /llms.txt (die Zusammenfassung des Anbieters, auf die developers.html verweist) am 30.11.2026. Am echten Dienst gesehen am 28.11.2026: Kontoabfrage (Felder, Verbrauch vor und nach zwei Kontoabfragen unverändert), eine Abfrage zu 8.8.8.8. Nicht gesehen: jede Abweisung (403, 429). |

### urlquery (`URLQUERY_API_KEY`)

Werkzeuge: `urlquery_suche`, `urlquery_bericht`, `urlquery_reputation`, `urlquery_einreichen`, `urlquery_status`. Für die Ermittlung in einem Satz: urlquery: 500 Anfragen am Tag (gesehen an der Suche), mit einem Kontingent für alle Werkzeuge rechnen. Erst suchen, dann nur die Berichte holen, die den Fall betreffen.

| | |
|---|---|
| Rate | Kostenloses Konto: 50 Anfragen je Minute (am echten Dienst gesehen am 28.11.2026, der Anbieter nennt keine Zahlen je Stufe). Das Gateway hält 1,3 Sekunden Abstand. |
| Kontingent | Kostenloses Konto: 500 Anfragen je Stunde und 500 je Tag (am echten Dienst gesehen am 28.11.2026 an einer Suche). Laut Anbieter zählt jede Anfrage in v2 gegen die Klasse ihres Endpunkts und gegen das Gesamtkontingent, die Kopfzeilen nennen das engste Fenster. Ob die 500 je Tag für alle Werkzeuge zusammen gelten, ist offen. Für v1 beschreibt der Anbieter nichts. Das Tagesfenster endete am 28.11.2026 um 00:00 UTC des Folgetags. Ein Team teilt sich ein Kontingent. |
| Kosten je Abfrage | Jeder angenommene Aufruf kostet 1 Anfrage: Suche, Bericht, Reputation, Einreichen, Stand der Einreichung. Die Zahl der Treffer ändert nichts. Auch Anfragen mit Fehler (400, 404) zählen laut Anbieter, abgewiesene (429, 503) nicht. Ein Ergebnis aus dem Fall-Cache kostet nichts. |
| Stand sehen | Kein eigener Endpunkt. Bei der Suche stehen Grenze und Rest im Protokoll (Kopfzeilen X-RateLimit-Limit-… und X-RateLimit-Remaining-… je Minute, Stunde und Tag). Die Reputationsabfrage trägt nur Zähler ohne Grenze (X-ApiRate-…). Welche Kopfzeilen Bericht, Einreichung und Stand der Einreichung tragen, ist nicht gesehen: Das Gateway schreibt mit, was kommt. |
| HTTP 429 heisst | Ein Fenster (Minute, Stunde oder Tag) ist voll. Das Gateway wiederholt nicht von selbst. Der Rest je Fenster steht in den Kopfzeilen der letzten Suche im Protokoll, die Reputationsabfrage nennt nur Zähler. |
| Bedingungen des Anbieters | Bedingungen vom 18.10.2026: Nutzung nur «for lawful, personal, non-commercial purposes, unless otherwise agreed with us in writing». Behörden sind nicht erwähnt. Wiedergabe und Weitergabe von Daten nur mit schriftlicher Erlaubnis. Die Dokumentation beschreibt nur noch die Fassung v2 der Schnittstelle und nennt v1 abgekündigt, ohne Datum: Das Gateway nutzt v1. |
| Beleg | docs.urlquery.net (api/overview, versioning, reports, submissions, reputation), urlquery.net/terms-and-conditions: gelesen am 23.11.2026, nachgeprüft am 30.11.2026. Am echten Dienst gesehen am 28.11.2026: Kopfzeilen und Grenzen des Kontos an einer Suche über v1 und an einer über v2 (RateLimit-Policy «50;w=60, 500;w=3600, 500;w=86400»), dazu die Reputationsabfrage über v1 (nur Zähler). Nicht gesehen: HTTP 429, die Kopfzeilen von Bericht, Einreichung und Stand der Einreichung. |

### urlscan.io (`URLSCAN_API_KEY`)

Werkzeuge: `urlscan_suche`, `urlscan_ergebnis`, `urlscan_kontingent`, `urlscan_einreichen`. Für die Ermittlung in einem Satz: urlscan.io: 1'000 Suchen und 10'000 Abrufe am Tag. Zeigt eine Suche weniger Treffer als «gesamt», gibt es weitere: enger suchen. Ein Ergebnis gleich nach der Einreichung fehlt noch (kein Treffer): später erneut abrufen.

| | |
|---|---|
| Rate | Je Aktion feste Fenster je Minute, Stunde und Tag. Kostenloses Konto: 120 Suchen, 120 Abrufe und 5 private Scans je Minute (laut Kontingentabfrage vom 28.11.2026). Das Gateway hält 1,1 Sekunden Abstand. |
| Kontingent | Kostenloses Konto: 1'000 Suchen, 10'000 Abrufe und 50 private Scans je Tag (je Stunde 1'000, 5'000 und 50, laut Kontingentabfrage vom 28.11.2026). Das Tagesfenster endet um 00:00 UTC, das Stundenfenster zur vollen Stunde. Oberfläche und API zählen zusammen. |
| Kosten je Abfrage | urlscan_suche: 1 Suche. urlscan_ergebnis: 1 Abruf. Seitentext, Bildschirmfoto und urlscan_kontingent zählten in der Prüfung am 28.11.2026 nicht, der Anbieter sagt es nicht. urlscan_einreichen: 1 Suche und 1 privater Scan. Eine abgelehnte Suche (HTTP 400) zählt nicht. Ein Ergebnis aus dem Fall-Cache kostet nichts (Suche 6 Stunden, fertiges Ergebnis 30 Tage). |
| Stand sehen | urlscan_kontingent: je Aktion und Fenster Grenze, Verbrauch, Rest und Ende des Fensters. Dazu steht bei jeder Suche und jedem Abruf das knappste Fenster im Protokoll (Kopfzeilen X-Rate-Limit-…). |
| HTTP 429 heisst | Ein Fenster der Aktion ist voll. Die Sekunden bis zu seinem Ende nennt urlscan.io in X-Rate-Limit-Reset-After. urlscan_suche wiederholt nicht. urlscan_ergebnis wartet bis 30 Sekunden und fragt einmal nach. Verlangt die Quelle mehr, fragt es nicht nach. Die Meldung nennt die Wartezeit, wenn die Quelle eine nennt. Eine Antwort 429 war in der Prüfung nie zu sehen. |
| Bedingungen des Anbieters | Die Nutzungsbedingungen vom 22.7.2020 erlauben nur «personal, non-commercial use» und verbieten Weitergabe und systematisches Sammeln. Die Hilfeseite nennt Untersuchungen und Berichte im Allgemeinen in Ordnung. Zu Behörden steht nichts. Der Anbieter sieht je Schlüssel Zahl der Aufrufe, letzte IP-Adresse und letzten User-Agent. Eine private Einreichung sieht das eigene Konto, sein Team nur, wenn es aktiv gesetzt ist, und jeder, der die Kennung (UUID) des Scans kennt. Die Kennung gehört nicht in Unterlagen, die den Kreis der Ermittlung verlassen. |
| Beleg | docs.urlscan.io (api-rate-limits, quickstart, error-codes, visibility), urlscan.io/pricing, /terms: gelesen am 23.11.2026, visibility und FAQ nachgeprüft am 30.11.2026. Am echten Dienst gesehen am 16. und 28.11.2026: Fenster und Grenzen des Kontos, Kopfzeilen, «has_more» (397 Treffer, einer gezeigt: false; total 10000: true), HTTP 400 auf einen unlesbaren Suchausdruck, Verbrauch vor und nach Suche, Abruf und Kontingentabfrage. Nicht geprüft: Einreichung, HTTP 429, HTTP 410. |

### ransomware.live (`RANSOMWARE_LIVE_API_KEY`)

Werkzeuge: `ransomware_opfer`, `ransomware_gruppe`, `ransomware_iocs`, `ransomware_aktuell`. Für die Ermittlung in einem Satz: ransomware.live: 60 Anfragen je Minute. Im Rapport steht die Quelle mit Verweis auf ransomware.live.

| | |
|---|---|
| Rate | 60 Anfragen je Minute und Schlüssel. Das Gateway hält 1,1 Sekunden Abstand. |
| Kontingent | Laut Anbieter 500'000 Anfragen je Monat und Schlüssel. Wann zurückgesetzt wird, ist nicht belegt. |
| Kosten je Abfrage | Jeder Aufruf von ransomware_opfer, ransomware_gruppe und ransomware_aktuell: 1 Anfrage. ransomware_iocs ist laut Anbieter nicht ratenbegrenzt. Ein Ergebnis aus dem Fall-Cache kostet nichts (6 Stunden, neueste Opfer 1 Stunde). |
| Stand sehen | Kein Endpunkt für den Monatsstand. Grenze und Rest der laufenden Minute stehen bei jeder Abfrage im Protokoll (Kopfzeilen X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset). |
| HTTP 429 heisst | Mehr als 60 Anfragen in der Minute oder Monatskontingent aufgebraucht: Der Anbieter antwortet in beiden Fällen mit 429. Das Gateway wiederholt nicht. Die Meldung nennt die Wartezeit, wenn die Quelle eine nennt (Retry-After: am 28.11.2026 an einer Antwort mit HTTP 200 60 Sekunden). Eine Antwort 429 war in der Prüfung nicht zu sehen. |
| Bedingungen des Anbieters | Bedingungen vom 19.8.2026: Behörden und Strafverfolgung sind als nichtgewerblicher Gebrauch zugelassen, sofern die Quelle genannt wird («Ransomware.live must be clearly named as the source, linking back to ransomware.live») und der Gebrauch massvoll bleibt. Rohdaten dürfen nicht veröffentlicht oder als eigener Feed weitergegeben werden. Mehrere Schlüssel zum Umgehen der Grenzen sind untersagt. |
| Beleg | api-pro.ransomware.live (Referenz), www.ransomware.live/api, Bedingungen: gelesen am 28.11.2026. Am echten Dienst gesehen am 28.11.2026: Schlüsselprüfung (GET /validate) mit den Kopfzeilen X-RateLimit-Limit 60, X-RateLimit-Remaining 59, Rücksetzung nach 60 Sekunden, Retry-After 60. Nicht gesehen: HTTP 429. |

### RapidAPI Telegram (`RAPIDAPI_KEY`)

Werkzeuge: `telegram_kanalinfo`, `telegram_entitaet`, `telegram_suche`. Für die Ermittlung in einem Satz: RapidAPI Telegram: Kontingent je Schnittstelle unbekannt und möglicherweise klein. Nur gezielt fragen, jede Antwort gilt im Fall 24 Stunden.

| | |
|---|---|
| Rate | Legt der Anbieter jeder Schnittstelle je Plan fest. Für die beiden Schnittstellen nicht belegt. Kostenlose Pläne deckelt RapidAPI laut eigener Dokumentation bei 1'000 Anfragen je Stunde. Das Gateway hält 0,3 Sekunden Abstand. |
| Kontingent | Je Abo, also getrennt je Schnittstelle und Plan, je Tag oder Monat. Zahlen der beiden Schnittstellen: nicht belegt (die Preisseiten liessen sich nicht lesen). |
| Kosten je Abfrage | Jeder Aufruf von telegram_kanalinfo, telegram_entitaet und telegram_suche: 1 Anfrage bei der jeweiligen Schnittstelle. Bei einem Plan mit weicher Grenze laufen Aufrufe über dem Kontingent weiter und werden einzeln verrechnet. |
| Stand sehen | Kein eigener Endpunkt belegt. Laut Dokumentation trägt jede Antwort die Kopfzeilen x-ratelimit-requests-limit, -remaining und -reset: Das Gateway schreibt sie ins Protokoll. |
| HTTP 429 heisst | Laut RapidAPI die Obergrenze eines kostenlosen Plans überschritten. Für Rate und harte Grenze eines Plans nennt die Dokumentation keinen Status (nicht belegt). Ist ein Endpunkt nicht im Plan, antwortet RapidAPI laut Anbieter mit HTTP 401 («This endpoint is disabled for your subscription»). Das Gateway wiederholt nicht. Bei weicher Grenze gibt es keinen Fehler: Die Aufrufe kosten dann Geld. |
| Bedingungen des Anbieters | Bedingungen von RapidAPI und der beiden Anbieter: nicht belegt (nicht lesbar). Belegt ist: Der Anbieter der Schnittstelle erhält den Benutzernamen des RapidAPI-Kontos, den Namen des Plans und die Absenderadresse. Bei «Freemium» braucht schon der kostenlose Plan eine Kreditkarte. |
| Beleg | docs.rapidapi.com (response-headers, additional-request-headers, api-pricing): gelesen am 28.11.2026, monetizing-your-api-on-rapidapicom und hub-listing-monetize-tab am 30.11.2026. Am echten Dienst nicht geprüft: kein Schlüssel in der Prüfumgebung. Ob «Telegram Channel» noch angeboten wird, ist offen (am 28. und 30.11.2026 ohne Browser nicht prüfbar): vor dem Abonnieren im Browser nachsehen. |

### Ethereum (Blockscout) (`BLOCKSCOUT_API_KEY`)

Werkzeuge: über die gebündelten Werkzeuge `krypto_…`. Für die Ermittlung in einem Satz: Blockscout: 100'000 Credits am Tag, 20 je Abfrage (eine Seite Token-Zahlungen 30), 5 Anfragen je Sekunde. Tiefe und Budget von krypto_geldfluss nicht ohne Grund erhöhen: Ein Lauf über viele Stationen kostet Hunderte Abfragen.

| | |
|---|---|
| Rate | Kostenloser Schlüssel: 5 Anfragen je Sekunde (bezahlt 15, 30 oder 50). Das Gateway hält 0,25 Sekunden Abstand mit Schlüssel und 1 Sekunde ohne. |
| Kontingent | Kostenloser Schlüssel: 100'000 Credits je Tag, zurückgesetzt um 00:00 UTC. Ist es aufgebraucht, weist Blockscout laut eigener Angabe ab, statt zu drosseln. |
| Kosten je Abfrage | Laut Anbieter 20 Credits je Abfrage und 30 für eine Seite Token-Zahlungen: rund 5'000 Abfragen am Tag. Gesehen am 28.11.2026: fünf Abfragen zu je 20 Credits (Listenform und Schnittstelle v2). Eine Adresse braucht mehrere Abfragen, ein Geldfluss über viele Stationen Hunderte. Abweisungen kosten laut Anbieter nichts, ein «kein Treffer» der Kette kostet wie ein Treffer. Manche Ketten haben laut Anbieter einen Vervielfacher (nicht geprüft). Was aus dem Fall-Cache kommt, kostet nichts. |
| Stand sehen | Kein Werkzeug. Der Rest steht bei jeder Abfrage mit Schlüssel im Protokoll (Kopfzeile X-Credits-Remaining). |
| HTTP 429 heisst | Mit Schlüssel: mehr als 5 Anfragen je Sekunde. Ohne Schlüssel: Drossel. Kann kein anderer Anbieter einspringen (Etherscan, solange es die Kette nicht abgelehnt hat), wartet das Gateway einmal 6 Sekunden und fragt nach (Blockscout nennt die Restzeit in x-ratelimit-reset, in Millisekunden: Das Gateway wertet sie nicht aus, nur Retry-After): beim Stand einer Adresse, bei einer Transaktion und in der Listenform (älteste Zahlungen einer Adresse mit über 200 Einträgen, weitere Seiten, Ersatz bei einer Störung der Schnittstelle v2). Die Zahlungen über die Schnittstelle v2 fragt es nie nach: krypto_transaktionen meldet den Fehlschlag, bei krypto_geldfluss steht die Station unter «Nicht weiterverfolgt», und der Lauf fragt danach keine weitere Station. HTTP 402: Kette oder einzelner Abruf nicht im Paket. HTTP 404 mit «source: internal»: Kette oder Pfad am Zugang unbekannt, kein «kein Treffer». |
| Bedingungen des Anbieters | Allgemeine Bedingungen Version 1.1 vom 6.12.2024: keine Klausel zu Behörden, gewerblichem Gebrauch, Speichern, Weitergabe oder Quellenangabe. Keine Gewähr für die Daten, Zugang jederzeit widerrufbar. Der Anbieter sieht mit dem Schlüssel jede abgefragte Adresse und Transaktion, bei einem Geldfluss die ganze Kette der Stationen. |
| Beleg | docs.blockscout.com (rate-limits, pro-api-responses-and-routes), eaas.blockscout.com (Bedingungen, Datenschutz): gelesen am 28.11.2026. docs.blockscout.com (apis, requests-and-limits, error-responses) und api.blockscout.com/api/json/featured-chains: gelesen am 30.11.2026. Am echten Dienst gesehen am 16.11.2026 (Ketten im kostenlosen Paket, HTTP 402 für Polygon und Base) und am 28.11.2026: Kopfzeilen X-RateLimit-Limit 5 und X-Credits-Remaining, an fünf Abfragen je 20 Credits weniger, HTTP 404 «Network not supported» für eine erfundene Kette ohne Abzug. Nicht gesehen: HTTP 429 mit Schlüssel, leeres Tageskontingent. |

### TRON (TronGrid) (`TRONGRID_API_KEY`)

Werkzeuge: über die gebündelten Werkzeuge `krypto_…`. Für die Ermittlung in einem Satz: TronGrid: Grenze je Sekunde und Tageskontingent, Zahlen nicht belegt. Meldet ein Lauf Drossel oder Abweisung, nicht sofort wiederholen: später an derselben Stelle fortsetzen.

| | |
|---|---|
| Rate | Der Anbieter nennt keine festen Zahlen. Beispiel auf einer älteren, im Verzeichnis nicht geführten Seite (rate-limits-1, Stand 21.7.2026): 30 Anfragen je Sekunde, solange das Tageskontingent nicht erschöpft ist. Ob mit oder ohne Schlüssel, sagt sie nicht. Ohne Schlüssel: 100 Credits je Sekunde, danach setzt der Dienst 5 Sekunden aus (Wortlaut seiner Antwort vom 23.11.2026, die Seiten des Anbieters nennen keine Zahl, die Grenze kann je IP-Adresse gelten). Das Gateway hält 0,12 Sekunden Abstand mit Schlüssel und 0,55 ohne. |
| Kontingent | Tageskontingent. Die Einheit ist nicht belegt: Die Seiten sagen «daily quotas», die Antwort des Dienstes ohne Schlüssel spricht von Credits. Höhe und Rücksetzung sind nicht belegt. Ist es aufgebraucht, bleibt laut Anbieter nur eine sehr niedrige Rate (sein Beispiel: 1 Anfrage je Sekunde), darüber weist er ab. |
| Kosten je Abfrage | Einheit nicht belegt (Antwort des Dienstes: Credits). Teure Endpunkte können laut Anbieter strenger begrenzt sein. Abfragen des Gateways: krypto_adresse 2 bis 4. krypto_transaktion 2, dazu 2 je Token, das nicht in der Liste bekannter Token steht (30 Tage im Cache). krypto_transaktionen 1 je Seite. krypto_zuordnung 1 je TRON-Adresse (Sperrliste von Tether). krypto_geldfluss 2 bis 4 je Station, dazu bis 8 Abfragen der Sperrliste für die wichtigsten Enden und 2 bei Start über eine Transaktion (dazu 2 je Token dieser Transaktion, das nicht in der Liste bekannter Token steht). Was aus dem Fall-Cache kommt, kostet nichts. |
| Stand sehen | Kein Endpunkt und keine Kopfzeilen: Die Antwort vom 28.11.2026 trägt keine Angabe zu Grenze oder Rest. Den Stand zeigt nur die Konsole von TronGrid. |
| HTTP 429 heisst | Zu dicht gefragt, oder das Tageskontingent ist leer. Das Gateway wartet 6 Sekunden und fragt einmal nach. HTTP 403 heisst Sperre oder Abweisung. Bleibt es bei HTTP 429, oder antwortet TronGrid mit HTTP 403, fragt der Geldfluss im selben Lauf keine weitere Station und auch die Sperrliste von Tether nicht mehr: Die Fortsetzungsstellen stehen unter «Nicht weiterverfolgt», die Adressen ohne Auskunft im Quellenstand. Ebenso fragt krypto_zuordnung die Sperrliste im selben Aufruf für keine weitere Adresse. |
| Bedingungen des Anbieters | Eigene Nutzungsbedingungen von TronGrid waren nicht auffindbar: nicht belegt, was für Behörden, Speicherung und Weitergabe gilt. Vor echten Fällen die Bedingungen in der Konsole lesen. Der Anbieter sieht mit dem Schlüssel jede abgefragte Adresse und Transaktion. |
| Beleg | developers.tron.network: reference/rate-limits (Stand 14.10.2026), reference/rate-limits-1 (Stand 21.7.2026, im Verzeichnis nicht geführt), reference/select-network (8.9.2026), docs/trongrid (20.10.2026): gelesen am 28. und 30.11.2026. www.trongrid.io und /price ohne Browser nicht lesbar. Am echten Dienst gesehen: ohne Schlüssel am 23.11.2026 (HTTP 429 mit dem genannten Wortlaut). Am 13.11.2026 ohne Schlüssel live geprüft, ein 429 ist dafür nicht belegt. Mit Schlüssel am 16. und 28.11.2026 (Antworten ohne Kopfzeilen zu Drossel oder Kontingent, ein gelungener Leseaufruf an den USDT-Vertrag). Nicht gesehen: HTTP 403, ein gescheiterter Leseaufruf. |

### Etherscan (`ETHERSCAN_API_KEY`)

Werkzeuge: über die gebündelten Werkzeuge `krypto_…`, den Stand des Kontingents liest `etherscan_kontingent`. Für die Ermittlung in einem Satz: Etherscan: 100'000 Credits am Tag, nur Ethereum, Polygon und Arbitrum im kostenlosen Paket. Lehnt Etherscan eine Kette ab, sagt die Meldung, ob Blockscout sie bedient oder ob es eine Lücke ist.

| | |
|---|---|
| Rate | Kostenloser Schlüssel laut Anbieter: 3 Anfragen je Sekunde, je Konto über alle seine Schlüssel. Das Gateway hält 0,4 Sekunden Abstand. |
| Kontingent | Kostenloser Schlüssel: 100'000 Credits je Tag, zurückgesetzt um 00:00 UTC (am 28.11.2026 an der Restzeit gesehen, vom Anbieter nicht genannt). Seit 3.11.2026 sperrt der Anbieter laut eigener Angabe Anfragen über dem Tageskontingent. Auf Arbitrum teilen sich laut Anbieter alle kostenlosen Schlüssel einen gemeinsamen Topf. |
| Kosten je Abfrage | Was eine Abfrage kostet, nennt der Anbieter nicht: nicht belegt. Gesehen am 28.11.2026: etherscan_kontingent kostet selbst 1 Credit (zwei Abfragen hintereinander: 1, dann 2 verbraucht). Nach einer abgelehnten Abfrage auf Optimism, einer beantworteten auf Arbitrum und einer dritten Kontoabfrage standen 4 Credits da, nicht 5: Welche Abfrage nichts kostete, ist nicht belegt. Eine Adresse oder Transaktion braucht mehrere Abfragen. Was aus dem Fall-Cache kommt, kostet nichts. |
| Stand sehen | etherscan_kontingent: verbrauchte und freie Credits, Obergrenze, Zeit bis zur Rücksetzung. |
| HTTP 429 heisst | Etherscan meldet Abweisungen im Antwortkörper (status 0, NOTOK). Einen HTTP-Status nennt der Anbieter nicht, gesehen ist HTTP 200 bei der Ablehnung einer Kette. «Max rate limit reached» (zu dicht gefragt) und «timeout occurred or server too busy» (laut Anbieter meist eine zu grosse Abfrage, Abhilfe: enger fragen, sonst Überlast) erkennt das Gateway nur in einer Antwort mit HTTP 200: Dann wartet es 1,5 Sekunden und fragt einmal nach (nicht bei etherscan_kontingent). Käme eine Abweisung mit HTTP 429, gilt der Weg wie bei anderen Quellen. Beginnt die Meldung mit «Free API access is not supported for this chain», ist die Kette nicht im Paket: Das Gateway fragt Etherscan für sie bis zum Neustart nicht mehr und hält die ausgelassene Abfrage im Protokoll fest, wo Etherscan der einzige Weg ist (Gegenprüfung, Ketten ohne Blockscout). Als blosser Ersatz für Blockscout wird es für diese Kette nicht mehr gefragt, ohne eigenen Eintrag: Die Abfrage läuft über Blockscout, und war Blockscout im selben Abruf gestolpert, fragt das Gateway es einmal neu. «Community Free API limit reached»: gemeinsamer Topf leer, nicht wiederholen. |
| Bedingungen des Anbieters | API-Bedingungen vom 1.10.2026: Free, Lite und Standard nur für «Personal & Research use», nicht für oder zugunsten einer Organisation. Behörden sind nicht genannt. Bei jeder Weitergabe von Daten oder daraus abgeleiteten Ergebnissen (auch «report» und «analysis») ist die Angabe «Powered by Etherscan.io APIs» Pflicht. Rohdaten dürfen nicht weiterverteilt werden. |
| Beleg | docs.etherscan.io (rate-limits, getapilimit, common-error-messages, changelog), etherscan.io/api/pricing, API-Bedingungen: gelesen am 28.11.2026, nachgeprüft am 30.11.2026. Am echten Dienst gesehen am 28.11.2026: getapilimit (100'000 Credits je Tag, die Abfrage selbst kostet 1 Credit, Rücksetzung um 00:00 UTC), die Ablehnung für Optimism im Wortlaut, eine Abfrage auf Arbitrum. Nicht gesehen: Drossel, Überlast, leerer Topf, leeres Tageskontingent. |

### Tronscan (`TRONSCAN_API_KEY`)

Werkzeuge: über die gebündelten Werkzeuge `krypto_…`. Für die Ermittlung in einem Satz: Tronscan: Grenzen unbekannt. Je TRON-Adresse zwei Abfragen, ein Etikett ist eine Angabe ohne Gewähr.

| | |
|---|---|
| Rate | Nicht belegt: Die Seiten des Anbieters zur Schnittstelle liessen sich nicht lesen. Das Gateway hält 0,3 Sekunden Abstand. |
| Kontingent | Nicht belegt. |
| Kosten je Abfrage | krypto_zuordnung, krypto_geldfluss und krypto_adresse: 2 Abfragen je neue TRON-Adresse (Name, Risikohinweise). krypto_adresse fragt die Adresse selbst und, wo es eine gibt, die Adresse der Erstfinanzierung: 2 bis 4 Abfragen. Was aus dem Fall-Cache kommt, kostet nichts (24 Stunden). |
| Stand sehen | Kein Endpunkt und keine Kopfzeilen: Die Antwort vom 28.11.2026 trug keine Angabe zu Grenze oder Rest. |
| HTTP 429 heisst | Nicht belegt. Das Gateway wartet 6 Sekunden und fragt einmal nach. Fallen die Risikohinweise aus, steht das im Quellenstand («Tronscan (Risikohinweise)»). |
| Bedingungen des Anbieters | Einzige lesbare Fassung: Terms of Service vom 4.1.2022. Sie verlangt für fremde Anwendungen eine vorgängige schriftliche Zustimmung, erlaubt Auszüge nur mit Quellenangabe und Verweis auf das Original und gibt keine Gewähr für die Angaben, also auch nicht für Etiketten. Keine Regel für Behörden. |
| Beleg | static.tronscan.org (Terms of Service als PDF): gelesen am 28.11.2026. Nicht lesbar: docs.tronscan.org, support.tronscan.org, tronscan.org. Am echten Dienst gesehen am 16.11.2026: Beide Endpunkte antworten mit dem kostenlosen Schlüssel. Am 28.11.2026: eine Abfrage mit HTTP 200, ohne Kopfzeilen zu Drossel oder Kontingent. |

### Chainabuse (`CHAINABUSE_API_KEY`)

Werkzeuge: über die gebündelten Werkzeuge `krypto_…`. Für die Ermittlung in einem Satz: Chainabuse: laut Anbieter 10 Aufrufe im Monat, der Dienst meldet einen eigenen Stand (Kopfzeilen im Protokoll). Einer je Adresse: nur die wichtigsten Adressen fragen, nie eine ganze Liste.

| | |
|---|---|
| Rate | Für den Schlüssel aus dem Profil nicht belegt. Das Gateway hält 1 Sekunde Abstand. |
| Kontingent | Schlüssel aus dem Profil laut Dokumentation: 10 Aufrufe im Monat, je Aufruf höchstens 50 Meldungen. Am 30.11.2026 meldete der Dienst ratelimit-limit 750 und ratelimit-remaining 500, Rücksetzung am 16.12.2026 um 10:11:15 UTC (nicht am Monatsanfang). Was diese Zahlen zählen und nach welcher Regel zurückgesetzt wird, sagt Chainabuse nicht: Bis das geklärt ist, mit 10 Aufrufen im Monat rechnen. |
| Kosten je Abfrage | krypto_zuordnung mit meldungen: 1 Aufruf je Adresse. Eine Antwort gilt im Fall sieben Tage und kostet in dieser Zeit nichts: Etikett und Quellenstand nennen dann, von wann sie stammt, ohne Meldung und damit ohne Etikett die Zeile der Adresse (aus_fall_cache). Ob abgewiesene Aufrufe zählen, ist nicht belegt. |
| Stand sehen | Kein Endpunkt. Die Antwort vom 30.11.2026 trug ratelimit-limit, ratelimit-remaining, ratelimit-reset und retry-after (Sekunden bis zur Rücksetzung, auch bei HTTP 200). Das Gateway schreibt sie ins Protokoll. Ihre Einheit ist nicht dokumentiert. |
| HTTP 429 heisst | Laut Anbieter überschrittene Rate («You have exceeded your rate limit»). Welcher Status bei leerem Kontingent kommt, ist nicht dokumentiert (403 oder 429). Das Gateway wiederholt nicht und fragt nach einer Abweisung (HTTP 401, 403 oder 429) im selben Vorgang keine weitere Adresse: Sie gelten als nicht geprüft, stehen so im Protokoll und im Ergebnis je Adresse unter nicht_geprueft. Antworten, die im Fall schon liegen, zeigt es trotzdem. |
| Bedingungen des Anbieters | Nutzungsbedingungen vom 20.1.2025: Lizenz «solely for your personal, non-commercial use», keine Gewähr für die Richtigkeit. Für Strafverfolgung nennt der Anbieter einen eigenen Zugang auf Anfrage. Betreiber ist TRM Labs. |
| Beleg | chainabuse.readme.io (Request limits and rate, Get Reports, Law Enforcement Partners), docs.trmlabs.com/guides/chainabuse (Error handling, Authentication), Nutzungsbedingungen: gelesen am 30.11.2026, Datenschutzerklärung am 28.11.2026. Am echten Dienst gesehen am 30.11.2026 (eine Abfrage): HTTP 200 mit ratelimit-limit 750, ratelimit-remaining 500, ratelimit-reset 16.12.2026 10:11:15 UTC, retry-after 1389741. Nicht gesehen: HTTP 429, leeres Kontingent. |

### Iknaio GraphSense (`IKNAIO_API_KEY`)

Werkzeuge: über die gebündelten Werkzeuge `krypto_…`. Für die Ermittlung in einem Satz: Iknaio: Grenzen unbekannt, nie mit Schlüssel am echten Dienst geprüft. Antworten als ungeprüfte Angabe Dritter behandeln.

| | |
|---|---|
| Rate | Nicht dokumentiert. Das Gateway hält 0,3 Sekunden Abstand. |
| Kontingent | Nicht dokumentiert. |
| Kosten je Abfrage | krypto_zuordnung, krypto_geldfluss und krypto_adresse: je Adresse 1 Abfrage, bei Bitcoin 2 (Etiketten, Cluster). krypto_adresse fragt die Adresse selbst und, auf Ethereum und TRON, die Adresse der Erstfinanzierung, wo es eine gibt. Was aus dem Fall-Cache kommt, kostet nichts (24 Stunden). Was der Anbieter je Abfrage zählt, ist nicht dokumentiert. |
| Stand sehen | Kein Endpunkt und keine Kopfzeilen dokumentiert. |
| HTTP 429 heisst | Nicht dokumentiert. Das Gateway wartet 6 Sekunden und fragt einmal nach. Bei Störung antwortet der Dienst laut Anbieter mit HTTP 503 und Retry-After 5 oder 30: Das Gateway wartet so lange, wie Retry-After verlangt (mindestens 2, höchstens 30 Sekunden), und fragt einmal nach. Verlangt die Quelle mehr oder nennt sie eine unlesbare Zeit, fragt es nicht nach. |
| Bedingungen des Anbieters | Terms & Conditions vom 18.6.2026, österreichisches Recht: automatischer Zugriff nur über die API. Untersagt sind unter anderem das Veröffentlichen der Daten und der Zugang für Dritte. Ein Platz je Person in den Paketen Free und Professional. Keine Klausel für Behörden, keine Pflicht zur Quellenangabe. Der Schlüssel hängt an einem geprüften Konto. |
| Beleg | iknaio.com/packages, iknaio.com/tcs, graphsense-lib auf GitHub (README, Client-Doku, CHANGELOG): gelesen am 28.11.2026. Am echten Dienst gesehen am 28.11.2026: GET /stats antwortet auf beiden Rechnernamen (api.iknaio.com, api.ikna.io) ohne Schlüssel mit HTTP 401. Die Dokumentation (/docs, /openapi.json) ist offen (30.11.2026). Nicht geprüft: jede Abfrage mit Schlüssel, auch der Pfad …/cluster. |
<!-- kontingente:ende -->

## Was der Anbieter erfährt

Passiv heisst nicht unsichtbar. Jede Abfrage hinterlässt beim Anbieter eine Spur.

| Quelle | Der Anbieter sieht | Das Ziel sieht |
|---|---|---|
| Shodan, Spur, AbuseIPDB, urlquery (Suche), ransomware.live | euren Schlüssel, eure Adresse (oder die des Proxys), den Indikator | nichts |
| VirusTotal | euren Schlüssel, eure Adresse, den Indikator. Laut VirusTotal wird jede abgefragte IP-Adresse und Domain gescannt und in den Datenbestand aufgenommen, den die Nutzer des Dienstes einsehen (Warnkasten der Referenz, gelesen am 23.11.2026). | Laut Anbieter nicht ausgeschlossen: Was «gescannt» am Ziel auslöst, sagt er nicht. Bei Datei-Hashes und URLs steht der Warnkasten nicht. |
| Shodan InternetDB, Wayback Machine | eure Adresse, den Indikator | nichts |
| `ip_einordnung`: proxycheck.io, ipapi.is; `ipapi_kontingent` | euren Schlüssel, eure Adresse, die IP-Adresse (bei `ipapi_kontingent` nur Schlüssel und Adresse). proxycheck.io legt eine Adresse mit Treffer sonst 180 Tage im Konto ab: Das Gateway bittet mit `tag=0` darum, das zu lassen. Die Tatzeit erfährt proxycheck.io nur als Zahl von Tagen (`days`). | nichts |
| `ip_einordnung`: RIPEstat | eure Adresse, die IP-Adresse oder ihr Netz, bei einer Tatzeit ein Zeitfenster von 24 Stunden, dessen Mitte die Tatzeit ist (ohne Uhrzeit: 12:00 UTC des Tages), und den Namen der Anwendung (`sourceapp`) | nichts |
| `urlscan_suche`, `urlscan_ergebnis`, `urlscan_kontingent` | urlscan.io: euren Schlüssel, eure Adresse, den Suchbegriff oder die Kennung des Scans | nichts |
| `urlscan_einreichen` | urlscan.io: die URL. Der Scan ist «private»: sichtbar für das eigene Konto, sein Team (wenn aktiv gesetzt), für urlscan.io und für jeden, der die Kennung (UUID) des Scans kennt, nicht in der öffentlichen Suche. | einen Besuch von einem Server von urlscan.io |
| Web-Check passiv | je nach Prüfung DNS-Resolver, RDAP, crt.sh, Tranco und weitere Dritte: eure Adresse und die Domain | nichts vom Webserver. Die Nameserver des Ziels sehen DNS-Anfragen der Resolver. |
| Web-Check aktiv | | die Adresse eurer Web-Check-Instanz, in seinen Serverprotokollen |
| `urlquery_einreichen` | urlquery: die URL. Der Bericht ist «private», das Gateway reicht nie öffentlich ein. | einen Besuch von urlquery |
| `wayback_sichern` | archive.org: die URL | einen Besuch von archive.org. Die Aufnahme ist öffentlich und bleibt. |
| `onion_sperrliste` | Ahmia: dass jemand die Liste lädt. **Nicht** die geprüfte Adresse. | nichts |
| `telegram_kanal`, `chan_*` | Telegram oder 4chan: eure Adresse, Kanal oder Board. **Nicht** das Stichwort, es wird lokal gefiltert. | nichts |
| `telegram_kanalinfo`, `_entitaet`, `_suche` | RapidAPI: Schlüssel, Adresse, Kanal- oder Benutzername. Der Betreiber der jeweiligen API erhält laut Dokumentation von RapidAPI dazu den Benutzernamen eures RapidAPI-Kontos, den Namen des Plans und die Absenderadresse (gelesen am 28.11.2026): ein neutrales Konto verwenden. | nichts Bekanntes. Wie der Betreiber die Daten beschafft, ist nicht dokumentiert. |
| `mastodon_*` | die abgefragte Instanz: eure Adresse, den Suchbegriff | Betreibt das Ziel die Instanz selbst, sieht es die Abfrage. |
| Robin | Tor-Ausgangsknoten sehen nichts Zuordenbares. Die Onion-Suchmaschinen sehen den Suchbegriff. | Aufruf über Tor |
| Block-Explorer (mempool.space, Blockstream, Blockscout, Etherscan, TronGrid) | eure Adresse, bei Blockscout, Etherscan und TronGrid den Schlüssel, soweit eingetragen, und jede abgefragte Wallet-Adresse und Transaktion. Bei einem Geldfluss also die ganze Kette der Stationen. | nichts. Eine Blockchain lässt sich lesen, ohne dass der Inhaber einer Adresse es merkt. |
| WalletExplorer, Blockscout-Etiketten | eure Adresse, die abgefragten Wallet-Adressen | nichts |
| Tronscan, Chainabuse, Iknaio | euren Schlüssel, eure Adresse (oder die des Proxys), die abgefragten Wallet-Adressen. Der Schlüssel verbindet alle Abfragen desselben Kontos, auch über einen Proxy | nichts |
| TRM Labs | eure Adresse und alle Wallet-Adressen eines Laufs, in Sammelabfragen | nichts |
| OFAC, Ransomwhere | dass jemand die Liste lädt. **Nicht** die geprüfte Adresse, der Vergleich läuft lokal. | nichts |
| Etikettenliste (GraphSense TagPacks) | niemand etwas: Die Liste liegt im Repo. Nur wer mit `tools/listen.py laden` die Massenlisten holt, zeigt GitHub, dass dieser Rechner die öffentlichen TagPacks abruft. **Nie** eine geprüfte Adresse. | nichts |
| DefiLlama, EZB | eure Adresse, Währung und Stichtag. **Nicht** den Betrag und keine Wallet-Adresse. | nichts |

Rohdateien mit HTML einer fremden Seite (Wayback, Telegram, Seitentext von urlscan.io) liegen als `.html.txt` in der
Akte: unverändert im Inhalt, aber so benannt, dass ein Klick sie als Text zeigt und nicht als Seite öffnet.

Wer einem Explorer nicht zeigen will, welche Adressen in einem Verfahren stehen, betreibt ihn selbst:
`KRYPTO_BITCOIN_API` nimmt die Adresse einer eigenen Esplora-Schnittstelle (mempool oder electrs),
`KRYPTO_ETHEREUM_API` und die Entsprechungen je Kette die einer eigenen Blockscout-Instanz, `KRYPTO_TRON_API` die
einer Schnittstelle nach Art von TronGrid.

Zugangsdaten in der Adresse einer eigenen Instanz (`https://name:passwort@host`) schwärzt das Gateway im Protokoll.
Einen Schlüssel im Pfad einer solchen Adresse kann es nicht erkennen: Er stünde im Protokoll. Dafür also keinen
Pfad verwenden, sondern Benutzername und Passwort.

Mit `OSINT_PROXY` in `.env` laufen alle Abfragen des Gateways über einen Proxy. Das Protokoll vermerkt je
Abfrage, ob ein Proxy verwendet wurde. Web-Check auf dem eigenen Rechner wird immer direkt angesprochen. Für
aktive Prüfungen muss die Web-Check-Instanz selbst auf einer Infrastruktur laufen, die nicht auf euch zurückführt.

Antwortet der Proxy nicht, kommt keine Abfrage durch, und keine geht an ihm vorbei. Das Gateway prüft dann, ob der
Proxy selbst eine Verbindung annimmt, und nennt ihn in der Fehlermeldung als Ursache. `fall_status` meldet
`proxy_antwortet: false`, und die Ermittlung hält an, bevor sie eine Abfrage versucht. Wer in der Einrichtung
«Tor auf diesem Rechner» wählt, bekommt Tor installiert und gestartet (Paket `tor`, Port 9050). Dieses Tor ist
nicht das von Robin: Robin bringt sein eigenes im Container mit und braucht `OSINT_PROXY` nicht.

## Hinweise je Quelle

**VirusTotal.** Das Gateway fragt nur ab. Es lädt keine Dateien hoch und reicht keine URL ein, denn
Hochgeladenes ist für andere Kunden des Dienstes einsehbar. Für IP-Adressen und Domains gilt das nur halb: Laut
VirusTotal wird jeder abgefragte Indikator dieser beiden Arten gescannt und in den Datenbestand aufgenommen. Eine
Adresse, die nur die Ermittlung kennt, gehört deshalb zuerst zu Quellen ohne diese Folge. «0 Erkennungen» entlastet
nie: Der Eintrag kann erst durch die Abfrage entstanden sein (`last_analysis_date` mit der Abfragezeit vergleichen).
Ob solche Abfragen eine eigene Freigabe brauchen sollen, entscheidet der Eigentümer. Zur eigenen Drossel:
`VT_INTERVALL` in Sekunden. Sie gilt je Gateway-Prozess, das Limit je Schlüssel: Laufen mehrere Ermittlungen
zugleich, den Wert mit ihrer Zahl vervielfachen. Kontingent und Bedingungen: [Schlüssel und Kontingente](#schlüssel-und-kontingente).

**Spur.** `datum` (JJJJMMTT) fragt den Stand an einem früheren Tag ab. Für die Zuordnung einer IP zur Tatzeit ist das
der entscheidende Parameter: Die Auskunft von heute beschreibt den Besitzer von heute. Es braucht den Plan Pro oder
höher (bei Enterprise als Zusatz) und am Token die Berechtigung «Context API Historical Query», die Historie reicht
rund zwei Jahre zurück. Wer das nicht hat, setzt `SPUR_HISTORISCH=0`: Dann fragt `ip_einordnung` den heutigen Stand
und sagt es. So liest das Gateway die Antwort (docs.spur.us, gelesen am 28.11.2026, nie am echten Dienst geprüft):

- **Firmenzugang ist kein Anonymisierungsdienst.** Ein Tunnel mit `anonymous: false` ist laut Spur «corporate or ZTNA
  infrastructure». Er zählt nicht zum Wert «ja». Erklärung und Ansatzpunkt nennen ihn als Zugang einer Firma: Über die
  Adresse gehen die Verbindungen der Nutzer dieses Zugangs, Ansatzpunkt ist sein Betreiber. Bis zum 28.11.2026 zählte
  jeder Tunnel. Fehlt das Feld oder trägt es einen anderen Wert, zählt der Tunnel weiter, mit Hinweis.
- **Eingang und Ausgang.** Nennt ein Tunnel `exits`, ist die Adresse ein Eingang des Dienstes, nennt er `entries`,
  ein Ausgang. Verkehr von einem Eingang stammt laut Spur nicht zwingend aus dem Dienst. Die Rolle gilt für die Adresse
  nur, wenn jeder gezählte Tunnel dieselbe nennt und kein beobachteter Proxy-Verkehr dazukommt. Sonst steht sie je
  Tunnel in den Hinweisen. Die Einordnung sagt bei einem Eingang «Eingang» und nennt auch den Netzbetreiber als
  Ansatzpunkt.
- **Der Tag der Antwort.** Spur nennt in der Kopfzeile `x-result-dt`, für welchen Tag eine Antwort gilt. Nur wenn er
  dem verlangten Tag entspricht, heisst es «Stand der Quelle am …». Nennt Spur einen anderen Tag, zählt die Antwort
  nicht für den Wert: Sie gilt weder für heute noch für die Tatzeit. Fehlt die Kopfzeile, zählt sie, und der Text sagt,
  dass der Tag nicht bestätigt ist. Gefragt wird mit dem Tag der Tat in UTC. Auf welche Zeitzone Spur ihn bezieht, ist
  nicht belegt. Die Kopfzeile steht im Protokoll (`antwort.kopf`).
- **HTTP 404 mit Datum** heisst «für diesen Tag kein Stand gespeichert», nicht «unauffällig».
- **`client.proxies`** nennt Proxy-Netze, deren Verkehr Spur von der Adresse aus beobachtet hat. Das sagt nicht, wem
  die Adresse gehört: Dieselbe Adresse kann daneben gewöhnlichen Verkehr tragen. Dass die Adresse zu einem Privat- oder
  Mobilfunkanschluss gehört, schreibt die Einordnung nur, wenn `infrastructure` das im Wort trägt (RESIDENTIAL, MOBILE).
  Die möglichen Werte dieses Feldes nennt die Dokumentation nicht.
- **Das Merkmal `CALLBACK_PROXY`** heisst laut Spur «the network can route traffic for residential or malware
  proxies». Ohne beobachtetes Proxy-Netz zählt es weiter zum Wert «ja», mit dem Hinweis, dass damit kein Verkehr von
  dieser Adresse belegt ist. Ob das die richtige Gewichtung ist, lässt sich erst an echten Antworten prüfen.
- **Der Ort ist gemessen**, nicht aus dem Register. Ein anderes Land als bei RIPEstat oder AbuseIPDB ist deshalb
  kein Fehler einer Quelle.
- **Netz.** Die Schnittstelle läuft unter `api.spur.us` auf Port 443. Wer ausgehend nur einzelne Adressen freigeben
  kann, findet die festen Adressen in der Dokumentation von Spur (Abschnitt «Network and firewall»).

**AbuseIPDB.** Meldungen stammen von jedermann. Der Score fasst zusammen, er beweist nichts. Anbieter, Nutzungsart,
Domain und Land bezieht AbuseIPDB laut eigener Dokumentation von IPinfo: Im Befund heisst es «laut AbuseIPDB, dort
von IPinfo», und die Angabe zählt nicht als eigene Bestätigung des Netzinhabers. `abuseipdb_pruefen` fragt mit
`verbose`: Die Rohdatei enthält dann alle Meldungen des Zeitraums (laut Anbieter bis 10'000) und kann gross werden.
Der Befund zeigt die jüngsten zehn, mit `meldungen` bis 100. Für eine Zeitachse ist das der sparsame Weg:
`abuseipdb_meldungen` kostet das knappere Kontingent (100 am Tag, je Seite eine Abfrage) und ist laut Anbieter eine
offene Beta. «total» dort gilt für `zeitraum_tage` (Vorgabe 30), «totalReports» von `abuseipdb_pruefen` für 90 Tage.
Jede IP kostet in `abuseipdb_pruefen` und in `ip_einordnung` je eine Abfrage `check`: Die beiden teilen den
Fall-Cache nicht.

**Einordnung einer IP (`ip_einordnung`).** Ein Werkzeug, mehrere Stimmen. Jede Teilabfrage steht einzeln im
Protokoll (Werkzeug `ip_abruf`), die Auswertung als eigener Eintrag. Der Wert zum Anonymisierungsdienst ist «ja»
(mindestens eine Quelle führt die Adresse, bei Widerspruch mit dem Vermerk «Quellen uneinig»), «kein Hinweis»
(mindestens eine Quelle hat geantwortet, keine führt sie) oder «nicht geprüft». Kontaktpersonen aus den Registern
und aus der Antwort von ipapi.is gibt das Werkzeug nicht weiter: Gebraucht wird, wem das Netz gehört, nicht wer
dort arbeitet. In den Rohdateien stehen sie, unverändert.

**proxycheck.io.** Betreiber und Sitz nennt der Dienst auf seinen Seiten nicht (Bedingungen, Datenschutz und
Kontakt gelesen am 16.11.2026). Server laut eigener Angabe in Kanada, Grossbritannien, Deutschland, Finnland, Polen
und Singapur. Bedingungen vom 22.11.2026 (gelesen am 28.11.2026, davor die Fassung vom 12.7.2026): Die Daten dürfen
den eigenen Dienst anreichern, das ganze Ergebnis der Schnittstelle darf nicht wörtlich weitergegeben werden (der
Rapport nennt deshalb nur die einschlägigen Angaben), ein kostenloses Konto je Kunde, der Schlüssel bleibt in der
Organisation. Für Software, die man für andere schreibt, verlangen sie die direkte Abfrage mit dem eigenen
Schlüssel des Nutzers und verbieten das Durchleiten über eigene Server. Das Gateway läuft am Arbeitsplatz, fragt
direkt und nimmt den Schlüssel des Nutzers. Ein zentraler Dienst mit gemeinsamem Schlüssel für mehrere Stellen
wäre davon nicht gedeckt. Den Einsatz durch Behörden regeln sie nicht eigens, eine Nennung verlangen sie nicht.
Der Anbieter speichert die abfragende Adresse bis 24 Stunden und Zähler über 90 Tage. Der Schalter «Address
Logging» im Konto ist die zweite Sicherung neben `tag=0`. Im Konto, dessen Schlüssel das Gateway nutzt, dürfen
keine eigenen Regeln und keine Whitelist oder Blacklist aktiv sein: Sie verändern die Antwort der Schnittstelle.
Der Schalter «Dashboard API» bleibt aus: Er gäbe dem Schlüssel auch Schreibrechte auf Listen und Regeln.

Was die Antwort über die Zeit sagt: `first_seen` und `last_seen` sind die erste und die letzte Sichtung. Dazwischen
kann ein Eintrag abgelaufen und wieder aufgenommen worden sein (Blog des Anbieters vom 10.10.2026). Liegt die Tatzeit
zwischen beiden, schreibt das Gateway deshalb nicht mehr «war zur Tatzeit geführt» (so bis zum 28.11.2026), sondern
nennt die beiden Zeitpunkte und sagt, dass die Quelle nicht mehr belegt. `times_seen` ist eine laufende Gesamtzahl
ohne genannten Zeitraum. Die Fassung der Antwort ist mit `ver=24-June-2026` festgelegt: Ohne die Angabe gälte, was im
Konto eingestellt ist. Fehlen die Erkennungen in der Antwort, gilt die Quelle als nicht befragt, nie als «kein
Hinweis». Der Fall-Cache hält eine Stunde. Der Anbieter empfiehlt für Treffer höchstens 15 Minuten: Das Gateway
bleibt bei der Stunde, weil sie Kontingent spart und die Tat in der Regel Tage zurückliegt.

Am 28.11.2026 gesehen: Für 8.8.8.8, einen öffentlichen DNS-Dienst, antwortet die Quelle mit `anonymous: true`,
Risiko 100, ohne Art und ohne Dienst, und nennt als erste und letzte Sichtung den Zeitpunkt der Abfrage. Was
«anonym» dann heisst, dokumentiert der Anbieter nicht. Das Gateway gibt den Wert weiter wie geliefert («ja», mit dem
Hinweis, dass der Eintrag nicht auf einer früheren Beobachtung beruht und ohne zweite Quelle kein Beleg ist). Ob ein
solcher Eintrag überhaupt als «ja» zählen soll, ist eine offene Frage an den Eigentümer. Die echte Antwort weicht von der Dokumentation ab: Das Risiko steht
unter `detections`, der Ort unter `location.country_code` und `city_name`, die Löschung unter
`detection_history.delisted` und `delist_datetime` (die Referenz des Anbieters nennt sie je Art unter
`detection_history.anonymous`, das Gateway liest beide Formen). Ein Feld für Residential Proxies gibt es nicht: Sie zeigen sich
an der Art des Netzes (`Residential`, `Wireless`) zusammen mit einer Erkennung. Der Parameter `history` steht nur im
Blog des Dienstes vom 11.2.2026, der Dienst nimmt ihn an.

**ipapi.is.** Betreiber ist ein Einzelunternehmer in Berlin (Impressum des Dienstes). Bedingungen vom 3.10.2026: Das
kostenlose Paket liefert die volle Antwort für jeden zulässigen Zweck, die Nutzung ist intern, einzelne Ergebnisse
dürfen in eigenen Aufzeichnungen bleiben, Weitergabe der Daten als solche ist ausgeschlossen. Juristische Personen
des öffentlichen Rechts sind als Kunden genannt. Abgefragte Adressen speichert der Dienst laut seiner Vereinbarung
zur Auftragsverarbeitung nicht. Ohne Schlüssel antwortet er seit dem 1.9.2026 gekürzt (30 Abfragen am Tag, keine
Merkmale `is_vpn`, `is_proxy`, `is_tor`) und sperrt einen Anschluss, der nach einer Abweisung weiterfragt. Das
Gateway fragt deshalb nur mit Schlüssel und wiederholt nie. Der Schlüssel geht im Körper der
Anfrage mit, nicht in der Adresse. Laut eigener Dokumentation erkennt `is_proxy` vor allem offene Proxys,
Residential und mobile Proxys meist nicht.

So liest das Gateway die Merkmale (Bedeutung laut Dokumentation des Anbieters, gelesen am 23.11.2026. Die zweite,
unabhängige Prüfung dieser Zitate stand am 29.11.2026 noch aus):

- **`is_tor`** heisst Knoten des Tor-Netzes: «an exit node or another relay». Die Einordnung schreibt deshalb nicht
  «Ausgang», sondern nennt beide Fälle. Ob eine Adresse an einem Tag Ausgang war, zeigt das öffentliche Archiv des
  Tor-Projekts (ExoneraTor): eine Abklärung von Hand, erfasst mit `tools/beleg.py`.
- **`is_vpn`** heisst Ausgang oder Server eines VPN-Dienstes. Das Objekt `vpn` nennt die Art. Nur bei `exit_node`
  («we saw traffic leave the VPN from this address») führt das Gateway die Adresse als Ausgang. Bei `vpn_server` und
  ohne Objekt `vpn` steht ein Hinweis dabei. Ein Eintrag bleibt laut Anbieter bis zu 45 Tage nach der letzten Sichtung
  stehen.
- **`egress_service`** ist kein Merkmal für Anonymisierung. Als Anonymisierungsdienst zählt nur die Art
  `private_relay` (zum Beispiel iCloud Private Relay). `secure_web_gateway` erscheint als Zugang einer Firma,
  `satellite`, `dns_resolver` und `email_gateway` als Merkmal des Anschlusses. Bis zum 28.11.2026 zählte jede Art als
  Anonymisierungsdienst.

Am echten Dienst trug bisher keine Testadresse ein Objekt `vpn` oder `egress_service`.

**Wo ipapi.is verarbeitet.** Anfragen an `api.ipapi.is` verarbeitet der Anbieter laut seiner Vereinbarung zur
Auftragsverarbeitung am nächsten Standort: Deutschland, USA oder Singapur. Nur `de.ipapi.is` bleibt laut Anbieter in
Deutschland. Das Gateway fragt `api.ipapi.is`. Ob Adressen aus Verfahren den EWR verlassen dürfen, entscheidet die
Behörde.

Nach einer Abweisung (HTTP 403 oder 429) fragt das Gateway ipapi.is nicht mehr, bis es neu startet. So sieht das aus:

- **Im Protokoll.** Für jede Adresse, die danach gefragt werden sollte, steht ein Eintrag mit dem Ergebnis
  `nicht_ausgefuehrt` und dem Verweis auf die Abweisung (`ausgesetzt.wegen`). Er zählt nicht als Abfrage. Für eine
  Pflichtquelle gilt die Adresse damit als gefragt und gescheitert, nicht als offen.
- **Im Fall-Cache.** Eine gültige Antwort (höchstens eine Stunde alt) gilt weiter.
- **Die Kontoabfrage `ipapi_kontingent`.** Nach einem leeren Tageskontingent (`ERR_QUOTA_EXCEEDED`) geht sie weiter
  hinaus: Sie zeigt dann den Stand. Nach jeder anderen Abweisung ruht auch sie (Schlüssel ungültig, Konto oder Anschluss
  gesperrt). Wird sie selbst abgewiesen, setzt sie die Abfragen ebenso aus.
- **Was nicht aussetzt.** Ein Verbindungsfehler und eine Störung beim Anbieter (HTTP 500): Die nächste Adresse wird
  wieder gefragt.

Eine Abweisung war am echten Dienst nie zu sehen. Ihre Form stammt aus der Dokumentation des Anbieters (gelesen am
23.11.2026).

**RIPEstat.** Betreiber ist das RIPE NCC in Amsterdam, die Vergabestelle für Europa. Kein Schlüssel. Der Dienst
bittet um einen Namen der Anwendung (`sourceapp`, einstellbar über `OSINT_RIPESTAT_APP`), um höchstens acht
gleichzeitige Anfragen und ab rund 1'000 Anfragen am Tag um eine Anmeldung. Die Bedingungen nennen Netzanalyse und
Forschung als Zweck, verbieten die Weitergabe der Daten als eigenes Angebot und verlangen bei Veröffentlichungen
die Nennung des RIPE NCC. Den Einsatz durch Behörden regeln sie nicht eigens. Wer das Netz zur Tatzeit ankündigte,
kommt aus den Routing-Daten (alle Register). Wem es damals zugeteilt war, kennt der Dienst nur für Netze der
RIPE-Datenbank: Für ARIN, APNIC, LACNIC und AFRINIC sagt das Ergebnis, dass nur der heutige Eintrag bekannt ist.

**urlscan.io.** Betreiber ist die urlscan GmbH in Deutschland. Die Suche findet öffentliche Scans. Wie weit sie
zurückreicht, nennt die Antwort (`search_date_limit_days`, am 16.11.2026 mit dem kostenlosen Konto 365 Tage). Eine Suche nach einer Domain findet auch Scans, in denen die Domain nur
nachgeladen wurde. Wie viele Treffer es gibt, sagt `gesamt`. Zeigt das Ergebnis weniger, steht `weitere_vorhanden: true`
da. Das Gateway rechnet das selbst aus: Das Feld `has_more` der Quelle sagt etwas anderes, nämlich dass die Zählung
gekappt ist (am 16.11.2026 bei 10'000). Dann ist `gesamt` eine Untergrenze (`gesamt_ist_untergrenze`). Im Urteil eines
Scans steht die Zeile «Prüfdienste» auch dann, wenn kein Prüfdienst geurteilt hat (`enginesTotal: 0`, so am 16. und
28.11.2026 gesehen, mit einer Punktzahl von -99): Das Gateway schreibt das dazu, die Zeile entlastet nichts. Ein
fertiges Ergebnis gilt im Fall 30 Tage. Ein «kein Treffer» beim Ergebnis wird nie aus dem Fall-Cache bedient (im Protokoll
steht er): Solange ein Scan läuft, gibt es sein Ergebnis noch nicht, der nächste Abruf fragt wieder nach. Lehnt urlscan.io eine Suche oder Einreichung ab
(HTTP 400), steht der Wortlaut der Quelle in der Meldung. Der Seitentext (`/dom/`) ist Fremdinhalt: Das Werkzeug gibt ihn als Text zurück, gekürzt und
gekennzeichnet, nie als HTML. Das Bildschirmfoto liegt als PNG in den Rohdaten. Einreichen: nur mit Freigabe
`aktiv`, nach einer Suche nach vorhandenen Scans, nach einem Blick aufs Kontingent, und immer mit
`visibility: private`. Dafür gibt es keinen Parameter, und im Kern des Gateways sitzt eine Schranke: Eine
Einreichung ohne «private» verlässt das Gateway nicht, egal welches Werkzeug sie schickt. Reicht das Kontingent
für private Scans nicht (kostenlos 50 am Tag, 5 je Minute), wird nicht eingereicht. Meldet der Dienst für den Scan
eine andere Sichtbarkeit zurück, steht das als Warnung im Ergebnis. Die Bedingungen vom 22.7.2020 sprechen von
persönlicher, nicht kommerzieller Nutzung. Die Hilfeseite des Dienstes nennt die Nutzung im Arbeitsalltag
(Sicherheitsbetrieb, Untersuchungen, Berichte) ausdrücklich in Ordnung und bittet bei grossen Mengen um Rückfrage.
Ob das den Einsatz einer Behörde deckt, entscheidet ihr: im Zweifel den Anbieter fragen oder ein bezahltes Konto nehmen.

**Abklärung von Hand und Spur.** `tools/beleg.py` ist an keine Quelle gebunden. Zum kostenlosen Zugang von Spur
steht in der Hilfe des Anbieters (gelesen am 16.11.2026): «No. Spur does not offer free or discounted accounts for
law enforcement or government investigative agencies. Standard commercial licensing applies». Die kostenlose
Lizenz ist nach den Bedingungen für die eigene Erprobung gedacht. Für Ermittlungen deckt sie das Nachschlagen von
Hand also nicht: Dafür braucht es eine bezahlte Lizenz.

**urlquery.** `urlquery_einreichen` reicht immer mit dem Zugriff `private` ein. Einen Parameter dafür gibt es nicht mehr,
und die Schranke im Kern des Gateways lässt eine Einreichung mit anderem Zugriff nicht hinaus. Vor jeder Einreichung sucht der Analyst
nach vorhandenen Berichten.

Ohne Feldnamen sucht urlquery im Volltext der Berichte ([Hilfe des Anbieters](https://urlquery.net/help/search)). Am
16.11.2026 lieferte «example.com» so 25'280 Treffer, die obersten ohne Bezug zur Domain. `urlquery_suche` erkennt
deshalb, ob der Suchtext eine Domain, IP, URL oder ein Hash ist, und fragt die passenden Felder ab, für eine Domain
`url.domain`, `url.fqdn`, `final.url.*` und `http.url.*`. Mit `art=text` bleibt die Volltextsuche möglich, das
Ergebnis sagt es dann dazu. Ein Treffer heisst: Der Wert kommt im Bericht vor. In welcher Rolle, zeigt erst der
Bericht. Dessen Form weicht von dem ab, was beim Bau angenommen war: Alarme stehen je Sensorgruppe unter
`detection`, Dateien unter `artifacts.files`. Beides ist behoben.

Die Nutzungsbedingungen von urlquery sprechen von «lawful, personal, non-commercial purposes». Ob euer Einsatz
darunter fällt, klärt ihr mit dem Anbieter.

Das Gateway spricht die Fassung v1 der Schnittstelle. Die Dokumentation des Anbieters beschreibt nur noch v2 und nennt
v1 abgekündigt, ohne Datum (gelesen am 23.11.2026). Am 28.11.2026 antworteten beide Fassungen mit demselben Schlüssel.
Die Umstellung auf v2 steht aus: Fällt v1 weg, fallen alle fünf Werkzeuge aus. Die Grenzen des Kontos (50 je Minute,
500 je Stunde und Tag) und der Rest stehen seit dem 28.11.2026 bei jeder Suche im Protokoll. Die Reputationsabfrage trägt
nur Zähler ohne Grenze (Kopfzeilen `x-apirate-day`, `-hour`, `-minute`), auch sie stehen im Protokoll. Welche Kopfzeilen
Bericht, Einreichung und Stand der Einreichung tragen, ist nicht gesehen.

**Web-Check.** 13 passive und 27 aktive Prüfungen. Passiv: `archives`, `block-lists`, `breaches`, `caa-records`,
`dns`, `dnssec`, `get-ip`, `rank`, `shodan`, `subdomains`, `threats`, `txt-records`, `whois`. Die Prüfung
`threats` bleibt nur passiv, solange in der Web-Check-Instanz kein Cloudmersive-Schlüssel hinterlegt ist: Mit
Schlüssel lässt sie die Seite von Cloudmersive aufrufen. `mail-config` gilt hier als aktiv, weil sie die
MTA-STS-Richtlinie vom Server des Ziels holt.

Web-Check meldet eine gescheiterte Prüfung mit HTTP 200 und dem Feld `error`, eine ausgelassene mit dem Feld
`skipped`. Das Gateway deutet beides: `error` ist ein Fehlschlag («nicht geprüft»), `skipped` ist «kein Treffer»,
wenn es nichts gab («No TXT records for this host»), und ein Fehlschlag, wenn der Instanz ein Schlüssel fehlt oder
keine der befragten Stellen geantwortet hat. Die Prüfung `shodan` braucht einen Shodan-Schlüssel im Container. Den
gibt die Einrichtung nicht weiter, die Prüfung meldet deshalb «nicht eingerichtet». Für Shodan gibt es die eigenen
Werkzeuge `shodan_host` und `shodan_internetdb`.

Die Prüfung `threats` befragt fünf Stellen und antwortet je Stelle. Am 16.11.2026 antworteten zwei (PhishTank,
NetAPI), drei nicht: Google Safe Browsing und Cloudmersive verlangen einen Schlüssel in der Instanz, URLhaus wies
die Anfrage mit HTTP 401 ab. Das Gateway nennt das unter `teilweise_nicht_geprueft`: Das Ergebnis gilt dann nur für
die Stellen, die geantwortet haben. Antwortet keine, ist die Prüfung ein Fehlschlag.

Die Instanz muss DNS, WHOIS und die befragten Dienste selbst erreichen. Hinter einem HTTPS-Proxy tut sie das oft
nicht: Dann scheitern die meisten Prüfungen, und das Gateway sagt es. `python3 tools/webcheck_live.py` ruft jede
passive Prüfung einmal auf und zeigt das Urteil samt Rohantwort. Derselbe Lauf wiederholt sich jede Woche im
Workflow «Web-Check live».

**ransomware.live.** Der Dienst gibt wieder, was Tätergruppen auf ihren Leak-Seiten behaupten. Die schlüssellose
API v2 ist laut Anbieter für die private Nutzung gedacht. Das Gateway nutzt sie nur, wenn `RANSOMWARE_LIVE_V2=1`
gesetzt ist. Für den Dienstgebrauch: API PRO mit Schlüssel, Bedingungen des Anbieters lesen. Sie verlangen, die Quelle in jedem
Bericht mit Verweis zu nennen (Stand 19.8.2026): Rapport und Datenblätter setzen die Angabe, sobald ein Beleg von
ransomware.live verwendet ist. Dasselbe gilt für Etherscan («Powered by Etherscan.io APIs»). Die Adresse steht als Text da,
nicht als anklickbarer Verweis: Rapport und Datenblätter führen nirgends nach aussen. Ob das dem Anbieter genügt, klärt die
fallführende Stelle mit ihm.

Listen sind gekürzt: An den Agenten gehen die ersten 60 Einträge in der Reihenfolge der Quelle (neueste zuerst),
`anzahl` nennt die Zahl der Quelle, `gezeigt` die der gelieferten Einträge. Die ganze Liste liegt in der Rohdatei.
Die API PRO wiederholt in jeder Antwort unter `client` die E-Mail-Adresse, auf die der Schlüssel lautet. Das
Gateway ersetzt sie in der Rohdatei durch `***` und vermerkt das im Protokolleintrag (`antwort.bereinigt`). Sonst
bleibt die Rohdatei, wie die Quelle sie geliefert hat.

**Ahmia-Sperrliste.** Die Liste ist reiner Text, je Zeile ein MD5-Wert. Nur das gilt als Liste: jede nichtleere Zeile
ein MD5-Wert, und mindestens 1'000 verschiedene Einträge (`SPERRLISTE_MINDESTENS` in `gateway/robin.py`; gesehen sind
rund 60'000). Alles andere ist ein Fehler der Quelle, nie «nicht auf der Liste» und nie «kein Treffer»: eine Fehler- oder
Wartungsseite, eine leere oder abgeschnittene Antwort, HTTP 404 und jeder andere Status. Das Werkzeug meldet dann einen
Fehler und rät vom Öffnen ab, die Prüfung steht so im Protokoll, sie kommt nicht in den Fall-Cache, und die Adresse gilt
nicht als geprüft. Bis zum 20.11.2026 stand ein solcher Eintrag als «ok» da. Bis zum 23.11.2026 genügten irgendwo im
Text 32 Hex-Zeichen, damit er als Liste galt (der Dateiname eines Stylesheets auf einer Wartungsseite: eine «Liste» mit
einem Eintrag, jede Adresse einen Tag lang «frei»), und HTTP 404 hiess «kein Treffer». Ändert Ahmia die Form der Liste,
scheitert jede Prüfung, bis das Gateway nachgeführt ist: Das ist die sichere Seite. Die Untergrenze erkennt keine Liste,
die nur zur Hälfte ankam. «Nicht auf der Liste» ist keine Unbedenklichkeitserklärung.

Geprüft wird nur eine Adresse, die sich auf genau eine Art lesen lässt (`host_aus` in `gateway/robin.py`): reines ASCII,
`http://` oder `https://` oder gar kein Schema, im Host-Teil nur Buchstaben, Ziffern, Punkt und Bindestrich, kein
Benutzerteil («@»), kein Rückstrich, keine Leer-, Steuer- und unsichtbaren Zeichen. Alles andere weist das Werkzeug
zurück. Bis zum 23.11.2026 las es nachsichtig: Bei `http://A.onion\@B.onion/` prüfte es B, während ein Abruf A öffnet.

Was ein Treffer heisst: Ahmia führt auf der Liste Adressen, die es aus seiner Suche ausschliesst. Einen Grund nennt die
Liste nicht. Sie ist keine reine Liste von Seiten mit Missbrauchsdarstellungen: Am 20.11.2026 standen auch die
Onion-Adressen der Suchmaschine DuckDuckGo und der Redaktion ProPublica darauf (Fallakte SELBSTTEST, P-1159 und
P-1160). Die Regel bleibt trotzdem: Steht eine Adresse auf der Liste, wird die Seite nicht geöffnet und dem
Sachbearbeiter gemeldet. Für die Arbeit an Erpressungsfällen kostet das nach der Stichprobe vom selben Tag nichts:
Sieben öffentlich gelistete Leak-Seiten von zwei Gruppen (laut ransomware.live) standen nicht auf der Liste (P-1152 bis
P-1158). Im Ermittlungsprotokoll heisst das Ergebnis der Prüfung «nicht auf der Sperrliste» oder «auf der Sperrliste».
Lässt sich die gesicherte Antwort nicht lesen oder ist sie keine Liste (so entstanden Einträge bis zum 23.11.2026),
heisst es «Liste nicht lesbar»: Der Eintrag belegt dann keine Prüfung.
«Treffer» stünde dort für das Gegenteil dessen, was ein Leser erwartet.

**Telegram Breach Monitor.** Die Seite auf osintcabal.org ist eine Hinweisseite auf den Telegram-Kanal
`breachdetect` und bietet selbst keinen maschinenlesbaren Feed. `telegram_kanal` liest die öffentliche
Web-Vorschau eines Kanals ohne Telegram-Konto. Nicht jeder Kanal hat eine: Am 16.11.2026 leitete Telegram für
`breachdetect` auf die Kanalseite um, ohne Beiträge. Das Werkzeug meldet dann «kein Treffer» mit dem Grund und
gibt wieder, was die Kanalseite zeigt (Titel, Beschreibung, Zahl der Abonnenten). Das ist eine Lücke, kein
«nichts gefunden»: Die Beiträge lassen sich so nicht lesen.

**TeleGramSint.** Das Werkzeug ist menügesteuert und für Agenten nicht bedienbar. Übernommen sind drei seiner
Abfragen. Weggelassen sind die Suche nach Telefonnummern, Mitgliederlisten, Online-Status und Stories:
Telefonnummern erreichen diesen Arbeitsplatz nach der Pseudonymisierung gar nicht, und die übrigen Abfragen
gehen über das hinaus, was für die Einordnung eines Kanals nötig ist. Die Anbieter hinter den RapidAPI-Diensten
sind Einzelpersonen unbekannter Herkunft. Vor dem Einsatz prüfen, ob Selektoren dorthin dürfen.

**Darkus.** Menügesteuert. Seine drei Suchmaschinen (Ahmia, Torch, notEvil) sind in Robin enthalten oder durch
dessen 16 Suchmaschinen ersetzt. Übernommen ist die Prüfung gegen die Ahmia-Sperrliste.

**Robin.** Eigener MCP-Server, läuft als Container (`apurvsg/robin`), Tor inklusive. Das Abbild ist auf eine
Prüfsumme festgelegt (Stand bei Docker Hub vom 3.10.2026, Robin 1.30.0), ebenso das von Web-Check (Stand vom
15.11.2026): Was läuft, ändert sich nicht von selbst. Ein neuer Stand ist ein bewusster Schritt. Weil Robin am Gateway
vorbeiläuft, gilt: Jeder Aufruf braucht die Zustimmung des Sachbearbeiters (Regel «ask»; die Oberfläche entscheidet
stattdessen nach den Regeln in `gateway/robin.py`), und der Sitzungs-Hook sichert jede Antwort als Beleg `X-0001` … in
der Fallakte und verkettet sie. Das gilt für die Server, die der Hook als Quelle kennt (`BELEG_SERVER` in
`.claude/hooks/protokoll_hook.py`, heute Robin). Andere MCP-Server sind Arbeitsmittel: Ihre Aufrufe stehen im
Sitzungsprotokoll, ihre Antworten sind kein Beleg. Für eine Behörde: aus dem eigenen Fork bauen und `ROBIN_IMAGE` setzen.

So arbeitet der Analyst mit Robin (alles am 20.11.2026 am festgelegten Abbild abgelesen, Suche und Lesen über Tor
ausgenommen):

| Werkzeug | Was es tut | Hier |
|---|---|---|
| `robin_health` | Sagt, ob Tor im Container bereit ist, auf Wunsch auch, welche der 16 Suchmaschinen antworten. | Erster Schritt jeder Recherche. |
| `robin_search` | Fragt die Suchmaschinen über Tor und gibt Titel und Adressen der Treffer zurück. Sucht nur mit einem Untersuchungsbereich, den ein Mensch gewählt hat (`preset`, `user_chose=true`). | Den Bereich wählt der Sachbearbeiter mit der Freigabe `darkweb`. `fall_status` gibt dem Analysten die beiden Angaben mit. |
| `robin_scrape` | Liest Seiten über Tor: nur Text (HTML und Klartext, höchstens 1 MB je Seite), keine Bilder, keine Dateien. Gibt je Seite Stand, Text und die Verweise darauf zurück. | Über `urls` als Liste, nicht über Treffernummern: Nur so lässt sich jede Adresse ihrer Prüfung gegen die Sperrliste zuordnen. Jede Adresse in der schlichten, eindeutigen Form. `allow_clearweb` (eine Seite im offenen Netz über Tor lesen) ist eine aktive Massnahme: Freigabe `aktiv` und Zustimmung je Aufruf. |
| `robin_refine`, `robin_filter` | Schärfen den Suchtext und sortieren Treffer aus, mit einem eigenen Sprachmodell. | Robin hat hier keines (Claude Code bietet ihm keines an): Beide geben die Arbeit an den Analysten zurück. Erlaubt, aber ohne Nutzen. |
| `robin_list_models`, `robin_list_investigations` | Listen Robins Sprachmodelle und bei Robin abgelegte Recherchen. | Beides ist hier leer. |
| `robin_investigate`, `robin_save_investigation` | Eine ganze Recherche in einem Aufruf, mit eigenem Sprachmodell. Ablage des Ergebnisses in einem Docker-Volume. | **Verboten** (`.claude/settings.json`). `robin_investigate` öffnet Seiten von sich aus, ohne Prüfung gegen die Sperrliste, und liefe hier mangels Sprachmodell ohnehin nicht. Die Ablage wäre ein zweiter Ort ausserhalb der Fallakte. Das Volume wird seit dem 20.11.2026 nicht mehr eingehängt. |

Robin antwortet als Text. Die erste Zeile nennt den Stand, und der entscheidet, was der Beleg belegt:

| Stand in Robins Antwort | Im Protokoll | Bedeutung |
|---|---|---|
| `status: ok` mit Treffern oder gelesenen Seiten | Treffer, «2 von 4 Seiten gelesen» | Die Suche lief, die Seiten wurden gelesen. |
| `status: no_results` | kein Treffer | Die Suche lief, die Suchmaschinen fanden nichts. |
| `status: engines_unreachable`, keine Seite lesbar | Fehler | Versucht und gescheitert. Das ist eine Lücke, kein «nichts gefunden». |
| `status: tor_bootstrapping`, `status: needs_domain`, `error: …` | nicht ausgeführt | Es ging nichts hinaus: Tor war nicht bereit, der Untersuchungsbereich fehlte, oder Robin wies den Aufruf zurück. Ein solcher Beleg belegt keine Suche. Der Rapport nimmt ihn nicht an. |

Bis zum 20.11.2026 stand jede dieser Antworten als «✓ gesichert» im Ermittlungsprotokoll. Das Protokoll liest ältere
Einträge neu: Was sie belegen, sagt die gesicherte Antwort. Ein Aufruf, den Robin nicht ausgeführt hat, zählt nicht als
Abfrage: Im Kopf des Protokolls steht er unter «nicht ausgeführt», zusammen mit den Aufrufen ohne Nummer.

Die Regeln für einen Aufruf von Robin stehen in `gateway/robin.py` (`verstoss`): Freigabe `darkweb`, Suche im
Untersuchungsbereich der Freigabe, kein Platzhalter im Suchtext, Seiten nur über `urls` und erst nach der Prüfung
gegen die Sperrliste, `allow_clearweb` nur mit Freigabe `aktiv`. Die Oberfläche lehnt ab, was sie verletzt. Am
Terminal entscheidet der Mensch. Der Sitzungs-Hook prüft denselben Aufruf nach der Ausführung und schreibt einen
Verstoss in den Beleg (`regel`): Im Ermittlungsprotokoll steht dann «Regel verletzt» mit dem Grund, und der Analyst
bekommt den Hinweis, es unter Auffälligkeiten zu melden.

Im Einzelnen, seit dem 23.11.2026 (Gegenprüfung der Pakete S und T):

- **Was sich nicht prüfen lässt, ist nicht zulässig.** `urls` muss eine Liste von Texten sein. Kam die Liste als Text
  (auch als JSON-Text, so senden Sprachmodelle Listenfelder gelegentlich), fand die Prüfung vorher keine Onion-Adresse
  und liess den Aufruf zu. Jede Adresse muss sich auf genau eine Art lesen lassen (dieselbe strenge Form wie bei
  `onion_sperrliste`, siehe [Hinweise](#hinweise-je-quelle)): So prüft die Regel denselben Host, den Robin öffnet. Die
  Absage zeigt unsichtbare Zeichen in der Adresse als `\u200b` und ähnlich. Umlaute im Pfad gehören in die
  Prozent-Schreibweise.
- **Offenes Netz.** Ohne `allow_clearweb` ist eine Adresse, die nicht auf `.onion` endet, nicht zulässig (Robin weist
  sie ohnehin zurück). Mit `allow_clearweb` und Freigabe `aktiv` hält der Aufruf die Regeln ein, ist aber eine aktive
  Massnahme: Die Oberfläche erlaubt ihn nie von selbst, sie legt ihn dem Sachbearbeiter als Fenster vor, jeden Aufruf
  einzeln. Der Beleg führt ihn mit den Freigaben «darkweb, aktiv». Steht hinter einer Adresse im offenen Netz ein
  Onion-Dienst (Tor2Web: `<name>.onion.ly`), gilt für ihn die Sperrliste wie für die Onion-Adresse selbst.
- **Platzhalter.** Erkannt werden `[PERSON_01]` in jeder Schreibweise (`[person_01]`, `[ PERSON_01 ]`) und die Form
  ohne Klammern für die Typen dieses Arbeitsplatzes (`PERSON_03`, `ADRESSE_02`: so schreiben sie manche Werkzeuge im
  Haus). Ein Platzhalter eines fremden Werkzeugs mit anderem Typnamen und ohne Klammern bleibt unerkannt: Das breite
  Muster der PII-Prüfung träfe auch Suchbegriffe wie `LOCKBIT_30`.
- **Zu jeder gelesenen Seite** steht im Beleg, was für sie galt: «frei» oder «gesperrt» mit der Nummer der Prüfung,
  «nicht geprüft», oder «offenes Netz» für eine Adresse, die eindeutig dorthin führt.

Als Pflichtquelle gilt Robin als gefragt, wenn eine Suche oder ein Lesen hinausging. Kommt Tor nicht hoch, sucht der
Analyst nicht (seine Anweisung endet nach der dritten Bereitschaftsprüfung). Dann zählt die Bereitschaftsprüfung: Ist
die Freigabe `darkweb` erteilt und ergab auch die jüngste Prüfung «Tor nicht bereit», steht die Pflichtquelle als
Fehlschlag da, mit dem Grund «Tor war nicht bereit», im Stand (`fall_status`, Oberfläche) und im Rapport. Das ist eine
Lücke, kein Mangel. War Tor bei einer späteren Prüfung bereit, und es wurde trotzdem nie gesucht, bleibt die Pflicht
offen (`gateway/pflichtquellen.py`, `_ohne_tor`). Bis zum 23.11.2026 zählte nur ein Suchversuch: Wer der Anweisung
folgte, hinterliess «nie abgefragt» ohne Grund.

Der Sitzungs-Hook zerlegt jede Antwort von `robin_scrape`, um die Seiten zu nennen. Der Ausdruck für Robins
Verweisliste («Onion links on this page») rechnete bis zum 23.11.2026 exponentiell, wenn eine Seite diese Überschrift
mitten im Text über einer Zeile aus lauter «- » trug: Der Hook lief über sein Zeitlimit von 20 Sekunden, und die Antwort
wurde kein Beleg. Ob Robin eine Leerzeile aus dem Seitentext durchreicht (ohne sie greift der Ausdruck nur auf Robins
eigene Liste), ist nicht geprüft. Der Ausdruck ist jetzt eindeutig gefasst. Bricht die Sicherung trotzdem einmal ab,
nachdem die Rohdatei geschrieben ist, scheitert der nächste Aufruf nicht mehr an ihr: Sie bleibt unverändert und rückt
unter dem Namen `X-000N_<werkzeug>.abgebrochen.txt` zur Seite, und der neue Beleg nennt sie (`antwort.liegen_geblieben`).
Dasselbe gilt seit dem 28.11.2026 für die Rohdateien des Gateways (`P-000N_<werkzeug>.abgebrochen.<Endung>`): Vorher
scheiterte nach einem solchen Abbruch jede weitere Abfrage des Falls an der schreibgeschützten Datei.

```bash
docker build -t robin-intern /pfad/zu/eurem/robin-fork
echo 'ROBIN_IMAGE=robin-intern' >> .env
./setup.sh
```

Was Robin vom Rechner und vom Netz braucht. Die Angaben stammen aus Startskript, Quelltext und Fehlerhilfe des
Projekts (gelesen am 17.11.2026) und aus dem Betrieb des festgelegten Abbilds am 20.11.2026. Dort kam Tor nicht hoch:
Das Netz der Prüfumgebung lässt Tor nicht zu. Der zweite Punkt der Liste ist damit bestätigt, Suchen und Lesen über Tor
sind nicht gesehen.

- **Kein Tor und kein SOCKS5 auf dem Rechner.** Tor läuft im Container. Robin spricht es dort über
  `socks5h://127.0.0.1:9050` an, der Port ist nach aussen nicht veröffentlicht. `OSINT_PROXY` hat damit nichts zu
  tun: Die Einstellung lenkt nur die Abfragen des Gateways.
- **Der Container muss das Tor-Netz direkt erreichen.** Robin kennt keine Einstellung für Brücken (Bridges:
  Zugänge für Netze, die Tor sperren) und keine für einen vorgeschalteten Proxy. In einem Netz, das Tor sperrt oder
  nur über einen Web-Proxy nach aussen lässt, kommt Tor nicht hoch. Dann braucht es ein Netz, das Tor zulässt,
  oder ein eigenes Abbild mit eigener Tor-Konfiguration (`ROBIN_IMAGE`).
- **Claude Code startet den Container zu Beginn jeder Sitzung** und entfernt ihn an ihrem Ende. Von Hand ist
  nichts zu starten. Tor läuft dabei sofort an und verbindet sich mit dem Tor-Netz, auch wenn der Fall keine
  Freigabe `darkweb` hat. Gesucht und gelesen wird erst mit einem Werkzeugaufruf, und der braucht die Freigabe. Wer
  diese Verbindung an einem Arbeitsplatz nicht will, richtet ihn ohne Robin ein: `./setup.sh --ohne-robin`.
- **Tor braucht nach dem Start zehn Sekunden bis zwei Minuten.** Bis dahin melden `robin_search` und
  `robin_scrape` den Stand `tor_bootstrapping` und tun nichts. `robin_health` zeigt, ob Tor läuft und welche
  Suchmaschinen antworten. Bleibt es bei `tor_bootstrapping`, erreicht der Container das Tor-Netz nicht.
- **«Abbild geladen» heisst nicht «bereit».** `python3 tools/pruefen.py` sagt ohne `--live` nur, dass das Abbild da
  ist. Mit `--live` startet es Robin so, wie Claude Code es tut, wartet bis zu zwei Minuten auf Tor und fragt, wie
  viele Suchmaschinen antworten. Gesucht wird dabei nichts.
- **Robin legt nichts mehr ausserhalb der Fallakte ab.** Bis zum 20.11.2026 hängte `.mcp.json` ein Docker-Volume
  (`robin-investigations`) in den Container ein. «Alles löschen» liess es stehen, und gesichert wurde es nicht.
  Seither wird es nicht mehr eingehängt. Ist es von früher noch da: `python3 tools/dienste.py` zeigt es, die
  Einrichtung entfernt es, wenn es leer ist, und «Alles löschen» legt seinen Inhalt in die Sicherung und entfernt es.
- **Ein Schlüssel für ein Sprachmodell ist nicht nötig.** Ohne ihn fragt Robin beim Start keinen Anbieter an.

**4chan.** Die Lese-API liefert den Katalog eines Boards. Gesucht wird lokal darin. Threads verschwinden nach
kurzer Zeit, `chan_thread` sichert sie in den Rohdaten.

**Mastodon.** `mastodon_instanz` funktioniert auch bei Instanzen, die sich nicht auffindbar machen.
`mastodon_konto` sucht über eine Instanz eurer Wahl (Standard `mastodon.social`) und braucht die Freigabe
`personenbezug`.

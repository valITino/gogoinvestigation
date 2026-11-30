---
name: ioc-extraktion
description: Zieht technische Indikatoren (IP-Adressen, Domains, URLs, Datei-Hashes, E-Mail-Adressen der Täterseite, Onion-Adressen, Wallets, Transaktions-IDs, Gruppennamen, Konten) aus pseudonymisierten Rapporten und Nachträgen und legt sie als indikatoren.json ab. Verwenden zu Beginn einer Ermittlung oder wenn ein weiteres Dokument in einen Fall aufgenommen wurde.
---

# Indikatoren aus Eingangsdokumenten ziehen

Ziel ist eine vollständige, saubere Liste dessen, was sich technisch abfragen lässt, mit Fundstelle. Was hier
fehlt, wird nie abgefragt. Was hier falsch abgeschrieben ist, führt zu falschen Befunden.

## Vorgehen

1. Lies nur Dokumente, die `fall_status` unter `eingang` nennt. Anderes ist nicht durch die PII-Prüfung gegangen.
2. Gehe das Dokument Absatz für Absatz durch. Notiere jeden Indikator mit der Fundstelle (Ziffer, Abschnitt oder Zeile).
3. Übernimm Werte zeichengenau. Vergleiche lange Werte (Hashes, Onion-Adressen) nach dem Abschreiben noch einmal mit dem Original.
4. Schreibe das Ergebnis nach `faelle/<Fall-ID>/arbeitsstand/indikatoren.json`.

## Was ein Indikator ist

| Typ | Erkennen | Normalisieren |
|---|---|---|
| `ip` | IPv4, IPv6 | Entschärfung auflösen: `203[.]0[.]113[.]7` → `203.0.113.7` |
| `domain` | Hostnamen | Kleinschreibung, ohne Punkt am Ende, `[.]` → `.` |
| `url` | http(s)-Adressen | `hxxp` → `http`, Pfad und Parameter unverändert lassen |
| `hash` | 32, 40 oder 64 Hex-Zeichen | Kleinschreibung. Dateiname als Anmerkung |
| `email` | Adressen der Täterseite (Absender, Kontaktadresse im Erpresserschreiben) | Kleinschreibung |
| `onion` | 56 Zeichen (oder 16) plus `.onion` | Kleinschreibung |
| `wallet` | Adressen für Kryptowährungen: Bitcoin (`1…`, `3…`, `bc1…`), Ethereum und Verwandte (`0x` und 40 Zeichen), TRON (`T…`), Monero | unverändert, Gross- und Kleinschreibung zählt. Kette und Währung aus dem Dokument als Anmerkung |
| `transaktion` | Transaktions-IDs von Zahlungen in Kryptowährungen: 64 Hex-Zeichen, bei Ethereum mit `0x` davor | unverändert. Kette, Betrag, Datum und Empfänger aus dem Dokument als Anmerkung |
| `gruppe` | Namen von Tätergruppen, Malware-Familien, Kampagnen | Schreibweise des Dokuments |
| `konto` | Benutzernamen, Kanäle, Handles der Täterseite | mit Plattform als Anmerkung |

## Was kein Indikator ist

- **Platzhalter.** `[PERSON_01]`, `[ORG_01]`, `[TEL_01]`, `[EMAIL_01]` und alles in dieser Form, auch ohne eckige
  Klammern (`ADRESSE_02`) und mit anderen Typen (`HEIMATORT_01`). Sie stehen für
  Personendaten und werden nie abgefragt. Erwähne im Plan, wenn eine Abfrage nur mit dem Klarnamen möglich wäre
  (zum Beispiel die Suche nach der geschädigten Organisation auf Leak-Seiten). Sie wird im Haus nachgeholt.
- **Infrastruktur der Geschädigten.** Deren eigene Server, Domains und Adressen werden nicht untersucht,
  ausser der Auftrag verlangt es ausdrücklich. Im Zweifel als `rolle: "Geschädigtenseite, nicht abfragen"` aufnehmen.
- **Interne und reservierte Adressen** (10.x, 192.168.x, 127.x, 169.254.x). Als Kontext notieren, nicht abfragen.
- **Allgemeingut.** Adressen grosser Dienste (öffentliche DNS-Resolver, Mailanbieter, CDN) sagen nichts über den Täter.

## Auffälligkeiten sofort melden

- **Eine geschützte Angabe steht im Klartext da.** Geschützt sind nach der Vorgabe des Eigentümers die Angaben zur
  Dienststelle, zur Verfasserin oder zum Verfasser (EL-Fall) und zu Geschädigten (CLAUDE.md, «Was pseudonymisiert ist»).
  Dann: die Angabe nicht verwenden und nirgends hinschreiben, die Stelle in `arbeitsstand/klartext.json` eintragen
  und dem Sachbearbeiter mit Dokument und Zeile nennen. Du arbeitest weiter. Das Format, ohne den Wert:

  ```json
  {"stellen": [{"dokument": "rapport-01.txt", "zeile": 67, "was": "Adresse im Abschnitt Geschädigte/-r"}]}
  ```

  `was` nennt die Art der Angabe und den Abschnitt, nie die Angabe selbst.
- **Angaben der Täterseite im Klartext sind gewollt:** Namen, Rufnummern, Konten, E-Mail-Adressen, Benutzernamen im
  Abschnitt «Beschuldigte/-r» oder im Sachverhalt. Sie sind keine Auffälligkeit. Für Rufnummern und Bankkonten gibt
  es im Gateway keine Quelle: Sie sind keine Indikatoren, sondern Ansätze für ein Editionsbegehren beim Anbieter oder
  bei der Bank. Trage sie unter `nur_im_haus_abfragbar` ein, mit der Art und der Fundstelle.
- **Ein Dokument ist offenbar gar nicht pseudonymisiert** (keine Platzhalter, Angaben zu Geschädigten an vielen
  Stellen): Du hältst nicht an. Der Sachbearbeiter hat es in den Fall genommen. Trage das Dokument als Ganzes in
  `arbeitsstand/klartext.json` ein, ohne `zeile` (`{"dokument": "rapport-01.txt", "was": "Dokument ohne Platzhalter"}`),
  nenne es ihm im ersten Satz deiner Antwort und zieh die technischen Indikatoren wie sonst. Die geschützten Angaben
  verwendest du nicht und schreibst sie nirgends hin.
- Ein Wert ist erkennbar verstümmelt (Hash mit 63 Zeichen, IP mit fünf Blöcken). Als `anmerkung` festhalten und nicht abfragen.

## Wallets und Transaktionen

Adressen für Kryptowährungen tragen eine Prüfsumme. Ein einziges falsch abgeschriebenes Zeichen macht sie ungültig,
und das lässt sich prüfen, ohne etwas abzufragen: `mcp__osint__krypto_adresse_pruefen` für jede Adresse und jede
Transaktions-ID. Meldet das Werkzeug «Prüfsumme stimmt nicht», nimm den Wert mit `abfragen: false` und der
Anmerkung «Prüfsumme falsch, mit dem Original vergleichen» auf. Das Original liegt im Haus, nicht bei dir.

Halte in der Anmerkung fest, was das Dokument zur Zahlung sagt: Währung und Kette («USDT auf TRON»), Betrag,
Datum, und wessen Adresse es ist. Eine Adresse mit `0x` gibt es auf mehreren Ketten zugleich. Welche gemeint ist,
steht nur im Dokument. Die Adresse, von der ein Geschädigter gezahlt hat, gehört zur Geschädigtenseite:
aufnehmen mit `abfragen: false`. Abgefragt werden die Zahlung selbst und die Adresse des Empfängers.

## Format

```json
{
  "fall_id": "<Fall-ID>",
  "quelle_dokumente": ["rapport_pseudonymisiert.md"],
  "indikatoren": [
    {"id": "I-01", "typ": "domain", "wert": "kundenportal-sicher.example",
     "herkunft": "Rapport Ziff. 2", "rolle": "Linkziel der Phishing-Mail", "abfragen": true},
    {"id": "I-02", "typ": "ip", "wert": "198.51.100.23",
     "herkunft": "Rapport Ziff. 3", "rolle": "Anmeldung mit erbeuteten Zugangsdaten", "abfragen": true},
    {"id": "I-03", "typ": "domain", "wert": "portal.geschaedigte.example",
     "herkunft": "Rapport Ziff. 3", "rolle": "Geschädigtenseite, nicht abfragen", "abfragen": false,
     "anmerkung": "Kundenportal der [ORG_01]"}
  ],
  "nur_im_haus_abfragbar": ["Name der [ORG_01] auf Leak-Seiten (ransomware.live)"],
  "fragen_aus_dem_auftrag": ["Wer betreibt die Phishing-Seite?", "Was ist der Mailanhang?"]
}
```

Die IDs (`I-01` …) bleiben für den ganzen Fall gültig. Indikatoren aus Pivots bekommen später fortlaufende
Nummern und als `herkunft` den Beleg, aus dem sie stammen («Pivot aus P-0009»).

Die Liste ist auch die Grundlage für den Abgleich mit anderen Fällen (`fall_bezuege`, Fall-DB). Dort zählt die Markierung:
Was `abfragen: false` trägt oder als «Geschädigtenseite» bezeichnet ist, wird nicht verglichen und kommt nicht in die
Fall-DB, ebenso jeder Wert mit einem Platzhalter (in jeder Form, auch `HEIMATORT_01` oder `%5BPERSON_01%5D` in einer Adresse)
und jede interne Adresse. Schreibe die Plattform eines Kontos an den Anfang der Anmerkung (`Telegram`, `X`, `Mastodon` …): Ohne
sie gilt das Konto als «Plattform unbekannt», findet ein gleichnamiges Konto auf Telegram nicht und ergibt mit einem
gleichnamigen Konto ohne Plattform nur einen schwachen Hinweis. Ist ein Konto als Adresse erfasst, nimm die Adresse des Kontos
oder Kanals (`t.me/kanal`), nicht die eines einzelnen Beitrags: Ein Beitrag, ein Video oder eine Suche ergibt kein Konto.

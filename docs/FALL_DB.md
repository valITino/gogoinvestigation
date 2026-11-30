# Fall-DB: Bezüge zwischen Fällen

Die Fall-DB ist das Gedächtnis des Arbeitsplatzes. Sie hält die technischen Indikatoren jedes Falls fest, dessen Rapport
erstellt ist, und zeigt einer neuen Ermittlung, ob derselbe Wert schon in einem anderen Fall vorkam: dieselbe Server-IP,
dieselbe Wallet, eine URL auf einer Domain, die früher schon auffiel. Das ist ein Ansatz, Fälle zusammen anzusehen, etwa für
ein gemeinsames Editionsbegehren. Es heisst nie, dass dieselbe Person dahintersteht.

Auftrag des Eigentümers vom 30.11.2026: eine eigene Fall-DB im Ordner `db/`, je Fall eine JSON-Datei, daraus ein Suchindex in
SQLite, Abgleich beim Start jeder Ermittlung und als protokolliertes Werkzeug mit Beleg, ein Abschnitt «Bezüge zu anderen
Fällen» im Rapport, nie ein Vergleich von Platzhaltern, Export im MISP-Format.

## Aufbau

| Ort | Inhalt |
|---|---|
| `db/faelle/<Fall-ID>.json` | Die Quelle. Je Fall: Fall-ID, Titel, Eröffnung, Zeitpunkt der Aufnahme, ob der Rapport geprüft oder ein Entwurf war, und die Indikatoren mit Typ, Wert wie im Fall, normalisiertem Wert, Bewertung, Rolle und Belegen des Falls. Bei einer IP dazu das Netz und, wenn im Fall belegt, das AS mit seinem Beleg. Was ausgelassen wurde, steht nur als Zahl je Grund da. |
| `db/index.sqlite` | Der Suchindex, gebaut aus den JSON-Dateien (Python `sqlite3`, keine neue Abhängigkeit). Volltext über FTS5 mit Trigrammen, wo SQLite es kann. Sonst sucht ein Rückfall mit `LIKE` und findet dasselbe (Selbsttest). Er lässt sich jederzeit neu aufbauen. |
| `db/misp/<Fall-ID>.json` | Ausgabe von `tools/db.py misp`, wenn kein anderes Ziel genannt ist. Geht mit dem Fall: Wer ihn aus der Fall-DB nimmt oder löscht, nimmt auch diese Datei weg. Ein Export an einen selbst gewählten Ort (`--nach`) bleibt. |

`db/` steht in `.gitignore` und bleibt auf dem Rechner wie die Fallakten. «Alles löschen» und «Vollständig deinstallieren»
(`tools/loeschen.py`, in der Oberfläche auf der Seite «Arbeitsplatz») sichern `db/` mit den Fallakten und löschen es danach.
Die Rückfragen und der Plan in der Oberfläche nennen die Fall-DB dabei ausdrücklich.

## Was hineinkommt und was nie

Hinein kommen die technischen Indikatoren der Täterseite, die Typen der IOC-Extraktion: `ip`, `domain`, `url`, `hash`, `email`,
`onion`, `wallet`, `transaktion`, `gruppe`, `konto`. Grundlage ist die Indikatorliste der Extraktion
(`arbeitsstand/indikatoren.json`) zusammen mit `befunde.json`, wie bei den Pflichtquellen.

Nie hinein kommen:

- **Werte mit einem Platzhalter** (`[PERSON_01]`, `[ORG_01]`). Ein Platzhalter steht in jedem Fall für etwas anderes:
  `[PERSON_01]` in zwei Fällen ist nicht dieselbe Person. Er wird deshalb nie aufgenommen, nie gesucht und nie verglichen. Steht
  er im Titel eines Falls, erscheint er in jedem anderen Fall als «[Platzhalter]». Als Platzhalter gilt jede dieser Formen:
  - in eckigen Klammern, auch mit Bindestrich oder Leerzeichen vor der Nummer: `[PERSON_01]`, `[PERSON-01]`, `[ORG 2]`;
  - ohne Klammern jede Folge aus Grossbuchstaben (auch mit Unterstrich) und `_Nummer`, mit jedem Typ: `PERSON_03`,
    `HEIMATORT_01`, `@NAME_03`, `FIRMA_02@evil.example`. Das ist die Form, die auch die PII-Prüfung als Platzhalter annimmt;
  - in einer Adresse in Prozent-Schreibweise: `%5BPERSON_01%5D`, auch doppelt kodiert.

  Die Regel ist bewusst breiter als bei der Suche über Robin: Hier kostet ein falsch erkannter Platzhalter nur einen Treffer.
  Deshalb gilt auch ein Gruppenname wie `LOCKBIT_30`, ganz in Grossbuchstaben, als Platzhalter und kommt nicht hinein. In
  gemischter oder kleiner Schreibweise (`LockBit_30`) ist er keiner.
- **Interne und reservierte IP-Adressen** (RFC 1918, Carrier-Grade NAT, Loopback, link-lokal, Multicast, reserviert, `0.0.0.0`,
  `::1`, `fc00::/7`), auch als Rechner einer URL (`http://192.168.1.1/admin`). Sie kommen in jedem Haus wieder vor: Dieselbe
  Adresse in zwei Fällen hiesse nichts. Die Bereiche für Dokumentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `2001:db8::/32`) gehören nicht dazu: Sie sind die Beispielwerte des Musterfalls und der Selbsttests.
- **Die Seite der Geschädigten**: was die Extraktion mit `abfragen: false` ausnimmt oder in der Rolle als «Geschädigtenseite»
  oder «nicht abfragen» bezeichnet. Die Rolle allein genügt.
- Texte aus Eingangsdokumenten, Rohdaten, Klartexte, Befundtexte.
- **Der Musterfall.** Seine Werte sind erfunden. Er hat für seine Vorführung eine eigene, vorübergehende Fall-DB.

## Normalisierung

Damit gleiche Werte sich finden, vergleicht die Fall-DB normalisierte Werte. Der Wert, wie er im Fall steht, bleibt daneben
stehen und erscheint in jeder Anzeige. Jede Regel hat einen Selbsttest.

| Typ | Regel | Beispiel |
|---|---|---|
| `ip` | kanonisch, IPv6 kurz, `::ffff:a.b.c.d` als IPv4, entschärfte Schreibweise aufgelöst | `203[.]0[.]113[.]7` → `203.0.113.7` |
| `domain` | klein, ohne Punkt am Ende, Umlaute in der Schreibweise des DNS | `Bücher.Example.` → `xn--bcher-kva.example` |
| `url` | Schema und Rechner klein, ohne Fragment, ohne Standard-Port, leerer Pfad als `/`. Pfad und Abfrage bleiben | `HTTPS://Example.COM/Login#x` → `https://example.com/Login` |
| `hash` | klein | |
| `email` | klein, Domain wie oben | `Rechnung[@]Example.COM` → `rechnung@example.com` |
| `onion` | klein, nur die Adresse, mit `.onion` | |
| `wallet` | je Kette: EVM (`0x…`) klein, also ohne Prüfsummen-Schreibung; bech32 (`bc1…`) klein; Bitcoin, TRON und andere wie sie sind | |
| `transaktion` | klein, wo hexadezimal | |
| `gruppe` | klein, ohne doppelte Leerzeichen | `Muster  Locker` → `muster locker` |
| `konto` | `plattform:name`, Name klein und ohne `@`. Die Plattform kommt aus dem Wert (`t.me/…`, `@name@instanz`) oder aus der Anmerkung. Ohne sie heisst sie «unbekannt» und findet kein Konto auf einer bekannten Plattform | `https://t.me/Muster` → `telegram:muster` |

### Konten aus Adressen

Bei einer Adresse zählt nicht einfach der erste Teil des Pfads: `t.me/s/kanal_eins` und `t.me/s/kanal_zwei` wären sonst beide
`telegram:s`. Bis zum 30.11.2026 war es so (Befund der Gegenprüfung). Heute gilt je Plattform:

| Adresse | ergibt |
|---|---|
| `t.me/<name>`, `t.me/s/<name>`, `t.me/<name>/<Beitrag>` | `telegram:<name>` |
| `t.me/+<Einladung>`, `t.me/joinchat/<Einladung>` | `telegram:+<Einladung>`, in der Schreibweise der Adresse (Einladungen unterscheiden Gross und Klein) |
| `t.me/c/<Nummer>/…` | `telegram:c/<Nummer>` (privater Kanal) |
| `youtube.com/@<name>` / `channel/<Nummer>` / `c/<name>` / `user/<name>` | `youtube:<name>` / `youtube:channel/<Nummer>` (Schreibweise bleibt) / `youtube:c/<name>` / `youtube:user/<name>` |
| `facebook.com/profile.php?id=<Nummer>`, `facebook.com/<Nummer>` | `facebook:<Nummer>` |
| `facebook.com/groups/<name>`, `pages/<name>/<Nummer>` | `facebook:groups/<name>`, `facebook:<Nummer>` |
| `instagram.com/stories/<name>/…` | `instagram:<name>` |
| `reddit.com/user/<name>/…`, `reddit.com/r/<name>` | `reddit:<name>`, `reddit:r/<name>` |
| `tiktok.com/@<name>/…` | `tiktok:<name>` |
| `discord.gg/<Einladung>` | `discord:+<Einladung>` (Schreibweise bleibt) |
| `github.com/orgs/<name>` | `github:<name>` |
| Beiträge, Videos, Suchen, Seiten ohne Namen: `x.com/i/status/…`, `instagram.com/p/…`, `youtube.com/watch?v=…`, `t.me/share/…`, `tiktok.com/discover` | nichts: Der Wert kommt als «für seinen Typ nicht lesbar» nicht hinein. Lieber kein Eintrag als einer unter einem falschen Namen |

`www.`, `m.` und `mobile.` vor dem Rechner zählen nicht. Steht die Plattform nicht im Wert, kommt sie aus dem Feld `plattform`, sonst
aus der Anmerkung oder der Rolle: ein Plattformname am Anfang, sonst der erste eindeutige Plattformname im Text. «Session»,
«Signal» und «Tox» sind auch gewöhnliche Wörter («in der Session vom 3.10.»). Sie gelten nur im Feld `plattform` oder am Anfang
von Anmerkung oder Rolle («Signal-Konto»).

## Bezüge

| Stärke | heisst | im Rapport |
|---|---|---|
| stark | derselbe normalisierte Wert in einem anderen Fall | Feststellung möglich |
| abgeleitet | der Rechner einer URL ist eine Domain, Onion-Adresse oder IP-Adresse des anderen Falls, oder umgekehrt | Feststellung möglich, mit der Art des Bezugs |
| schwach | dasselbe Netz (IPv4 /24, IPv6 /64) oder dasselbe AS. Das AS zählt nur, wenn es in beiden Fällen aus einer gelungenen Auswertung von `ip_einordnung` belegt ist. Interne Bereiche (RFC 1918, Carrier-Grade NAT, lokale Adressen) haben kein Netz. Ebenso derselbe Kontoname, wenn die Plattform unbekannt ist (`admin`, `support`): Derselbe Name kann auf jeder Plattform jemand anderes sein | nie Feststellung: Hinweis oder Hypothese |

Je Paar aus einem Indikator dieses Falls und einem des anderen Falls steht ein Bezug da, der stärkste. Der eigene Fall ist nie ein
Bezug. Vom anderen Fall nennt ein Bezug nur Fall-ID, Titel (Platzhalter verdeckt), Datum der Aufnahme, Typ, Wert und Bewertung dort.
Eine Onion-Adresse, die im anderen Fall als Domain erfasst ist, gilt als derselbe Wert.

Lässt sich der Index weder lesen noch neu aufbauen (kein Platz, keine Rechte), meldet `fall_status` unter `fall_db` «bereit: false»
mit dem Grund, und `fall_bezuege` bricht mit dieser Meldung ab, ohne Eintrag im Protokoll. Eine beschädigte Datei `index.sqlite` baut
der nächste Zugriff aus den JSON-Dateien neu auf. Steht in einer JSON-Datei ein Wert, der nach den heutigen Regeln nicht hineingehört
(etwa aus einer früheren Fassung), fehlt dieser Fall im Index, und `tools/db.py stand` nennt ihn unter «nicht lesbar». Neu aufnehmen
bringt ihn in Ordnung.

## In der Ermittlung

- `fall_status` nennt unter `fall_db`, ob die Fall-DB bereit ist und mit wie vielen anderen Fällen sie abgleichen kann.
- `fall_bezuege(fall, zweck)` gleicht alle Indikatoren des Falls ab. `/ermittlung` ruft es nach der IOC-Extraktion auf und vor dem
  Rapport noch einmal. `fall_suche(fall, zweck, wert)` sucht einen einzelnen Wert, etwa einen Pivot: Dieses Werkzeug haben auch
  die fünf Analysten.
- Beide fragen nichts nach aussen und schreiben eine Auswertung mit Beleg ins Protokoll der Fallakte (Quelle «Fall-DB»). Die Rohdatei
  daneben hält die Treffer und die verglichenen Indikatoren. Ohne Zweck, ohne vergleichbare Indikatoren oder mit einem Platzhalter
  geht nichts durch und es entsteht kein Eintrag.
- Den Massstab, wie ein Bezug zu lesen und zu melden ist, setzt der Skill `ermittlungsstandard` («Bezüge zu anderen Fällen»).

## Im Rapport

Abschnitt 7 enthält «Bezüge zu anderen Fällen», gelesen aus der Rohdatei der jüngsten Auswertung von `fall_bezuege`: Stärke,
Indikator, anderer Fall, Wert und Bewertung dort, Art des Bezugs, eine Erklärung in einfachen Worten und der Beleg. Frühere
Abgleiche und einzelne Suchen stehen darunter. Ohne Treffer steht «Keine» mit dem Stand der Fall-DB, ohne Abgleich «Nicht
abgeglichen».

Prüfregeln von `tools/rapport.py`:

- Ein Befund, der einen Bezug nennt, braucht unter `belege` die Auswertung von `fall_bezuege` oder `fall_suche`, die den Bezug
  zeigt. Sonst ist es ein Mangel. Als genannt gilt ein Bezug, wenn der Befund (Titel, Text, Erläuterung)
  - die Fall-ID eines Falls aus der Fall-DB oder aus einem Abgleich der Fallakte nennt, oder
  - von früheren Fällen spricht, in Einzahl oder Mehrzahl («in einem früheren Fall», «in zwei früheren Fällen», «aus früheren
    Fällen bekannt», auch mit «älteren», «vorherigen», «bisherigen»), von «einem anderen Fall», von der «Fall-DB» oder
    «Falldatenbank», «fallübergreifend», oder von einem «Fall», «Verfahren» oder einer «Ermittlung» «dieses Arbeitsplatzes».
- Ein Hinweis statt eines Mangels, wenn der Bezug auch aus dem Eingangsdokument stammen oder allgemein gemeint sein kann und
  kein Abgleich zitiert ist: «in einem anderen Verfahren», «in einer älteren Ermittlung», «in anderen Fällen», oder eine
  Fall-ID («Fall 2025-0042»), die weder die Fall-DB noch ein Abgleich kennt. Einen Hinweis gibt es auch, wenn der Befund einen
  Abgleich zitiert und daneben eine solche Fall-ID nennt: Der Abgleich zeigt sie nicht. Stammt die Angabe aus dem
  Eingangsdokument, nennt der Befund die Fundstelle. Bis zum 30.11.2026 erkannte die Regel nur die Einzahl (Befund der
  Gegenprüfung).
- Zeigt die Auswertung zum genannten Fall nur schwache Bezüge, ist der Befund keine Feststellung (Mangel). Nennt eine Feststellung
  neben starken Bezügen auch einen schwachen (Netz, AS, Kontoname ohne Plattform), gibt es einen Hinweis: Der schwache gehört in
  einen eigenen Befund mit `art: "hypothese"`. Der Musterfall macht es so (B-14 und B-15).
- Kam nach dem jüngsten Abgleich ein Indikator dazu, gibt es einen Hinweis.

Ist der Rapport erzeugt (auch als Entwurf, dann so vermerkt), nimmt `tools/rapport.py` den Fall in die Fall-DB auf oder bringt ihn
auf den Stand. Ein Fall, den `tools/fall.py loeschen` entfernt, verschwindet auch aus der Fall-DB, samt seinem MISP-Export unter
`db/misp/`.

## «Im Hintergrund»

Der Eigentümer wünschte eine kleine Suchmaschine, die im Hintergrund läuft. Ein eigener Dienst ist dafür nicht nötig: Aufnahme und
Abgleich laufen sofort in dem Prozess, der sie braucht. Das Gateway läuft ohnehin während jeder Ermittlung im Hintergrund, und der
Abgleich geschieht dort ohne Zutun des Sachbearbeiters (`/ermittlung` ruft ihn auf). Die Aufnahme hängt am Rapport. Ist der Index
älter als die JSON-Dateien, fehlt er oder ist er beschädigt, baut ihn der nächste Zugriff neu auf. Ein Dienst wäre ein weiterer
Prozess, der laufen, überwacht und beim Abschalten beendet werden müsste, ohne dass etwas schneller würde.

Gemessen am 30.11.2026 auf dem Entwicklungsrechner (4 Kerne, SQLite 3.53 mit FTS5), mit erfundenen Fällen zu je 30 Indikatoren,
erzeugt von einem Messskript ausserhalb des Repos, nach der Nachbesserung (breitere Erkennung der Platzhalter, Prüfung jedes
Eintrags beim Neuaufbau):

| Fälle | Indikatoren | Neuaufbau | Aufnahme eines Falls | Abgleich von 30 Indikatoren | Volltextsuche | Index |
|---:|---:|---:|---:|---:|---:|---:|
| 1'000 | 30'000 | 0,8 s | 32 ms | 14 ms | 26 ms | 15 MB |
| 5'000 | 150'000 | 3,7 s | 100 ms | 64 ms | 125 ms | 79 MB |

Ein zweiter Lauf mit 5'000 Fällen ergab 4,2 s, 146 ms, 74 ms und 161 ms: Auf dem Rechner liefen zugleich weitere Prüfungen. Der
Stand vor der Nachbesserung brauchte im selben Wechsel 3,3 und 3,6 s für den Neuaufbau, beim Abgleich 78 und 102 ms.

## Befehle

Für den Sachbearbeiter, am eigenen Terminal. Agenten ist `tools/db.py` in `.claude/settings.json` verboten, ebenso Lesen und
Schreiben unter `db/`: Sie gleichen nur über das Gateway ab, mit Beleg.

```
python3 tools/db.py stand                              was in der Fall-DB liegt
python3 tools/db.py aufnehmen <Fall-ID>                einen Fall aufnehmen oder auf den Stand bringen
python3 tools/db.py entfernen <Fall-ID>                einen Fall herausnehmen (nur am Terminal, die Fallakte bleibt)
python3 tools/db.py neu-aufbauen                       den Suchindex aus den JSON-Dateien neu aufbauen
python3 tools/db.py suchen <Wert> [--typ TYP]          einen Wert in allen Fällen suchen, mit Volltext ab drei Zeichen
python3 tools/db.py bezuege <Fall-ID>                  Bezüge eines Falls, ohne Eintrag im Protokoll
python3 tools/db.py misp <Fall-ID> [--nach DATEI] [--tlp amber]   der Fall als MISP-Ereignis
```

Die Funktionen in `tools/db.py` (`stand`, `suchen`, `bezuege`, `misp`, `aufnehmen`, `neu_aufbauen`, `liste`) geben Daten zurück,
ohne zu drucken. Eine Ansicht der Oberfläche kann sie direkt nutzen. Die Suche in der Oberfläche folgt in einem eigenen Paket.

## Export im MISP-Format

`tools/db.py misp <Fall-ID>` schreibt ein Ereignis im MISP core format (JSON, `{"Event": {…}}`), damit sich später eine
MISP-Instanz füttern lässt, ohne umzubauen. Gelesen am 30.11.2026: die MISP-RFC (draft-dulaunoy-misp-core-format,
github.com/MISP/misp-rfc), die Typen und Kategorien in `describeTypes.json` (github.com/MISP/PyMISP) und
www.misp-project.org/datamodels, die TLP-Taxonomie (github.com/MISP/misp-taxonomies, `tlp`).

- Pflichtfelder sind, was die RFC mit MUST oder SHALL verlangt. Beides heisst dasselbe: Die RFC verweist für diese Wörter auf
  RFC 2119. Ereignis, MUST: `uuid`, `published`, `info`, `date`, `timestamp`, `publish_timestamp`, `org_id`, `orgc_id`,
  `distribution`; SHALL: `id`, `threat_level_id`, `analysis`, `attribute_count`. `Orgc` mit `uuid`, `name`, `id` (MUST). Je
  Attribut, MUST: `uuid`, `type`, `category`, `value`, `to_ids`, `distribution`, `timestamp`, `deleted`, `event_id`; SHALL: `id`.
  Je Tag: `name` (MUST), `colour`, `id`, `exportable` (SHALL). Ein Selbsttest prüft jeden Export dagegen. Bis zum 30.11.2026 standen
  nur die MUST-Felder in der Liste, und dem Tag fehlte `id` (Befund der Gegenprüfung, am selben Tag in der RFC nachgelesen).
  `sharing_group_id` und `extends_uuid` verlangt die RFC nur mit SHOULD. Beide stehen trotzdem im Export, `sharing_group_id` als
  `"0"`, wie die RFC es bei einer Verteilung ausser `4` verlangt.
- Verteilung: `0`, «nur eigene Organisation», für das Ereignis und jedes Attribut. `published` ist `false`.
- TLP als Tag, Vorgabe `tlp:amber`. Einstellbar mit `--tlp` oder `OSINT_MISP_TLP` (`clear`, `white`, `green`, `amber`,
  `amber+strict`, `red`).
- `to_ids` nur für Indikatoren mit der Bewertung «bösartig», und nur bei Typen, die sich zur Erkennung eignen.
- Der Kommentar jedes Attributs nennt Fall-ID, Indikator und Belege.
- Als Wert geht bei IP, Domain, URL, Hash, E-Mail, Onion, Bitcoin und Monero der normalisierte Wert hinaus (MISP prüft die Form
  und vergleicht Werte), bei einem Konto mit eigenem Typ nur der Name. Weicht er davon ab, wie der Wert im Fall steht, nennt der
  Kommentar die Schreibweise im Fall.
- Die UUIDs sind fest: Derselbe Fall ergibt bei jedem Export dieselbe Ereignis-UUID. Eine MISP-Instanz bringt das Ereignis so auf den
  Stand, statt ein zweites anzulegen. Organisation: `OSINT_MISP_ORGANISATION` und `OSINT_MISP_ORG_UUID` (Vorgabe «OSINT-Arbeitsplatz»
  mit einer festen UUID). Für eine echte Instanz gehört dort die UUID der eigenen Organisation hin.

| Indikator | MISP-Typ | Kategorie |
|---|---|---|
| `ip` | `ip-src`, wenn die Rolle eine Anmeldung, einen Zugriff oder einen Absender nennt, sonst `ip-dst` | Network activity |
| `domain`, `url` | `domain`, `url` | Network activity |
| `onion` | `onion-address` | Network activity |
| `hash` | `md5`, `sha1`, `sha256`, `sha512` nach Länge | Payload delivery |
| `email` | `email-src` | Payload delivery |
| `gruppe` | `threat-actor` | Attribution |
| `wallet` | Bitcoin `btc`, Monero `xmr`. EVM und TRON: `text` mit Angabe im Kommentar (MISP kennt keinen eigenen Typ) | Financial fraud |
| `transaktion` | `text` mit Angabe im Kommentar (kein eigener Typ) | Financial fraud |
| `konto` | X `twitter-id`, GitHub `github-username`, Jabber `jabber-id`, sonst `text` mit der Plattform im Kommentar | Social network |

Nicht geprüft, weil keine MISP-Instanz bereitstand: ob MISP beim Import die lokalen Nummern `"0"` (`id`, `event_id`, `org_id`,
`orgc_id`, die `id` des Tags) so hinnimmt und ob es die Farben der TLP-Tags übernimmt. MISP-Objekte (etwa für Wallets mit Kette) erzeugt der Export
nicht: Er bleibt bei Attributen, wie verlangt.

## Grenzen

- Die Fall-DB kennt nur Fälle, deren Rapport auf diesem Arbeitsplatz erzeugt wurde. Fälle anderer Arbeitsplätze fehlen.
- Ein Konto ohne Plattform findet nur ein Konto ohne Plattform mit demselben Namen, und auch das nur als schwachen Hinweis.
- Eine Adresse, deren Pfad keinen Kontonamen nennt (ein Beitrag, ein Video), kommt als Konto nicht hinein. Als `url` erfasst,
  findet sie dieselbe Adresse in einem anderen Fall.
- Ein Gruppenname ganz in Grossbuchstaben mit `_Nummer` (`LOCKBIT_30`) gilt als Platzhalter und wird nicht verglichen.
- Ob ein Indikator zur Täter- oder Geschädigtenseite gehört, entscheidet die Markierung in der Extraktion. Fehlt sie, kommt ein Wert
  der Geschädigten hinein.
- Ein schwacher Bezug über ein AS grosser Anbieter (Cloud, Hosting) trifft viele Unbeteiligte. Er steht deshalb nur als Hinweis da.

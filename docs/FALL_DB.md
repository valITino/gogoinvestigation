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
| `db/faelle/<Fall-ID>.json` | Die Quelle. Je Fall: Fall-ID, Titel, Eröffnung, Zeitpunkt der letzten Aufnahme (`aufgenommen`, nach ihm richtet sich die Frist), ob der Rapport geprüft oder ein Entwurf war, und die Indikatoren mit Typ, Wert wie im Fall, normalisiertem Wert, Bewertung, Rolle und Belegen des Falls. Bei einer IP dazu das Netz und, wenn im Fall belegt, das AS mit seinem Beleg. Was ausgelassen wurde, steht nur als Zahl je Grund da. Seit dem 02.12.2026, wenn einmal mitgegeben, die interne Vorgangsnummer für den MISP-Export (`vorgang`, siehe «Export im MISP-Format»). Sie steht nur hier. |
| `db/index.sqlite` | Der Suchindex, gebaut aus den JSON-Dateien (Python `sqlite3`, keine neue Abhängigkeit). Volltext über FTS5 mit Trigrammen, wo SQLite es kann. Sonst sucht ein Rückfall mit `LIKE` und findet dasselbe (Selbsttest). Er lässt sich jederzeit neu aufbauen. |
| `db/misp/<Fall-ID>.json` | Ausgabe von `tools/db.py misp`, wenn kein anderes Ziel genannt ist. Geht mit dem Fall: Wer ihn aus der Fall-DB nimmt oder löscht, nimmt auch diese Datei weg. Ein Export an einen selbst gewählten Ort (`--nach`) bleibt. |
| `db/zugriffe.jsonl` | Das Zugriffsprotokoll der Oberfläche (seit dem 01.12.2026): je Suche und je Abruf von Bezügen in der Ansicht «Fall-DB» eine Zeile (JSON Lines: eine Zeile, ein Eintrag). Siehe «In der Oberfläche». Zeilen, die älter sind als die Frist, gehen (seit dem 02.12.2026). |
| `db/frist.jsonl` | Seit dem 02.12.2026: je Herausnehmen nach der Frist eine Zeile, ohne Inhalt. Siehe «Frist». |

`db/` steht in `.gitignore` und bleibt auf dem Rechner wie die Fallakten. «Alles löschen» und «Vollständig deinstallieren»
(`tools/loeschen.py`, in der Oberfläche auf der Seite «Arbeitsplatz») sichern `db/` mit den Fallakten und löschen es danach,
mit allem darin, auch dem Zugriffsprotokoll, dem Protokoll der Frist und den gemerkten Vorgangsnummern (ein Selbsttest prüft das für
den Ordner). Die Rückfragen und der Plan in der Oberfläche nennen die Fall-DB dabei ausdrücklich.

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
abgeglichen». Ist die Fall-DB ausgeschaltet (siehe «Ausschalten»), steht ohne Abgleich «Fall-DB ausgeschaltet», mit dem Satz, dass
das eine Einstellung des Arbeitsplatzes ist und kein Mangel der Ermittlung. Liegt ein Abgleich von vorher in der Fallakte, steht er
da, mit dem Vermerk, dass die Fall-DB inzwischen ausgeschaltet ist.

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
auf den Stand. Damit beginnt seine Frist neu (Abschnitt «Frist»), und die Ausgabe sagt, wie lange er bleibt. Ein Fall, den
`tools/fall.py loeschen` entfernt, verschwindet auch aus der Fall-DB, samt seinem MISP-Export unter `db/misp/` und seiner gemerkten
Vorgangsnummer.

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
python3 tools/db.py stand                              was in der Fall-DB liegt, mit Frist und dem nächsten fälligen Fall
python3 tools/db.py aufnehmen <Fall-ID>                einen Fall aufnehmen oder auf den Stand bringen
python3 tools/db.py entfernen <Fall-ID>                einen Fall herausnehmen (nur am Terminal, die Fallakte bleibt)
python3 tools/db.py neu-aufbauen                       den Suchindex aus den JSON-Dateien neu aufbauen
python3 tools/db.py suchen <Wert> [--typ TYP]          einen Wert in allen Fällen suchen, mit Volltext ab drei Zeichen
python3 tools/db.py bezuege <Fall-ID>                  Bezüge eines Falls, ohne Eintrag im Protokoll
python3 tools/db.py frist                              wann welcher Fall nach der Frist herauskommt, der nächste zuerst
python3 tools/db.py misp <Fall-ID> --vorgang <Nummer> [--ersetzen] [--nach DATEI] [--tlp amber]
                                                       der Fall als MISP-Ereignis «Case-<Nummer>». Die Nummer einmal angeben,
                                                       danach genügt: python3 tools/db.py misp <Fall-ID>
```

Die Funktionen in `tools/db.py` (`stand`, `suchen`, `bezuege`, `misp`, `vorgang_merken`, `fristen`, `aufnehmen`, `neu_aufbauen`,
`liste`, `uebersicht`) geben Daten zurück, ohne zu drucken. Die Ansicht «Fall-DB» der bedienbaren Oberfläche nutzt `stand`,
`suchen`, `bezuege` und `uebersicht` (seit dem 01.12.2026, Abschnitt «In der Oberfläche»).

## In der Oberfläche

Die bedienbare Oberfläche hat seit dem 01.12.2026 die Ansicht «Fall-DB» (`#/falldb`, in der Leiste unter «Fälle» und «Neuer
Fall»). Sie liest nur:

- **Stand**: wie viele Fälle und Indikatoren die Fall-DB hat, wann zuletzt ein Fall aufgenommen wurde, ob der Index bereit ist
  und ob er mit FTS5 sucht (Volltext, die Suchfunktion von SQLite) oder mit dem Rückfall. Dateien, die nicht lesbar sind, stehen
  mit Namen da. Seit dem 02.12.2026 darunter die Frist und der Fall, der als nächster herauskommt, mit Datum, und ein Hinweis, wenn
  die Einstellung der Frist ungültig ist. Eine Vorgangsnummer zeigt die Seite nie.
- **Fälle in der Fall-DB**: Fall-ID, Titel (Platzhalter als «[Platzhalter]»), Zeit der Aufnahme, ob der Rapport geprüft oder ein
  Entwurf war, Zahl der Indikatoren. Die zuletzt aufgenommenen 500, die übrigen findet die Suche. Ein Klick auf die Fall-ID zeigt
  die Bezüge des Falls.
- **Wert suchen**: ein Wert, auf Wunsch mit Typ (wie `tools/db.py suchen`). Ein Platzhalter wird nicht gesucht: Die Seite sagt es.
  Ebenso eine interne Adresse.
- **Bezüge eines Falls**: eine Fall-ID (wie `tools/db.py bezuege`). Verglichen wird der Fall, wie seine Fallakte jetzt ist, mit
  allen anderen. Gibt es die Fallakte nicht mehr, gilt sein Eintrag in der Fall-DB.
- **Am Terminal**: die Befehle zum Aufnehmen, Herausnehmen, zum Neuaufbau, zu den Fristen und zum MISP-Export. Diese Schritte gibt
  es nur dort.

Treffer und Bezüge stehen wie im Rapport: Stärke und Art des Bezugs, der Indikator dieses Falls, der andere Fall, Wert und
Bewertung dort. Werte, Titel und Rollen anderer Fälle sind Fremdinhalt: Sie stehen als Text da, nie als HTML und nie als Verweis.
Die Tabellen bieten kein CSV an (eine CSV-Datei ist eine Tabelle als Textdatei): Was die Fall-DB verlässt, verlässt sie am Terminal.
Was die Seite zeigt, steht in keiner Fallakte. Für den Rapport gleicht weiter das Gateway ab, mit Beleg.

**Nur bedienbar.** Ein Agent darf die Oberfläche nur im Modus «nur lesen» starten, und die Fall-DB befragt er nur über das Gateway,
mit Beleg (`.claude/settings.json` verbietet ihm `db/` und `tools/db.py`). Die Ansicht darf das nicht umgehen. Deshalb:

- Im Modus «nur lesen» gibt es sie nicht. Die Leiste hat keinen Eintrag, und der Weg `GET /api/falldb` antwortet mit HTTP 403 und
  «Die Fall-DB zeigt nur die bedienbare Oberfläche.». Keine lesende Ansicht zeigt Werte aus der Fall-DB. Der Rapport zeigt
  «Bezüge zu anderen Fällen» wie bisher aus der Rohdatei seines eigenen Falls. `tools/oberflaeche.py --selbstpruefung` prüft die
  Absage. Keine lesende Ansicht ändert etwas unter `db/`: Die Prüfung von `befunde.json`, die Rapport und offene Punkte zeigen, liest
  dort nur die Namen der Dateien und wendet die Frist nicht an (Abschnitt «Frist», «Wann»; ein Selbsttest prüft, dass `db/` dabei
  bytegleich bleibt).
- In der bedienbaren Oberfläche gibt der Server den Inhalt nur per POST und nur gegen das Geheimnis des Starts heraus
  (`POST /api/falldb`), wie den Akten-Eingang und das Fehlerprotokoll. Ein Fenster ohne das Geheimnis sieht nur, wo die Fall-DB zu
  sehen ist.

**Zugriffsprotokoll.** Jede Suche und jeder Abruf von Bezügen in dieser Ansicht kommt als Zeile nach `db/zugriffe.jsonl`, auch eine
Absage (Platzhalter, ungültige Fall-ID). Darin stehen: Zeit, Art (`suche` oder `bezuege`), Weg (`Oberfläche`), Typ, gesuchter Wert
oder Fall-ID, Zahl der Treffer, Ergebnis (`ok` oder `abgelehnt` mit Grund). Beispiel:

```
{"zeit": "2026-12-01T10:15:07+01:00", "art": "suche", "weg": "Oberfläche", "typ": null, "wert": "203.0.113.45", "treffer": 3, "ergebnis": "ok"}
{"zeit": "2026-12-01T10:16:40+01:00", "art": "bezuege", "weg": "Oberfläche", "fall": "2026-0117", "treffer": 4, "ergebnis": "ok"}
{"zeit": "2026-12-01T10:17:02+01:00", "art": "bezuege", "weg": "Oberfläche", "fall": "[Platzhalter]", "treffer": 0, "ergebnis": "abgelehnt", "grund": "ungültige Fall-ID"}
```

Der Grund einer Absage steht nur als eines dieser Kennwörter da: «Platzhalter», «ungültige Fall-ID», «unbekannter Typ», «interne
Adresse», «zu lang», «unbekannter Fall», «keine vergleichbaren Indikatoren», «Index nicht lesbar», «anderer Grund». Die Meldung auf
der Seite wiederholt die Eingabe («Ungültige Fall-ID '…'»), das Protokoll nie. Bis zum 01.12.2026 stand dort der Wortlaut der
Meldung, und mit ihm ein Platzhalter oder eine ungültige Eingabe (Befund der Gegenprüfung).

Nie darin: ein Platzhalter (er steht als «[Platzhalter]» da, auch wenn er die Form einer Fall-ID hat wie `HEIMATORT_01`), das
Geheimnis der Oberfläche und der Wert eines Schlüssels (beide nur mit ihrem Namen, etwa «‹SHODAN_API_KEY›», wenn jemand einen
Schlüssel ins Suchfeld kopiert hat), eine Eingabe, die keine Fall-ID ist (sie steht als «(keine gültige Fall-ID)» da), ein
unbekannter Typ (er steht als «(unbekannt)» da). Die Übersicht allein ist kein Zugriff auf einen Wert und kommt nicht hinein. Die
Datei gehört zur Fall-DB: «Alles löschen» und «Vollständig deinstallieren» sichern und löschen sie mit `db/`. Wer die Fall-DB am
Terminal befragt (`tools/db.py suchen`, `bezuege`), kommt nicht hinein, ebenso wenig das Gateway: Dessen Abgleiche stehen mit Beleg
im Protokoll der Fallakte. Seit dem 02.12.2026 gilt für die Zeilen dieselbe Frist wie für die Fälle: Eine Zeile, die älter ist, nimmt
der nächste Zugriff heraus (Abschnitt «Frist»). Ob auch das Terminal hineinschreibt und ob beim Herausnehmen eines Falls seine Zeilen
sofort mitgehen, entscheidet der Eigentümer (Abschnitt «Entscheide des Eigentümers»).

## Frist

Frist vom Eigentümer am 02.12.2026 festgelegt: während der Testphase unbegrenzt, danach höchstens 10 Jahre; Rechtsgrundlage: nicht
genannt, Sache der fallführenden Stelle. Sein Wortlaut steht unter «Entscheide des Eigentümers».

So ist es umgesetzt:

- **Wie lange.** Ein Fall bleibt höchstens 10 Jahre in der Fall-DB, gerechnet ab seiner letzten Aufnahme: dem Zeitpunkt, zu dem zuletzt
  sein Rapport erzeugt wurde oder jemand ihn mit `tools/db.py aufnehmen` auf den Stand brachte (Feld `aufgenommen` in seiner
  JSON-Datei). Jede neue Aufnahme setzt die Frist neu. Zehn Jahre heisst: derselbe Kalendertag zehn Jahre später; vom 29. Februar aus
  der 28. Februar, so wird die Frist nie länger.
- **In der Testphase.** Die Frist wirkt schon jetzt. Die Fall-DB gibt es seit dem 30.11.2026, in der Testphase erreicht also kein Fall
  zehn Jahre: Sie ist dort faktisch unbegrenzt, wie verlangt. Nach der Testphase muss niemand etwas umstellen.
- **Kürzer einstellbar, länger nie.** `OSINT_FALL_DB_FRIST_JAHRE` in `.env` (die Vorlage `.env.example` erklärt sie, auskommentiert)
  verkürzt die Frist auf ganze Jahre von 1 bis 10. Ohne Eintrag gelten 10. Ein grösserer Wert (`15`) oder ein ungültiger (`0`, `-2`,
  `2.5`, `drei`) gilt als 10, und `tools/db.py stand`, `tools/db.py frist`, die Ausgabe von `tools/rapport.py` und die Ansicht
  «Fall-DB» melden es. Wie beim Schalter `OSINT_FALL_DB` gilt ein Wert in der Umgebung des Terminals vor `.env`, und das Gateway
  nimmt den Wert vom Start der Ermittlung.
- **Was herauskommt.** Die JSON-Datei des Falls (mit seiner gemerkten Vorgangsnummer) und sein MISP-Export unter `db/misp/`. Ein
  Export an einem selbst gewählten Ort (`--nach`) bleibt, wie beim Entfernen. Dazu jede Zeile des Zugriffsprotokolls, die älter ist
  als die Frist. Eine Zeile ohne lesbare Zeit bleibt: Ihr Alter ist nicht bekannt.
- **Der Index entsteht neu.** Nach jedem Herausnehmen (Frist, `tools/db.py entfernen`, `tools/fall.py loeschen`) baut die Fall-DB
  den Suchindex aus den übrigen JSON-Dateien neu, in eine neue Datei, die die alte ersetzt. Nur die Zeilen des Falls zu löschen
  genügt nicht: SQLite gibt gelöschte Zeilen bloss als freie Seiten frei, und dort blieben Werte, Titel und Fall-ID mit einfachen
  Mitteln lesbar (etwa mit dem Befehl `strings`), über die Frist hinaus. Bis zum 02.12.2026 war es so (Befund der Gegenprüfung, ein
  Selbsttest prüft jetzt die Bytes der Datei). Das Herausnehmen dauert deshalb so lange wie ein Neuaufbau (Tabelle unter «Im
  Hintergrund»). Was das Dateisystem mit den Blöcken der alten Datei tut, liegt ausserhalb der Fall-DB, wie bei jeder gelöschten Datei.
- **Wann.** Bei jedem Zugriff, der die Fall-DB ohnehin öffnet: `stand` (auch `fall_status` des Gateways), Aufnahme (Rapport,
  `tools/db.py aufnehmen`), Abgleich und Suche (`fall_bezuege`, `fall_suche`, `tools/db.py suchen` und `bezuege`), die Ansicht
  «Fall-DB», `tools/rapport.py` vor seiner Prüfung (auch mit `--nur-pruefen`), der MISP-Export, der Neuaufbau und `tools/db.py frist`.
  Nie dagegen die Oberfläche beim Anzeigen: Sie prüft `befunde.json` mit denselben Regeln (Rapport, offene Punkte), auch im Modus
  «nur lesen», und ändert dabei nichts unter `db/`. Sie liest dort nur die Namen der Dateien, für die Prüfregel zu Bezügen. Bis zur
  Nachbesserung vom 02.12.2026 wandte diese Prüfung die Frist selbst an, und die Oberfläche im Modus «nur lesen» konnte so einen
  Fall herausnehmen (Befund der Gegenprüfung). Einen eigenen Dienst gibt es nicht. Das kostet wenig: Von jedem Fall liest die
  Fall-DB nur die ersten 512 Bytes seiner Datei, darin steht das Datum (die Datei ist nach Schlüsseln geordnet, `aufgenommen` kommt
  zuerst). Ein Prozess, der läuft (Gateway, Oberfläche), merkt es sich und liest es erst wieder, wenn sich die Datei ändert. Vom
  Zugriffsprotokoll liest sie die erste Zeile, die älteste. Nur wenn sie älter ist als die Frist, geht sie die ganze Datei durch.
- **Festgehalten.** Jedes Herausnehmen hinterlässt eine Zeile in `db/frist.jsonl`, ohne Inhalt: kein Wert, kein Titel, keine
  Vorgangsnummer. Beispiel:

  ```
  {"zeit": "2036-12-03T08:15:00+01:00", "art": "fall", "fall": "2026-0117", "aufgenommen": "2026-12-02T14:03:11+01:00", "herkunft": "aufgenommen", "frist_jahre": 10, "faellig": "2036-12-02T14:03:11+01:00", "entfernt": ["Eintrag", "MISP-Export"]}
  {"zeit": "2036-12-03T08:15:00+01:00", "art": "zugriffsprotokoll", "zeilen": 4, "frist_jahre": 10, "aelter_als": "2026-12-03T08:15:00+01:00"}
  ```

  `herkunft` ist «aufgenommen», wenn das Datum aus dem Feld `aufgenommen` stammt. Fehlt es oder lässt es sich nicht lesen (eine von
  Hand geänderte Datei), gilt die Änderungszeit der Datei, und dort steht «Änderungszeit der Datei». Ebenso, wenn `aufgenommen`
  später ist als die Änderungszeit der Datei: Eine Aufnahme kann nicht nach dem Schreiben ihrer Datei liegen. Ein Datum in der Zukunft
  (eine falsch gestellte Uhr beim Aufnehmen, eine Änderung von Hand) verlängert die Frist so nie über 10 Jahre ab dem Schreiben der
  Datei hinaus. Bis zur Nachbesserung vom 02.12.2026 galt es unbesehen (Befund der Gegenprüfung). Wer die Datei später neu
  schreibt, etwa beim Merken einer Vorgangsnummer, lässt `aufgenommen`, wie es ist: Dann ist es das frühere Datum und gilt.
- **Ansehen.** `tools/db.py stand` nennt die Frist und den Fall, der als nächster herauskommt. `tools/db.py frist` nennt alle, der
  nächste zuerst, mit Datum der Aufnahme und Fälligkeit, und die älteste Zeile des Zugriffsprotokolls.
- **Lässt sich ein fälliger Fall nicht herausnehmen** (keine Rechte), wird die Fall-DB nicht benutzt: `stand` meldet «nicht bereit»
  mit dem Grund, Abgleich und Suche brechen ab. So wird nie mit einem Fall verglichen, dessen Frist abgelaufen ist.
- **Ausgeschaltet** (`OSINT_FALL_DB=aus`) gilt die Frist weiter. Begründung: Das Ausschalten soll keinen Fall länger aufbewahren, als
  der Eigentümer erlaubt, und Daten entfernen ist immer erlaubt (wie `tools/db.py entfernen`). Gelesen wird dafür nur, was die Frist
  braucht: die ersten 512 Bytes jeder Datei eines Falls (das Datum) und die erste Zeile des Zugriffsprotokolls. Verglichen, gesucht
  oder gezeigt wird nichts, und `tools/db.py stand` nennt ausgeschaltet keinen Fall. Geschrieben wird nur, wenn etwas fällig ist: Dann
  gehen Datei und Export des Falls, der Index fällt weg wie beim Entfernen, und die Zeile in `db/frist.jsonl` kommt dazu. Ausgelöst
  wird sie dort, wo die Fall-DB sonst geöffnet würde: `stand` (auch `fall_status`), die Ansicht «Fall-DB», das Ende von
  `tools/rapport.py`, `tools/db.py stand` und `frist`. Ein Selbsttest überwacht dabei jeden Zugriff auf den Ordner. Eine ungültige oder
  zu lange Einstellung der Frist melden ausgeschaltet `tools/db.py stand` und `frist`, die Ausgabe von `tools/rapport.py` und die
  Ansicht «Fall-DB» wie eingeschaltet.
- **Die Fallakte** unter `faelle/` berührt die Frist nicht. Wie lange eine Fallakte aufbewahrt wird, ist eine eigene Frage: Sie gehört
  der fallführenden Stelle und ihren Vorschriften. Löschen lässt sich eine Fallakte nur, wenn in ihr nichts abgefragt wurde
  (`tools/fall.py loeschen`), oder mit «Alles löschen» für den ganzen Arbeitsplatz.
- **Sicherungen** erreicht die Frist nicht. «Alles löschen» und «Vollständig deinstallieren» legen `db/` vor dem Löschen in ein
  Archiv ausserhalb des Projekts (Abschnitt «Aufbau»), mit den Fällen und ihren gemerkten Vorgangsnummern. Dieses Archiv gehört dem
  Sachbearbeiter: Die Fall-DB sieht es nicht und nimmt darin nichts heraus. Wie lange es aufbewahrt wird, ist Sache der fallführenden
  Stelle. Wird es zurückgespielt, gilt die Frist wieder: Der nächste Zugriff nimmt heraus, was fällig ist.
- **Der Musterfall** hat seine eigene, vorübergehende Fall-DB. Seine Frist rechnet mit der gestellten Uhr des Musterfalls und der
  längsten Frist: Er fällt in jedem Jahr und an jedem Arbeitsplatz gleich aus.

## Ausschalten

Der Schalter `OSINT_FALL_DB` in der Schlüsseldatei `.env` schaltet die Fall-DB des Arbeitsplatzes aus (seit dem 01.12.2026). Ohne
Eintrag ist sie an. Die Vorlage `.env.example` erklärt ihn, mit der Zeile auskommentiert.

```
OSINT_FALL_DB=aus
```

Ein anderer Wert als `an`, `ein`, `ja`, `1`, `true`, `on` (an) oder `aus`, `nein`, `0`, `false`, `off` (aus) gilt als aus: Wer den
Schalter setzt, wollte die Vorgabe ändern, und im Zweifel wird nichts über Fälle hinweg verglichen. Ausgeschaltet gilt:

| Wo | Was geschieht |
|---|---|
| `tools/rapport.py` | nimmt den Fall nicht auf und sagt es in der Ausgabe («Fall-DB: ausgeschaltet …»). Der Abschnitt «Bezüge zu anderen Fällen» sagt «Fall-DB ausgeschaltet». |
| `fall_bezuege`, `fall_suche` | führen nichts aus und sagen weshalb, wie bei einer ausgeschalteten Quelle: Ergebnis `nicht_ausgefuehrt` mit dem Grund, kein Eintrag im Protokoll der Fallakte. Den Aufruf und die Absage hält der Sitzungs-Hook fest, das Ermittlungsprotokoll führt sie unter «nicht ausgeführt». |
| `fall_status` | nennt unter `fall_db` den Zustand «aus» und sagt dem Team, was zu tun ist: kein Abgleich, kein Mangel, im Plan vermerken. |
| `tools/db.py` | `stand` sagt «aus» und nennt die Frist, keinen Fall. `aufnehmen`, `suchen`, `bezuege`, `neu-aufbauen` und `misp` tun nichts und sagen, wie man einschaltet. `entfernen` geht weiter, ebenso die Frist (`frist` sagt, wie viel sie herausgenommen hat): Daten entfernen ist immer erlaubt. |
| Oberfläche | Die Ansicht «Fall-DB» zeigt «⏻ ausgeschaltet», wie man die Fall-DB einschaltet und dass die Frist weiter gilt, bei einer ungültigen oder zu langen Einstellung der Frist mit der Meldung dazu (seit der Nachbesserung vom 02.12.2026, vorher fehlte sie dort). |
| Skills | `ermittlung` und `ermittlungsstandard` kennen den Fall: kein Abgleich, kein Mangel daraus, Vermerk im Plan, kein anderer Weg. |

Was unter `db/` liegt, bleibt liegen und wird nicht gelesen, auch nicht für die Prüfregel im Rapport (ein Selbsttest überwacht jeden
Zugriff auf den Ordner). Ausgenommen ist seit dem 02.12.2026 die Frist: Sie liest das Datum der Aufnahme am Anfang jeder Datei und
die erste Zeile des Zugriffsprotokolls, sonst nichts (Abschnitt «Frist»). Nur `entfernen` und ein Herausnehmen nach der Frist
schreiben unter `db/`: Sie löschen die Datei des Falls, seinen MISP-Export und den Suchindex, ohne die übrigen Fälle zu lesen (der
Index enthielte den Fall noch). Nach dem Einschalten baut der nächste Zugriff den Index aus den JSON-Dateien neu.

Die Prüfregeln von `tools/rapport.py` zu Bezügen gelten weiter: Ein Befund, der in Worten einen Bezug zu einem anderen Fall nennt,
braucht den Beleg eines Abgleichs, ebenso einer, der eine Fall-ID aus einem Abgleich der Fallakte nennt. Ausgeschaltet kennt die
Regel nur die Fall-IDs aus den Abgleichen der Fallakte. Eine Fall-ID, die nur `db/` kennt, ergibt deshalb einen Hinweis statt eines
Mangels: Er sagt, dass die Fall-DB ausgeschaltet und kein Abgleich möglich ist, und verlangt die Fundstelle im Eingangsdokument oder
das Streichen der Angabe. Woher sollte sie sonst stammen, wenn kein Abgleich möglich war? Eingeschaltet ergibt dieselbe Fall-ID einen
Mangel. Ob es ausgeschaltet ebenfalls ein Mangel sein soll, entscheidet der Eigentümer (Abschnitt «Entscheide des Eigentümers», noch
offen).

Wann der Schalter wirkt: Das Gateway übernimmt `.env` beim Start in seine Umgebung und liest den Schalter danach nur noch dort. Für
eine Ermittlung gilt er also ab ihrem nächsten Start oder Fortsetzen, wie die Schalter der Quellen, in beide Richtungen. Bis zum
01.12.2026 las das Gateway `.env` bei jedem Aufruf nach, wenn der Schalter beim Start fehlte: Ein später gesetztes «aus» wirkte dann
sofort, ein später entferntes erst nach dem Neustart (Befund der Gegenprüfung). `tools/rapport.py`, `tools/db.py` und die Oberfläche
lesen ihn bei jedem Aufruf. Wie jede Einstellung gilt ein Schalter in der Umgebung des Terminals vor `.env`: Steht dort
`OSINT_FALL_DB=aus`, ändert ein Eintrag in `.env` nichts. Die Oberfläche und `tools/db.py` sagen das und nennen den Weg über das
Terminal. Der Musterfall zeigt den Abgleich immer, auch bei ausgeschalteter Fall-DB: Er hat seine eigene, vorübergehende Fall-DB und
berührt `db/` nie. Die Selbsttests laufen ohne den Schalter des Arbeitsplatzes.

Die Einrichtung (`./setup.sh`, Menü «Einstellungen ändern») bietet den Schalter nicht an: Sie bietet auch keinen der anderen Schalter
an (`OSINT_SCHUTZ`, `OSINT_QUELLEN_AUS`, `OSINT_STAND_PRUEFEN`), nur Modelle, Schlüssel, Proxy und Dienste. Gesetzt wird er in
`.env`, von Hand.

## Export im MISP-Format

`tools/db.py misp <Fall-ID> --vorgang <Nummer>` schreibt ein Ereignis im MISP core format (JSON, `{"Event": {…}}`), damit sich
später eine MISP-Instanz füttern lässt, ohne umzubauen. MISP ist eine verbreitete Plattform, auf der Organisationen Indikatoren
austauschen; ein Ereignis ist dort ein Bündel von Indikatoren zu einem Vorfall. Gelesen am 30.11.2026: die MISP-RFC
(draft-dulaunoy-misp-core-format, github.com/MISP/misp-rfc), die Typen und Kategorien in `describeTypes.json`
(github.com/MISP/PyMISP) und www.misp-project.org/datamodels, die TLP-Taxonomie (github.com/MISP/misp-taxonomies, `tlp`).

### Vorgangsnummer

Seit dem 02.12.2026 trägt jedes Ereignis die interne Vorgangsnummer der Organisation, in der Form «Case-XXXXXXXXXXXX» (Entscheid des
Eigentümers, Wortlaut unter «Entscheide des Eigentümers»).

- **Die Nummer** besteht aus genau 12 Zeichen: Ziffern 0 bis 9 und Buchstaben A bis Z. Kleinbuchstaben werden gross geschrieben,
  Leerraum davor und danach fällt weg. Alles andere weist der Export mit einer Meldung ab: zu kurz, zu lang, Bindestrich, Leerzeichen,
  Umlaut und andere Zeichen ausserhalb von A bis Z, und auch «Case-» davor (das setzt der Export selbst).
- **Einmal angeben, dann gemerkt.** `--vorgang <Nummer>` beim ersten Export. Die Nummer steht danach in der JSON-Datei des Falls in der
  Fall-DB (`db/faelle/<Fall-ID>.json`, Feld `vorgang`), wohin kein Agent kommt. Nirgends sonst: nicht in `fall.json`, nicht im
  Protokoll der Fallakte, nicht im Suchindex, nicht in den Antworten des Gateways und nicht in der Oberfläche. Ein späterer Export
  ohne `--vorgang` nimmt die gemerkte. Ein neuer Rapport (eine neue Aufnahme) behält sie.
- **Ohne Nummer kein Export.** Ist keine gemerkt und keine angegeben, verweigert `tools/db.py misp` mit dem Hinweis auf `--vorgang`.
  Die Fall-ID wird nie still an ihre Stelle gesetzt.
- **Eine andere Nummer** ersetzt die gemerkte nicht still: Der Export bricht mit einer Meldung ab. Ersetzen geht nur ausdrücklich, mit
  `--vorgang <neue Nummer> --ersetzen`. Das ergibt ein anderes Ereignis (eine andere UUID): Ein Ereignis mit der alten Nummer, das
  schon in einer MISP-Instanz liegt, bleibt dort und ist von Hand zu entfernen.
- **Dieselbe Nummer für zwei Fälle** weist der Export ab: Beide ergäben dasselbe Ereignis, und das eine überschriebe das andere in MISP.
- **Herausnehmen nimmt sie mit.** Wer einen Fall aus der Fall-DB nimmt (Frist, `tools/db.py entfernen`, `tools/fall.py loeschen`),
  nimmt die Datei mit der Nummer und den Export unter `db/misp/` mit. Kommt der Fall wieder hinein, braucht er die Nummer neu.

Im Ereignis steht sie dreimal:

- `info` beginnt mit «Case-<Nummer>», dahinter wie bisher Fall-ID und Titel: `Case-000000000001 (2026-0117): Phishing gegen …`.
- Die Ereignis-UUID ist eine UUIDv5 (eine UUID, die aus einem Namen fest berechnet wird) aus einem festen Namensraum und
  «Case-<Nummer>». Derselbe Vorgang ergibt bei jedem Export dasselbe Ereignis: Eine MISP-Instanz bringt es auf den Stand, statt ein
  zweites anzulegen. Bis zum 02.12.2026 folgte die UUID aus Organisation und Fall-ID: Ein Export von damals hat eine andere UUID.
- Ein Attribut der Kategorie «Internal reference», Typ `text`, Wert `Case-<Nummer>`, `to_ids` false (nie für die Erkennung). Es steht
  als erstes in der Liste und zählt in `attribute_count` mit.

**Die UUID der Organisation** ist etwas anderes: `OSINT_MISP_ORG_UUID` ist die UUID der eigenen Organisation, wie die MISP-Instanz
sie beim Anlegen der Organisation vergeben hat. Sie muss eine echte UUID sein (die Form `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), eine
Vorgangsnummer dort weist der Export mit einem Hinweis auf `--vorgang` ab. Wo man sie findet: in jedem Ereignis, das die eigene
Organisation in MISP angelegt hat, im JSON-Export unter `Orgc`, Feld `uuid`. In der Bedienung von MISP steht sie bei der Ansicht der
Organisation (Menü «Administration», «List Organisations», die eigene Organisation öffnen, Feld «UUID»). Diese Menüpfade sind aus der
Kenntnis von MISP genannt, an einer Instanz nicht nachgesehen: Es stand keine bereit.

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
- Die UUIDs sind fest: Derselbe Vorgang ergibt bei jedem Export dieselbe Ereignis-UUID, jedes Attribut eine UUID aus der des Ereignisses
  und seinem Wert. Eine MISP-Instanz bringt das Ereignis so auf den Stand, statt ein zweites anzulegen. Organisation:
  `OSINT_MISP_ORGANISATION` und `OSINT_MISP_ORG_UUID` (Vorgabe «OSINT-Arbeitsplatz» mit einer festen UUID). Für eine echte Instanz
  gehört dort die UUID der eigenen Organisation hin (siehe «Vorgangsnummer», wo man sie findet).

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
| Vorgangsnummer (je Ereignis eines) | `text`, Wert `Case-<Nummer>`, `to_ids` false | Internal reference |

Nicht geprüft, weil keine MISP-Instanz bereitstand: ob MISP beim Import die lokalen Nummern `"0"` (`id`, `event_id`, `org_id`,
`orgc_id`, die `id` des Tags) so hinnimmt und ob es die Farben der TLP-Tags übernimmt. Am 02.12.2026 kamen nur «Case-<Nummer>» in
`info`, die Ableitung der UUID und das Attribut «Internal reference» dazu, die Felder des Ereignisses und der Attribute sind dieselben
wie bisher (ein Selbsttest prüft die Pflichtfelder auch am neuen Attribut). Dass «Internal reference» eine Kategorie von MISP ist und
`text` einer ihrer Typen, stammt aus der Kenntnis von `describeTypes.json`, am 02.12.2026 nicht neu nachgelesen (diese Sitzung fragt
nichts nach aussen). Ob eine Instanz das Ereignis so annimmt, ist nicht geprüft. MISP-Objekte (etwa für Wallets mit Kette) erzeugt der
Export nicht: Er bleibt bei Attributen, wie verlangt.

## Grenzen

- Die Fall-DB kennt nur Fälle, deren Rapport auf diesem Arbeitsplatz erzeugt wurde. Fälle anderer Arbeitsplätze fehlen.
- Ein Konto ohne Plattform findet nur ein Konto ohne Plattform mit demselben Namen, und auch das nur als schwachen Hinweis.
- Eine Adresse, deren Pfad keinen Kontonamen nennt (ein Beitrag, ein Video), kommt als Konto nicht hinein. Als `url` erfasst,
  findet sie dieselbe Adresse in einem anderen Fall.
- Ein Gruppenname ganz in Grossbuchstaben mit `_Nummer` (`LOCKBIT_30`) gilt als Platzhalter und wird nicht verglichen.
- Ob ein Indikator zur Täter- oder Geschädigtenseite gehört, entscheidet die Markierung in der Extraktion. Fehlt sie, kommt ein Wert
  der Geschädigten hinein.
- Ein schwacher Bezug über ein AS grosser Anbieter (Cloud, Hosting) trifft viele Unbeteiligte. Er steht deshalb nur als Hinweis da.
- Die Ansicht «Fall-DB» zeigt höchstens die 500 zuletzt aufgenommenen Fälle in der Liste. Die übrigen findet die Suche.
- Das Zugriffsprotokoll wuchs bis zum 02.12.2026 ohne Grenze. Seither gehen Zeilen, die älter sind als die Frist. Gekürzt wird es
  sonst nicht. Eine Zeile ohne lesbare Zeit bleibt.
- Wird ein Fall aus der Fall-DB genommen, bleiben die Zeilen des Zugriffsprotokolls, die seine Fall-ID oder einen seiner Werte nennen,
  bis zu ihrer eigenen Frist.
- `db/frist.jsonl` wird nicht gekürzt: Es belegt, dass nach der Frist herausgenommen wurde, und nennt dafür nur Fall-ID und Daten.
- Die Frist zählt ab dem Feld `aufgenommen`, höchstens ab der Änderungszeit der Datei. Wer die JSON-Datei von Hand ändert und das
  Feld unlesbar macht oder in die Zukunft setzt, verschiebt die Frist auf die Änderungszeit der Datei.
- Die Frist rechnet mit der Uhr des Rechners. Geht sie falsch, geht die Frist mit. Ein Datum der Aufnahme in der Zukunft verlängert
  sie nicht über die Frist ab dem Schreiben der Datei hinaus (Abschnitt «Frist», «Festgehalten»).
- Ersetzt eine neue Aufnahme einen Fall, führt die Fall-DB den Index nur für diesen Fall nach (schneller als ein Neuaufbau). Werte,
  die die neue Fassung nicht mehr hat, können dann in freien Seiten des Index liegen bleiben, bis er neu entsteht, spätestens wenn
  der Fall herausgenommen wird. Über die Frist des Falls hinaus bleiben sie so nicht.

## Entscheide des Eigentümers

Am 02.12.2026 hat der Eigentümer die offenen Fragen dieses Abschnitts beantwortet. Wortlaut, Umsetzung und was offen bleibt:

1. **Aufbewahrung.** Frage: «Fall-DB: Wie lange bleiben Fälle darin, und auf welcher Rechtsgrundlage?» Antwort: «So lange, bis wir
   fertig getestet haben. Danach bis zu 10 Jahren max.» Umgesetzt im Abschnitt «Frist»: höchstens 10 Jahre ab der letzten Aufnahme,
   kürzer einstellbar (`OSINT_FALL_DB_FRIST_JAHRE`), nie länger, auch bei ausgeschalteter Fall-DB. Frist vom Eigentümer am
   02.12.2026 festgelegt: während der Testphase unbegrenzt, danach höchstens 10 Jahre; Rechtsgrundlage: nicht genannt, Sache der
   fallführenden Stelle. **Offen:** die Rechtsgrundlage; wann die Testphase endet (das steht nirgends fest) und ob die Fälle aus der
   Testphase dann aus der Fall-DB sollen; wie lange `db/frist.jsonl` bleibt; die Aufbewahrung der Fallakten unter `faelle/` und der
   Sicherungen, die «Alles löschen» anlegt (die Frist erreicht sie nicht, Abschnitt «Frist»).
2. **MISP-UUID.** Frage: «Welche MISP-UUID soll eure Organisation tragen?» Antwort: «"Case-XXXXXXXXXXXX" und die "X"s sind unsere
   interne Vorgangsnummern». Umgesetzt im Abschnitt «Vorgangsnummer»: Die UUID einer Organisation vergibt die MISP-Instanz, sie muss
   eine echte UUID sein und bleibt `OSINT_MISP_ORG_UUID` (wo man sie findet, steht dort). «Case-<Vorgangsnummer>» trägt das Ereignis
   je Fall: `tools/db.py misp <Fall-ID> --vorgang <Nummer>`. **Offen:** die echte UUID der eigenen Organisation in
   `OSINT_MISP_ORG_UUID` (bis dahin die feste Vorgabe aus dem Namen «OSINT-Arbeitsplatz»); ob mehrere Fälle zu einem Vorgang gehören
   können (heute weist der Export dieselbe Nummer für einen zweiten Fall ab).
3. **Zugriffsprotokoll.** Umgesetzt mit Zeit, Art, Weg, Typ, gesuchtem Wert oder Fall-ID, Zahl der Treffer und Ergebnis. Seit dem
   02.12.2026 gilt für seine Zeilen die Frist der Fall-DB (Umsetzung des Entscheids zur Aufbewahrung, wie hier am 01.12.2026
   empfohlen). **Offen:** ob beim Herausnehmen eines Falls seine Zeilen sofort mitgehen, ob auch `tools/db.py suchen` und `bezuege`
   am Terminal hineinschreiben, und ob der Name des Sachbearbeiters dazukommt (die Oberfläche kennt ihn heute nicht).
4. **Prüfregel bei ausgeschalteter Fall-DB.** Umgesetzt: Nennt ein Befund ohne Beleg die Fall-ID eines anderen Falls, die kein
   Abgleich der Fallakte zeigt, ergibt das einen Hinweis (Fundstelle nennen oder streichen), keinen Mangel. Eingeschaltet ist es ein
   Mangel, wenn `db/` die Fall-ID kennt. Ausgeschaltet liest die Regel `db/` nicht und kann eine Fall-ID aus der Fall-DB nicht von
   einer aus dem Eingangsdokument unterscheiden. Die Alternative: ausgeschaltet jede fremde Fall-ID ohne Beleg als Mangel. Dann
   hielte auch eine Fall-ID aus dem Eingangsdokument den Rapport auf, strenger als eingeschaltet, und ein Befund hat kein Feld für
   die Fundstelle, an dem die Regel sie erkennen könnte. Empfehlung: beim Hinweis bleiben. Über das Gateway kommt ausgeschaltet keine
   Fall-ID herein, `db/` und `tools/db.py` sind Agenten verboten, und Fall-IDs aus älteren Abgleichen der Fallakte bleiben ein Mangel.
   **Offen:** Der Eigentümer hat am 02.12.2026 dazu nichts gesagt.

Ebenfalls am 02.12.2026 entschieden, ausserhalb der Fall-DB (docs/OBERFLAECHE.md): Das Motiv des Favicons ist bestätigt, und «Alle
Unterlagen neu erzeugen» ist auch bei «? nicht feststellbar» der gefüllte Knopf (Wortlaut: «Gehe nach deiner Empfehlung.»).

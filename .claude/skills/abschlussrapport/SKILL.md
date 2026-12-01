---
name: abschlussrapport
description: Schreibt befunde.json für einen Fall und erzeugt daraus den Abschlussrapport mit Diagrammen, Beziehungsgraf, Geldfluss und Zeitachse. Enthält das Schema von befunde.json, die Prüfregeln und die Schreibregeln für verständliche Befunde. Verwenden, wenn Befundmeldungen zu einem Rapport verdichtet oder ein Rapport überarbeitet werden soll.
argument-hint: "<Fall-ID>"
model: claude-fable-5-2
effort: high
---

# Abschlussrapport

Fall: `$ARGUMENTS`

Der Rapport entsteht nicht als Fliesstext, sondern aus `faelle/<Fall-ID>/befunde.json`. `tools/rapport.py` prüft
die Datei und baut daraus das Dokument mit Diagrammen. So ist jede Aussage an ihre Belege gebunden, und die
Darstellung ist in jedem Fall dieselbe.

## Ablauf

1. Lies `arbeitsstand/indikatoren.json` und alle Befundmeldungen in `arbeitsstand/`.
2. Lies zu jeder Zahl und jedem Datum, das du übernimmst, die Rohdatei oder das Protokoll nach, wenn die
   Befundmeldung nicht eindeutig ist. `protokoll/abfragen.jsonl` (P-Nummern) und `protokoll/extern.jsonl`
   (X-Nummern) sagen zu jedem Beleg Quelle, Ziel und Ergebnis.
3. Schreibe `befunde.json`.
4. `python3 tools/rapport.py <Fall-ID> --nur-pruefen`, Mängel beheben, wiederholen.
5. Nach der Gegenprüfung: `python3 tools/rapport.py <Fall-ID>` und `python3 tools/protokoll.py <Fall-ID>`.

## Schema von befunde.json

```json
{
  "fall_id": "<Fall-ID>",
  "stand": "2026-11-12T09:30:00Z",
  "zusammenfassung": ["Absatz 1: was geschah und was die Ermittlung ergab.", "Absatz 2: was offen ist."],
  "kernaussagen": [
    {"text": "Ein Satz.", "sicherheit": "hoch", "befunde": ["B-01", "B-03"]}
  ],
  "ausgangslage": ["Optional: Sachverhalt in zwei bis drei Sätzen, nur mit Platzhaltern."],
  "vorgehen": ["Optional: Besonderheiten des Vorgehens. Fehlt das Feld, steht ein Standardtext."],
  "indikatoren": [
    {"id": "I-01", "typ": "ip", "wert": "203.0.113.7", "herkunft": "Rapport Ziff. 5",
     "rolle": "Server der Täter", "bewertung": "boesartig",
     "kennzahlen": {"abuse_score": 87, "vt_boesartig": 9, "vt_gesamt": 93, "offene_ports": [22, 443]},
     "anonymisierung": {"wert": "kein Hinweis", "belege": ["P-0018"]},
     "belege": ["P-0001", "P-0002", "P-0018"]}
  ],
  "befunde": [
    {"id": "B-01", "titel": "Aussage als ganzer Satz", "art": "feststellung",
     "text": "Was die Quellen zeigen, mit Zahlen und Daten.",
     "erlaeuterung": "Dasselbe für jemanden ohne IT-Kenntnisse, mit einem Vergleich aus dem Alltag und der Folge für den Fall.",
     "sicherheit": "hoch", "quellenbewertung": "B2",
     "indikatoren": ["I-01"], "belege": ["P-0001", "P-0011"],
     "gegenpruefung": "offen", "gegenpruefung_notiz": ""}
  ],
  "beziehungen": [
    {"von": "I-02", "nach": "I-01", "art": "zeigt auf", "sicherheit": "hoch", "belege": ["P-0011"]},
    {"von": "I-04", "nach": "I-02", "art": "Anmeldung nach Abgriff", "sicherheit": "mittel", "quelle": "Rapport Ziff. 3"}
  ],
  "geldfluesse": [
    {"beleg": "P-0042", "titel": "Verbleib der Lösegeldzahlung vom 10.09.2026",
     "text": "Optional: ein bis zwei Sätze, was das Bild zeigt.", "befunde": ["B-06"]}
  ],
  "zeitachse": [
    {"zeit": "2026-09-26T07:41:00Z", "ereignis": "Registrierung der Domain.", "belege": ["P-0011"]},
    {"zeit": "2026-10-01", "ereignis": "Erpresserschreiben trifft ein.", "quelle": "Rapport Ziff. 6"}
  ],
  "luecken": ["Was nicht geklärt werden konnte und warum, mit P-Nummer bei fehlgeschlagenen Abfragen."],
  "empfehlungen": [{"text": "Nächster Schritt.", "prioritaet": "hoch"},
                   {"text": "Begehren zur Anmeldung vom 29.09.2026.", "prioritaet": "mittel", "indikatoren": ["I-04"], "adressat": "zugangsanbieter"}],
  "glossar": [{"begriff": "VPN", "erklaerung": "Ein Satz in Alltagssprache."}]
}
```

Erlaubte Werte:

| Feld | Werte |
|---|---|
| `typ` | `ip` `domain` `url` `hash` `email` `onion` `wallet` `transaktion` `gruppe` `konto` `sonstiges` |
| `bewertung` | `boesartig` `verdaechtig` `unauffaellig` `unbekannt` |
| `art` | `feststellung` `bewertung` `hypothese` |
| `sicherheit` | `hoch` `mittel` `tief` |
| `gegenpruefung` | `offen` `bestaetigt` `eingeschraenkt` `widerlegt` |
| `prioritaet` | `hoch` `mittel` `tief` |
| `anonymisierung.wert` | nur bei `typ: ip`, dort Pflicht: `ja` `kein Hinweis` `nicht geprüft`. Ein «nein» gibt es nicht. |
| `anonymisierung.belege` | die `protokoll_id` der Auswertung von `ip_einordnung` und allfällige von Hand erfasste Belege (`X-…`) zu dieser IP. Bei `nicht geprüft` ohne Einordnung in der Fallakte: weglassen. |
| `empfehlungen[].indikatoren` | Indikatoren, die die Empfehlung betrifft. Pflicht, wenn sie sich an einen Zugangsanbieter richtet. |
| `empfehlungen[].adressat` | `zugangsanbieter`, wenn die Empfehlung ein Begehren an den Anbieter eines Anschlusses meint. Sonst weglassen. |
| `kennzahlen` | `abuse_score` (0–100), `vt_boesartig` und `vt_gesamt` (Anzahl Scanner), `offene_ports` (Liste). Diese erscheinen als Diagramm. Weitere Schlüssel sind erlaubt und erscheinen in der Tabelle. |

Zeiten als UTC mit `Z` oder als reines Datum. Der Generator rechnet in Ortszeit um.

## Was rapport.py verlangt

- Jeder Beleg (`P-…` vom Gateway, `X-…` von Robin und anderen Werkzeugen) existiert im Protokoll der Fallakte
  und war keine fehlgeschlagene oder abgelehnte Abfrage.
- Feststellung und Bewertung haben mindestens einen Beleg. Eine Hypothese darf ohne Beleg sein, aber nie `hoch`.
- `sicherheit: hoch` verlangt Belege aus mindestens zwei verschiedenen Quellen.
- Jeder Befund hat eine `erlaeuterung`.
- Jeder Indikator hat `herkunft`. Wer als `boesartig` oder `verdaechtig` gilt, hat einen Beleg.
- Beziehungen und Zeitpunkte stützen sich auf `belege` oder auf `quelle` (Fundstelle im Eingangsdokument).
- Aus `beziehungen` zeichnet der Generator den Beziehungsgraf: je Gruppe zusammenhängender Indikatoren ein Bild, eine
  grosse Gruppe in Teilen, die übrigen Indikatoren als Liste «Ohne Verbindung». Die Stelle einer Beziehung in der
  Liste ist ihre Nummer (Beziehung 1, 2 …), im Bild, in der Tabelle «Verbindungen» und in den Meldungen des Werkzeugs.
  Halte `art` kurz (wenige Wörter, etwa «zeigt auf», «liegt auf», «zahlt an»): Eine kurze Art steht an der Linie,
  eine lange nur als Nummer, ihr Wortlaut dann in der Tabelle. Die Richtung ist `von` → `nach`, wie der Satz «I-02
  liegt auf I-01». Zeichnen, Anordnen und Kürzen besorgt das Werkzeug, du beschreibst nur die Beziehungen. Viele
  Indikatoren an einem Indikator fasst es zu Sammelkarten zusammen (dann mit Nummer und Art am Eintrag); das ist
  gewollt und kein Grund, Beziehungen wegzulassen oder zusammenzulegen.
- Für den endgültigen Rapport ist jeder Befund gegengeprüft. `widerlegt` darf nicht stehen bleiben.
- Bei einer Auswertung des Gateways (`krypto_…`) zählen für `hoch` die Quellen, aus denen ihre Tatsachen stammen
  (Feld `quellen` im Protokolleintrag). Ein Geldfluss aus einer Quelle ist also höchstens `mittel`.
- `geldfluesse`: `beleg` ist die `protokoll_id` eines Laufs von `krypto_geldfluss`, wie sie in der Befundmeldung des
  Blockchain-Analysten steht. Das Flussbild, die Tabellen und die Ansatzpunkte darunter erzeugt der Generator aus der
  Rohdatei dieser Auswertung. Du schreibst dazu nur Titel und einen kurzen Text.

- Jede IP-Adresse trägt `anonymisierung.wert`. Der Wert muss dem entsprechen, was die Fallakte ergibt: Führt eine
  Auswertung von `ip_einordnung` oder ein von Hand erfasster Beleg die Adresse als Ausgang eines
  Anonymisierungsdienstes, heisst er `ja`. Hat mindestens eine Quelle geantwortet und keine führt sie: `kein Hinweis`.
  Sonst `nicht geprüft`. Den Wert, Netz, Anschlussart, Abfragezeit und Tatzeit zeigt der Rapport in einer eigenen
  Tabelle, gelesen aus den Rohdateien. Du schreibst sie nicht ab.
- Eine Empfehlung an einen Zugangsanbieter (`adressat: "zugangsanbieter"`, oder der Text spricht von
  Zugangsanbieter oder Anschlussinhaber) nennt die betroffene IP unter `indikatoren`. Der Rapport setzt zu jeder
  Empfehlung, die eine IP betrifft, den Vorbehalt, der zum Wert gehört: bei `ja` «zuerst den Betreiber des
  Dienstes», bei einem Residential Proxy «Anschlussinhaber voraussichtlich unbeteiligt», bei `kein Hinweis` den
  festen Vorbehalt, bei `nicht geprüft` zusätzlich «Abklärung nachholen». Diesen Text schreibst du nicht selbst
  und schwächst ihn nicht ab.

- Hat der Sachbearbeiter Pflichtquellen vorgegeben, prüft das Werkzeug am Protokoll, ob jede für jeden passenden Indikator
  aus den Eingangsdokumenten gefragt wurde. Die Tabelle dazu setzt der Generator in Abschnitt 4, du schreibst sie nicht.
  Ein Hinweis «Pflichtquelle … ist fehlgeschlagen» gehört unter `luecken`, mit dem Beleg.

- **Bezüge zu anderen Fällen.** Den Abschnitt dieses Namens (in Abschnitt 7) setzt der Generator aus der jüngsten Auswertung
  von `fall_bezuege`: Stärke, Indikator, anderer Fall, Wert und Bewertung dort, Art des Bezugs, Beleg. Ohne Treffer steht
  «Keine» mit dem Stand der Fall-DB, ohne Abgleich «Nicht abgeglichen», bei ausgeschalteter Fall-DB (`OSINT_FALL_DB=aus`) «Fall-DB
  ausgeschaltet»: Das ist kein Mangel, und du schreibst dazu nichts unter `luecken`. Du schreibst ihn nicht ab. Ein Befund, der einen
  Bezug nennt (die Fall-ID eines anderen Falls, «in einem früheren Fall», «in zwei früheren Fällen», «in der Falldatenbank»,
  «in einem Verfahren dieses Arbeitsplatzes»), braucht unter `belege` die Auswertung von `fall_bezuege` oder `fall_suche`, die
  ihn zeigt. Stammt ein Hinweis auf ein anderes Verfahren aus dem Eingangsdokument, nennt der Befund die Fundstelle. Zeigt die
  Auswertung zu diesem Fall nur schwache Bezüge (gleiches Netz, gleiches AS, gleicher Kontoname ohne Plattform), ist der
  Befund keine Feststellung, sondern eine Hypothese. Gibt es zu einem Fall starke und schwache Bezüge, gehört der schwache in
  einen eigenen Befund mit `art: "hypothese"` (im Musterfall B-14 und B-15). So schreibst du einen Bezug: «Die IP-Adresse 203.0.113.7 kam
  auch im Fall 2026-0117 vor (aufgenommen am …), dort bewertet als bösartig.» Die Erläuterung sagt, dass das ein Ansatz ist,
  beide Fälle zusammen anzusehen, und nicht heisst, dass dieselbe Person dahintersteht. Platzhalter im Titel des anderen
  Falls stehen als «[Platzhalter]» da und bleiben so. Kam nach dem letzten Abgleich ein Indikator dazu, meldet das Werkzeug
  einen Hinweis: Dann gleicht die Hauptsitzung noch einmal ab.
- Ist der Rapport erzeugt, kommt der Fall in die Fall-DB des Arbeitsplatzes (`db/`, nur über das Werkzeug). Der Musterfall nie,
  und bei ausgeschalteter Fall-DB keiner (das Werkzeug sagt es).

Meldet das Werkzeug einen Mangel, behebst du ihn an der Sache: Beleg nachtragen, Sicherheit senken, Aussage zur
Hypothese machen oder streichen. Du erfindest keine P-Nummern und verbiegst keine Aussage, damit sie durchgeht.
Einen Mangel «Pflichtquelle … nicht abgefragt» kannst du nicht beheben: Es fehlt eine Abfrage, kein Text. Melde ihn der
Hauptsitzung mit Quelle und Indikator. Du streichst dafür keinen Indikator und änderst weder `herkunft` noch `rolle`.

## Bewertung der Indikatoren

- `boesartig`: Mehrere Quellen oder eine eindeutige Quelle belegen die schädliche Nutzung.
- `verdaechtig`: Hinweise, aber auch harmlose Erklärungen möglich. Auch: Dienste, die von Tätern und Unbeteiligten
  genutzt werden (VPN-Ausgang, geteiltes Hosting).
- `unauffaellig`: abgefragt, nichts Belastendes. Das heisst nicht «harmlos».
- `unbekannt`: nicht abfragbar oder keine Quelle kennt ihn.

## Schreibregeln

**Titel sind Aussagen.** «Die Domain wurde drei Tage vor der Tat registriert», nicht «Domain-Analyse».

**`text` nennt die Quelle und die Zahl.** «AbuseIPDB führt 64 Meldungen von 23 Meldern, zuletzt am 05.10.2026.»
Keine Wertungen wie «hochgradig verdächtig» ohne Zahl dahinter.

**`erlaeuterung` übersetzt.** Zwei bis vier Sätze für jemanden, der nicht weiss, was eine IP-Adresse ist. Ein
Vergleich aus dem Alltag hilft («wie ein Name im Telefonbuch und die Nummer dahinter»). Der letzte Satz sagt,
was der Befund für den Fall bedeutet. Keine Abkürzung, die nicht im Glossar steht.

**Die Zusammenfassung steht für sich.** Wer nur sie liest, kennt das Ergebnis und die wichtigste offene Frage.
Erst das Ergebnis, dann die Einschränkung. Keine Methodenbeschreibung.

**Lücken sind Befunde.** Jede fehlgeschlagene oder abgelehnte Abfrage, jede fehlende Freigabe, jede Frage, die nur
mit Klarnamen zu klären wäre, steht unter `luecken`, mit dem Grund.

**Empfehlungen sind konkrete nächste Schritte** für die fallführende Stelle: wer, was, bei wem. Rechtliche Schritte
benennst du als Möglichkeit, die Würdigung liegt bei der Stelle.

**Geldflüsse sind Bewertungen.** Eine einzelne Zahlung ist eine Feststellung («Am 10.09.2026 gingen 0.5 BTC von
A an B»). Was über mehrere Stationen zugeordnet ist («60 % des Lösegelds landeten bei einer Börse»), ist eine
Bewertung: `art: "bewertung"`, höchstens `mittel`, und der Text nennt das Verfahren in einem Satz. Beträge,
Anteile und Gegenwerte übernimmst du wörtlich aus der Rohdatei der Auswertung. Gegenwerte immer mit dem Zusatz
«zum Kurs am Tag der Zahlung». Ein Etikett («laut WalletExplorer eine Adresse von …») bleibt die Angabe eines
Dritten. Empfehlungen nennen die Stelle, die den Kunden kennt oder sperren kann, nie eine Person.

**Platzhalter bleiben stehen**, genau so wie im Eingangsdokument: `[PERSON_01]`. So lässt sich der Rapport im Haus
wieder zuordnen.

**Glossar:** jeder Fachbegriff, der im Rapport vorkommt, ein Satz.

Zum Aufbau eines fertigen Falls siehe `faelle/MUSTER-2026-001/befunde.json`.

# Muster: so sieht das Ergebnis aus

Die Dokumente, die am Ende jeder Ermittlung stehen, am Beispiel eines **frei erfundenen Falls**
(Phishing gegen ein Kundenportal mit anschliessender Erpressung und Lösegeldzahlung). Alle Namen, Adressen,
Domains und Kennzahlen sind fiktiv: IP-Adressen aus den Dokumentationsbereichen, Domains unter `.example`,
Bitcoin-Adressen und Transaktionen aus einer erfundenen Kette. Sie haben gültige Prüfsummen, gehören aber niemandem.

| Dokument | Inhalt |
|---|---|
| [Abschlussrapport.pdf](Abschlussrapport.pdf) | Zusammenfassung, Indikatoren, Einordnung der beiden IP-Adressen (Anonymisierungsdienst ja, kein Hinweis oder nicht geprüft), fünfzehn Befunde mit «Einfach erklärt», Beziehungsgraf mit Tabelle «Verbindungen», Geldfluss der Lösegeldzahlung mit Flussbild, Bezüge zu einem früheren Fall, Zeitachse, Lücken, Empfehlungen mit Vorbehalt zur Anmelde-IP, Glossar. 22 Seiten A4. |
| [Ermittlungsprotokoll.pdf](Ermittlungsprotokoll.pdf) | Alle 81 Abfragen, 9 Auswertungen und 3 Nachschläge in der lokalen Etikettenliste mit Zeit, Quelle, Ziel, Zweck, Ergebnis, Prüfsumme, Rohdatei und ausführendem Agenten. Dazu, was verlangt, aber nicht ausgeführt wurde, Sitzungsverlauf, Sprachmodell und Effort je Auftrag (mit einem Rückfall nach einem Nutzungslimit) und Integritätsprüfung. 33 Seiten A4. |
| [Datenblaetter.pdf](Datenblaetter.pdf) | Anhang: je Indikator ein Datenblatt mit allem, was die Quellen geliefert haben, in festen Abschnitten. Jede Angabe nennt Quelle, Abfragezeit, Beleg und Stelle in der Rohdatei. 96 Seiten A4. |

GitHub zeigt PDF direkt an. Die Originale sind HTML-Dateien, in denen jeder Beleg im Rapport auf seinen Eintrag
im Protokoll verlinkt. Sie liegen mit der ganzen Fallakte unter
[`faelle/MUSTER-2026-001/`](../faelle/MUSTER-2026-001/):

| Datei | Was sie zeigt |
|---|---|
| [`eingang/rapport_pseudonymisiert.md`](../faelle/MUSTER-2026-001/eingang/rapport_pseudonymisiert.md) | Das Eingangsdokument, wie es aus der Pseudonymisierung kommt |
| [`arbeitsstand/indikatoren.json`](../faelle/MUSTER-2026-001/arbeitsstand/indikatoren.json) | Die Indikatoren der IOC-Extraktion, mit den Pivots und den Stationen des Geldflusses |
| [`befunde.json`](../faelle/MUSTER-2026-001/befunde.json) | Die strukturierten Befunde, aus denen der Rapport gebaut wird |
| [`protokoll/abfragen.jsonl`](../faelle/MUSTER-2026-001/protokoll/abfragen.jsonl) | Das hash-verkettete Abfrageprotokoll |
| [`rohdaten/`](../faelle/MUSTER-2026-001/rohdaten/) | Die unveränderten Antworten der Quellen |
| [`rapport/`](../faelle/MUSTER-2026-001/rapport/) | Abschlussrapport, Ermittlungsprotokoll und Datenblätter als HTML, Protokoll und Indikatoren als CSV |

## Was der Musterfall zeigt

- Vier Analysten arbeiten 81 Abfragen bei 23 Quellen ab. Die Antworten der Quellen sind vorgefertigt, alles
  andere läuft durch dieselben Werkzeuge wie eine echte Ermittlung.
- Der Blockchain-Analyst prüft die Lösegeldzahlung bei zwei Quellen, folgt dem Betrag über zwei Stationen und
  findet drei Enden: eine Börse (60 %), eine Adresse, auf der Geld liegt (20 %), einen Mischdienst (20 %). Der
  Rapport zeigt das als Flussbild und nennt das Editionsbegehren an die Börse als Empfehlung. Die 32 Abfragen
  dahinter stehen einzeln im Protokoll, die vier errechneten Ergebnisse als «Auswertung» mit Verweis darauf.
- Ein Treffer bleibt aus (VirusTotal kennt die URL nicht), eine Abfrage scheitert am Kontingent, eine aktive
  Massnahme wird mangels Freigabe abgelehnt, eine Abfrage eines Analysten kommt aus dem Fall-Cache (dazu zehn
  Teilabfragen der Blockchain-Werkzeuge, die dieselbe Liste oder Transaktion ein zweites Mal brauchen). Alle stehen im
  Protokoll. Die gescheiterte und die abgelehnte Abfrage nennt der Rapport unter «Lücken», den fehlenden
  Treffer im Befund B-06.
- Ein Aufruf geht nicht hinaus: Der erste Analyst nennt als Zweck nur «Hosting», das Gateway weist ihn zurück, und
  er fragt mit einem vollständigen Zweck noch einmal. Der zurückgewiesene Aufruf bekommt keine Nummer und zählt nicht
  als Abfrage. Er steht im Ermittlungsprotokoll in Abschnitt 4, mit dem Grund.
- Sicherheit «hoch» tragen nur Befunde mit mindestens zwei verschiedenen Quellen. Die Zahlung selbst ist «hoch»
  (zwei Explorer zeigen dasselbe), ihr Weg über mehrere Stationen eine Bewertung mit «mittel». Zwei Hypothesen (B-08,
  B-15) sind als solche gekennzeichnet. Zwei Befunde sind nur «mit Einschränkung» gegengeprüft, mit Begründung.
- Der Name der geschädigten Organisation bleibt ein Platzhalter. Was sich deshalb nicht prüfen liess, weist
  der Rapport als «im Haus nachzuholen» aus.
- Vor dem Rapport gleicht die Ermittlung die Indikatoren mit früheren Fällen ab (`fall_bezuege`, P-0093). Dafür hat der
  Musterfall eine eigene, vorübergehende Fall-DB mit einem ebenso erfundenen Fall `MUSTER-2025-017`. Der Abgleich findet
  dieselbe Server-IP (stark), eine URL auf der zweiten Domain (abgeleitet) und eine Anmelde-IP im selben Netz und AS
  (schwach, nur ein Hinweis). Der Rapport zeigt das im Abschnitt «Bezüge zu anderen Fällen». Befund B-14 nennt die
  Server-IP und die URL als Feststellung mit Beleg und sagt dazu, dass sie nicht auf dieselben Täter schliessen lassen.
  Befund B-15 führt die Anmelde-IP im selben Netz als Hypothese mit Sicherheit «tief»: Die Anmelde-IP ist der Ausgang
  eines VPN-Dienstes, den viele Kunden zugleich nutzen. Der Platzhalter im Titel des früheren Falls erscheint als
  «[Platzhalter]». Die Fall-DB des Arbeitsplatzes berührt der Musterfall nicht, und er kommt selbst nie hinein.

## Selbst erzeugen

```bash
python3 tools/musterfall.py                          # baut die Fallakte neu, ohne Netz und ohne Schlüssel
python3 tools/pdf.py MUSTER-2026-001 --nach muster   # erzeugt die beiden PDF (braucht Chrome, Chromium, Edge oder Brave)
python3 tools/anhang.py MUSTER-2026-001 --nach muster   # erzeugt das PDF der Datenblätter
python3 tools/oberflaeche.py MUSTER-2026-001         # zeigt den Fall in der Oberfläche
```

Die Fallakte entsteht bei jedem Lauf bytegleich. Die PDF tragen ein Erstelldatum und unterscheiden sich darin.

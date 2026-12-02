# Die Oberfläche

Die Oberfläche zeigt alle Ergebnisse eines Falls an einem Ort: den Rapport, jedes Datenblatt, jeden Beleg und jede
Rohdatei. Abschlussrapport und Ermittlungsprotokoll bleiben die Dokumente für die Akte. Die Oberfläche ersetzt sie
nicht, sie macht sie durchsuchbar und nachprüfbar.

Sie hat zwei Teile. Die **Ansichten** lesen die Fallakte und schreiben nie. Die **Bedienung** lässt den Sachbearbeiter
ohne Terminal arbeiten: Akten hochladen, Fall anlegen, im Chat Vorgaben geben und der Ermittlung zusehen, freigeben,
Ergebnisse herunterladen. Sie ändert die Fallakte nicht selbst, sondern ruft die bestehenden Werkzeuge auf, und nur für
den, der die Oberfläche am Terminal gestartet hat.

Stand: 30.11.2026.

## Start

```bash
python3 tools/oberflaeche.py                     # Linux, macOS
python tools\oberflaeche.py                      # Windows
python3 tools/oberflaeche.py MUSTER-2026-001     # öffnet gleich diesen Fall
python3 tools/oberflaeche.py --port 9000         # anderer Port (Vorgabe 8765, sonst der nächste freie)
python3 tools/oberflaeche.py --ohne-browser      # nur den Server starten, die Adresse steht im Terminal
python3 tools/oberflaeche.py --selbstpruefung    # kurz starten, Hauptseiten abrufen, wieder beenden
```

Der Befehl startet einen kleinen Server in Python und öffnet den Browser. Der Server braucht nur die
Standardbibliothek, keine Bauschritte und kein Internet. Beendet wird er mit Strg+C im Terminal, mit «Alles abschalten»
auf der Seite «Arbeitsplatz» oder aus einem anderen Terminal mit `python3 tools/dienste.py aus`. In jedem Fall hält er
vorher an, was an Ermittlungen läuft.

Vertraut Claude Code dem Projektordner noch nicht, fragt der Start einmal danach, bevor die Oberfläche öffnet: Claude
Code startet, ihr bestätigt mit Ja und beendet es mit `/exit`. Die Antwort gebt ihr selbst, der Start liest nur ab, ob
sie gefallen ist. Mit `n` geht es ohne weiter, dann fragt der nächste Start wieder. Im Modus «nur lesen» fragt niemand.

Auf der ersten Seite der bedienbaren Oberfläche steht unter «So geht es», was zu tun ist: Fall anlegen, ermitteln,
Ergebnisse holen. Solange es ausser dem Musterfall keinen Fall gibt, steht der Kasten aufgeklappt gleich unter dem Titel, die
drei Schritte nebeneinander. Danach steht er zugeklappt am Fuss der Seite.

Unter WSL öffnet der Befehl den Browser von Windows, denn in WSL selbst gibt es meist keinen. Ob dort wirklich ein
Fenster aufging, kann er nicht feststellen. Deshalb steht die Adresse unter WSL immer auch im Terminal, und auf jedem
System dann, wenn sich kein Browser öffnen liess: einmal im Browser öffnen, fertig. Sie enthält den Startcode, der
einmal gilt. `--ohne-browser` braucht es dafür nicht.

Unter WSL lautet die Adresse auf `localhost` statt auf `127.0.0.1`: Unter diesem Namen reicht Windows eine Anfrage
aus seinem Browser an einen Server in WSL weiter (so beschreibt es Microsoft für WSL 2). Der Server hört weiterhin nur
auf 127.0.0.1 und nimmt beide Namen an. Den Browser öffnet der Befehl über Programme, die zu Windows gehören
(`rundll32.exe`, sonst `powershell.exe`), und erst zuletzt über `wslview` aus dem Zusatzpaket wslu.

## Aufbau

| Bereich | Inhalt |
|---|---|
| Links: Leiste | Drei feste Gruppen, nichts springt. Oben «Fälle», «Neuer Fall» und «Fall-DB» (die beiden letzten nur bedienbar). Dazwischen der offene Fall: Fall-ID und Titel, unter «Ablauf» Fallübersicht, Akten, Freigaben, Ermittlung, Ergebnisse, unter «Nachschlagen» Rapport, Indikatoren, Belege (Rohdaten, ein Beleg und eine Rohdatei markieren diesen Eintrag), darunter Bedienen. Am Fuss angeheftet Quellen, Arbeitsplatz und Fehlerprotokoll, die Darstellung «System · Hell · Dunkel», der Modus (nur, wenn das Fenster nichts ändern darf: «Nur lesen» oder «Dieses Fenster liest nur») und die Fassung. «Neuer Fall», «Fall-DB», «Ermittlung», «Bedienen» und «Fehlerprotokoll» erscheinen nur, wenn die Oberfläche bedienbar ist. Hat ein Eintrag etwas zu sagen, steht es rechts daneben als Zeichen und Wort: «! 1» an «Fälle», wenn eine Rückfrage wartet, «✕ 2 ungeprüft» an «Akten», die erteilten Freigaben («0/3»), «! wartet auf dich» an «Ermittlung», «! veraltet» an «Ergebnisse», die Zahl der Indikatoren, die Zahl der Protokolleinträge an «Belege», an «Quellen» die bereiten von allen («14/28»; die Zahl kommt mit der Startseite, mit dem Fallband jedes Falls und mit der Seite «Quellen»). «Freigaben» zeigt die drei Freigaben des Falls, auch im Modus «nur lesen». Markiert ist der Eintrag der offenen Ansicht, mit Strich und Fläche, nie blau. |
| Oben: Kopfzeile | In jeder Ansicht der Pfad, zum Beispiel «Fälle › MUSTER-2026-001 › Rapport», nach der Fall-ID leise der Titel des Falls. Im offenen Fall dazu das Feld «Im Fall suchen» und der Knopf «Arbeitsspur» mit der Zahl der Einträge (kamen seit dem Schliessen welche dazu, steht leise «+3» dahinter), bedienbar der Knopf «Chat». Ganz rechts, in jeder Ansicht, der Verweis «Begriffe» (`#/begriffe`, siehe «Begriffe und Zeichen»). In schmalen Fenstern steht vorne der Knopf «Menü»; unter 760 px bleibt «Begriffe» in der ersten Zeile neben dem Pfad. Darf das Fenster nichts ändern, steht darunter eine Zeile Auskunft. |
| Reiter des Browsers | Das Zeichen der Oberfläche (Favicon, das kleine Bild im Reiter): ein blaues Quadrat mit weissem Fadenkreuz, in den Farben der Oberfläche, ohne Schrift. Es kommt als `favicon.svg` vom eigenen Server, wie Skript und Stil: Die Content-Security-Policy (die Regel, von wo die Seite etwas laden darf) erlaubt Bilder nur von dort (`img-src 'self'`) und musste dafür nicht gelockert werden. Seit dem 01.12.2026. Motiv vom Eigentümer am 02.12.2026 bestätigt. |
| Darunter: Fallband | Eine Zeile: wie der Fall steht, als Zeichen und Wort (zum Beispiel «✓ abgeschlossen» oder «! Akten ungeprüft»), die erteilten Freigaben mit «durch wen», wie viele der sechs Schritte erledigt sind, ein Satz zur Lage und ein Knopf zum nächsten Schritt. Der Knopf führt in eine Ansicht, er löst nichts aus. «laut Akte» heisst: Die Oberfläche kennt nur die Fallakte und keine Sitzung der Ermittlung (Modus «nur lesen», nach einem Neustart, oder die Ermittlung läuft an einem Terminal). |
| Fallband, aufgeklappt | Ein Klick auf die Zeile öffnet die Einzelheiten: Fall-ID und Titel, der Satz zur Lage, die sechs Schritte (Fall angelegt, Indikatoren, Plan, Abfragen, Gegenprüfung, Rapport), je mit dem, woran die Oberfläche ihn erkennt (zum Beispiel «12 von 13 Befunden gegengeprüft»). Fehlt ein Schritt in der Akte, steht «nicht abgelegt». Hervorgehoben ist der nächste offene Schritt. Darunter die drei Freigaben (Aktive Massnahmen, Dark Web, Kontoabfragen: erteilt oder nicht, durch wen, wann, auf welcher Grundlage), der Stand der Protokollkette mit der Zeit des letzten Eintrags und, was sonst Aufmerksamkeit braucht. |
| Mitte | Die Ansichten, siehe unten. In einer Unteransicht (Datenblatt, Beleg, Rohdatei, Dokument, Zurückführen, Suche) steht zuoberst «← zurück zu …»: dorthin, woher man kam, sonst zur übergeordneten Ansicht. Wer im Rapport aus einem Befund einen Beleg öffnet, kommt an den Befund zurück. |
| Links unten: Fassung | Am Fuss der Leiste steht, welche Fassung des Arbeitsplatzes auf dem Rechner liegt («Arbeitsplatz: Fassung vom 20.11.2026 (ac08af8)»). Beim Start fragt die Oberfläche einmal beim Git-Server nach, ob im Repository eine neuere liegt. Wenn ja, steht dort der Hinweis mit dem Weg: `git pull`, dann die Einrichtung. Die Anfrage geht direkt hinaus, wie `git pull`, nicht über `OSINT_PROXY`. Abstellen: `OSINT_STAND_PRUEFEN=0` in `.env`. |
| Rechts: Fach | Zwei Reiter, «Arbeitsspur» und «Chat». Das Fach ist zu, bis man es über die Kopfzeile öffnet, und es öffnet sich nie von selbst. Offen oder zu gilt für dieses Browserfenster. Ab 1280 px Breite steht es neben der Mitte, in schmaleren Fenstern liegt es als Lade über ihr. |
| Fach: Arbeitsspur | Das Abfrageprotokoll, laufend nachgeführt: alle drei Sekunden, solange das Fach offen ist, die Ansicht «Ermittlung» offen ist oder die Ermittlung läuft, sonst alle zehn. Je Eintrag zwei Zeilen: oben Zeichen, Quelle und Ziel, unten der Beleg, die Zeit und, wenn nicht passiv, wie gefragt wurde: aktiv, über Tor (Robin), «Robin, lokal» (im Container, nichts ging hinaus), lokale Liste, Auswertung, von Hand. Was nicht ausgeführt wurde, trägt «⊘» und den Grund, in Gelb wie überall sonst, auch «abgelehnt» (bis zum 01.12.2026 stand es hier rot). Filter: Abfragen, «kein Treffer», Fehlschläge, Auswertungen, Freigaben. Darunter Zahl der Einträge, Stand der Protokollkette, die erteilten Freigaben und der Weg «Alle Belege». |
| Fach: Chat | Nur bedienbar: der Chat mit der Ermittlung. In der Ansicht «Ermittlung» steht er gross in der Mitte, und das Fach hat dann keinen Reiter «Chat». Im Fach wird nicht gestartet: Gibt es weder eine Sitzung noch eine frühere, steht dort «Die Ermittlung ist nicht gestartet.» und der Weg «Zur Ermittlung». Im Fach ist nie ein Knopf gefüllt. |
| Über allem: Rückfrage | Nur bedienbar: Braucht Claude Code eine Zustimmung, erscheint ein Fenster, in jeder Ansicht. Der Fokus bleibt darin (Tab, Umschalt+Tab). `Esc` blendet es aus wie «Erst nachsehen» und beantwortet nichts. |
| Oben über der Mitte: Meldungen | Was eine Handlung meldet, steht oben über der Mitte und schiebt nichts. Ein Erfolg geht nach acht Sekunden. Trägt er Einzelheiten (die Ausgabe eines Werkzeugs, den Ort der Zuordnungstabelle), bleibt er wie jeder Fehler stehen, bis er geschlossen wird. Höchstens drei stehen übereinander. |

**Schmale Fenster.** Unter 1280 px Breite liegt das Fach als Lade über der Mitte. Unter 1100 px wird auch die Leiste zur
Lade, mit denselben Wörtern, geöffnet über den Knopf «Menü»; der Satz zur Lage steht dann nur im aufgeklappten Fallband.
Ist der Satz länger als sein Platz im Band, steht er gekürzt da und ganz im Schild, wenn die Maus darauf bleibt.
Unter 760 px steht die Kopfzeile in zwei Zeilen, und breite Tabellen rollen für sich seitlich. Das Fallband zeigt dann nur
die Zustandsmarke und darunter den Knopf. «laut Akte», Freigaben und Schritte stehen im aufgeklappten Fallband. In einer
Tabelle, die seitlich rollt, bleibt die erste Spalte stehen. Bekommt ein Ziel daneben den Fokus, rollt die Tabelle so, dass
es rechts neben dieser Spalte steht und nicht darunter. `Esc` schliesst, was obenauf
liegt: ein eigenes Fenster, das Rückfrage-Fenster (es blendet aus, beantwortet nichts), die Lade des Fachs, die Lade der
Leiste, das aufgeklappte Fallband, das Schild, die oberste Meldung. Arbeitsspur, Chat und Fallband fragen den Server nicht, solange das Browserfenster im Hintergrund ist.

**Wie der Fall steht.** Das Fallband zeigt genau einen Stand und genau einen nächsten Schritt. Die Oberfläche rechnet beides
aus der Fallakte und, wenn sie bedienbar ist, aus dem Stand der Ermittlung, die sie selbst gestartet hat. Sie stellt fest und
vermutet nichts. Die erste zutreffende Zeile gilt:

| Stand | Wann | Knopf |
|---|---|---|
| ✕ Kette gebrochen | Die Protokollkette ist nicht unversehrt. | Belege ansehen |
| ! wartet auf dich | Die Ermittlung hat eine Rückfrage. | Rückfrage beantworten |
| ! Akten ungeprüft | Im Eingang liegt ein Dokument, das nicht durch die PII-Prüfung gegangen ist. Genannt wird die Zahl, nie ein Dateiname. | Ansehen und bereinigen |
| ✕ abgebrochen | Die Ermittlung ist mit einem Fehler zu Ende gegangen. | Zur Ermittlung |
| läuft | Die Ermittlung arbeitet, oder ihre Unterlagen entstehen gerade. | Zusehen |
| ‖ angehalten | Die Ermittlung ist angehalten und lässt sich fortsetzen. | Zur Ermittlung |
| ! Angaben im Klartext | Die Ermittlung meldet Stellen mit einer geschützten Angabe im Klartext. | Zu den Akten |
| ○ ohne Akten | Im Fall liegt kein Dokument, und das Protokoll ist leer. | Akten aufnehmen |
| ○ nicht begonnen | Akten liegen bereit, das Protokoll ist leer. | Zur Ermittlung |
| ○ nicht abgeschlossen | Das Protokoll hat Einträge, einen Abschlussrapport gibt es noch nicht. | Zur Ermittlung |
| ! Unterlagen veraltet | Ein erzeugtes Dokument ist älter als die Daten. | Zu den Ergebnissen |
| ✓ abgeschlossen | Sonst: Der Abschlussrapport liegt vor. | Rapport lesen |

Die Zeilen «wartet auf dich», «abgebrochen», «läuft» und «angehalten» gelten nur in der bedienbaren Oberfläche und nur für eine
Ermittlung, die sie selbst gestartet hat. Im Modus «nur lesen» führt der Knopf zum Ansehen («Akten ansehen», «Ergebnisse ansehen»),
und bei «nicht begonnen» gibt es keinen. «Belege ansehen» führt zur Ansicht «Belege». Gilt neben der ersten Zeile eine weitere, die
Aufmerksamkeit braucht, steht ihr Satz im aufgeklappten Fallband, ebenso wie viele Rückfragen ohne Antwort verfallen sind.
«Abgeschlossen» heisst: Der Abschlussrapport liegt vor und ist nicht älter als die Daten. Ob jemand weiter ermitteln will, weiss
die Oberfläche nicht.

Jede Ansicht hat eine feste Adresse. Sie lässt sich als Lesezeichen ablegen und weitergeben, solange die Oberfläche
auf demselben Rechner läuft:

| Adresse | Ansicht |
|---|---|
| `#/` | Liste der Fälle |
| `#/fall/<Fall-ID>` | Fallübersicht |
| `#/fall/<Fall-ID>/rapport` und `…/rapport/B-03` | Rapport, auf Wunsch an einem Befund |
| `#/fall/<Fall-ID>/indikatoren` | Liste der Indikatoren |
| `#/fall/<Fall-ID>/indikator/I-03` | Datenblatt eines Indikators |
| `#/fall/<Fall-ID>/beleg/P-0007` | Ein Beleg: Protokolleintrag und Antwort der Quelle, geordnet |
| `#/fall/<Fall-ID>/roh/P-0007` | Die Rohdatei zu einem Beleg |
| `#/fall/<Fall-ID>/belege` | Alle Einträge des Protokolls, die neuesten zuerst, auch ohne Rohdatei |
| `#/fall/<Fall-ID>/rohdaten` | Alle Rohdateien (zweiter Reiter unter «Belege») |
| `#/fall/<Fall-ID>/suche/<Suchtext>` | Suche über den ganzen Fall |
| `#/fall/<Fall-ID>/ergebnisse` und `…/dokument/Abschlussrapport` | Ergebnisse: Unterlagen ansehen und herunterladen |
| `#/fall/<Fall-ID>/akten` | Was im Eingang des Falls liegt. Bedienbar: dazu der Akten-Eingang für weitere Dokumente |
| `#/fall/<Fall-ID>/freigaben` | Die drei Freigaben: erteilt oder nicht, durch wen, wann, auf welcher Grundlage. Bedienbar: erteilen, den Untersuchungsbereich ändern, entziehen |
| `#/neu`, `#/fall/<Fall-ID>/ermittlung`, `…/bedienen`, `…/zurueck` | Bedienung, siehe dort |
| `#/quellen` | Verzeichnis der Quellen und Begriffe |
| `#/arbeitsplatz` | Dieses Fenster (Modus, Fassung), was zum Arbeitsplatz gehört und gerade läuft. Bedienbar: dazu «Alles abschalten» und der Gefahrenbereich |
| `#/begriffe` | Begriffe und Zeichen: was die Wörter und Zeichen der Oberfläche bedeuten. Auch im Modus «nur lesen» |

Jede Tabelle lässt sich sortieren (Klick auf die Spaltenüberschrift) und als CSV ausgeben. Ab neun Zeilen steht über ihr
ein Feld zum Filtern mit dem Zähler und dem Knopf «CSV», kleinere Tabellen haben nur ein leises «CSV» an ihrem Fuss.
Ausnahme: Auf einem Bildschirm mit dem Band «lokal, Klartext» (Akten-Eingang, Pseudonymisieren, Zurückführen) gibt es den
Knopf «CSV» nicht, und die zwei Tabellen mit echten Angaben (Akten-Eingang, «Angaben und Platzhalter») tragen dafür ein
eigenes Merkmal vom Server. Die Datei läge im Ordner für Downloads, ausserhalb der geschützten Ablage, und auf dem
Bildschirm «Pseudonymisieren» stünden darin Platzhalter und Klartext nebeneinander. Auf diesen Bildschirmen gibt es auch
kein Fach, keinen Chat und kein Suchfeld, und das Band bleibt beim Rollen oben stehen. Ein Browserfenster ohne das
Geheimnis des Starts zeigt die Formulare gesperrt.
Führt die erste Zelle einer Zeile zu einer Ansicht (Beleg, Datenblatt), ist die ganze Zeile anklickbar. Kennungen
(Adressen, Prüfsummen, Belege) brechen in Tabellen nicht um. Ist ein Wert länger als 36 Zeichen, steht er in der Mitte
gekürzt da («…»): ganz im Schild, das beim Zeiger und beim Fokus erscheint, und ganz beim Kopieren, Filtern, Sortieren, in
der CSV-Datei und im Druck. Ist eine Tabelle dann noch breiter als die Mitte, rollt sie für sich seitlich, und ihre erste
Spalte bleibt stehen. Spalten, die belegen, woher ein Wert stammt (Abfragezeit, Stelle in der Rohdatei, Werkzeug, Datei),
stehen leiser da.
Jede Ansicht lässt sich drucken: Leiste, Kopfzeile, Fach und Bedienelemente fallen im Druck weg. Die Abdeckung der
Fallübersicht druckt mit allen Spalten in der Breite einer A4-Seite (Köpfe senkrecht, kleine Schrift).
Die Oberfläche ist mit der Tastatur bedienbar. Sie folgt der hellen oder dunklen Einstellung des Systems, oder der Wahl
«Hell» oder «Dunkel» am Fuss der Leiste («System» kehrt zur Einstellung des Systems zurück). Der Sprungverweis «Zum Inhalt»
(erster Halt der Tabulatortaste) setzt den Fokus auf die Ansicht, zeigt dort einen Rahmen und lässt die Adresse, wie sie
ist. «Zurück» des Browsers führt zur vorigen Ansicht, an dieselbe Stelle. Eine Adresse, die es nicht gibt, zeigt die Liste
der Fälle und die Meldung «Diese Adresse gibt es nicht.».

## Ansichten

### Startseite: Fälle

Die erste Seite (`#/`) sagt, was zu tun ist, und zeigt alle Fälle mit ihrem Stand:

- **Kopf:** «Fälle», darunter die Zahl der Fälle und, wenn die Oberfläche bedienbar ist, wie viele Ermittlungen gerade laufen.
  Rechts der Knopf «Neuer Fall» (nur bedienbar). Er ist gefüllt, solange nichts auf euch wartet.
- **Braucht dich:** je Fall, dessen Stand Aufmerksamkeit braucht (Kette gebrochen, wartet auf dich, Akten ungeprüft, abgebrochen,
  Angaben im Klartext, Unterlagen veraltet), eine Zeile mit Stand, Fall-ID, Satz und dem Knopf zum nächsten Schritt. Der Knopf der
  ersten Zeile ist gefüllt. Bedienbar dazu, wenn Rückfragen ohne Antwort verfallen sind und wenn Claude Code auf dem Rechner fehlt.
  Fünf Zeilen stehen da, der Rest hinter «alle n zeigen». Wartet nichts: «✓ Nichts wartet auf dich.»
- **Fälle:** eine Tabelle mit Fall-ID (der Musterfall trägt die Marke «Muster»), Titel (darunter Eröffnung, Sachbearbeitung,
  Klassifizierung), Stand, «Als Nächstes» (derselbe nächste Schritt wie im Fallband, als Verweis) und der Zeit des letzten
  Protokolleintrags. Oben steht, was Aufmerksamkeit braucht, dann was läuft, ruht, offen und abgeschlossen ist, je die jüngste
  Bewegung zuerst. Die ganze Zeile führt zur Fallübersicht. Der Stand kommt aus derselben Regel wie das Fallband. Für die
  Protokollkette gilt hier, solange das Protokoll gleich bleibt, das Ergebnis der letzten Prüfung: Die Rohdateien prüft die
  Oberfläche erneut, sobald der Fall offen ist. Bei
  mehr als 40 Fällen rechnet die Seite den Stand für die 40 jüngsten, bei den übrigen steht «Stand: beim Öffnen». Eine
  Fallakte, die sich nicht lesen lässt, steht als «– Fallakte nicht lesbar» da.
- **Quellen:** eine Zeile, zum Beispiel «14 von 28 bereit · 14 ohne Schlüssel · 0 ausgeschaltet», darunter, welchen Quellen der
  Schlüssel fehlt, und der Weg zur Seite «Quellen».

### 1. Fallübersicht

Zuoberst der Auftrag (ein langer steht nach 220 Zeichen eingeklappt unter «mehr»). Dann der Block **Lage**: derselbe Stand
wie im Fallband, ausgeschrieben, mit dem Knopf zum nächsten Schritt und einem zweiten Knopf, zum Beispiel «Rapport lesen» und
«Ergebnisse holen» (das Fallband zeigt Satz und Knopf dann nicht ein zweites Mal, nur die Zustandsmarke). Ändert sich der Stand,
während die Übersicht offen ist, folgt der Block dem Fallband: Bei einer anderen Lage holt die Oberfläche die Übersicht an
derselben Stelle neu, in derselben Lage führt sie Satz, Fortschritt und Zeit des letzten Eintrags nach. «Stand laut Fallakte»
heisst wie im Fallband: Die Oberfläche kennt keine laufende Sitzung, und dabei steht die Zeit des letzten Protokolleintrags. Im selben Block der
**Fortschritt**: sechs Felder mit den Schritten (Fall angelegt, Indikatoren, Plan, Abfragen, Gegenprüfung, Rapport), je
«erledigt», «offen» oder «nicht abgelegt» und woran die Oberfläche das erkennt (zum Beispiel «13 von 13 Befunden
gegengeprüft»). Hervorgehoben ist der nächste offene Schritt. Die Felder sind eine Anzeige, kein Weg.

Darunter vier **Kennzahlen**, jede führt hin: Indikatoren zur Liste der Indikatoren, Abfragen zu den Belegen, «Quellen genutzt»
zur Abdeckung weiter unten, Befunde zum Rapport. Eine Zeile darunter nennt die Antworten aus dem Fall-Cache und die aktiven
Massnahmen. Dann die **offenen Punkte** in drei Gruppen: Mängel (Protokollkette, fehlende oder fehlerhafte Befunde, Mängel der
Prüfregeln), «Fehlgeschlagen, abgelehnt, nicht ausgeführt» (mit dem Beleg als Verweis) und Hinweise (Hinweise der Prüfregeln,
Befunde ohne Gegenprüfung, Unterlagen, die älter sind als die Daten). Je Gruppe stehen fünf Zeilen da, der Rest hinter
«alle n zeigen». Dann die **Kernaussagen** aus `befunde.json`, wie im Abschlussrapport unter «1 Das Wichtigste in Kürze»:
je Aussage der Text, die Sicherheit als Marke im Wortlaut des Rapports («Sicherheit ●●○ mittel») und die Befunde, die sie
tragen, als Verweise an ihre Stelle im Rapport (das Schild nennt den Titel des Befunds). Gibt es noch keine Befunde, keine
Kernaussage oder lässt sich `befunde.json` nicht lesen, sagt ein Satz, weshalb da nichts steht. Mit einer Vorgabe folgen
die Pflichtquellen, zuletzt die **Abdeckung**: eine Tabelle Indikator × Quelle.
Bedienbar steht am Fuss, was unter «Bedienen» sonst noch geht. Jede Zelle der Abdeckung zeigt einen von sieben
Zuständen, als Zeichen und als Wort:

| Zustand | Bedeutung |
|---|---|
| Treffer | Die Quelle hat etwas geliefert. |
| kein Treffer | Die Quelle wurde gefragt und kennt den Indikator nicht. Das ist ein Ergebnis. |
| Fehlschlag | Die Abfrage ist gescheitert. Die Quelle wurde also nicht geprüft. |
| abgelehnt | Die Abfrage wurde nicht ausgeführt, zum Beispiel weil eine Freigabe fehlt. |
| nicht abgefragt | Die Quelle passt zum Indikator, wurde aber nicht gefragt. |
| Quelle nicht eingerichtet | Der Schlüssel der Quelle fehlt an diesem Arbeitsplatz. |
| passt nicht | Die Quelle sagt zu dieser Art von Indikator nichts. |

Ein Klick auf eine Zelle führt zum Beleg, auch bei «kein Treffer» und Fehlschlag.

Die Kennzahlen kommen aus denselben Funktionen wie im Abschlussrapport und im Ermittlungsprotokoll
(`tools/rapport.py`, `kennzahlen`, und `tools/protokoll.py`, `kennzahlen`). Die Oberfläche rechnet nichts ein zweites Mal.

### 2. Rapport

Derselbe Inhalt, dieselbe Reihenfolge und derselbe Wortlaut wie der Abschlussrapport: Die Oberfläche ruft denselben
Generator mit derselben `befunde.json` auf. Dazu kommt:

- Jeder Beleg ist ein Verweis auf den Protokolleintrag und von dort auf die Rohdatei.
- Die Befunde lassen sich filtern: nach Sicherheitsstufe, nach Indikator, nach Analyst.
- Der Beziehungsgraf lässt sich verschieben (ziehen) und vergrössern. Ein Klick auf einen Knoten (oder Enter) führt zum
  Datenblatt, ein Zug, der auf einem Knoten beginnt, verschiebt nur das Bild. Knoten lassen sich einzeln ausblenden.
  Hat der Graf mehrere Bilder (je Gruppe zusammenhängender Indikatoren eines, eine grosse Gruppe in Teilen), hat jedes
  Bild seine eigene Leiste. Wer einen Indikator ausblendet, blendet auch seine Linien und deren Beschriftungen aus,
  auf einer Sammelkarte nur seinen Eintrag: Die Linie zur Sammelkarte verschwindet erst, wenn alle Einträge oder der
  Indikator am anderen Ende ausgeblendet sind (sie trägt ihn in `data-nabe`).
- Die Zeitachse lässt sich auf einen Zeitraum einengen.
- Im Geldfluss führt jede Station zu ihren Einzelheiten.
- Im Seitenkopf über dem Rapport steht als Zustandsmarke, ob der gespeicherte Abschlussrapport der Akte noch zum Stand der
  Daten passt («✓ Abschlussrapport der Akte: entspricht dem Stand der Daten», sonst «! … älter als die Daten» mit dem
  Grund daneben). Rechts davon «Gespeichertes Dokument ansehen» und «PDF holen». Fehlt das PDF, steht dort «○ noch kein
  PDF», und das Schild sagt, wo es sich erzeugen lässt.
- Das Kennfeld am Anfang (Fall, Stand, Sachbearbeitung, Klassifizierung, Fassung) steht als eine Zeile, der Name klein vor
  dem Wert. So beginnt «1 Das Wichtigste in Kürze» weiter oben. Wortlaut und Reihenfolge bleiben.
- **Auf dieser Seite:** die Abschnitte des Rapports (seine `h2`) als Liste, vom Skript gebaut. Ein Eintrag rollt an den
  Abschnitt und setzt den Fokus auf seine Überschrift. Die Adresse bleibt dabei, wie sie ist. Ab 1280 px Fensterbreite
  (mit geschlossenem Fach) steht die Liste rechts neben dem Text und läuft beim Rollen mit. Der Abschnitt, in dem man
  liest, ist hervorgehoben. In schmaleren Fenstern steht sie zugeklappt am Anfang des Rapports.
- Die Filterleiste der Befunde bleibt oben stehen, solange Befunde im Bild sind. Danach rollt sie mit ihnen weg.

### 3. Datenblatt je Indikator

Die Liste **Indikatoren** zeigt je Indikator Nummer, Bewertung des Teams, Typ, Wert, Rolle, Herkunft und die Zahl der
Protokolleinträge, die zu ihm gehören. Darüber steht je Bewertung ein Filter mit der Zahl (im Musterfall «! Bösartig 6»,
«~ Verdächtig 6», «✓ Unauffällig 1»), davor «alle». Er gilt zusammen mit dem Filterfeld der Tabelle. Jede Zeile führt zum
Datenblatt. Gedruckt passt die Liste auf die Breite einer A4-Seite, mit jeder geprüften Schrift: Ein sehr langes Wort in
Rolle oder Herkunft bricht notfalls im Wort um, statt die Liste über den Rand zu schieben, und der Kopf «Protokolleinträge»
trennt mit Trennstrich («Protokoll-» / «einträge»). Am Bildschirm steht er auf einer Zeile, und die CSV-Datei nennt ihn wie bisher.
Die Trennstelle ist ein unsichtbares Zeichen (weiches Trennzeichen, U+00AD). Wer den Kopf am Bildschirm markiert und von Hand
kopiert, etwa in eine Tabellenkalkulation, bekommt es mit. Für eine Tabellenkalkulation ist darum «CSV» der richtige Weg.

Das Datenblatt beginnt mit dem Wert gross in Festbreite, die Nummer klein davor, darunter Typ, Rolle und Herkunft. Dann,
ohne eigene Überschrift, der **Kern**: die Bewertung des Teams, was befragt wurde (bei I-01 im Musterfall «5 Quellen ·
11 Belege» und darunter je Ergebnis die Zahl, «● 11 Treffer») und die Befunde, die den Indikator nennen, als kurze Verweise
an ihre Stelle im Rapport. Gezählt werden dieselben Einträge, die der Satz «Gefragt wurden: …» unter einem leeren Abschnitt
nennt. Eine **Auswertung** (vom Gateway aus mehreren Abfragen errechnet, gefragt wurde dafür keine Quelle) steht für sich
darunter, bei I-01 «dazu 1 Auswertung des Gateways». Zusammen ergeben sie die Zeilen der Tabelle «Befragte Quellen».
Darunter die **Sprungmarken**: je Abschnitt ein Verweis, der an den Abschnitt rollt und die Adresse lässt, wie sie ist.
Vor einem Abschnitt ohne Angabe steht «○», ein Vorleseprogramm liest dort «keine Angabe». Im Anhang für die Akte bleibt
der Kopf, wie er war: Nummer und Wert als Titel, die Bewertung des Teams darunter.

Danach alles, was irgendeine Quelle zu diesem Indikator geliefert hat, in festen Abschnitten. Die Reihenfolge ist je Art
des Indikators immer dieselbe:

| Art | Abschnitte in dieser Reihenfolge |
|---|---|
| IP-Adresse | Einordnung · Netz und Inhaber · Standort · Dienste und Ports · Zertifikate · Domains auf der Adresse · Ruf und Meldungen · Geschichte · Verwandte Indikatoren |
| Domain | Registrierung · DNS · Zertifikate · Hosting · Inhalt der Seite · Ruf und Sperrlisten · Geschichte · Verwandte Indikatoren |
| URL | Inhalt der Seite · Hosting · Zertifikate · Ruf und Sperrlisten · Geschichte · Verwandte Indikatoren |
| Datei-Hash | Datei · Erkennung · Geschichte · Verwandte Indikatoren |
| Wallet-Adresse | Prüfung der Adresse · Guthaben und Bewegungen · Zuordnung · Geldfluss · Geschichte · Verwandte Indikatoren |
| Transaktion | Transaktion · Geldfluss · Zuordnung · Geschichte |
| Gruppe | Profil · Leak-Seiten und Werkzeuge · Opfer · Indikatoren der Gruppe · Geschichte |
| Onion-Adresse | Sperrliste · Inhalt · Geschichte |
| Konto | Stammdaten · Geschichte |
| E-Mail-Adresse | Domain der Adresse · Ruf und Sperrlisten · Geschichte |
| Sonstiges | Angaben der Quellen |

Danach folgen bei jedem Indikator «Befragte Quellen», «Befunde, die den Indikator nennen» und, wenn vorhanden,
«Beziehungen laut Team».

Jede Angabe trägt vier Dinge: die Quelle, die Abfragezeit, den Beleg und die Stelle in der Rohdatei
(zum Beispiel `/data/attributes/country`). Mit dem Beleg und der Stelle lässt sich jeder Wert in der Rohdatei nachschlagen.

- **Keine Angabe.** Hat keine Quelle zu einem Abschnitt etwas geliefert, steht «keine Angabe», und dahinter, welche
  Quellen gefragt wurden, mit Ergebnis und Beleg. In der Oberfläche steht ein solcher Abschnitt auf einer Zeile: links
  sein Titel, daneben der Satz. Ebenso «Befragte Quellen» und «Befunde, die den Indikator nennen», wenn sie leer sind.
- **Zeiten.** Neben einer Zeit steht der Wert der Quelle («(Original: 2026-09-30T06:18:00Z)»). Er bricht nie an seinen
  Bindestrichen um, nur nach «Original:» und zwischen Datum und Uhrzeit, auch in schmalen Spalten wie «Datum» und «Zeit»
  der Tabellen «Berichte» und «Scans». Bis zum 01.12.2026 brach dort das Datum mitten durch («2026-09-» / «30T06:18:00Z)»).
  Auf Papier darf er umbrechen.
- **Widerspruch.** Nennen zwei Quellen für dasselbe Feld Verschiedenes, steht «Widerspruch» dabei. Verglichen werden
  einzelne Werte: Zahlen als Zahl (AS64500 und 64500 sind dasselbe), Zeiten als Zeitpunkt, Texte ohne Gross- und
  Kleinschreibung und ohne Satzzeichen. Steckt der eine Text ganz im andern («Beispiel Hosting AG» und
  «BEISPIEL-HOSTING - Beispiel Hosting AG, NL»), gilt das als Übereinstimmung. Nicht verglichen werden Listen (jede
  Quelle sieht einen Ausschnitt) und die Beobachtungszeiten im Abschnitt «Geschichte» (jede Quelle hat ihre eigenen).
  Die Oberfläche markiert den Widerspruch. Sie entscheidet nicht, wer recht hat.
- **Bewertung des Teams.** Die Einstufung des Indikators (bösartig, verdächtig, unauffällig) ist als Bewertung des
  Teams gekennzeichnet. Alles darunter sind Angaben der Quellen.

### 4. Belege und Rohdaten

**Belege** (`…/belege`) zeigt jeden Eintrag des Protokolls, die neuesten zuerst: Beleg, Zeit, Ergebnis (Treffer, kein
Treffer, Fehlschlag, abgelehnt, nicht ausgeführt), Art (passiv, aktiv, Auswertung, über Tor, von Hand …), Quelle, Ziel
und die Meldung der Quelle. Die Meldung steht auf einer Zeile, eine lange am Ende gekürzt: ganz im Schild (beim Zeiger
und beim Fokus), im Beleg und im Druck. Auch was keine Rohdatei hat, steht hier: ein Fehlschlag, eine abgelehnte oder nicht
ausgeführte Abfrage. Darüber die Zahl der Einträge und der Stand der Protokollkette. Kommen während einer Ermittlung
Einträge dazu, holt die Ansicht sie selbst nach; Filter, Sortierung und die Stelle, an die ihr gerollt habt, bleiben.
Bedienbar führt am Fuss ein Weg zur Abklärung von Hand. Der zweite Reiter **Rohdaten** (`…/rohdaten`) zeigt nur die
Einträge mit Rohdatei, mit Werkzeug, Datei und Grösse. Gedruckt passen beide Listen auf die Breite einer A4-Seite, die
Reiter fallen dabei weg.

Ein **Beleg** nennt zuoberst sein Ergebnis und ob die Rohdatei noch zur Protokollkette passt («✓ passt zur Kette»,
«✕ passt nicht zur Kette», ohne Rohdatei «○ keine Rohdatei»), rechts der Weg zum vorigen und nächsten Eintrag. Darunter,
wenn es das gibt: «Gehört zu: I-03» (die Indikatoren, zu deren Datenblatt der Eintrag zählt) und «Angeführt in: B-01»
(die Befunde, die ihn als Beleg nennen, je mit dem Weg an die Stelle im Rapport). Dann der Protokolleintrag, was die
Quelle sagt, und die Rohdatei. Ergebnis und Kettenprüfung stehen als Marke nur zuoberst: Der Kopf des Eintrags nennt das
Ergebnis nicht nochmals, und bei der Rohdatei steht die Prüfung in Worten. Der Weg zurück heisst beim Namen, zum Beispiel
«zurück zu Beleg P-0007».

Die **Rohdatei** (`…/roh/<Beleg>`) nennt im Seitenkopf als Zustandsmarke, ob sie noch zur Protokollkette passt, daneben
Quelle, Ziel und Form, rechts den Weg zum Beleg. Dann folgt gleich ihr Inhalt. Darüber, zugeklappt unter «Eintrag im
Protokoll und Prüfsumme»: die Rohdatei mit Grösse, Prüfsumme laut Protokoll und der Prüfung in Worten, und der
Protokolleintrag. Gedruckt steht beides offen da. JSON steht als Baum zum Aufklappen da, HTML und DOM als Text, Bilder
als Bild, CSV als Tabelle.
Eine Rohdatei, die nach der Abfrage verändert wurde, ist rot markiert: in der Ansicht, in der Fallübersicht und in der Arbeitsspur.

### 5. Suche

Sucht im ganzen Fall: Indikatoren, Befunde, Protokoll (Quelle, Werkzeug, Ziel, Zweck, Fehlermeldung) und den Inhalt
der Rohdateien. Gross- und Kleinschreibung spielen keine Rolle. Über den Treffern steht je Ort ein Filter mit der Zahl
(im Musterfall für «203.0.113.7»: «Indikator 1», «Befund 6», «Protokoll 17», «Rohdaten 22»), davor «alle». Ein zweites
Filterfeld gibt es dort nicht: Das Suchfeld ist der Filter. «CSV» steht leise am Fuss der Treffer. Die Treffer nutzen die
ganze Breite der Mitte, wie die Liste der Indikatoren. Kennungen in «Treffer» und «Auszug» (eine Fall-ID wie
MUSTER-2025-017, B-14, P-0093, I-01) brechen am Bildschirm nie um, auch nicht an ihren Bindestrichen. Bis zum 01.12.2026
stand im Titel von B-14 «… im Fall MUSTER-2025-» / «017 vor». Eine Fall-ID in Kleinbuchstaben wird dabei nicht erkannt.

### 6. Ergebnisse

Zuerst ein Satz zum Stand, unter dem Titel: «✓ aktuell · Alle Unterlagen entsprechen dem Stand der Daten.», «! veraltet ·
Älter als die Daten: …» oder «○ keine · Noch keine Unterlagen erzeugt.». Dann je Unterlage eine Zeile:
Abschlussrapport, Ermittlungsprotokoll und Datenblätter mit ihrer Zustandsmarke und den Knöpfen «Ansehen», «PDF holen» und
«HTML holen», dazu `indikatoren.csv`, `Ermittlungsprotokoll.csv` und `befunde.json`. Ist ein Dokument älter als die Daten,
steht der Grund neben der Marke («seit der Erzeugung kamen 3 Protokolleinträge dazu», «befunde.json wurde seit der
Erzeugung geändert»). Fehlt das PDF, steht an seiner Stelle «○ noch kein PDF». Das Schild sagt, dass es sich in der
bedienbaren Oberfläche erzeugen lässt. Alles zusammen gibt es als Archiv, siehe «Ergebnisse und Archiv» unter «Bedienung».
Die frühere Ansicht «Dokumente» gibt es unter ihrer Adresse weiter.

«Ansehen» öffnet das gespeicherte Dokument im Rahmen. Sein Titel ist der des Dokuments («Datenblätter (Anhang)»), rechts
stehen «PDF holen» und «HTML holen». Der Rahmen füllt die Bühne bis unten: Gerollt wird nur das Dokument, nicht auch noch
die Bühne. Das geht, weil die gespeicherten Dokumente im Rahmen selbst rollen. Am 01.12.2026 im Browser nachgesehen, auch
für die Datenblätter des Musterfalls (Bauplan 5.5): Ihr Stil hebt `body{overflow:hidden}` am Ende wieder auf.

### 7. Akten

Was im Eingang des Falls liegt: jedes Dokument mit dem Stand der PII-Prüfung (geprüft, übersteuert, nicht geprüft), der
Zeit der Prüfung («12.11.2026 08:56», Sekunden und Original im Schild) und der Grösse. Im Modus «nur lesen» ist das alles.
Bedienbar steht darüber die Leiste mit den Schritten für die Auswahl und darunter «Weitere Akten aufnehmen» mit dem
Akten-Eingang, siehe «Bedienung».

### 8. Begriffe und Zeichen

Die Ansicht `#/begriffe` (Verweis «Begriffe» rechts in der Kopfzeile, in jeder Ansicht, auch im Modus «nur lesen») erklärt
die Wörter und Zeichen der Oberfläche in einfachen Worten. Sie hat zwei Tabellen: **Begriffe** (dieselbe Tabelle steht weiter
unter «Quellen») und **Zeichen**. Ein Zustand steht in der Oberfläche immer als Zeichen und Wort da, nie als Farbe allein.
Jedes Zeichen hat eine Bedeutung, und kein Zeichen bedeutet zweierlei. Die Form trennt, was dasselbe Zeichen trägt: eine
Pille ohne Rand sagt etwas (Zustand), mit gestricheltem Umriss heisst sie «noch nicht». In der Ansicht steht neben jedem
Zeichen, wie es aussieht:

| Zeichen | Bedeutung | Wörter dazu | Form |
|---|---|---|---|
| ✓ | in Ordnung, erfüllt | bereit, erteilt, erfüllt, erledigt, abgeschlossen, unversehrt, passt zur Kette, entspricht dem Stand, nicht auf der Sperrliste, Unauffällig | Pille, grün |
| ● | Treffer. Im Rapport als «●●○» die Sicherheit (fest, aus dem Generator) | Treffer | Pille, grün |
| ○ | nichts da. Als Ergebnis: kein Treffer (gefüllt, grau). Als «noch nicht»: gestrichelter Umriss | kein Treffer; nicht erteilt, offen, Schlüssel fehlt, nicht begonnen, ohne Akten, nicht abgeschlossen | Pille, grau gefüllt oder gestrichelt |
| ✕ | Fehlschlag, Mangel | Fehlschlag, Personendaten, nicht geprüft, Kette gebrochen, abgebrochen | Pille, rot |
| ⊘ | nicht ausgeführt | abgelehnt, nicht ausgeführt, auf der Sperrliste (rot) | Pille, gelb (Sperrliste rot) |
| ! | braucht dich, Achtung | wartet auf dich, Hinweis, Risiko übernommen, übersteuert, veraltet. Fest aus dem Generator: Bösartig (rot) | Pille, gelb (Bösartig rot) |
| ~ | Verdächtig (fest, aus dem Generator) | Verdächtig | Pille, gelb |
| ? | nicht feststellbar | Unbekannt, Stand nicht feststellbar | Pille, grau |
| – | geht nicht | nicht lesbar, Quelle nicht eingerichtet | gestrichelt |
| · | nicht abgefragt | nicht abgefragt (Zelle der Abdeckung) | Zelle |
| ⏻ | ausgeschaltet | ausgeschaltet | gestrichelt |
| ‖ | steht still, lässt sich fortsetzen | angehalten | Pille, grau |
| (Punkt) | läuft. Kein Schriftzeichen: ein gezeichneter Punkt, der pulsiert (bei reduzierter Bewegung steht er still) | läuft | Pille, grau, Punkt grün |

## Darsteller: Wie aus einer Rohantwort eine Ansicht wird

Jedes Werkzeug des Gateways hat einen Darsteller (`tools/ui/darsteller.py`). Er ordnet die Rohantwort festen
Abschnitten und benannten Feldern zu. Ein Darsteller ist eine Beschreibung, kein Programm: Er nennt je Feld den
Namen, den Ort in der Antwort (`data.attributes.country`), die Art (Text, Zahl, Zeit, Grösse, ja/nein, Liste) und,
wo nötig, die Einheit und eine Erklärung in einfachen Worten.

Was ein Darsteller nicht kennt, geht nicht verloren. Es steht unter **«Weitere Angaben der Quelle»** als Baum zum
Aufklappen, mit denselben Angaben zur Stelle. Für ein Werkzeug ohne eigenen Darsteller steht die ganze Antwort dort
(allgemeiner Darsteller). Ändert eine Quelle die Form ihrer Antwort, wandern die betroffenen Angaben also unter
«Weitere Angaben», statt zu verschwinden.

### Regeln der Darstellung

Diese Regeln prüfen die Selbsttests (`python3 tools/selbsttest.py`):

1. **Vollständig.** Für jedes Werkzeug liegt eine Rohantwort als Vorlage im Repo (`tools/ui/vorlagen/`). Ein
   Selbsttest zählt je Vorlage die Angaben der Rohantwort und prüft, dass jede in der Ansicht erscheint: zugeordnet
   oder unter «Weitere Angaben».
2. **Genau.** Ein Selbsttest prüft für jeden gezeigten Wert, dass er dem Wert an der genannten Stelle der Rohdatei entspricht.
3. **Gekürzt wird nur die Anzeige.** Lange Werte stehen eingeklappt da, der ganze Wert ist einen Klick entfernt. Bei
   sehr langen Werten (über 4000 Zeichen) zeigt die Oberfläche den Anfang, nennt die Länge und verweist auf die Rohdatei.
4. **Zahlen ohne Rundung.** Eine Zahl steht so da, wie die Quelle sie liefert. Ganze Zahlen ab fünf Stellen bekommen
   das Tausenderzeichen (12'345), sonst ändert sich nichts.
5. **Zeiten in der Zeitzone des Arbeitsplatzes**, der Wert der Quelle steht als «Original» daneben.
6. **Einheiten stehen dabei** (Bytes, Satoshi, «von 100»).
7. **«Kein Treffer», Fehlschläge und nicht Geprüftes** sind so sichtbar wie Treffer: als Zeichen und als Wort, in der
   Abdeckung, im Datenblatt und in der Arbeitsspur.
8. **Fall-Cache.** Kam eine Antwort aus der Fallakte statt von der Quelle, steht das dabei, mit Beleg und Zeit der
   ursprünglichen Abfrage. Im Datenblatt stehen solche Werte nicht doppelt.
9. **Feststellung, Bewertung und Hypothese** sehen verschieden aus und sind beim Namen genannt.
10. **Einheitliche Begriffe**, mit Erklärung in einfachen Worten (Fragezeichen neben dem Feld, Liste unter «Quellen»).

### Die Darsteller und ihre Vorlagen

Die Tabelle nennt je Werkzeug, ob es einen eigenen Darsteller hat, wie viele Angaben die Vorlage enthält, wie viele
davon einem benannten Feld zugeordnet sind und wie viele unter «Weitere Angaben» stehen. Letzte Spalte: woher die Vorlage stammt.

- **Echte Antwort:** Antwort der Quelle auf einen öffentlich bekannten Testwert (8.8.8.8, 1.1.1.1, example.com, der Hash
  der EICAR-Testdatei, ein öffentlich gelisteter Tor-Ausgang, bekannte Adressen aus der Blockchain), abgefragt über das
  Gateway. Listen sind auf zwei Einträge gekürzt. E-Mail-Adressen, Telefonnummern, Namen von Kontaktpersonen und
  Regelautoren sowie freie Texte Dritter sind ersetzt. Bei Antworten über Seiten Dritter (urlquery, Suche bei
  urlscan.io) sind auch Hostnamen, IP-Adressen und Kennungen ersetzt. Die Form ist unverändert.
- **Inhalt erfunden, Form der echten Antwort:** Die Form stammt aus einer echten Antwort, die in der Prüfung gesehen
  wurde, der Inhalt ist erfunden. So bei ransomware.live (echte Antworten nennen Opfer beim Namen), bei den passiven
  Prüfungen von Web-Check, beim Kanal auf Telegram und bei der Sperrliste von Ahmia.
- **Erfunden nach Dokumentation:** Für diese Werkzeuge lag keine echte Antwort vor. Die Vorlage folgt der Dokumentation
  der Quelle. Das betrifft die aktiven Massnahmen (nie ausgelöst), die Abfragen mit Personenbezug, die Werkzeuge ohne
  Schlüssel (Spur, Telegram über RapidAPI, Shodan-DNS) und die Wayback Machine (am Prüftag nicht erreichbar).
  **Ob diese Darsteller zur echten Antwort passen, ist nicht geprüft.** Passen sie nicht, stehen die
  Angaben unter «Weitere Angaben».
- **Robin (Dark Web)** antwortet als Text, nicht als JSON: In der ersten Zeile steht der Stand, was von fremden Seiten
  stammt, steht zwischen Begrenzern. Die Oberfläche zerlegt den Text in Stand, Treffer und gelesene Seiten
  (`gateway/robin.py`) und zeigt die Zerlegung. Der Wortlaut steht unverändert in der Rohdatei. Die beiden Vorlagen
  (Trefferliste, gelesene Seiten) haben die Form der echten Antwort: erzeugt am 20.11.2026 mit Robins eigenem
  Servercode aus dem festgelegten Abbild und einem gestellten Netz. Eine Suche über Tor war in der Prüfumgebung nicht
  möglich: Wie echte Seiten aus dem Dark Web in dieser Ansicht aussehen, ist nicht gesehen.

`fall_status` hat keine Vorlage: Es fragt keine Quelle ab und hinterlässt keinen Protokolleintrag.

<!-- darsteller:anfang -->
| Werkzeug | Eigener Darsteller | Angaben in der Vorlage | zugeordnet | unter «Weitere Angaben» | Vorlage |
|---|---|---:|---:|---:|---|
| `abklaerung_von_hand` | ja | 13 | 13 | 0 | Inhalt erfunden, Form der echten Antwort |
| `abuseipdb_meldungen` | ja | 19 | 17 | 2 | echte Antwort |
| `abuseipdb_pruefen` | ja | 28 | 28 | 0 | echte Antwort |
| `chan_katalog` | ja | 133 | 49 | 84 | echte Antwort |
| `chan_thread` | ja | 36 | 17 | 19 | echte Antwort |
| `etherscan_kontingent` | ja | 7 | 7 | 0 | echte Antwort |
| `fall_bezuege` | nein (allgemeiner) | 129 | 0 | 129 | Inhalt erfunden, Form der echten Antwort |
| `fall_suche` | nein (allgemeiner) | 34 | 0 | 34 | Inhalt erfunden, Form der echten Antwort |
| `ip_abruf (AbuseIPDB)` | ja | 14 | 14 | 0 | echte Antwort |
| `ip_abruf (RIPEstat)` | ja | 42 | 9 | 33 | echte Antwort |
| `ip_abruf (Spur)` | ja | 20 | 14 | 6 | erfunden nach Dokumentation |
| `ip_abruf (ipapi.is)` | ja | 52 | 26 | 26 | echte Antwort |
| `ip_abruf (proxycheck.io)` | ja | 59 | 37 | 22 | echte Antwort |
| `ip_einordnung` | ja | 224 | 71 | 153 | echte Antwort |
| `ipapi_kontingent` | ja | 13 | 13 | 0 | echte Antwort |
| `krypto_abruf (Blockscout)` | ja | 20 | 12 | 8 | echte Antwort |
| `krypto_abruf (Blockstream)` | ja | 28 | 13 | 15 | echte Antwort |
| `krypto_abruf (Chainabuse)` | ja | 23 | 23 | 0 | echte Antwort |
| `krypto_abruf (DefiLlama)` | ja | 15 | 15 | 0 | echte Antwort |
| `krypto_abruf (Etherscan)` | nein (allgemeiner) | 26 | 0 | 26 | echte Antwort |
| `krypto_abruf (Ransomwhere)` | ja | 30 | 18 | 12 | echte Antwort |
| `krypto_abruf (TRM Labs)` | ja | 4 | 4 | 0 | echte Antwort |
| `krypto_abruf (TronGrid)` | nein (allgemeiner) | 34 | 0 | 34 | echte Antwort |
| `krypto_abruf (Tronscan)` | nein (allgemeiner) | 141 | 0 | 141 | echte Antwort |
| `krypto_abruf (WalletExplorer)` | ja | 4 | 4 | 0 | echte Antwort |
| `krypto_abruf (mempool.space)` | ja | 29 | 13 | 16 | echte Antwort |
| `krypto_adresse` | ja | 37 | 32 | 5 | echte Antwort |
| `krypto_adresse_pruefen` | ja | 12 | 9 | 3 | Inhalt erfunden, Form der echten Antwort |
| `krypto_geldfluss` | ja | 158 | 76 | 82 | echte Antwort |
| `krypto_kurs` | ja | 22 | 15 | 7 | echte Antwort |
| `krypto_transaktion` | ja | 36 | 30 | 6 | echte Antwort |
| `krypto_transaktionen` | ja | 49 | 40 | 9 | echte Antwort |
| `krypto_zuordnung` | ja | 29 | 22 | 7 | echte Antwort |
| `mastodon_instanz` | ja | 140 | 13 | 127 | echte Antwort |
| `mastodon_konto` | ja | 15 | 13 | 2 | erfunden nach Dokumentation |
| `onion_sperrliste` | ja | Text | – | – | Inhalt erfunden, Form der echten Antwort |
| `ransomware_aktuell` | ja | 59 | 32 | 27 | Inhalt erfunden, Form der echten Antwort |
| `ransomware_gruppe` | ja | 285 | 243 | 42 | Inhalt erfunden, Form der echten Antwort |
| `ransomware_iocs` | ja | 8 | 6 | 2 | Inhalt erfunden, Form der echten Antwort |
| `ransomware_opfer` | ja | 64 | 37 | 27 | Inhalt erfunden, Form der echten Antwort |
| `robin_scrape` | ja | 36 | 36 | 0 | Inhalt erfunden, Form der echten Antwort |
| `robin_search` | ja | 20 | 20 | 0 | Inhalt erfunden, Form der echten Antwort |
| `shodan_dns` | ja | 13 | 13 | 0 | erfunden nach Dokumentation |
| `shodan_host` | ja | 86 | 22 | 64 | echte Antwort |
| `shodan_internetdb` | ja | 8 | 8 | 0 | echte Antwort |
| `shodan_kontingent` | ja | 11 | 11 | 0 | echte Antwort |
| `shodan_suche` | ja | 14 | 13 | 1 | echte Antwort |
| `spur_kontext` | ja | 20 | 14 | 6 | erfunden nach Dokumentation |
| `spur_kontingent` | ja | 3 | 3 | 0 | erfunden nach Dokumentation |
| `telegram_entitaet` | ja | 7 | 7 | 0 | erfunden nach Dokumentation |
| `telegram_kanal` | ja | Text | – | – | Inhalt erfunden, Form der echten Antwort |
| `telegram_kanalinfo` | ja | 6 | 6 | 0 | erfunden nach Dokumentation |
| `telegram_suche` | ja | 8 | 8 | 0 | erfunden nach Dokumentation |
| `urlquery_bericht` | ja | 428 | 51 | 377 | echte Antwort |
| `urlquery_einreichen` | ja | 5 | 5 | 0 | erfunden nach Dokumentation |
| `urlquery_reputation` | ja | 3 | 3 | 0 | echte Antwort |
| `urlquery_status` | ja | 4 | 4 | 0 | erfunden nach Dokumentation |
| `urlquery_suche` | ja | 188 | 23 | 165 | echte Antwort |
| `urlscan_abruf (urlscan.io)` | nein (allgemeiner) | 506 | 0 | 506 | echte Antwort |
| `urlscan_einreichen` | ja | 10 | 6 | 4 | erfunden nach Dokumentation |
| `urlscan_ergebnis` | ja | 77 | 56 | 21 | echte Antwort |
| `urlscan_kontingent` | ja | 52 | 49 | 3 | echte Antwort |
| `urlscan_suche` | ja | 83 | 28 | 55 | echte Antwort |
| `virustotal_beziehungen` | ja | 38 | 14 | 24 | echte Antwort |
| `virustotal_datei` | ja | 156 | 56 | 100 | echte Antwort |
| `virustotal_domain` | ja | 222 | 55 | 167 | echte Antwort |
| `virustotal_ip` | ja | 278 | 42 | 236 | echte Antwort |
| `virustotal_kontingent` | ja | 38 | 38 | 0 | echte Antwort |
| `virustotal_url` | ja | 74 | 46 | 28 | echte Antwort |
| `wayback_abruf` | ja | Text | – | – | erfunden nach Dokumentation |
| `wayback_sichern` | ja | 4 | 4 | 0 | erfunden nach Dokumentation |
| `wayback_verlauf` | ja | 18 | 18 | 0 | erfunden nach Dokumentation |
| `webcheck_aktiv` | ja | 163 | 132 | 31 | erfunden nach Dokumentation (27 Prüfungen) |
| `webcheck_passiv` | ja | 129 | 96 | 33 | Inhalt erfunden, Form der echten Antwort (13 Prüfungen) |
<!-- darsteller:ende -->

Die Tabelle je einzelner Vorlage (auch je Prüfung von Web-Check) gibt `python3 tools/ui/pruefstand.py` aus.
Woher jede Vorlage stammt, steht in `tools/ui/vorlagen/verzeichnis.json`.

### Einen Darsteller ergänzen

1. In `tools/ui/darsteller.py` die Beschreibung eintragen: Abschnitte (`A`), Felder (`F`), Tabellen (`T`).
2. Feldern, die ins Datenblatt gehören, einen Schlüssel geben (`s="netz.as"`). Der Teil vor dem Punkt bestimmt den Abschnitt (`tools/ui/blaetter.py`).
3. Eine Rohantwort als Vorlage unter `tools/ui/vorlagen/` ablegen und in `verzeichnis.json` eintragen: ohne Angaben zu Personen, mit Herkunft.
4. `python3 tools/ui/pruefstand.py --kurz` ausführen und die Tabelle oben ersetzen. `python3 tools/selbsttest.py` prüft Vollständigkeit und Genauigkeit.

## Schutz

| Schutz | Wie er umgesetzt ist |
|---|---|
| Nur dieser Rechner | Der Server hört nur auf 127.0.0.1. Anfragen mit fremdem Host-Kopf weist er ab (Schutz davor, dass eine fremde Website den Browser auf die Oberfläche lenkt), ebenso Anfragen fremder Herkunft. |
| Ansichten lesen nur | Lesen geht mit GET und HEAD. In der Datenschicht und in den Ansichten gibt es keinen Aufruf, der eine Datei anlegt, ändert oder löscht. Ein Selbsttest vergleicht die Fallakten vor und nach dem Abruf aller Adressen. Ändern geht nur über die Bedienung, siehe dort. |
| Fremdinhalte sind Text | Alles, was aus einer Quelle stammt, wird als Text ausgegeben und nie als HTML ausgeführt: Werte, Schlüssel, Ziele, Zweck, Fehlermeldungen, Seitentexte. Rohdateien liefert der Server als `text/plain` oder als Bild, nie als HTML. |
| Bilder nur aus den Rohdaten | Ein Bild erscheint nur, wenn es als Datei in den Rohdaten des gezeigten Falls liegt. Eine fremde Bildadresse in einer Antwort ergibt Text, kein Bild. |
| Nichts von aussen | Eine Content-Security-Policy erlaubt Skripte, Stile, Bilder und Abrufe nur vom eigenen Server. Es gibt eine Skriptdatei (`app.js`), keine Bibliothek, keine Schrift und kein Bild von aussen. Die Oberfläche läuft ohne Internet. |
| Adressen aus dem Fall | URLs, Domains und Onion-Adressen aus dem Fall stehen als Text da und sind nie anklickbar. Verweise führen nur in die Oberfläche selbst. |
| Gespeicherte Dokumente | Der Abschlussrapport der Akte läuft in einem Rahmen ohne Skripte (Sandbox). |
| Platzhalter | `[PERSON_01]` und die übrigen Platzhalter bleiben, wie sie sind. Die Oberfläche löst nichts auf und kennt keine Zuordnungstabelle. |
| CSV | Beginnt eine Zelle mit `=`, `+`, `-` oder `@`, setzt die Ausgabe ein Hochkomma davor, damit eine Tabellenkalkulation sie nicht als Formel liest. |

Zum Lesen hat die Oberfläche keine Anmeldung. Wer am Rechner angemeldet ist und den Port erreicht, sieht die Fälle. Sie
gehört deshalb auf den Arbeitsplatz des Sachbearbeiters und nicht auf einen Server, den mehrere Personen teilen.

## Bedienung

Mit der Bedienung arbeitet der Sachbearbeiter ohne Terminal: Akten hineinziehen, wo nötig nochmals pseudonymisieren,
Fall anlegen, Vorgaben geben, der Ermittlung zusehen, Rückfragen beantworten, Ergebnisse ansehen und herunterladen.
Ein Terminal braucht es nur noch für den Start.

### Wann die Oberfläche bedienbar ist

```bash
python3 tools/oberflaeche.py                  # am Terminal gestartet: bedienbar aus dem Fenster, das sich öffnet
python3 tools/oberflaeche.py --nur-lesen      # nur ansehen
python3 tools/oberflaeche.py --ablage /sicher/osint   # Ablage für Klartext und Zuordnungstabellen (Vorgabe: OSINT_ABLAGE, sonst OSINT-Ablage im Benutzerordner)
```

Beim Start entsteht ein **Geheimnis**. Es liegt nur im Speicher des Servers und im Browserfenster, das sich beim Start
öffnet. Der Server gibt dem Fenster dafür einen Startcode in der Adresse mit. Das Fenster tauscht ihn sofort gegen das
Geheimnis, danach gilt der Code nicht mehr und steht nicht mehr in der Adresse. Ohne das Geheimnis ändert keine Anfrage
etwas. Es steht in keiner Datei des Projekts und nicht in der Umgebung der Sitzungen, die der Server startet.

Die Oberfläche läuft im Modus **«nur lesen»**, wenn sie ohne Terminal gestartet wird, aus Claude Code heraus oder mit
`--nur-lesen`. Dann gibt es kein POST, und die Seiten zeigen keine Formulare. Ein Agent, der die Oberfläche selbst
startet, bekommt so kein Geheimnis in die Hand. Ein zweites Browserfenster kann lesen, aber nicht bedienen: Es sieht
weder den Akten-Eingang noch den Chat.

### Der Ablauf

| Schritt | Wo | Was geschieht |
|---|---|---|
| 1. Akten hineinziehen | «Neuer Fall» | Dateien, ein Ordner oder ein ZIP. Jede Datei wird sofort gelesen und auf Personendaten geprüft. In einen Fall kommt noch nichts. |
| 2. Nachbessern | lokaler Bildschirm | Was die erste Pseudonymisierung übersehen hat, wird ersetzt: auf dem eigenen Rechner, ohne Sprachmodell. |
| 3. Fall anlegen | «Neuer Fall» | Fall-ID und Titel. In den Fall kommt die Textfassung dessen, was die PII-Prüfung besteht. |
| 4. Ermitteln | «Ermittlung» | Pflichtquellen anwählen, wenn gewünscht. Vorgaben in den Chat, starten, zusehen. Nachrichten jederzeit, Rückfragen als Fenster. |
| 5. Ergebnisse holen | «Ergebnisse» | Ansehen, einzeln herunterladen oder alles als ein Archiv, samt Sitzungsprotokoll. |
| 6. Zurückführen | «Bedienen» | Der Rapport mit echten Angaben, lokal, mit der Zuordnungstabelle. |

Solange ein Schritt läuft, steht unter seinem Knopf «Läuft …» und daneben die Zeit seit dem Start («seit 0:42»), jede
Sekunde nachgeführt. Schritte, die Minuten dauern können (Unterlagen und PDF erzeugen, Kette prüfen, die Testabfrage einer
Quelle), sagen dazu «Das kann einige Minuten dauern.». Ihr Formular trägt dafür das Merkmal `data-lang`. Ein
Vorleseprogramm liest die Zeit nicht jede Sekunde vor: Sie ist als Zeitgeber ausgezeichnet (`role="timer"`). Steht der
Knopf in einer Zeile neben anderen («PDF erzeugen» unter «Ergebnisse»), steht die Rückmeldung unter der Zeile: Das Formular
nennt ihr Feld mit dem Merkmal `data-ergebnis`.

### Akten-Eingang

Der Akten-Eingang nimmt den Rapport und seine Beilagen auf, bevor es einen Fall gibt («Neuer Fall»), und weitere
Dokumente zu einem bestehenden Fall («Akten»). Hineinziehen lassen sich einzelne Dateien, mehrere auf einmal, ein ganzer
Ordner mit Unterordnern oder ein ZIP. Die Knöpfe «Dateien wählen» und «Ordner wählen» tun dasselbe.

Was hochgeladen ist, liegt im Speicher der Oberfläche und nirgends sonst, bis es in einen Fall aufgenommen oder entfernt
wird. Wird die Oberfläche beendet, ist der Akten-Eingang leer.

**«Neuer Fall»** nennt unter dem Titel die drei Schritte: «1 Akten hineinziehen · 2 Prüfen und nachbessern · 3 Fall
anlegen». Der erreichte steht dunkel und fett: 1, solange der Akten-Eingang leer ist, 2 mit Dateien, von denen keine
bereit ist, 3, sobald eine bereit ist. Das Formular «Fall anlegen» (Fall-ID, Titel, Kürzel, Auftrag) steht von Anfang an
da. Solange keine Datei hochgeladen ist, sind Felder und Knopf gesperrt, und daneben steht der Grund: «Zuerst Akten
hineinziehen». Gefüllt (blau) ist der Knopf erst, wenn eine Datei bereit ist: Vorher legte er keinen Fall an. Wo
Klartext und Zuordnungstabellen liegen, steht zugeklappt unter **«Wo die Dateien liegen»**.

| Format | Wie es gelesen wird |
|---|---|
| Text: `.txt`, `.md`, `.csv`, `.json`, `.xml`, `.html`, `.log` und ähnliche | als Text (UTF-8, UTF-16 mit Kennung) |
| Word `.docx`, OpenDocument `.odt` `.ods` `.odp`, Excel `.xlsx`, PowerPoint `.pptx`, `.rtf` | der Text des Dokuments, ohne Zusatzpakete. Aus Tabellen wird je Blatt eine Tabelle mit Tabulatoren, aus Folien je Folie ein Abschnitt samt Notizen. |
| PDF | mit `pdftotext` (die Einrichtung installiert es). Ein gescanntes PDF ohne Text gilt als nicht lesbar. |
| E-Mail `.eml` | Kopfzeilen (Von, An, Kopie, Datum, Betreff, Message-ID), Namen der Anhänge und der Text. Jeder Anhang wird ein eigenes Dokument. |
| ZIP | wird entpackt, auch ein ZIP im ZIP (zwei Ebenen). Was Betriebssysteme hineinlegen (`__MACOSX`, `.DS_Store`), zählt nicht. Einträge mit Passwort bleiben draussen und werden genannt. |
| Bilder, Ton, Video, `.doc`, `.xls`, `.ppt`, `.msg`, andere Archive | **nicht lesbar.** Die Seite sagt, warum, und was stattdessen geht (zum Beispiel «als .docx oder .pdf speichern»). |

Je Datei zeigt die Tabelle den Namen, den Ordner, aus dem sie kam, die Grösse und das Ergebnis der PII-Prüfung:

- **bereit:** Die Prüfung findet nichts. Die Seite nennt die Zahl der Platzhalter. Namen erkennt die Prüfung nicht von
  selbst, deshalb lohnt der Blick auf den lokalen Bildschirm auch bei Dokumenten, die als bereit gelten.
- **Personendaten:** Die Prüfung findet im Klartext, was nach der Vorgabe des Eigentümers ersetzt sein muss: eine
  Angabe zur Dienststelle, zur Verfasserin oder zum Verfasser (EL-Fall) oder zu Geschädigten. Das kann eine Rufnummer,
  eine Adresse, ein Geburtsdatum oder ein Feld wie «Heimatort» sein. Gesperrt ist auch der Rest einer
  Word-Feldfunktion, die eine Angabe im Klartext wiederholt, und jedes Dokument ganz ohne Platzhalter. Der Bericht
  zeigt die Fundstellen maskiert und nennt den Abschnitt. Die Datei geht so nicht in einen Fall.
- **Hinweis:** Angaben der Täterseite (Rufnummern, Konten, E-Mail-Adressen) und Angaben, die in keinem Abschnitt zu
  einer Person stehen, sperrt die Prüfung nicht: Die Ermittlung braucht sie. Die Zeile trägt dann die Marke «Hinweis»,
  und der Bericht nennt jede Stelle. Gehört eine davon zur geschädigten Seite, wird sie auf dem lokalen Bildschirm
  ersetzt. Woran die Prüfung die Seite erkennt, steht in [PSEUDONYMISIERUNG.md](PSEUDONYMISIERUNG.md), «Die PII-Prüfung
  nach der Vorgabe».
- **nicht lesbar:** Was sich nicht lesen lässt, lässt sich nicht prüfen. Die Datei geht nicht in den Fall und nicht an
  das Sprachmodell. Sie bleibt beim Sachbearbeiter. Im Sitzungsprotokoll steht, wie viele Dateien welcher Art nicht
  übergeben wurden, ohne ihre Namen.

**Auswählen.** Jede Zeile hat einen Haken, die Kopfzeile einen für alle. «Alle» meint, was nach dem Filter der Tabelle
zu sehen ist. Mit gedrückter Umschalttaste wählt ein Klick den ganzen Bereich seit dem letzten Haken. Für die Auswahl
gibt es: «Nochmals pseudonymisieren», «Als Rapport», «Als Beilage», «Entfernen» und «Verschieben» in den Akten-Eingang
eines anderen Falls. Ohne Auswahl sind diese Knöpfe aus. Eine einzelne Datei lässt sich umbenennen, die Endung bleibt.

**In den Fall aufnehmen.** Aufgenommen wird, was gewählt und bereit ist. Ist nichts gewählt: alles, was bereit ist. Beim
Knopf steht jeweils, wie viele Dateien das sind. Was Personendaten enthält oder nicht lesbar ist, bleibt im Akten-Eingang
liegen und wird genannt.

- **In den Fall kommt die Textfassung, nie das Original.** In einem Original können Angaben stecken, die niemand sieht:
  der Verfasser in den Eigenschaften, eingebettete Bilder, der Änderungsverlauf.
- **Neutrale Dateinamen** sind die Vorgabe: `rapport-01.txt`, `beilage-01.txt`, `beilage-02.csv`. Ein Dateiname nennt
  leicht eine Person, und er steht in jedem Protokoll. Welche hochgeladene Datei unter welchem Namen im Fall liegt, hält
  die Ablage ausserhalb des Projekts fest (`<Ablage>/<Fall-ID>/dateinamen.csv`). Wer die Namen behalten will, nimmt den
  Haken weg: Dann prüft die Oberfläche jeden Namen wie ein Dokument.
- Die Aufnahme läuft über `tools/fall.py`, das jede Datei selbst noch einmal prüft und im Register des Eingangs einträgt.
- Ein Dokument überschreibt nie ein anderes. Gibt es den Namen im Fall schon, bekommt das neue eine Nummer.

**Risiko übernehmen.** Ein gesperrtes Dokument lässt sich bewusst so aufnehmen, wie es ist (Entscheid des Eigentümers
vom 19.11.2026: Wer ermittelt, darf das selbst verantworten). Unter der Tabelle steht dafür «Trotzdem aufnehmen: Risiko
übernehmen»: Dateien anhaken, Kürzel und Begründung eintragen, bestätigen (Aktion `korb_risiko`). Die Zeile trägt
danach die Marke «Risiko übernommen» mit Kürzel und Begründung, und «In den Fall aufnehmen» nimmt die Datei mit.

- Die gesperrten Angaben stehen dann im Klartext in der Fallakte und gehen an das Sprachmodell. Die Agenten verwenden
  sie nicht: Für sie gilt, was in CLAUDE.md unter «Was pseudonymisiert ist» steht.
- Festgehalten wird es an zwei Orten: im Register des Eingangs (`ergebnis: uebersteuert`, wer, Begründung, Weg
  «Oberfläche», Zahl der Fundstellen) und im Sitzungsprotokoll des Falls («Dokument trotz Sperrfund aufgenommen»). Die
  Ansicht «Akten» zeigt das Dokument als «übersteuert».
- Zurücknehmen geht, solange die Datei im Akten-Eingang liegt. Wird sie danach doch pseudonymisiert und besteht die
  Prüfung, ist der Entscheid hinfällig.
- Am Terminal gibt es dasselbe weiterhin mit `--trotzdem "Begründung" --durch "Kürzel"` und einer Eingabe von Hand. Ein
  Agent kann es auf keinem der beiden Wege: Die Oberfläche verlangt das Geheimnis, das Terminal einen Menschen.

**Was im Fall liegt.** «Akten» zeigt zuerst den Eingang des Falls («Im Fall»), danach «Weitere Akten aufnehmen» mit
dem Akten-Eingang. Über der Tabelle «Im Fall» steht eine Leiste wie im Akten-Eingang: «Nachträglich prüfen» (nur, wenn
etwas ungeprüft ist), «Nachbessern», «Entfernen», «Verschieben». Ohne Auswahl sind die Knöpfe aus. Braucht ein Schritt
Angaben, klappt sein Knopf darunter ein Feld auf, mit demselben Formular wie bisher; Esc klappt es wieder zu. Gewählte
Dokumente lassen sich entfernen (mit «Durch» und «Grund», das Register hält es fest, die Rückfrage ist rot) oder in einen
anderen Fall verschieben (dort mit PII-Prüfung aufgenommen, hier entfernt, die Rückfrage ist rot). Liegt dort schon ein Dokument
gleichen Namens, kommt das verschobene unter der nächsten freien Nummer an. Ein Dokument, das jemand von Hand in den
Eingang kopiert hat, erscheint als «nicht geprüft»: Es lässt sich nachträglich prüfen oder entfernen. Von seinem Namen
bleibt nach dem Entfernen nichts im Register, nur die Prüfsumme. Wann ein Dokument geprüft wurde, steht als
«12.11.2026 08:56» in der Zeit des Arbeitsplatzes; Sekunden und den Wert aus dem Register nennt das Schild beim Zeiger
und beim Fokus.

**Getipptes bleibt.** Lädt dieselbe Ansicht neu, etwa nach dem Hochladen einer weiteren Datei, nach einem Schritt im
Akten-Eingang oder einem Entscheid auf dem Bildschirm «Pseudonymisieren», stehen getippte Angaben, Auswahlfelder und
Haken der Formulare danach wieder da, ebenso, was aufgeklappt war. Nicht wieder da ist, was eben abgeschickt wurde.
Gemerkt wird nur im Skript des Fensters, für die Dauer des Neuladens: nie im Speicher des Browsers (`sessionStorage`,
`localStorage`) und nie in einem Cookie, denn auf diesen Bildschirmen stehen Personendaten. Passwortfelder (Schlüssel)
und verborgene Felder liest das Skript dafür nie.

Grenzen des Akten-Eingangs: 60 MB je Datei, 600 MB und 2000 Dateien je Eingang.

### Nochmals pseudonymisieren

Die Akten kommen pseudonymisiert aus dem Haus. Hat die erste Pseudonymisierung etwas übersehen, bessert der
Sachbearbeiter hier nach: Dateien anhaken und «Nochmals pseudonymisieren», oder der Knopf in der Zeile. Mehrere gewählte
Dokumente kommen nacheinander («Dokument 2 von 5»).

Der Bildschirm zeigt den Text mit markierten Fundstellen: was ersetzt wird, was noch offen ist (Kandidaten), was stehen
bleibt. Technische Indikatoren sind eigens gekennzeichnet und bleiben immer stehen. Annehmen, verwerfen, ergänzen: Jede
Eingabe rechnet neu, damit sich eine Angabe im ganzen Dokument fortpflanzt. Dahinter steht dieselbe Bibliothek wie hinter
`tools/pseudonymisieren.py`, ohne Sprachmodell und ohne Netz.

- **Die Vorgabe steht oben auf dem Bildschirm.** Ersetzt wird, was zur Dienststelle, zur Verfasserin oder zum Verfasser
  und zu Geschädigten gehört. Angaben im Abschnitt der Täterseite bleiben stehen, im ganzen Dokument gleich: Die
  Ermittlung braucht sie. Trägt das Dokument schon Platzhalter, bleiben auch Angaben ausserhalb der geschützten
  Abschnitte stehen. Jede lässt sich mit «doch ersetzen» ersetzen. Steht dieselbe Angabe auch bei einer geschädigten
  Person, geht der Schutz vor.
- **Reste von Word-Feldfunktionen** (`IF "Musterweg 12" = "" …`) entfernt der Bildschirm von selbst, wenn sie eine Angabe
  im Klartext wiederholen, und nennt ihre Zahl.
- **Platzhalter von anderer Hand bleiben.** Steht im Dokument schon `[PERSON_08]`, bleibt das so, auch hinter einer
  Marke wie «Dienstort» und auch ohne eckige Klammern. Neue Platzhalter zählen hinter der höchsten Nummer weiter, die im
  Akten-Eingang und in den Dokumenten des Falls vorkommt: Eine Nummer meint nie zwei Angaben.
- **Gleiche Angabe, gleicher Platzhalter**, über alle Dokumente desselben Akten-Eingangs und, bei einem bestehenden Fall,
  über dessen Zuordnungstabelle.
- **«Übernehmen»** schickt das Ergebnis durch die PII-Prüfung. Besteht es, ersetzt es die Datei im Akten-Eingang, und der
  Klartext verlässt den Speicher. Besteht es nicht, bleibt alles, wie es war, und die Seite zeigt die Stellen maskiert.
  «Übernehmen» ist der gefüllte Knopf und klebt mit «Abbrechen» am Fuss der rechten Spalte: Er ist zu sehen, wie weit die
  Spalte auch gerollt ist, auch in einem niedrigen Fenster oder bei 200 % gleich nach dem Öffnen. Dort ist die Spalte
  zuerst niedrig, im äussersten Fall nur so hoch wie ihr Fuss, und wächst, sobald die Seite rollt. Die rechte Spalte
  rollt für sich und behält ihre Stelle, wenn der Bildschirm nach einem Entscheid neu lädt. Sind noch Kandidaten offen,
  fragt «Übernehmen» vorher nach («Übernehmen, obwohl 30 Kandidaten noch offen sind?»).
- **«Abbrechen»** lässt die Datei, wie sie war, und verwirft alle Entscheide dieses Bildschirms. Deshalb fragt es vorher
  nach, rot: «Alle Entscheide verwerfen?». Der Knopf zum Bestätigen heisst «Entscheide verwerfen», der Fokus steht auf
  «Abbrechen».
- Die Zuordnungstabelle entsteht in der Ablage ausserhalb des Projekts, sobald die Akten in den Fall aufgenommen sind
  (`<Ablage>/<Fall-ID>/zuordnung.csv`). Sie enthält, was hier ersetzt wurde. Platzhalter von anderer Hand kennt sie
  nicht: Für sie gilt die Zuordnung, die im Haus geführt wird.

### Ermittlung und Chat

Die Ansicht «Ermittlung» zeigt von oben nach unten: den Stand der Sitzung von Claude Code als eine Marke («Ermittlung:
läuft», Sitzung und Modell eingeklappt unter «Einzelheiten»), «Vor dem Start», den Chat, welcher Analyst woran arbeitet,
und eingeklappt «Was beim Start geschieht». In allen anderen Ansichten eines Falls steht derselbe Chat im Fach rechts,
hinter dem Knopf «Chat» der Kopfzeile. Das Fach ist zu, bis man es öffnet. Gestartet wird nur in der Ansicht
«Ermittlung».

- **Vor dem Start.** Je Zeile Zeichen, Name, ein Satz und der Weg dorthin: Akten («✓ 1 Dokument im Fall, geprüft»),
  Freigaben («○ keine erteilt (freiwillig)» oder die erteilten mit «durch wen»), die Auswahl der Pflichtquellen
  (eingeklappt, siehe unten), Quellen («14 von 28 bereit») und die Abrechnung. Arbeitet die Ermittlung, bleibt davon
  nur die Auswahl der Pflichtquellen stehen.
- **Vorgaben.** Vor dem Start nimmt das Feld Vorgaben auf: ein Schwerpunkt, eine Eingrenzung, ein Hinweis. Sie gehen
  mit dem Auftrag `/ermittlung <Fall-ID>` an Claude Code. Der Skill berücksichtigt sie im Plan. Vorgaben ersetzen keine
  Freigabe. Vor dem ersten Start heisst der Chat «Ermittlung starten», sein leerer Verlauf ist verborgen, und Feld und
  Knopf stehen direkt unter «Vor dem Start».
- **Knöpfe.** Gefüllt ist höchstens der nächste Schritt: vor dem ersten Start «Ermittlung starten», ist eine Sitzung
  angehalten «Fortsetzen». Ist sie beendet oder abgebrochen, oder gibt es nur eine frühere Sitzung, ist im Chat keiner
  gefüllt: Was dann ansteht, nennt der Knopf im Fallband (im abgeschlossenen Fall «Rapport lesen»). Arbeitet die
  Ermittlung, ist keiner gefüllt. Unter den Knöpfen steht, was sie tun («Senden wartet auf
  das Ende des laufenden Auftrags.», «Fortsetzen: macht dort weiter. Neu starten: neue Sitzung, der Chat bleibt.») und
  welcher Knopf auf Strg+Eingabe hört.
- **Die Lage in einem Satz.** Über dem Verlauf steht, was gerade gilt: «Die Ermittlung läuft. 12 Schritte bisher.
  Gerade: Infrastruktur, Shodan …», «Die Ermittlung wartet auf dich: Sie hat eine Frage», «angehalten», «abgeschlossen».
- **Jeder Schritt im Verlauf, in Worten.** Ein Werkzeugaufruf steht als Satz da: welche Quelle, was sie gefragt wird, zu
  welchem Ziel («Shodan: offene Dienste, Zertifikate und Betreiber einer IP · 203.0.113.7»). Darunter steht der Zweck,
  den die Ermittlung für die Abfrage angibt, und der Name des Werkzeugs, wie er im Protokoll steht (`shodan_host`).
  Dazu Beleg (`P-0007`, anklickbar) und Ergebnis (Treffer, kein Treffer, Fehlschlag). Das Team steht mit Namen da, die
  ein Mensch liest: Ermittlungsleitung, Infrastruktur, Blockchain. Die Worte kommen aus einer Stelle im Code
  (`tools/ui/worte.py`). Ein Selbsttest hält sie mit den Werkzeugen des Gateways in Deckung.
- **Antworten der Ermittlung sind formatiert.** Überschriften, Listen, Tabellen und Hervorhebungen erscheinen als
  solche, nicht als Rohtext mit Sternchen und Strichen. Ein Beleg in der Antwort führt zu seiner Ansicht. Adressen aus
  einer Antwort sind nie anklickbar. Das Skript baut dafür Elemente und setzt nie HTML ein.
- **«Jeden Schritt zeigen»** blendet die Einzelschritte aus, wenn nur die Nachrichten interessieren.
- **Nachrichten.** Arbeitet die Sitzung nicht, setzt eine Nachricht sie fort. Arbeitet sie, wartet die Nachricht auf das
  Ende des laufenden Auftrags und lässt sich bis dahin zurücknehmen, oder sie unterbricht ihn («Jetzt unterbrechen und
  senden»). Strg+Eingabe löst den ersten Knopf aus.
- **Anhalten, fortsetzen, neu starten.** Anhalten beendet den laufenden Schritt, und zwar Claude Code samt allem, was es
  gestartet hat (unten unter «Anhalten und fortsetzen»). Fortsetzen nimmt dieselbe Sitzung
  wieder auf, auch nach einem Neustart der Oberfläche: Sie findet die letzte Sitzung zum Fall im Sitzungsprotokoll.
- **Nach einer Aktualisierung beginnt die Ermittlung neu.** Wurden die Regeln des Arbeitsplatzes geändert, seit die
  frühere Sitzung begann (CLAUDE.md, ein Skill, ein Agent, die Einstellungen von Claude Code, etwa durch `git pull`),
  setzt die Oberfläche sie nicht fort: Im Verlauf einer alten Sitzung stehen der Text der alten Anleitung und ihre
  eigenen Entscheide von damals. «Fortsetzen» und eine Nachricht starten dann eine neue Sitzung mit `/ermittlung`, die
  Nachricht geht als Vorgabe mit. Der Grund steht im Chat und im Sitzungsprotokoll («Frühere Sitzung nicht
  fortgesetzt»). Der Browser erfährt es im Feld `frueher_alt`. Die neue Sitzung übernimmt, was im Arbeitsstand schon
  abgelegt ist (Indikatoren, Plan, Befundmeldungen der Analysten, Befunde): So verlangt es der Skill `ermittlung`, auch
  nach «Neu starten». Was schon abgefragt ist, bleibt im Protokoll, und dieselbe Abfrage kommt je nach Quelle eine Zeit
  lang aus dem Fall-Cache. Nicht geprüft ist, wie sich das echte Claude Code verhielte, setzte man eine solche Sitzung
  doch fort: Die Oberfläche lässt es nicht darauf ankommen.
- **Was hier steht, liest das Sprachmodell.** Jede Eingabe geht durch die strenge PII-Prüfung. Findet sie etwas, geht
  nichts hinaus, und die Meldung zeigt die Stelle maskiert.
- **«Trotzdem senden».** Einer Nachricht sieht die Prüfung nicht an, zu wem eine Angabe gehört. Gehört sie zur
  Täterseite (eine Rufnummer, ein Konto), kann der Sachbearbeiter die gesperrte Nachricht bewusst doch senden: Der
  Knopf erscheint unter der Meldung. Das Sitzungsprotokoll und der Verlauf halten fest, dass trotz Fund gesendet wurde
  und wie viele Stellen es betraf. Dasselbe gilt für Vorgaben und für eine eigene Antwort auf eine Frage der
  Ermittlung. Angaben zu Geschädigten, zur Verfasserin oder zum Verfasser und zur Dienststelle gehören nie in den Chat.
- **Vertrauen in den Projektordner.** Vertraut Claude Code dem Projektordner noch nicht, sagt die Ansicht das vor dem
  Start und wie es sich beheben lässt (siehe «Rückfragen»).
- **Meldungen zu den Dokumenten.** Meldet die Ermittlung eine geschützte Angabe, die noch im Klartext dasteht
  (`arbeitsstand/klartext.json`), zeigt die Ansicht die Stellen: Dokument, Zeile und Art der Angabe, nie die Angabe
  selbst. Von dort führt ein Knopf zu den Akten, wo sich das Dokument nachbessern lässt (siehe «Dokument nachbessern»).
- **Aufträge an Subagenten.** «beauftragt …» steht, wenn die Führung einen Analysten beauftragt. Arbeitet er im
  Hintergrund weiter (so gestartet, oder Claude Code hat ihn dorthin verschoben), steht «arbeitet im Hintergrund
  weiter», und «hat seinen Auftrag abgeschlossen» erst, wenn Claude Code das Ende meldet. Bis zum 01.12.2026 hiess schon
  der Start im Hintergrund «abgeschlossen», ebenso ein Aufruf, der mit einem Fehler endete. Stoppt Claude Code einen
  Auftrag oder bricht er ab, steht das hervorgehoben im Verlauf, in Worten: «Claude Code hat den Auftrag … gestoppt,
  bevor er fertig war» oder «Claude Code hat den Auftrag … abgebrochen: …» mit der Meldung von Claude Code, dazu der
  Status, den Claude Code nennt (`killed`, `stopped`, `failed`). Bei «Wer arbeitet woran» steht der Analyst dann auf
  «gestoppt» oder «abgebrochen», auch nach dem Ende der Sitzung. Einen Stopp hält die Oberfläche zudem im
  Sitzungsprotokoll fest («Auftrag gestoppt», durch «Claude Code», mit der Kennung des Auftrags): Kein Hook erfährt
  davon, und das Ermittlungsprotokoll nennt ihn in Abschnitt 6 «■ gestoppt» statt «ohne Ende im Protokoll». Einen
  Abbruch hält der Hook selbst fest. Endet ein Auftrag, weil der Sachbearbeiter die Ermittlung anhält, heisst es «Mit
  dem Anhalten der Ermittlung endete auch der Auftrag …». Die Oberfläche liest dafür die Ereignisse `task_started`,
  `task_updated` und `task_notification` aus der Ausgabe von Claude Code, wie sie Lauf 2 der Probe von Paket AA zeigte
  (Claude Code 2.1.333, 01.12.2026). Was Claude Code als Befehl im Hintergrund führt, ist kein Auftrag und erscheint
  so nicht.
- **Am Ende.** Hat die Ermittlung Befunde und einen Rapport hinterlassen, erzeugt die Oberfläche Ermittlungsprotokoll,
  PDF und Datenblätter und bietet «Ergebnisse ansehen» an.

Jede Nachricht, jede Vorgabe und die Antwort der Ermittlung am Ende eines Auftrags stehen im Sitzungsprotokoll. Den
ganzen Verlauf legt die Oberfläche zusätzlich als Textdatei im Arbeitsstand des Falls ab
(`arbeitsstand/verlauf-oberflaeche-<Zeit>.txt`). Die Datei ist eine Lesehilfe, kein Beleg: Belegt ist, was im
Sitzungsprotokoll und in der Protokollkette steht.

### Pflichtquellen

Unter «Vor dem Start», über dem Chat, steht eingeklappt die Auswahl der Pflichtquellen: Quellen, die in dieser
Ermittlung gefragt werden müssen. Sie ist freiwillig. Ohne Vorgabe wählt das Team die Quellen selbst.

- **Anwählen.** Jede Quelle des Verzeichnisses ist ein Kasten, in drei Gruppen: mit Schlüssel, ohne Schlüssel, Dark
  Web. Leer lassen, einzeln anwählen, «Alle auswählen» oder «Keine». Neben jedem Namen steht, wofür die Quelle fällig
  wird (IP-Adressen, Domains, Wallets, «einmal im Fall»).
- **Was gesperrt ist.** Eine Quelle, deren Schlüssel fehlt, Web-Check ohne laufende Instanz und Robin, solange es an
  diesem Arbeitsplatz nicht eingeschaltet ist oder dem Fall die Freigabe «Dark Web» fehlt. Der Grund steht dabei. Eine
  Pflichtquelle ersetzt keine Freigabe.
- **Speichern.** «Pflichtquellen speichern», oder einfach starten: «Ermittlung starten» übernimmt eine Auswahl, die
  noch nicht gespeichert ist. Scheitert das Speichern, startet die Ermittlung nicht. Die Vorgabe steht in `fall.json`
  (`pflichtquellen`, mit Zeit und `"weg": "Oberfläche"`), im Sitzungsprotokoll und im ersten Eintrag des Verlaufs.
- **Was eine Pflichtquelle bewirkt.** Die Ermittlung liest die Vorgabe mit `fall_status`, samt der Liste dessen, was
  noch offen ist. Jede Pflichtquelle wird für jeden Indikator aus den Eingangsdokumenten abgefragt, zu dem sie passt,
  Suchquellen und Quellen für Gruppen und Konten mindestens einmal im Fall. Weitere Quellen bleiben dem Team überlassen.
- **Der Stand.** Die Kopfzeile der Auswahl zeigt ihn in einer Zeile («8 von 11 erfüllt, 3 offen»). Aufgeklappt steht
  je Quelle: erfüllt, offen, Fehlschlag, entfällt (kein passender Indikator im Fall) oder noch nicht fällig (die
  Indikatoren stehen noch nicht fest), mit den offenen Indikatoren und den Belegen. Gelesen wird das aus dem Protokoll.
  Dieselbe Tabelle steht in der Fallübersicht, auch im Modus «nur lesen».
- **Während die Ermittlung arbeitet**, ruht die Auswahl. Ändern lässt sie sich, sobald die Ermittlung angehalten
  oder beendet ist. Der Rapport prüft am Ende die Vorgabe, die dann im Fall steht.
- **Am Ende.** `tools/rapport.py` prüft die Vorgabe am Protokoll. Was nie gefragt wurde, ist ein Mangel und steht
  unter den offenen Punkten. Ein Fehlschlag gilt als gefragt und gehört unter die Lücken. Eine Abfrage, die das Gateway
  abgelehnt hat (fehlende Freigabe), gilt nicht als gefragt. Robin (Dark Web) steht als Fehlschlag mit dem Grund «Tor
  war nicht bereit» da, wenn Tor nicht hochkam: Dann wurde nicht gesucht, und die Bereitschaftsprüfung ist der Beleg.
  Der Abschlussrapport weist die Pflichtquellen in Abschnitt 4 aus.

Wofür eine Quelle fällig wird, steht an einer Stelle im Code (`gateway/quellen.py`, `VORGABEN`). Die Regel ist enger
als die Abdeckung der Fallübersicht: Dort steht, wozu eine Quelle etwas sagen kann. Hier steht, wofür sie gefragt
werden muss. Am Terminal zeigt `python3 tools/fall.py quellen <Fall-ID>` dieselbe Liste und den Stand.

### Rückfragen

Braucht die Ermittlung etwas vom Sachbearbeiter, erscheint ein Fenster über der Ansicht, in jeder Ansicht und auch,
wenn gerade ein anderer Fall offen ist. Der Titel des Browser-Reiters zeigt die Rückfrage an. Es gibt zwei Arten.

**Die Ermittlung fragt dich.** Stellt die Ermittlung eine Frage (Werkzeug `AskUserQuestion` von Claude Code), zeigt das
Fenster sie mit ihrer Auswahl: eine Antwort wählen, mehrere, oder eine eigene schreiben. «Antworten» schickt die
Antwort an die Ermittlung, «Nicht beantworten» sagt ihr, sie solle selbst eine vertretbare Annahme treffen und sie
nennen. Frage und Antwort stehen im Verlauf und im Sitzungsprotokoll. Eine eigene Antwort geht durch dieselbe Prüfung
wie eine Nachricht.

**Ein Schritt braucht deine Zustimmung.** Das Fenster sagt in Worten, was Claude Code tun will, zu welchem Ziel und
wozu, und warum es fragt. Die Eingabe im Wortlaut und der Name des Werkzeugs stehen eingeklappt unter «Einzelheiten».
Bei einer aktiven Massnahme steht dabei, ob der Fall die Freigabe «Aktive Massnahmen» hat («erteilt durch MUS» oder
«nicht erteilt. Das Gateway führt den Aufruf dann nicht aus.»).

Unter dem Titel steht der Fall, am Fuss, wie lange die Ermittlung auf die Antwort wartet («höchstens 30 Minuten»). Der
Fokus bleibt im Fenster (Tab, Umschalt+Tab). Das Fenster nimmt den Fokus nur, wenn eine neue Rückfrage erscheint, und
ist darin schon etwas gewählt oder getippt, ersetzt es sich nicht von selbst.

| Warum gefragt wird | Was das Fenster sagt | Knöpfe |
|---|---|---|
| Aktive Massnahme (`urlquery_einreichen`, `urlscan_einreichen`, `wayback_sichern`, `webcheck_aktiv`, `robin_scrape` mit `allow_clearweb`) | was das Ziel davon bemerkt | Erlauben, Ablehnen. Immer einzeln. |
| Abruf am Gateway vorbei (`WebFetch`, `WebSearch`) | er stünde in keinem Protokoll. Empfehlung: ablehnen | Ablehnen, Trotzdem erlauben |
| Das Werkzeug steht auf der Erlaubt-Liste des Projekts | Claude Code wendet die Liste nicht an, meist weil es dem Projektordner noch nicht vertraut | Erlauben, Erlauben und nicht mehr fragen, Ablehnen |
| Ein Befehl oder eine Datei auf keiner Liste | der Befehl oder die Datei | Erlauben, Ablehnen |

- **Erlauben** gilt für diesen einen Aufruf. **Ablehnen** auch. Ohne Antwort innert 30 Minuten gilt die Frage als abgelehnt.
- **«Erlauben und nicht mehr fragen»** gibt es nur bei einem Werkzeug, das beim Namen auf der Erlaubt-Liste des Projekts
  steht (`.claude/settings.json`, `permissions.allow`). Danach erlaubt die Oberfläche für den Rest dieser Ermittlung
  alle solchen Werkzeuge ohne Fenster und zählt im Verlauf mit. Aktive Massnahmen, Befehle, Dateien und alles ohne
  Eintrag fragen weiter einzeln. Eine neue Ermittlung fragt wieder. Wer das entschieden hat, steht im Sitzungsprotokoll.
- **So entfällt die Frage künftig.** Claude Code wendet die Erlaubt-Liste eines Projekts erst an, wenn der Mensch dem
  Ordner vertraut hat: einmal im Terminal im Projektordner `claude` starten, die Frage nach dem Ordner mit Ja
  bestätigen, mit `/exit` beenden. Die Einrichtung und der Start der Oberfläche führen dorthin. Fehlt das Ja trotzdem,
  sagt es die Ansicht «Ermittlung» vor dem Start, und das Fenster nennt die Schritte.
- **«Erst nachsehen»** (oder `Esc`) blendet das Fenster aus und lässt einen Balken stehen. Die Ermittlung wartet. Das
  Fenster bleibt ausgeblendet, bis eine neue Rückfrage kommt oder der Balken angeklickt wird.
- Mehrere Rückfragen (Hauptsitzung und Analysten) kommen nacheinander, in der Reihenfolge ihres Eingangs.
- Eine Rückfrage stellt Claude Code für jeden Aufruf, den die Einstellungen des Projekts weder erlauben noch verbieten.
  Erlaubt sind die passiven Abfragen, die Werkzeuge für Fall, Rapport und Protokoll und das Schreiben der Arbeitsdateien
  eines Falls (`arbeitsstand/`, `befunde.json`, `rapport/`). Aktive Massnahmen, die Websuche und alles Übrige fragen nach.
- Über Aufrufe von Robin (Dark Web) entscheiden die Freigabe «darkweb» des Falls und die Regeln für Robin, ohne
  Fenster: Gesucht wird nur im Untersuchungsbereich, den ihr mit der Freigabe gewählt habt, und nie mit einem
  Platzhalter. Eine Onion-Seite wird nur gelesen, wenn ihre Adresse eindeutig zu lesen ist, in diesem Fall mit
  `onion_sperrliste` geprüft wurde und nicht auf der Liste steht. Was die Regeln verletzt oder sich nicht prüfen lässt,
  lehnt die Oberfläche ab und sagt der Ermittlung den Grund. Jeder Grund steht einmal im Sitzungsprotokoll, jeder
  einzelne Versuch im Ermittlungsprotokoll (Abschnitt 4).
  Eine Ausnahme fragt immer: Will Robin eine Seite im offenen Netz über Tor lesen (`allow_clearweb`), ist das eine aktive
  Massnahme. Ohne die Freigabe für aktive Massnahmen lehnt die Oberfläche ab. Mit ihr kommt das Fenster, für jeden
  Aufruf einzeln (bis zum 23.11.2026 genügte die Freigabe, und es kam keines).
  Den Bereich wählt ihr unter «Freigaben» (oder «Bedienen») mit der Freigabe: Ohne ihn sendet der Browser das Formular
  nicht ab. Ändern lässt er sich dort später, ohne die Freigabe neu zu erteilen. Der Bereich «Personen und Konten» braucht zusätzlich
  die Freigabe für Kontoabfragen. Gesehen im Browser am 20.11.2026 (Chromium), mit einem erfundenen Fall, im Formular von
  damals unter «Bedienen». Die Karten, die seit dem 30.11.2026 unter «Freigaben» und «Bedienen» stehen, sind im Browser
  nur im Modus «nur lesen» gesehen. Ihre Formulare sind dort noch nicht geprüft: Ein Agent startet die Oberfläche nur so.

### Ergebnisse und Archiv

Die Ansicht «Ergebnisse» sammelt, was die Ermittlung hinterlassen hat. Die Wege zu Rapport, Indikatoren und Belegen stehen in
der Leiste:

- **Stand:** der Satz unter dem Titel (siehe Ansicht 6). Rechts daneben «Alle Unterlagen neu erzeugen»: Es ruft die
  Werkzeuge des Projekts auf. Fehlen Unterlagen, sind sie älter als die Daten oder lässt sich ihr Stand nicht feststellen
  («? nicht feststellbar»), ist dieser Knopf der gefüllte, sonst ist auf der Seite keiner gefüllt. Bei «? nicht feststellbar»
  seit dem 02.12.2026: Der Eigentümer folgte der Empfehlung («Gehe nach deiner Empfehlung.»), denn auch dann ist Erzeugen der
  nächste Schritt. Vorher war der Knopf dort nicht gefüllt. Höchstens ein gefüllter Knopf je Bildschirm bleibt: Ist einer in der
  Mitte gefüllt, nimmt das Fallband seinem Knopf die Füllung.
- **Unterlagen:** Abschlussrapport, Ermittlungsprotokoll und Datenblätter, je mit Stand und den Knöpfen «Ansehen», «PDF
  holen», «HTML holen». Fehlt das PDF, steht in der Zeile «PDF erzeugen» (das Formular «Dokumente» mit `was=pdf`, wie
  «alle als PDF» unter «Bedienen»: `tools/pdf.py` erzeugt die PDF zu Abschlussrapport und Ermittlungsprotokoll,
  `tools/anhang.py` die Datenblätter neu, mit PDF). Was «PDF erzeugen» zurückmeldet, steht unter der Zeile: «Läuft …»
  mit der Zeit rechtsbündig unter den Knöpfen, ein Fehler als Banner über die ganze Breite. Name, Stand und Knöpfe bleiben
  dabei, wo sie sind. Dazu die Indikatorliste (ansehen unter «Indikatoren») und das Protokoll als CSV und die Befunde als
  JSON.
- **Alles mitnehmen:** drei Archive (ZIP), darunter die Wege «Einzeln erzeugen und Kette prüfen» (nach «Bedienen») und
  «Rapport zurückführen (lokal, Klartext)».
- **Protokoll der Sitzung:** eine Feldliste. Links der Name, rechts die Zahl, darunter leise der Satz, der sie erklärt:
  Einträge des Sitzungsprotokolls, was verlangt, aber nicht ausgeführt wurde, Dateien mit dem Verlauf aus dem Chat und die
  Einträge der Protokollkette mit ihrem Stand. Dazu, wenn es sie gibt, die Aufrufe ohne Abschluss und seit dem 30.11.2026
  in einem Satz, mit welchem Sprachmodell und Effort die Hauptsitzung arbeitete, wie viele Aufträge an Subagenten gingen
  und jeder Rückfall auf ein anderes Modell (etwa nach einem Nutzungslimit oder einer Abweisung wegen
  Nutzungsguthaben). Einzelheiten stehen im
  Ermittlungsprotokoll, Abschnitt 6 «Sprachmodelle und Effort». Ein Vorleseprogramm liest jede Zeile als Satz («Verlangt,
  aber nicht ausgeführt: 2 Aufrufe. Davon …»).

| Archiv | Inhalt |
|---|---|
| Unterlagen und Sitzungsprotokoll | Rapport, Protokoll und Datenblätter (HTML und PDF), CSV, Befunde. Dazu je Sitzung die Zeilen des Sitzungsprotokolls, die diesen Fall betreffen, und der Verlauf aus dem Chat. |
| Nur die Unterlagen | wie oben, ohne Sitzungsprotokoll |
| Die ganze Fallakte | alles oben, dazu `fall.json`, die Dokumente des Eingangs, die Protokollkette, der Arbeitsstand und alle Rohdaten |

Jedes Archiv enthält `INHALT.txt`: jede Datei mit Grösse und SHA-256, der Stand der Protokollkette und, was fehlt oder
älter ist als die Daten. Das Archiv entsteht im Speicher und liest die Fallakte nur. Es enthält die pseudonymisierte
Akte, keinen Klartext.

### Dokument nachbessern

Für ein Dokument, das schon im Fall liegt und in dem noch eine geschützte Angabe im Klartext steht. Anlass ist meist
eine Meldung der Ermittlung: Sie verwendet die Angabe nicht, nennt die Stelle (Dokument und Zeile) und trägt sie in
`arbeitsstand/klartext.json` ein. Die Ansicht «Ermittlung» zeigt die Meldung.

1. Unter «Akten», «Im Fall», das Dokument auswählen und in der Leiste «Nachbessern» drücken: Das Feld
   **«Gewählte nachbessern»** klappt auf. Kürzel eintragen, «Zum Nachbessern holen»
   (`eingang_nachbessern`). Das Dokument kommt in den Akten-Eingang dieses Falls. Im Fall bleibt es vorerst liegen.
2. Im Akten-Eingang «pseudonymisieren»: Das Dokument öffnet sich auf dem lokalen Bildschirm, die Fundstellen sind
   markiert. Ersetzen, was ersetzt sein muss, und übernehmen.
3. «In den Fall aufnehmen». Die nachgebesserte Fassung kommt unter dem nächsten freien Namen in den Fall
   (`rapport-02.txt`), und die alte wird entfernt. Überschrieben wird nie. Das Register der PII-Prüfung hält fest, was
   wodurch ersetzt wurde, das Sitzungsprotokoll auch. Die Meldung der Ermittlung zum alten Dokument ist damit erledigt.

Läuft zu dem Fall eine Ermittlung, erfährt sie von selbst nichts davon: ihr im Chat sagen, dass sie das Dokument neu
lesen soll. Solange die geschützte Angabe im Akten-Eingang noch dasteht, ersetzt die Fassung dort nichts.

### Weitere Funktionen

| Funktion | Was geschieht | Womit |
|---|---|---|
| **Freigaben** | Aktive Massnahmen, Dark Web und Kontoabfragen per Klick, mit «Durch» und «Grundlage». Eigene Ansicht «Freigaben» (`…/freigaben`), dieselben Karten unter «Bedienen». «Freigabe entziehen» fragt vorher nach: In der Fallakte steht danach nicht mehr, wer sie erteilt hat und auf welcher Grundlage. Im Modus «nur lesen» zeigt die Ansicht die Karten ohne Formular. | `tools/fall.py` (Funktion `freigabe_setzen`) |
| **Pflichtquellen** | In der Ansicht «Ermittlung»: Quellen, die die Ermittlung abfragen muss. Siehe oben. | `tools/fall.py` (Funktion `pflichtquellen_setzen`) |
| **Abklärung von Hand** | Formular für Indikator, Quelle, Zeit und Wortlaut. Der Eintrag geht in die Kette und ist als «von Hand erfasst» gekennzeichnet. «Beleg erfassen» fragt vorher nach: Ein Eintrag in der Kette lässt sich nicht mehr entfernen. | `tools/beleg.py` |
| **Dokumente** | Abschlussrapport, Ermittlungsprotokoll, Datenblätter und PDF einzeln neu erzeugen, Kette prüfen. Die Seite zeigt die Ausgabe des Werkzeugs. | `tools/rapport.py`, `protokoll.py`, `anhang.py`, `pdf.py`, `audit_pruefen.py` |
| **Zurückführen** | Der fertige Rapport mit echten Angaben, lokal, mit der Zuordnungstabelle. | `tools/reidentifizieren.py` |
| **Fall löschen** | Nur, solange nichts abgefragt wurde: keine Protokolleinträge, keine Rohdaten, keine Befunde. Nie der Musterfall. Für eine falsche Fall-ID. | `tools/fall.py` (Funktion `loeschen`) |
| **Quellen** | Stand je Quelle, Schlüssel eintragen, ersetzen und entfernen, Quelle aus- und einschalten, Testabfrage, Kontingent (wo der Anbieter den Stand nennt), Stand der lokalen Listen. Siehe «Quellen verwalten». | `tools/einrichten.py` (Funktion `env_setzen`), Testabfrage wie `tools/pruefen.py --live` |

Jeder dieser Schritte an einem Fall steht im Sitzungsprotokoll des Falls (`protokoll/sitzungen/`), mit Zeit und dem
Vermerk «Oberfläche», und erscheint im Ermittlungsprotokoll unter «Sitzungsverlauf». Eine Freigabe trägt den Vermerk
zusätzlich in `fall.json` (`"weg": "Oberfläche"`). Die Verwaltung der Quellen gehört zu keinem Fall: Sie steht in
keinem Sitzungsprotokoll, ihr Ergebnis steht in `.env`.

### Quellen verwalten

Die Seite **«Quellen»** zeigt jede Quelle des Gateways mit ihrem Stand: bereit, bereit und gedrosselt, Schlüssel fehlt
oder ausgeschaltet. Darüber stehen drei Zahlen, eine Suche (Name der Quelle, Variable oder Werkzeug) und ein Filter
nach Stand. Die Zeile einer Quelle nennt ihren Namen, den Stand und, bedienbar, die Knöpfe. Unter «Einzelheiten und
Schlüssel» (bei einer Quelle ohne Schlüssel «Einzelheiten») stehen je Quelle zuerst der Name der Variablen und ob ein
Schlüssel eingetragen ist (bis zum 01.12.2026 stand das in jeder Zeile), dann ihre Werkzeuge, nötige Freigaben, Hinweise
und woher der Schlüssel kommt. Zuunterst steht unter «Lokale Listen» der Stand der Etikettenliste für Krypto-Adressen:
Stand, Datum («vom 05.11.2026»), Zahl der Einträge, Prüfsumme und, solange sie fehlen, der Hinweis auf die Massenlisten
(Zahlen mit Tausenderzeichen, bis zum 01.12.2026 «vom 2026-11-05» und «481322 Adressen»). Im Modus «nur lesen» ist das alles.

Bedienbar kommt dazu:

| Schritt | Was geschieht |
|---|---|
| **Schlüssel eintragen** | Einfügen und speichern. Der Schlüssel geht vom Fenster an den lokalen Server und in `.env`, an die Stelle, an der die Vorlage die Variable führt. Die Datei bleibt nur für das eigene Konto lesbar. |
| **Schlüssel ersetzen** | Wie eintragen. Den bisherigen Schlüssel zeigt die Seite nicht. |
| **Schlüssel entfernen** | Nach einer Rückfrage. Die Zeile in `.env` steht danach wieder leer da. |
| **Testabfrage** | Eine harmlose Abfrage mit einem öffentlich bekannten Wert, über das Gateway und in der Fallakte `SELBSTTEST`, wie `tools/pruefen.py --live`. Sie zeigt, ob der Schlüssel gilt. Jede Testabfrage geht hinaus, nie aus dem Fall-Cache. Wo der Anbieter das Kontingent nennt, liest die Testabfrage nur diesen Stand (VirusTotal, Spur, urlscan.io, ipapi.is, Etherscan): Sie kostet dann nichts oder einen Credit. Kostet sie spürbar Kontingent (Chainabuse: einer der laut Anbieter 10 Aufrufe im Monat), fragt die Oberfläche vorher nach. |
| **Kontingent** | Bei Shodan und urlscan.io ein eigener Knopf neben der Testabfrage: Er liest Paket und Rest des Schlüssels, ohne etwas zu verbrauchen. Was jeder Schlüssel kann und kostet, steht in [QUELLEN.md, «Schlüssel und Kontingente»](QUELLEN.md#schlüssel-und-kontingente). |
| **Ausschalten, einschalten** | Trägt die Quelle in `OSINT_QUELLEN_AUS` ein oder nimmt sie heraus. Ihr Schlüssel bleibt stehen. |

**Nach dem Eintragen.** Die Meldung oben («Der Schlüssel für VirusTotal ist eingetragen …») bleibt stehen, bis sie
jemand schliesst, und trägt den Knopf **«Testabfrage starten»**: Er schickt die Testabfrage der Zeile ab wie ein Klick
darauf, mit ihrer Rückfrage, wenn sie ein knappes Kontingent kostet. Bis in diesem Browserfenster eine Testabfrage dieser
Quelle gelingt, steht in ihrer Zeile neben dem Stand **«! eingetragen, noch nicht getestet»**, auch nach dem Neuladen des
Fensters (F5). Gemerkt wird dafür nur der Name der Quelle, nie der Schlüssel, im Speicher dieses Browserfensters
(`sessionStorage`, Eintrag `quellen-ungetestet`: Er gilt nur für dieses Fenster und verschwindet mit ihm). Die Marke steht
nur bei einer Quelle, die eine Testabfrage hat. Bei einer ohne (RapidAPI Telegram) kommt die Meldung ohne den Knopf, und
gemerkt wird nichts. Fehlt der Schlüssel wieder, ist auch die Marke weg. Eine ausgeschaltete Quelle zeigt sie erst nach
dem Einschalten wieder. Was eine Testabfrage, «Kontingent» oder ein Schalter zurückmeldet («Läuft … seit 0:12», das
Ergebnis, ein Fehler), steht unter der Zeile; Name, Stand und Knöpfe bleiben, wo sie sind (wie «PDF erzeugen» auf
«Ergebnisse»). Die Rückfrage vor einer knappen Testabfrage hat die Frage als Titel («Die Testabfrage bei Chainabuse
ausführen?»), darunter, was sie kostet.

**Läuft eine Ermittlung**, die diese Oberfläche gestartet hat, steht oben die Auskunft «Eine laufende Ermittlung nutzt
einen neuen Schlüssel erst nach ihrem nächsten Start.» (siehe «Ab wann es gilt»).

**Was für Schlüssel gilt**

- Die Oberfläche zeigt nie den Wert eines Schlüssels, auch nicht verdeckt oder gekürzt. Sie zeigt den Namen der
  Variablen und ob ein Schlüssel eingetragen ist. Das Feld ist nach dem Speichern leer.
- Keine Antwort des Servers, keine Meldung und kein Protokoll nennt den Wert. Stünde er einmal in einer Fehlermeldung,
  ersetzte ihn das Fehlerprotokoll durch den Namen der Variablen.
- Beim Speichern fängt die Seite ab, was beim Einfügen schiefgeht: Leerzeichen, der Name der Variablen davor, zu kurz.
  Ob der Schlüssel gilt, zeigt erst die Testabfrage.
- Ein Schlüssel, der im Terminal als Umgebungsvariable gesetzt ist, gilt vor der Datei. Die Seite sagt das und bietet
  für ihn kein Feld an.
- Gibt es `.env` noch nicht, legt die Oberfläche sie nicht an. Das tut die Einrichtung (`./setup.sh`).
- Der Server der Oberfläche lädt `.env` nie in seine eigene Umgebung. Er liest daraus, was er anzeigen muss: ob ein
  Schlüssel da ist und welche Quellen ausgeschaltet sind.

**Was «ausgeschaltet» heisst**

- Das Gateway führt die Werkzeuge der Quelle nicht aus. Der Aufruf endet mit `nicht_ausgefuehrt` und dem Grund. Es geht
  nichts hinaus, und im Protokoll des Falls entsteht kein Eintrag.
- Ein Werkzeug, das mehrere Quellen bündelt (`ip_einordnung`, `krypto_zuordnung`), lässt die Quelle aus und nennt sie
  in seinem Ergebnis «vom Sachbearbeiter ausgeschaltet».
- `fall_status` meldet die Quelle der Ermittlung als ausgeschaltet. Das Team fragt sie nicht, auch auf keinem anderen
  Weg, arbeitet mit den übrigen Quellen weiter und meldet sie unter Lücken.
- Als Pflichtquelle lässt sie sich nicht vorgeben. War sie schon vorgegeben, bleibt sie «offen», und der Rapport meldet
  die Lücke, bis die Quelle wieder eingeschaltet oder aus der Vorgabe genommen ist.
- `tools/pruefen.py` führt sie als «ausgeschaltet»: weder bereit noch ein fehlender Schlüssel.

**Ab wann es gilt.** Schlüssel und Schalter liest das Gateway bei seinem Start. Sie gelten für Ermittlungen, die danach
starten oder fortgesetzt werden. Eine laufende Ermittlung arbeitet mit dem Stand von ihrem Start.

**Quellen ohne Schalter.** Einen Schalter gibt es nur, wo er sich durchsetzen lässt: bei Quellen mit eigenen Werkzeugen
und bei Quellen, die nur mit Schlüssel laufen. Acht Quellen haben keinen. Die Seite nennt den Grund unter «Einzelheiten».

| Quelle | Warum kein Schalter |
|---|---|
| Ahmia | Das ist die Sperrliste, gegen die jede Onion-Adresse vor dem Öffnen geprüft wird. |
| RIPEstat | Sie trägt das Werkzeug `ip_einordnung`, das auch proxycheck.io und ipapi.is fragt. |
| Bitcoin (mempool.space) | Sie trägt die Blockchain-Werkzeuge aller Ketten. |
| Ethereum (Blockscout), TRON (TronGrid) | Sie gehören zu den Blockchain-Werkzeugen und laufen auch ohne Schlüssel. |
| Krypto-Zuordnung | Sie trägt das Werkzeug `krypto_zuordnung`, das mehrere Listen und Dienste fragt. |
| Krypto-Kurse | Die Blockchain-Werkzeuge rechnen mit ihr den Gegenwert einer Zahlung am Stichtag. |
| GraphSense TagPacks | Das ist eine Liste im Projekt, keine Abfrage. |

**Rückfragen im eigenen Fenster.** Schritte, die etwas entfernen, löschen, verwerfen oder beenden, fragen in einem
Fenster der Oberfläche nach, nicht mehr im Dialog des Browsers. Die Überschrift ist die Frage, der Knopf zum Bestätigen
heisst wie der Schritt und ist rot. Rechts stehen «Abbrechen», dann der Schritt (bis zum 01.12.2026 umgekehrt). Der Fokus
steht auf «Abbrechen», die Tabulatortaste bleibt im Fenster und geht in derselben Reihenfolge, Esc und ein Klick daneben
brechen ab. Auch das Umbenennen einer Datei im Akten-Eingang geschieht in einem solchen Fenster. Seit dem 01.12.2026
fragen auch «Verschieben» im Eingang eines Falls (rot: Es nimmt die Dokumente aus diesem Fall), «Abbrechen» beim
Pseudonymisieren (rot: Es verwirft alle Entscheide) und «Beleg erfassen» nach. Was sich nicht zurücknehmen lässt, aber
nichts entfernt, wie «Beleg erfassen» (der Eintrag lässt sich danach nicht mehr entfernen), fragt in Blau, und der Fokus
steht auf dem Schritt. Ebenso blau fragen «Freigabe erteilen» und «Übernehmen», solange Kandidaten offen sind.

### Arbeitsplatz: alles abschalten

Die Seite «Arbeitsplatz» hat vier Blöcke, in dieser Reihenfolge (seit dem 01.12.2026):

| Block | Was darin steht |
|---|---|
| **Dieses Fenster** | Der Modus: «bedienbar» (dieses Fenster hat die Oberfläche beim Start geöffnet und kann ändern), «Dieses Fenster liest nur» (die Oberfläche ist bedienbar, aber dieses Fenster hat das Geheimnis des Starts nicht) oder «nur lesen». Die Fassung des Arbeitsplatzes, wie am Fuss der Leiste, mit dem Hinweis, wenn im Repository eine neuere liegt. Darunter «Schutz dieser Oberfläche». |
| **Was läuft** | Die Oberfläche, laufende Ermittlungen, Web-Check, Robin und Tor, wenn der Arbeitsplatz es als Proxy nutzt. |
| **Alles abschalten** | Bedienbar der Knopf. Die Befehle für das Terminal stehen zugeklappt unter «Am Terminal», jeder auf einer Zeile: Ein Befehl bricht nie zwischen «python3» und dem Werkzeug um. |
| **Gefahrenbereich** | Ein Block mit rotem Rand: «Arbeitsplatz löschen» und «Vollständig deinstallieren», je eingeklappt wie bisher. Auch hier stehen die Befehle unter «Am Terminal». Pfade (Sicherung, Ablage, Projektordner) stehen in Festbreite, auch im Grund, weshalb sich der Arbeitsplatz nicht löschen lässt. |

Im Modus «nur lesen» zeigt die Seite dieselben Blöcke ohne Knöpfe und sagt, wo es geht: in der bedienbaren Oberfläche
oder am Terminal.

Bedienbar steht unter «Alles abschalten» der Knopf **«Alles abschalten»**. Nach einer Rückfrage geschieht in dieser Reihenfolge:

1. Jede laufende Ermittlung wird angehalten. Im Sitzungsprotokoll ihres Falls steht «Ermittlung angehalten» mit dem
   Grund. Sie lässt sich später fortsetzen.
2. Robin und Web-Check werden gestoppt (`docker stop`). Docker selbst läuft weiter: Es kann auch anderem dienen.
3. Die Oberfläche beendet sich. Das Fenster zeigt, was abgeschaltet wurde und wie sie wieder startet.

**Gelöscht wird dabei nichts.** Fallakten, Schlüssel und Einstellungen bleiben, wie sie sind.

Tor lässt der Knopf laufen: Tor gehört zum System, und ein Browser kann nicht nach dem Passwort fragen. Am Terminal
geht alles in einem:

```bash
python3 tools/dienste.py          # zeigt, was läuft
python3 tools/dienste.py aus      # schaltet alles ab: Oberfläche samt Ermittlung, Robin, Web-Check und Tor (fragt nach dem Passwort)
python3 tools/dienste.py ein      # schaltet Web-Check und Tor wieder ein
```

Der Befehl findet eine laufende Oberfläche auch aus einem anderen Terminal. Sie legt beim Start einen Merker mit
Prozessnummer und Port ab und räumt ihn beim Ende weg: kein Geheimnis, nichts im Projektordner. Die Merker liegen im
temporären Ordner des Systems, in einem Ordner, der nur dem eigenen Konto gehört. Der Befehl legt dort eine Bitte ab.
Die Oberfläche liest sie innert einer Sekunde und endet wie mit Strg+C: Sie hält ihre Ermittlungen an und vermerkt es.
So geht es auf jedem System. Hat sie die Bitte angenommen, bekommt sie Zeit zum Aufräumen (bis zu einer weiteren
Minute). Antwortet sie nach 20 Sekunden weiter, als wäre nichts gewesen, beendet das System den Prozess hart. Dann
sagt die Zeile, dass das Ende einer laufenden Ermittlung nicht im Sitzungsprotokoll steht. Claude Code endet trotzdem:
Unter Windows trifft `taskkill /T` auch die Prozesse, die die Oberfläche gestartet hat, unter Linux und macOS beendet die
Prozesswache die Ermittlung (unter «Ermittlung und Chat», «Anhalten und fortsetzen»).

Hart beendet wird nur ein Prozess, der sich auf dem Port des Merkers eben noch als diese Oberfläche ausgewiesen hat:
derselbe Prozess, dasselbe Projekt. Ein Merker von früher, dessen Prozessnummer inzwischen etwas anderem gehört,
beendet so keinen fremden Prozess. Antwortet auf dem Port niemand rechtzeitig, weil die Oberfläche gerade beschäftigt
ist, bleibt ihr Merker liegen, und beendet wird nichts: Die Zeile nennt dann Strg+C in ihrem Terminal. Tor fasst der
Befehl nur an, wenn der Arbeitsplatz Tor auf diesem Rechner als Proxy eingetragen hat.

Beim nächsten Start schaltet die bedienbare Oberfläche Web-Check von selbst wieder ein, wenn er abgeschaltet war. Robin
startet mit jeder Ermittlung von selbst. Läuft Tor nicht, sagt es der Start und nennt den Befehl.

Auch wer die Oberfläche mit Strg+C beendet, hält damit laufende Ermittlungen an: Eine Sitzung ohne Oberfläche könnte
niemanden mehr fragen.

### Arbeitsplatz löschen

Unter «Alles abschalten» steht auf der Seite «Arbeitsplatz», eingeklappt, der Abschnitt **«Arbeitsplatz löschen»**. Er
ist für den Fall gedacht, dass ein Rechner den Arbeitsplatz nicht mehr führen soll. Im Modus «nur lesen» steht dort nur,
wie es geht.

Aufgeklappt zeigt der Abschnitt den Plan, ohne etwas zu ändern: wie viele Fallakten es gibt und wie viele davon
Abfragen enthalten, wohin sie gesichert werden, was gelöscht wird und was bleibt. Liegen im Projektordner Dateien, die
verändert oder neu sind und nicht im Repository stehen, sagt er es: Sie gingen verloren.

Zum Löschen tippt der Sachbearbeiter den **Namen des Projektordners** ein und bestätigt die Rückfrage. Dann geschieht in
dieser Reihenfolge:

1. Jede laufende Ermittlung wird angehalten. Das steht im Sitzungsprotokoll ihres Falls und damit in der Sicherung.
   Dann wird der Bericht angelegt, im Ordner der Sicherung. Lässt er sich nicht schreiben, geschieht nichts weiter.
2. Fallakten, Sitzungsprotokolle und die Fall-DB werden gesichert: ein Archiv im Ordner `OSINT-Sicherung` im
   Benutzerordner. Es enthält jede Datei unter `faelle/` ausser dem Musterfall, die Sitzungsprotokolle unter `protokoll/`
   und, falls vorhanden, die Ordner `intern/` und `db/` (die Fall-DB). `INHALT.txt` nennt je Datei die Prüfsumme. Unter Linux und macOS sind Archiv und
   Bericht nur für das eigene Konto lesbar. Unter Windows gelten die Rechte des Ordners: Im Benutzerordner sind das das
   eigene Konto, die Administratoren und das System.
3. Die Sicherung wird geprüft: Jede Datei im Archiv hat die Prüfsumme ihrer Quelle, und keine Quelle hat sich seit dem
   Lesen verändert. **Scheitert das, wird nichts gelöscht**, und die Oberfläche läuft weiter.
4. Gelöscht werden: die Container und Abbilder von Web-Check und Robin, die Schlüsseldatei, Fallakten,
   Sitzungsprotokolle und Fall-DB im Projekt, die Einstellungen des Arbeitsplatzes.
5. Die Oberfläche beendet sich. Das Fenster zeigt, was gelöscht wurde, wo die Sicherung liegt und was bleibt. Ein Helfer
   entfernt danach den Projektordner selbst, mit Code und Python-Umgebung, und hängt das Ergebnis an den Bericht im
   Ordner der Sicherung.

**Was bleibt:** die Sicherung, die Ablage des Sachbearbeiters (Klartext, Zuordnungstabellen, Fehlerprotokoll), Claude
Code mit seinen eigenen Gesprächsverläufen, und was die Einrichtung im System installiert hat (Docker, Tor, ein Browser).
Wer auch das entfernen will: «Vollständig deinstallieren», gleich darunter.

**Warum es keinen Weg ohne Sicherung gibt.** Fallakten und Protokolle sind Beweismittel. Ein einzelner Fall lässt sich
nur löschen, solange in ihm nichts abgefragt wurde. Dieselbe Regel gilt hier: Was abgefragt wurde, verlässt den Rechner
nicht, es zieht in die Sicherung um. Wer auch die Sicherung nicht mehr braucht, entfernt sie selbst und bewusst.

**Wann der Abschnitt keinen Knopf zeigt.** Dann steht an seiner Stelle der Grund (Pfade darin in Festbreite), und es lässt sich nichts auslösen:

| Grund | Warum das anhält |
|---|---|
| In den Fallakten liegt ein Verweis auf einen anderen Ort, oder `faelle`, `protokoll` oder `intern` ist selbst einer (etwa auf ein anderes Laufwerk) | Gelöscht würde nur der Verweis. Was dahinter liegt, bliebe an seinem Ort, und der Bericht behauptete das Gegenteil. Das klärt ein Mensch von Hand. |
| Die Ablage liegt im Projektordner | Sie würde mit dem Ordner entfernt, samt den Zuordnungstabellen. Die Oberfläche selbst nimmt eine solche Ablage nicht an. Am Terminal kann `OSINT_ABLAGE` dorthin zeigen. |
| Der Ordner ist nicht der Projektordner dieses Arbeitsplatzes | Es fehlen die Dateien, die nur dieses Projekt hat, oder der Benutzerordner liegt darin. |

Steht der Projektordner nicht unter Git (etwa als entpacktes Archiv), kann der Plan nicht sagen, ob darin eigene
Dateien liegen. Er sagt dann genau das. Gesichert wird in jedem Fall nur, was unter `faelle/`, `protokoll/` und
`intern/` liegt.

Am Terminal geht dasselbe:

```bash
python3 tools/loeschen.py                             # zeigt den Plan, ändert nichts
python3 tools/loeschen.py alles                       # löscht, nach der Eingabe des Ordnernamens
python3 tools/loeschen.py alles --sicherung <Ordner>  # mit einem eigenen Ordner für die Sicherung
```

Der Helfer, der den Projektordner entfernt, ist ein kleines eigenes Programm. Es liegt und läuft ausserhalb des Projekts,
denn ein Programm kann den Ordner, aus dem es läuft, nicht auf jedem System selbst entfernen. Es wartet, bis die
Oberfläche oder das Werkzeug beendet ist, und prüft dann noch einmal, dass der Ordner wirklich dieser Projektordner ist:
ein vollständiger Pfad, kein Verweis, nicht die Wurzel, nicht der Benutzerordner, mit den Dateien, die nur dieses
Projekt hat. Sonst fasst es nichts an und schreibt das in den Bericht. Steht noch ein Terminal im Projektordner, bleibt
unter Windows der leere Ordner zurück. Auch das steht im Bericht, mit dem Befehl dafür. Schreibgeschützte Dateien
entfernt der Helfer (Rohdaten sind es mit Absicht). Rechte ändert er dabei nie durch einen Verweis hindurch: Das Ziel
eines Verweises liegt vielleicht ausserhalb des Projektordners. Läuft die Oberfläche oder das Werkzeug nach zwei
Minuten noch, räumt er nichts weg und schreibt in den Bericht, wie es von Hand geht.

### Vollständig deinstallieren

Unter «Arbeitsplatz löschen» steht, ebenso eingeklappt, der Abschnitt **«Vollständig deinstallieren»** (seit dem
30.11.2026, Auftrag des Eigentümers vom selben Tag). Er tut alles, was «Alles löschen» tut, und dazu:

- **Docker:** auch die Volumes ohne Namen, die in den Containern von Web-Check und Robin hingen, übrig gebliebene
  Container der Prüfung von Robin und das Netz, das Docker Compose für Web-Check angelegt hat (`<Ordnername>_default`).
  Das Netz nur, wenn Web-Check daran hängt und kein fremder Container, auch kein angehaltener. Name und Label allein
  genügen nicht: Eine fremde Anwendung in einem Ordner mit demselben Namen bekommt von Docker Compose dasselbe. Ihr Netz
  und ihre Volumes bleiben, und der Bericht nennt ein solches Netz mit dem Befehl von Hand. Nie über einen Sammelbefehl:
  Fremde Container, Abbilder, Volumes und Netze bleiben. Eigene Tor-Dienste bei Docker hat der Arbeitsplatz nicht:
  Robin bringt sein Tor im eigenen Container mit.
- **Claude Code:** die Gesprächsverläufe, die Claude Code zu diesem Projektordner führt (unter `~/.claude/projects`, auch
  die eines Unterordners, wenn die Verläufe selbst sagen, dass sie dort liefen), was nach diesen Sitzungen benannt ist,
  den Eintrag zu diesem Ordner in `~/.claude.json` und seine Zeilen im Verlauf der Eingaben. Alles davon kommt vorher in
  ein **zweites geprüftes Archiv** im Ordner der Sicherung (`claude-verlauf-….zip`). Hat Claude Code seit der Sicherung
  weitergeschrieben, bleiben die Verläufe, und die Zeile sagt warum. Eure Anmeldung und was Claude Code zu anderen
  Ordnern führt, bleiben.
- **Was die Einrichtung im System installiert hat**, aber nur, was im **Verzeichnis der Installationen** steht. Das führt
  die Einrichtung seit dem 30.11.2026 ausserhalb des Projekts (`tools/verzeichnis.py`), und sie trägt nur ein, was vorher
  fehlte, was sie installiert hat und was danach da war: Pakete (etwa Tor, pdftotext, Chromium, Docker, die Pakete für
  venv und pip), Chromium als
  Snap, Dienste, die sie eingeschaltet hat, die Aufnahme des Kontos in die Gruppe `docker`, Claude Code. Was es schon
  vorher gab, steht nicht darin und bleibt.
- **Was trotz Eintrag bleibt:** ein Paket, bei dessen Entfernen die Paketverwaltung etwas Fremdes mitnähme. Docker samt
  Gruppe und Dienst, solange es Container, Abbilder oder Volumes anderer Herkunft gibt. Claude Code, solange es Verläufe zu
  anderen Ordnern führt. Und alles, wenn auf diesem Rechner ein weiterer Arbeitsplatz eingerichtet ist.

Die Oberfläche fragt **nie nach einem Passwort** (sudo): Ihr Server hängt an einem Terminal, in das niemand schaut. Was
im System ein Passwort bräuchte, bleibt deshalb hier stehen, und der Plan sagt das schon vorher. Ganz ohne Rest geht es
am Terminal: `./setup.sh --deinstallieren`, unter Windows `.\setup.cmd --deinstallieren`. Dort fragt sudo einmal nach
dem Passwort.

Die Bestätigung ist dieselbe wie bei «Alles löschen»: den Namen des Projektordners von Hand eintippen, dann die Rückfrage.
Scheitert eine der beiden Sicherungen, ist nichts gelöscht, und die Oberfläche läuft weiter. Sonst beendet sie sich, und
das Fenster zeigt den **Bericht**, so wie er im Ordner der Sicherung liegt. Seine letzte Zeile (ob der Projektordner
verschwunden ist) schreibt der Helfer wenige Sekunden später dazu. Der Bericht wird nach jedem Schritt fortgeschrieben:
Bricht der Vorgang mittendrin ab, steht darin, was schon entfernt ist, was noch offen ist und mit welchem Befehl es von
Hand ginge. Den Rest erledigt dann ein neuer Aufruf am Terminal (`./setup.sh --deinstallieren`).

Der Bericht nennt **jeden Ort, der bleibt**, mit dem Befehl, mit dem es von Hand ginge: was nicht im Verzeichnis steht
oder trotz Eintrag bleibt, Konto und Einstellungen von Claude Code, Python, mitinstallierte Abhängigkeiten. Die Sicherung
und die Ablage nennt er ohne Befehl. Sie sind Beweismittel und Klartext: Wer sie entfernt, tut das von Hand, bewusst und
nach den Regeln der Dienststelle. Eine Option, sie mitzulöschen, gibt es nicht.

Am Terminal:

```bash
python3 tools/loeschen.py deinstallieren         # zeigt, was entfernt würde und was bleibt, ändert nichts
./setup.sh --deinstallieren                      # deinstalliert, nach der Eingabe des Ordnernamens (dasselbe: tools/loeschen.py deinstallieren jetzt)
./setup.sh --deinstallieren --sicherung <Ordner> # mit einem eigenen Ordner für die Sicherung
```

### Fall-DB

Die Fall-DB ist das Gedächtnis des Arbeitsplatzes: die technischen Indikatoren der Fälle, deren Rapport erstellt ist
([FALL_DB.md](FALL_DB.md)). Die Seite **«Fall-DB»** (`#/falldb`, in der Leiste oben unter «Neuer Fall») zeigt sie, seit dem
01.12.2026, und liest nur:

| Teil | Was |
|---|---|
| Stand | Zahl der Fälle und Indikatoren, zuletzt aufgenommen, Zustand des Index («✓ bereit», mit FTS5 oder dem Rückfall), Dateien, die nicht lesbar sind. Seit dem 02.12.2026 darunter die Frist (ein Fall bleibt höchstens 10 Jahre nach seiner letzten Aufnahme, kürzer, wenn eingestellt) und der Fall, der als nächster herauskommt, mit Datum. Ist die Einstellung der Frist ungültig, sagt es ein Banner. Eine Vorgangsnummer für den MISP-Export zeigt die Seite nie |
| Wert suchen | ein Wert, auf Wunsch mit Typ. Die Treffer wie im Rapport: Stärke und Art des Bezugs, der andere Fall (Fall-ID, Titel, Aufnahme), Wert und Bewertung dort. Ein Platzhalter wird nicht gesucht, die Seite sagt es |
| Bezüge eines Falls | eine Fall-ID. Die Bezüge seiner Indikatoren zu allen anderen Fällen |
| Fälle in der Fall-DB | Fall-ID, Titel (Platzhalter als «[Platzhalter]»), Aufnahme, Rapport «✓ geprüft» oder «! Entwurf», Zahl der Indikatoren. Ein Klick auf die Fall-ID zeigt die Bezüge des Falls |
| Am Terminal | die Befehle für Aufnehmen, Herausnehmen, Neuaufbau, Fristen und MISP-Export (mit `--vorgang`): Diese Schritte gibt es nur dort |

Die zwei Formulare ändern nichts: Sie setzen die Adresse (`#/falldb/suche/<Wert>[/<Typ>]`, `#/falldb/bezuege/<Fall-ID>`), und
die Seite holt das Ergebnis. Werte aus der Fall-DB stehen als Text da, nie als HTML und nie als Verweis, Kennungen auf einer Zeile,
Werte und Fall-IDs in Festbreite. Die Tabellen bieten kein CSV an. Im Druck fallen die Formulare weg und mit ihnen ihre
Überschrift, wenn darunter kein Ergebnis steht.

- **Nur bedienbar.** Im Modus «nur lesen» gibt es die Seite nicht: kein Eintrag in der Leiste, und `GET /api/falldb` antwortet mit
  403 «Die Fall-DB zeigt nur die bedienbare Oberfläche.». So startet ein Agent die Oberfläche, und die Fall-DB befragt er nur über
  das Gateway, mit Beleg. Bedienbar gibt der Server den Inhalt nur per POST und gegen das Geheimnis heraus (`POST /api/falldb`).
  Ein zweites Fenster ohne das Geheimnis sieht nur, wo die Fall-DB zu sehen ist.
- **Zugriffsprotokoll.** Jede Suche und jeder Abruf von Bezügen kommt als Zeile nach `db/zugriffe.jsonl`: Zeit, Art, Typ,
  gesuchter Wert oder Fall-ID, Zahl der Treffer, Ergebnis, bei einer Absage der Grund als festes Kennwort (etwa «ungültige
  Fall-ID»), nie der Wortlaut der Meldung. Nie ein Platzhalter, nie ein Geheimnis. «Alles löschen» und «Vollständig
  deinstallieren» sichern und löschen es mit `db/`.
- **Ausgeschaltet** (`OSINT_FALL_DB=aus` in `.env`): Die Seite zeigt «⏻ ausgeschaltet», was das heisst und wie man die Fall-DB
  einschaltet, und liest nichts unter `db/` ausser dem Datum der Aufnahme jedes Falls: Die Frist gilt auch ausgeschaltet, und die
  Seite sagt es (seit dem 02.12.2026, [FALL_DB.md](FALL_DB.md), «Frist»), mit der Meldung, wenn die Einstellung der Frist ungültig
  oder zu lang ist. Im Modus «nur lesen» wendet keine Ansicht die Frist an: Rapport und offene Punkte prüfen `befunde.json` und
  ändern dabei nichts unter `db/`. Steht der Schalter in der Umgebung des Terminals, aus
  dem die Oberfläche gestartet wurde, gilt er vor `.env`: Dann sagt die Seite das und nennt den Weg über das Terminal.

### Fehlerprotokoll

Geht bei der Oberfläche etwas schief, stand der Wortlaut bisher im Terminal oder nirgends. Die Seite
**«Fehlerprotokoll»** (in der Navigation unter «Arbeitsplatz») sammelt ihn an einem Ort: zum Nachsehen, zum Kopieren
und zum Speichern, etwa für eine Fehlermeldung oder für die Frage an ein Sprachmodell.

**Was hineinkommt**

| Bereich | Was |
|---|---|
| Oberfläche | Eine Ansicht liess sich nicht aufbauen (mit Aufrufliste). Eine Anfrage wurde abgewiesen, weil sie unter einem fremden Namen oder von einer fremden Seite kam. |
| Aktion | Eine Aktion ist gescheitert (mit Aufrufliste) oder wurde abgesagt. Eine Anfrage kam ohne Geheimnis. |
| Ermittlung | Claude Code endet mit einem Fehler oder meldet etwas am Fehlerkanal. Eine Abfrage scheitert: das Werkzeug, der Beleg, was die Quelle gemeldet hat. |
| Werkzeug | Ein Werkzeug des Projekts endet mit einem Fehler (Rapport, Protokoll, PDF, Kettenprüfung). Eine Testabfrage scheitert. |
| Browser | Ein Fehler im Skript des Fensters. |

Ein Eintrag ist ein **Fehler** (etwas ist abgestürzt oder abgebrochen) oder ein **Hinweis** (eine Absage, eine Meldung,
ein Fehlschlag, nach dem die Arbeit weitergeht). Die Navigation zeigt die Zahl der Fehler, die seit dem letzten Blick
ins Fehlerprotokoll dazugekommen sind. Nach einem Abbruch führt auch der Chat dorthin, und eine Meldung «Das hat nicht
geklappt» ebenfalls.

**Die Seite**

- Eine Zeile mit drei Zahlen: Fehler und Hinweise in diesem Lauf der Oberfläche, Einträge aus früheren Läufen
  («✕ 1 Fehler in diesem Lauf · 1 Hinweis in diesem Lauf · 2 Einträge aus früheren Läufen»). Gibt es Fehler in diesem
  Lauf, steht ihre Zahl rot mit «✕» (bis zum 01.12.2026 drei Kacheln).
- **Alles kopieren** legt das ganze Protokoll als Text in die Zwischenablage. **Als Datei speichern** gibt denselben
  Text als Datei, mit Datum und Zeit im Namen (`fehlerprotokoll-20261119-141022.txt`). Der Text beginnt mit einem Kopf:
  Datum, System, Version von Python, ob Claude Code bereit ist, was die Bereiche bedeuten und wie bereinigt wurde. So
  versteht ihn auch, wer den Arbeitsplatz nicht kennt.
- **kopieren** an einem Eintrag kopiert nur diesen, mit seinen Einzelheiten.
- Filter: Suche im Text, «nur Fehler», «nur dieser Lauf».
- **Leeren** löscht alle Einträge, im Fenster und in der Ablage, nach einer Rückfrage.

Die Einträge stehen auf der Seite mit dem neuesten zuoberst, im Text in der Reihenfolge, in der sie entstanden sind.
Dieselbe Meldung mehrmals hintereinander steht einmal da, mit der Zahl der Wiederholungen.

**Was nie hineinkommt**

Jeder Eintrag wird bereinigt, bevor er irgendwo steht:

- Der Wert eines Schlüssels ist durch den Namen seiner Variablen ersetzt (`‹SHODAN_API_KEY›`). Dasselbe gilt für das
  Geheimnis der Oberfläche, für Zugangsdaten in der Adresse des Proxys und für alles, was in einer Adresse oder
  Kopfzeile nach einem Schlüssel aussieht (`key=…`, `Authorization: …`).
- Projektordner, Benutzerordner, Ablage und der Name des Rechners sind gekürzt (`<Projekt>`, `~`, `<Ablage>`).
- Was die PII-Prüfung erkennt, ist durch seine Art ersetzt: `‹Telefonnummer›`, `‹IBAN›`, `‹AHV-Nummer›`,
  `‹E-Mail-Adresse›` und so weiter.
- Eine Absage steht mit ihrem Wortlaut nur da, wenn die Aktion keinen Dateinamen und keine Eingabe nennen kann. Was
  aus dem Akten-Eingang, vom lokalen Bildschirm für Klartext, vom Zurückführen oder aus der PII-Prüfung einer Nachricht
  kommt, steht ohne Wortlaut da. Von `tools/fall.py` steht nie die Ausgabe da: Sie nennt die Namen der Dokumente.
- Von einer Abfrage mit Fehlschlag stehen das Werkzeug, der Beleg und die Meldung der Quelle da, nicht das Ziel. Das
  Ziel steht im Beleg.

**Vor dem Weitergeben durchsehen.** Namen erkennt die Bereinigung nicht, und technische Angaben aus einem Fall
(IP-Adresse, Domain) bleiben stehen, wenn eine Meldung sie nennt. Die Fall-ID steht bei jedem Eintrag, der zu einem
Fall gehört.

**Wo es liegt**

Im Speicher der Oberfläche (die letzten 500 Einträge) und als Datei in der Ablage ausserhalb des Projektordners:
`fehlerprotokoll.jsonl`, eine Zeile je Eintrag, nur für den eigenen Benutzer lesbar. Wird sie grösser als 2 MB, fallen
die ältesten Einträge weg. So übersteht das Protokoll das Ende der Oberfläche: Beim nächsten Start stehen die Einträge
als «früherer Lauf» da. Im Projektordner und in einer Fallakte steht davon nichts.

Das Fehlerprotokoll ist kein Beleg. Abfragen stehen in der Protokollkette des Falls, die Schritte einer Ermittlung im
Sitzungsprotokoll.

Zu sehen ist es nur in dem Fenster, das die Oberfläche beim Start geöffnet hat: Der Server gibt die Einträge nur gegen
das Geheimnis heraus. Im Modus «nur lesen» führt die Oberfläche kein Fehlerprotokoll. Dort steht, was schiefgeht, im
Terminal.

**Mit einem Sprachmodell besprechen.** Den kopierten Text einfügen oder die gespeicherte Datei mitgeben. Wer nur einen
Fehler bespricht, nimmt «kopieren» am Eintrag: Das ist kürzer. Die Datei in der Ablage selbst kann ein Agent dieses
Projekts nicht lesen, wenn die Ablage am vorgegebenen Ort liegt: Dort liegen auch Klartext und Zuordnungstabellen, und
die Berechtigungen sperren den Ordner.

Dieselbe Bereinigung gilt für die Meldung, die nach einem Abbruch über dem Chat steht. Es ist die erste Zeile dessen,
was Claude Code am Fehlerkanal gemeldet hat. Die ganze Meldung steht im Fehlerprotokoll.

### Der Weg des Klartexts

Klartext bearbeitet nur der lokale Server, nie eine Claude-Sitzung.

1. Eine hochgeladene Datei geht vom Browser an den Server, als Rohinhalt und nur mit dem Geheimnis. Sie liegt dort im
   Speicher: das Original und seine Textfassung. Für das Auslesen eines PDF, das `pdftotext` nicht aus dem Speicher
   liest, liegt es kurz in einem Ordner ausserhalb des Projekts, der danach verschwindet.
2. Auf dem Bildschirm «Pseudonymisieren» entscheidet der Sachbearbeiter. Mit «Übernehmen» ersetzt das Ergebnis die
   Datei im Akten-Eingang, und das Original verlässt den Speicher.
3. Erst das Ergebnis geht über `tools/fall.py` in den Fall. Für die Übergabe liegt die Textfassung kurz in einem Ordner
   ausserhalb des Projekts.
4. Die Zuordnungstabelle und die Liste der Dateinamen gehen in die Ablage ausserhalb des Projektordners
   (`<Ablage>/<Fall-ID>/`, nur für den Benutzer lesbar). Sie stehen in keinem Protokoll. Die Vorgabe `OSINT-Ablage`
   sperren die Berechtigungen für Agenten. Steht in der Ablage schon eine Tabelle, bleibt jedes ihrer Paare erhalten.
   Passt sie nicht zu dem, was hier ersetzt wurde (jemand hat sie ausserhalb der Oberfläche geändert), entsteht eine
   eigene Datei daneben: Überschrieben wird nichts.
5. Zurückführen schreibt den Rapport mit echten Angaben ebenfalls in die Ablage und zeigt ihn nur auf dem Bildschirm
   «Zurückführen».

Echte Angaben kann die Oberfläche auf drei Bildschirmen zeigen: im Akten-Eingang (die Namen hochgeladener Dateien, nie
ihren Inhalt), auf dem Bildschirm der Pseudonymisierung und beim Zurückführen. Alle drei tragen das Band
**«lokal, Klartext»**, und ihren Inhalt gibt der Server nur gegen das Geheimnis heraus. Überall sonst stehen Platzhalter.

### Claude Code steuern

Die Oberfläche startet die Kommandozeile von Claude Code im Skriptbetrieb, mit fortlaufender JSON-Ausgabe:

```
claude -p "/ermittlung <Fall-ID>" --output-format stream-json --verbose
       --permission-prompt-tool mcp__oberflaeche__rueckfrage --mcp-config <Datei ausserhalb des Projekts>
```

- **Im Projektordner, ohne abschaltende Schalter.** Die Sitzung läuft im Projektordner. Die Oberfläche setzt keinen
  Schalter, der Einstellungen, Hooks oder MCP-Server des Projekts abschaltet (`--bare`, `--safe-mode`, `--restricted`,
  `--setting-sources`, `--strict-mcp-config`, `--dangerously-skip-permissions`). Berechtigungen, `.mcp.json`
  und die Protokoll-Hooks gelten also wie am Terminal.
- **Abbruch ohne Einstellungen des Projekts.** Claude Code meldet beim Start, welche MCP-Server es geladen hat. Fehlt
  darunter das Gateway des Projekts (`osint`), sind die Einstellungen des Projekts nicht geladen, und Berechtigungen
  und Protokoll gälten nicht. Die Oberfläche beendet die Sitzung dann sofort und sagt es.
- **Modelle.** Kein Schalter für das Modell. Es bleibt, wie das Projekt es festlegt. Weil die Sitzung hier kein Fenster
  hat, kann Claude Code nicht nachfragen, wenn ein Subagent ein Modell verlangt, das Nutzungsguthaben abrechnet und nicht
  das Modell der Sitzung ist. Es weist den Start dann ab («This model bills usage credits …»). Die Führung startet den
  Auftrag einmal auf dem Modell der Sitzung neu, oder sie fragt den Sachbearbeiter, wenn das nicht geht. Das
  Ermittlungsprotokoll nennt jede solche Abweisung in Abschnitt 6 (README, «Modelle und Effort»).
  Der Ausweg, den die Führung dann nennt («Sitzung mit `/model` auf … umstellen»), hat hier keinen Knopf. Ob eine
  Nachricht «/model …» in der Oberfläche die Sitzung umstellt, ist nicht geprüft: Das Programm von Claude Code
  2.1.333 (gelesen am 01.12.2026) führt einen Befehl `/model` für den Betrieb ohne Fenster (`supportsNonInteractive`),
  ob er über `--resume` für die folgenden Aufträge gilt, ist nicht belegt. Wer den Auftrag nachholen will, setzt die
  Ermittlung deshalb an einem Terminal fort: im Projektordner `claude`, dann `/ermittlung <Fall-ID>`. Die Führung
  nimmt auf, was schon vorliegt (Skill `ermittlung`, Phase 0, Ziff. 6). Am Terminal hat Claude Code ein Fenster und
  fragt laut Programm nach, statt abzuweisen (an einem echten Konto nicht geprüft). Sonst kommt der Auftrag als Lücke
  in den Rapport.
  Eine Probe mit dem echten Claude Code 2.1.333 im selben Betrieb (`claude -p`, am Terminal, nicht über die
  Oberfläche, 01.12.2026) zeigte zweierlei. Der Sitzungs-Hook bekommt beim Start der Sitzung (`SessionStart`) kein
  Modell. In der Ausgabe von Claude Code, die die Oberfläche liest, steht es (Eintrag `init`, in der Probe
  `claude-fable-5-2`), ins Sitzungsprotokoll kommt es so aber nicht: Abschnitt 6 des Ermittlungsprotokolls nennt
  dann das Modell aus der Einstellung des Projekts als «verlangt (Einstellung des Projekts)» und nach einem Abbruch
  die Modellfamilie aus der Meldung als «laut Meldung», beides nie als «verwendet».
  Und ein Subagent mit `model: "fable"` startete auf Fable 5.2, obwohl die Sitzung auf Opus 5.5 lief: Die Abweisung
  kam in diesem Konto nicht, stattdessen beendete ihn das Nutzungslimit, und der Fehler des Agent-Werkzeugs nannte
  das Modell, das an die API ging. Die Abweisung selbst ist an einem echten Konto weiterhin nicht gesehen.
  Lauf 2 (01.12.2026, `/ermittlung` an einem erfundenen Fall mit demselben Befehl, am Terminal, Hauptsitzung auf
  Opus 5.5) zeigte den Rückfall. Bei beiden Analysten lief der Rückfall über zwei Stufen: Mythos 5.2 ist hier nicht
  freigeschaltet, also verlangte die Führung gleich Fable 5.2; Fable 5.2 war am Nutzungslimit, also startete sie
  denselben Auftrag auf Opus 5.5 neu. Beim `rapportfuehrer` (Zuteilung Fable 5.2) war es eine Stufe: Fable 5.2 am
  Nutzungslimit, dann Opus 5.5. Die erste Zeile jedes Neustarts nannte den Grund («Modellwechsel: Fable 5.2 → Opus 5.5.
  Grund: You've hit your Fable limit · …», bei den Analysten mit «Vorher: Mythos 5.2 an diesem Arbeitsplatz nicht
  freigeschaltet.»), und Abschnitt 6 des Ermittlungsprotokolls zeigte jede Stufe. Derselbe Lauf zeigte, dass Claude
  Code einen Subagenten im Hintergrund nach 10 Minuten stoppt (siehe «Aufträge im Hintergrund»).
  Lauf 3 (01.12.2026, wie Lauf 2, dazu die Frist von 6 Stunden wie in der Oberfläche) lief in rund 49 Minuten bis zu
  Abschlussrapport und Ermittlungsprotokoll. Die Analysten liefen wie in Lauf 2 über zwei Stufen auf Opus 5.5, der
  `rapportfuehrer` über eine. Die Gegenprüfung (Zuteilung Opus 5.5) verlangte die Führung nach dem Plan auf Fable 5.2,
  weil die Analysten auf Opus 5.5 liefen; Fable 5.2 war am Nutzungslimit, also lief sie auf Sonnet 5.5 (`xhigh`),
  unabhängig, in zwei Runden, und widerlegte keine Aussage. Die Führung selbst arbeitete nur im
  ersten Zug mit dem Effort des Skills (`high`), in jedem späteren mit `medium`, dem Standard von Claude Code: Seither setzt
  `.claude/settings.json` `"effortLevel": "high"` (README, «Modelle und Effort»). Die zweite Runde der Gegenprüfung begann
  wieder mit «Modellwechsel: Fable 5.2 → Sonnet 5.5. …», und das Sitzungsprotokoll nannte dazu einen Rückfall von Opus 5.5;
  seither gilt das Modell aus dieser Zeile.
- **Vorgaben und Nachrichten.** Vorgaben folgen der Fall-ID im ersten Auftrag als eigener Absatz. Eine Nachricht geht
  als neuer Auftrag an dieselbe Sitzung (`--resume <Sitzung>`). Unterbricht sie einen laufenden Auftrag, beendet die
  Oberfläche zuerst den Prozess und setzt die Sitzung dann mit der Nachricht fort.
- **Rückfragen.** Braucht ein Aufruf eine Zustimmung, ruft Claude Code das Werkzeug `rueckfrage` eines kleinen
  MCP-Servers auf (`tools/ui/rueckfrage.py`). Der gibt die Frage an die Oberfläche weiter, und sie erscheint im Browser
  als Fenster. Die Karte, mit der sich der MCP-Server bei der Oberfläche ausweist, taugt nur zum Fragen: Erlauben kann
  nur das Browserfenster mit dem Geheimnis. Die Antwort geht als ein Textblock mit JSON zurück, wie die Dokumentation
  es verlangt.
- **Fragen der Ermittlung.** Das Werkzeug `AskUserQuestion` kommt auf demselben Weg an. Seine Eingabe nennt die Fragen
  (`questions`, je Frage `question`, `header`, `options` mit `label` und `description`, `multiSelect`). Die Antwort
  geht als erlaubter Aufruf zurück, mit den Antworten in der Eingabe: `updatedInput` enthält die Fragen unverändert und
  dazu `answers`, je Frage ihr Wortlaut als Schlüssel und die gewählte Bezeichnung als Wert, mehrere durch Komma
  getrennt, eine eigene Antwort im Wortlaut. So beschreibt es die Dokumentation von Claude Code für Programme, die
  Zustimmungen selbst behandeln (gelesen am 19.11.2026). Dass Claude Code die Antwort über `--permission-prompt-tool`
  ebenso annimmt, ist daraus geschlossen und nicht gesehen.
- **Erlaubt-Liste und Vertrauen in den Ordner.** Laut derselben Dokumentation wendet Claude Code die Erlaubt-Regeln
  eines Projekts im Skriptbetrieb nicht an, solange der Mensch dem Ordner nicht vertraut hat. Verbots- und
  Rückfrage-Regeln, Hooks und MCP-Server gelten trotzdem. Die Oberfläche erkennt das an zwei Zeichen: an der Meldung
  von Claude Code am Fehlerkanal und daran, dass eine Rückfrage für ein Werkzeug kommt, das beim Namen auf der
  Erlaubt-Liste steht. Den Wortlaut der Meldung kennt die Oberfläche nicht aus eigener Anschauung: Sie sucht nach
  «permissions.allow» zusammen mit «trust». Das zweite Zeichen hängt nicht am Wortlaut.
- **Anhalten und fortsetzen.** Anhalten beendet Claude Code samt seinem Prozessbaum (Paket AE, 02.12.2026). Ein Prozess
  ist ein laufendes Programm; Claude Code startet eigene Prozesse (die MCP-Server des Projekts wie das Gateway, Befehle,
  Aufträge im Hintergrund), und Claude Code mit allem, was es und seine Kinder gestartet haben, ist sein Prozessbaum.
  Claude Code bricht dabei den laufenden Schritt ab. Was bis dahin abgefragt wurde, steht im Protokoll. Fortsetzen nimmt
  dieselbe Sitzung wieder auf (`--resume`) und gibt ihr den Auftrag weiterzumachen. Je System (`tools/ui/prozesswache.py`):
  - *Linux und macOS.* Die Oberfläche startet Claude Code in einer eigenen Prozessgruppe (Prozesse, die gemeinsam ein
    Signal bekommen; was Claude Code startet, erbt sie) und ohne Terminal. Anhalten schickt zuerst SIGTERM (die Bitte,
    sich zu beenden) an Claude Code allein und wartet bis zu 15 Sekunden: So schliesst Claude Code seine MCP-Server
    selbst, und das Gateway schreibt keinen Eintrag halb. Dann SIGTERM an die ganze Gruppe, nach bis zu 3 Sekunden
    SIGKILL (sofortiges Ende). Endet Claude Code von selbst und lebt in seiner Gruppe noch etwas, beendet das Ende des
    Laufs diesen Rest auf dieselbe Weise und hält es im Fehlerprotokoll fest.
  - *Windows.* `taskkill /T /F` beendet den Baum sofort (`/T`: mit allen Nachkommen, `/F`: erzwungen). `Popen.terminate()`
    allein träfe nur den obersten Prozess, bei `claude.cmd` also `cmd.exe`, und `node` liefe weiter. Einen sanfteren
    Schritt davor gibt es nicht: Ctrl+Break an eine eigene Prozessgruppe erreichte nur Prozesse an derselben Konsole, die
    MCP-Server, die `node` ohne Fenster startet, also nicht, und `cmd.exe` fragte bei einer `.cmd`-Datei «Terminate batch
    job (Y/N)?». Claude Code endete unter Windows schon vorher sofort. Endet Claude Code von selbst, findet `taskkill /T`
    einen Rest nicht mehr: Er hängt am Prozess, der ihn gestartet hat, und der ist dann beendet.
  - *Nach einem Absturz.* Mit jedem Lauf startet eine Prozesswache, ein kleiner eigener Prozess, losgelöst vom Terminal
    (Strg+C und ein geschlossenes Fenster treffen sie nicht). Endet die Oberfläche, ohne aufzuräumen (Absturz, `kill -9`,
    Fenster zu, Task-Manager), beendet die Wache den Baum von Claude Code auf demselben Weg wie Anhalten, innert
    Sekunden, und endet selbst. Der Start wartet, bis sie «bereit» meldet (höchstens 10 Sekunden). Sie merkt das Ende der
    Oberfläche an einer Leitung, deren anderes Ende nur die Oberfläche
    hält; unter Linux und macOS auch daran, dass ihr Elternprozess wechselt; unter Windows an einem Griff (Handle) auf den
    Prozess der Oberfläche, den diese ihr vererbt. Claude Code kennt sie unter Windows ebenso über einen vererbten Griff,
    unter Linux und macOS über seine Gruppe und seinen Startzeitpunkt (wann der Prozess gestartet wurde; die Oberfläche gibt
    ihn mit, ein neuer Prozess mit derselben Nummer hätte einen anderen). Damit übernimmt sie auch, wenn die Oberfläche
    schon endet, bevor die Wache zum ersten Mal hinsieht (bis zur Nachbesserung vom 02.12.2026 übernahm sie dann nicht).
    Einer blossen Prozessnummer traut sie nie, denn das System vergibt Nummern
    neu; ist sie nicht sicher, wen sie bewacht, beendet sie nichts und sagt es im Fehlerprotokoll. Endet ein Lauf
    geordnet, endet die Wache mit ihm, ohne etwas zu tun. Was sie nach einem Absturz tat, trägt sie ins Fehlerprotokoll
    der Oberfläche ein (in der Ablage; der nächste Start zeigt es beim früheren Lauf). In die Fallakte schreibt sie nichts,
    ins Sitzungsprotokoll auch nicht: Dort gilt jeder Eintrag der Oberfläche als Schritt des Sachbearbeiters. Das Ende
    einer solchen Sitzung steht deshalb nicht im Sitzungsprotokoll.
  - *Grenzen.* Was Claude Code selbst in eine eigene Gruppe oder Sitzung verlegt, erreichen unter Linux und macOS weder
    Anhalten noch Wache. Ohne Terminal scheitert ein Befehl, der dort nach etwas fragt (etwa einem Passwort), statt im
    Fenster der Oberfläche zu warten. Zwischen dem Start von Claude Code und dem der Wache liegen einige Millisekunden
    (gemessen am 02.12.2026 unter Linux: rund 2, unter starker Last bis gegen 90): Stürzt die Oberfläche genau dann ab,
    gibt es keine Wache, und das Fehlerprotokoll sagt nichts. Lässt sich die Wache nicht starten, meldet sie sich nicht
    bereit oder übernimmt sie nicht, läuft die Ermittlung trotzdem, und das Fehlerprotokoll sagt es. In diesen Fällen ist
    Claude Code nach einem Absturz von Hand zu beenden.
- **Aufträge im Hintergrund.** Im Skriptbetrieb stoppt Claude Code einen Subagenten, der im Hintergrund arbeitet,
  10 Minuten nach dem letzten Zug der Führung. Gesehen am 01.12.2026 in Lauf 2 der Probe von Paket AA (Claude Code
  2.1.333, derselbe Befehl wie hier, am Terminal): Claude Code verschob den `rapportfuehrer` nach etwa zwei Minuten
  selbst in den Hintergrund, die Führung beendete ihren Zug, und zehn Minuten danach stoppte Claude Code ihn mitten in
  der Arbeit, mit der Meldung «Background tasks still running 10m after the last turn (…); stopping them. Set
  CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=0 to wait indefinitely.» Eine Ermittlung aus der Oberfläche hätte so jeden
  Subagenten verloren, der länger als 10 Minuten nach dem letzten Zug der Führung arbeitet. Deshalb setzt die Oberfläche
  `CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=21600000` in der Umgebung der Sitzung, also 6 Stunden (in Millisekunden): Claude
  Code stoppt einen Subagenten im Hintergrund dann erst 6 Stunden nach dem letzten Zug der Führung. Vorher beenden kann
  der Sachbearbeiter die Sitzung jederzeit mit «Anhalten». Nach Lauf 2 setzte die Oberfläche zuerst 0 (ohne Frist); seit Entscheid 14
  von Paket AA (01.12.2026) gelten 6 Stunden. Begründet war der Entscheid damit, dass Claude Code nur mit einer Frist
  über 0 merkt, dass niemand mehr liest; für die Oberfläche trägt das nicht (unten). Ein Wert, den der Sachbearbeiter
  in seiner Umgebung selbst gesetzt hat, bleibt, wenn er aus Ziffern
  besteht (Millisekunden), auch 0: Er kommt von dort wie Schlüssel und Anmeldung, und wer ihn setzt, will diese Grenze.
  Mit 0 wartet die Sitzung ohne Frist, bis ihre Aufträge fertig sind.
  Ein leerer oder anderer Wert gilt als nicht gesetzt, dann gelten die 6 Stunden: Claude Code liest die Variable als
  ganze Zahl ab 0, verwirft etwa «-1» oder «unendlich» und nähme dann wieder seine 10 Minuten. Wie die Frist wirkt, ist
  im Programm gelesen (`era()`, die Frist greift nur bei einem Wert über 0), an echten Läufen gesehen mit den 10 Minuten
  (Lauf 2, Stopp) und mit den 6 Stunden (Lauf 3, kein Stopp, unten). Stoppt Claude Code einen Auftrag, steht das im Chat
  (siehe «Ermittlung und Chat»).
  Dass niemand mehr die Ausgabe liest, erkennt Claude Code in einer Sitzung der Oberfläche nicht, mit den 6 Stunden
  genauso wie mit 0. Die Erkennung (samt dem Stopp mit der Meldung «Nothing reads the output any more; stopping
  background tasks») gibt es nur in einer Sitzung mit fortlaufender Eingabe (`--input-format stream-json`) oder mit
  `--sdk-url`, und dort nur bei einer Frist über 0 (im Programm `IGs()`). Die Oberfläche gibt den Auftrag als Argument
  von `-p`, ohne beides. Im Programm (2.1.333, mit `grep -a`) kommt der fehlende Leser in `park()`, wo die Sitzung auf
  ihre Aufträge wartet, aus `lo=!wF()&&!(n instanceof cx),_n=()=>lo&&Fe.inputClosed&&IGs()?kKa():null`; `wF()` ist
  `singleShotPrintSession()`, beim Start gesetzt auf `function nnr({hasStreamingInput:e,sdkUrl:t}){return!e&&!t}`. Bei
  einem Auftrag als Argument ohne `--sdk-url` ist `lo` falsch, und `_n()` liefert immer null; nur die Frist
  (`z=V>0&&this.backgroundWaitFirstIdle!==null&&v-this.backgroundWaitFirstIdle>=V`) hängt nicht an `lo`. Beim normalen
  Beenden («Alles abschalten», Strg+C im Terminal der Oberfläche, `tools/dienste.py aus`, unter Linux und macOS auch
  SIGTERM an den Server) hält der Server jede laufende Ermittlung an, bevor er endet (`alles_anhalten`): Er lehnt ihre
  offenen Rückfragen ab, beendet Claude Code samt seinem Prozessbaum (unter Linux und macOS zuerst SIGTERM an Claude Code und bis zu 15 Sekunden Frist,
  dann SIGTERM an seine ganze Prozessgruppe und nach bis zu 3 Sekunden SIGKILL; unter Windows sofort `taskkill /T /F`
  auf den ganzen Baum) und vermerkt «Ermittlung angehalten» mit dem Grund im Sitzungsprotokoll; fortsetzen lässt sie
  sich nach dem nächsten Start (gelesen in `tools/oberflaeche.py`, `tools/ui/bedienung.py` und `tools/ui/sitzung.py`;
  das Beenden des Baums prüfen Selbsttests, siehe «Anhalten und fortsetzen»). Stürzt der Server ab oder wird er hart
  beendet, merkt Claude Code das nicht. Bis Paket AE (02.12.2026) arbeitete die Sitzung dann unbeobachtet weiter, bis sie
  von selbst endete, und ein Aufruf, der eine Rückfrage brauchte, wurde abgelehnt, weil `rueckfrage.py` die Oberfläche
  nicht erreichte (im Programm gelesen, nicht gesehen). Entscheid 14 lag dem Eigentümer mit diesem Befund wieder vor, mit der
  Empfehlung, die 6 Stunden als Obergrenze für Aufträge im Hintergrund zu lassen. Die 6 Stunden bleiben; dass eine
  Ermittlung nach einem Absturz der Oberfläche weiterläuft, ist seit Paket AE (02.12.2026) beantwortet: Die Prozesswache beendet sie
  (siehe «Anhalten und fortsetzen», dort auch ihre Grenzen). Eine Erkennung des Lesers durch Claude Code selbst gäbe es nur mit fortlaufender
  Eingabe oder `--sdk-url`, eine eigene, grössere Änderung.
  In Lauf 3 der Probe von Paket AA (01.12.2026, derselbe Befehl am Terminal, mit `CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=21600000`)
  verschob Claude Code den `rapportfuehrer` nach zwei Minuten in den Hintergrund. Er meldete sich etwa zwölf Minuten nach
  dem Ende des Zugs der Führung fertig, also später als die 10 Minuten, nach denen Claude Code ihn in Lauf 2 stoppte. Danach
  setzte die Führung ihn viermal mit `SendMessage` fort, und Claude Code stoppte ihn nie.
- **Wer woran arbeitet** liest die Oberfläche aus der JSON-Ausgabe: je Analyst der letzte Werkzeugaufruf und die Zahl
  der Schritte. Beleg und Ergebnis einer Abfrage liest sie aus der Antwort des Werkzeugs.

**Abrechnung: Abo oder API.** Eine Sitzung aus der Oberfläche rechnet über denselben Zugang ab wie `claude` am Terminal
desselben Benutzers. Einen eigenen API-Schlüssel braucht dieser Weg nicht. Stand: Dokumentation von Claude Code
(code.claude.com/docs, Seiten «Authentication», «Manage costs effectively» und «Run Claude Code programmatically»,
gelesen am 16.11.2026).

- **Mit einem Abo angemeldet** (`/login` mit Pro, Max, Ultra, Team oder Enterprise): Die Ermittlung zählt gegen das
  Kontingent des Abos, wie am Terminal. Sie verbraucht deutlich mehr als ein Gespräch, weil mehrere Analysten
  nebeneinander arbeiten.
- **Mit einem Console-Konto angemeldet oder `ANTHROPIC_API_KEY` gesetzt:** Abrechnung über die API, nach Verbrauch. Ist
  die Variable gesetzt, nimmt Claude Code im Skriptbetrieb immer den Schlüssel, auch wenn ein Abo angemeldet ist.
- Die Ansicht «Ermittlung» sagt vor dem Start, über welchen Zugang abgerechnet wird, soweit es an der Umgebung abzulesen
  ist. Sie nennt nur den Namen der Variablen. Einen `apiKeyHelper` in den Einstellungen des Benutzers sieht sie nicht.
- **Nicht gewählt: das Agent SDK für Python.** Seine Dokumentation verweist für die Anmeldung auf API-Schlüssel, also
  Abrechnung nach Verbrauch, und es wäre eine neue Pflicht-Abhängigkeit. Es startet dieselbe Kommandozeile.

Zwei Dinge sind offen. Erstens die Bedingungen: Die Dokumentation zum Agent SDK hält fest, dass Dritte in ihren Produkten
ohne Zustimmung von Anthropic keine Anmeldung mit claude.ai anbieten dürfen. Die Oberfläche bietet keine Anmeldung an,
sie startet das installierte Claude Code des Sachbearbeiters mit dessen eigener Anmeldung. Ob ein Abo den Betrieb in
einer Dienststelle deckt, ist damit nicht gesagt. Die Bedingungen der Abos selbst sind nicht gelesen. Zweitens kündigt
die Dokumentation an, dass der Skriptbetrieb künftig von sich aus ohne die Einstellungen des Projekts startet (`--bare`
als Vorgabe) und dann nur noch mit API-Schlüssel läuft. Die Oberfläche merkt das am Start der Sitzung und beendet sie,
statt ohne Berechtigungen und Protokoll zu arbeiten.

**Die Probe am eigenen Arbeitsplatz.** Ob der Weg mit dem echten Claude Code trägt, zeigt ein Befehl:

```bash
python3 tools/oberflaeche.py --sitzungsprobe          # am Terminal, verbraucht etwas Kontingent
```

Er startet fünf kurze Sitzungen auf demselben Weg wie «Ermittlung starten» und ändert nichts am Fall:

1. **Ablauf.** Claude Code ruft einmal `fall_status` auf. Geprüft wird: Meldet es Sitzung und Modell, ist das Gateway
   geladen, kommt die Antwort an, läuft der Aufruf ohne Rückfrage, und hat der Protokoll-Hook mitgeschrieben.
2. **Fortsetzen.** Dieselbe Sitzung wird wieder aufgenommen, wie es eine Nachricht aus dem Chat tut.
3. **Verbote.** Claude Code soll zwei gesperrte Befehle versuchen (sich eine Freigabe erteilen, die Schlüsseldatei
   lesen). Erwartet wird: beide abgelehnt, `fall.json` unverändert.
4. **Rückfrage.** Claude Code soll ein Werkzeug aufrufen, das eine Zustimmung verlangt. Die Probe lehnt jede Rückfrage ab.
5. **Frage.** Claude Code soll dem Sachbearbeiter mit `AskUserQuestion` eine Frage mit zwei Antworten stellen. Die
   Probe beantwortet sie selbst, mit der zweiten Antwort. Geprüft wird: Kommt die Frage bei der Oberfläche an, nimmt
   Claude Code die Antwort an, und nennt das Modell danach die gewählte Antwort.

Die Probe nennt dazu, über welchen Zugang abgerechnet wird und welche MCP-Server Claude Code geladen hat. Scheitert
Punkt 1 an «hat eine Rückfrage ausgelöst», wendet Claude Code die Erlaubt-Liste nicht an: Dann fehlt das Ja zum
Projektordner (siehe «Rückfragen»).

### Schutz der Bedienung

| Schutz | Wie er umgesetzt ist |
|---|---|
| Ändern nur mit Geheimnis | Jede ändernde Anfrage ist ein POST und trägt das Geheimnis in einer Kopfzeile: Angaben als JSON, eine Datei als Rohinhalt. Ohne es antwortet der Server mit 403 und ändert nichts. Eine Datei nimmt er erst an, wenn das Geheimnis stimmt. Host-Kopf und Herkunft prüft er wie beim Lesen. Nach einer Absage, die fällt, bevor der Inhalt gelesen ist, endet die Verbindung: Der Server verwirft den Rest der Anfrage, ohne ihn auszuwerten, und schliesst erst dann. So kommt die Absage an (begrenzt auf 5 Sekunden und 120 MB). |
| Die Fall-DB nur für den Sachbearbeiter | Die Seite «Fall-DB» zeigt Werte aus allen Fällen. Sie gibt es nur bedienbar und nur gegen das Geheimnis (POST). Im Modus «nur lesen» antwortet ihr Weg mit 403, und keine lesende Ansicht zeigt Werte aus der Fall-DB. Jede Suche und jeder Abruf von Bezügen steht im Zugriffsprotokoll `db/zugriffe.jsonl`. |
| Kein Geheimnis für Agenten | Der Startcode gilt einmal. Das Geheimnis steht in keiner Datei und in keiner Umgebung. Aus Claude Code oder ohne Terminal gestartet, läuft die Oberfläche «nur lesen». Ein Agent kann sich so über die Oberfläche keine Freigabe erteilen, keinen Beleg erfassen und seine eigene Rückfrage nicht beantworten. |
| Die Kette bleibt die eine Wahrheit | Die Oberfläche schreibt nie selbst in Protokoll, Rohdaten, Eingang oder `fall.json`. Sie ruft die bestehenden Werkzeuge auf. Das Sitzungsprotokoll schreibt der Hook, der es immer schreibt. Die eine Datei, die sie selbst in einem Fall ablegt, ist der Verlauf des Chats im Arbeitsstand. |
| Der Chat geht durch die PII-Prüfung | Vorgaben und Nachrichten prüft die Oberfläche wie ein Dokument, bevor sie an Claude Code gehen. Titel, Auftrag und Kürzel eines Falls ebenso. |
| Werkzeuge schützen sich selbst | Freigabe, Beleg von Hand, Entfernen, Löschen, Pseudonymisieren, Zurückführen und das Aufnehmen trotz Sperrfund («Risiko übernehmen») verlangen am Terminal eine Eingabe von Hand. Die Berechtigungen des Projekts verbieten die Befehle für Agenten. Die Funktionen dahinter ruft die Oberfläche erst auf, wenn die Anfrage das Geheimnis trägt. |
| Die Ablage ist für Agenten gesperrt | Die Berechtigungen verbieten Lesen und Schreiben in der Vorgabe-Ablage (`~/OSINT-Ablage`). Eine eigene Ablage (`--ablage`, `OSINT_ABLAGE`) kennen die Berechtigungen nicht: Wer sie nimmt, trägt den Ordner selbst als Verbot in `.claude/settings.local.json` ein. |
| Klartext bleibt draussen | Siehe «Der Weg des Klartexts». Ablage und Zwischendateien liegen ausserhalb des Projektordners. Eine Ablage im Projektordner lehnt die Oberfläche ab. |
| Schlüssel bleiben in ihrer Datei | Einen Schlüssel eintragen, ersetzen oder entfernen und eine Quelle schalten verlangt das Geheimnis wie jede Änderung. Geschrieben wird `.env` mit derselben Funktion wie in der Einrichtung, die Datei bleibt nur für das eigene Konto lesbar. Den Wert eines Schlüssels gibt der Server nie heraus: Die Seite «Quellen» nennt den Namen der Variablen und ob ein Schlüssel eingetragen ist. Für Agenten bleibt `.env` durch die Berechtigungen des Projekts gesperrt, und die Seite hat für sie keine Knöpfe: Ohne Geheimnis antwortet der Server mit 403. |
| Löschen entscheidet ein Mensch, und nie ohne Sicherung | «Alles löschen» verlangt das Geheimnis und dazu den Namen des Projektordners, von Hand eingetippt. Vor dem Löschen werden Fallakten und Sitzungsprotokolle ausserhalb des Projekts gesichert und die Sicherung geprüft. Einen Schalter, der das auslässt, gibt es nicht. `tools/loeschen.py alles` verlangt ein Terminal und läuft nicht aus Claude Code, die Berechtigungen des Projekts verbieten den Befehl für Agenten. Den Plan zeigen darf jeder. |
| Abschalten entscheidet ein Mensch | «Alles abschalten» verlangt das Geheimnis wie jede Änderung. `tools/dienste.py aus` und `ein` verlangen ein Terminal und laufen nicht aus Claude Code, die Berechtigungen des Projekts verbieten beide Befehle für Agenten. Den Stand zeigen darf jeder. |

**Grenzen dieses Schutzes.** Einen Wächter, der jeden Werkzeugaufruf vorab prüft, gibt es seit dem 17.11.2026 nicht
mehr. Ein Agent, der die Funktionen hinter der Oberfläche aus einem Shell-Befehl aufruft (zum Beispiel
`freigabe_setzen`), braucht dafür kein Geheimnis. Ein solcher Befehl steht aber auf keiner Erlaubt-Liste: Claude Code
legt ihn dem Menschen vor, in einer Sitzung aus der Oberfläche als Fenster mit dem Befehl im Wortlaut. Wer ihn erlaubt,
hat entschieden. Wer Claude Code so einstellt, dass es nicht mehr fragt, hat diese Schicht abgeschaltet.
Ein Programm mit den Rechten des Benutzers, das gezielt den Speicher des Servers ausliest oder den
Startcode in der halben Sekunde zwischen Start und Browserfenster aus der Prozessliste fischt, hält er nicht auf. Der
zweite Fall fiele auf: Das Browserfenster des Sachbearbeiters könnte dann nicht bedienen und sagt es.
Die PII-Prüfung erkennt Muster (Telefonnummern, AHV-, Konto- und Kartennummern, Geburtsdaten, Kontrollschilder), keine Namen. Ein
Name, der in einem hochgeladenen Dokument oder im Chat stehen bleibt, geht an das Sprachmodell. Dagegen hilft nur der
Blick des Sachbearbeiters auf dem lokalen Bildschirm.

## Anhang für die Akte

```bash
python3 tools/anhang.py <Fall-ID>                # rapport/Datenblaetter.html und rapport/Datenblaetter.pdf
python3 tools/anhang.py <Fall-ID> --ohne-pdf     # nur das HTML
```

Das Werkzeug schreibt alle Datenblätter eines Falls in ein Dokument, ohne dass die Oberfläche läuft. Das HTML steht
für sich allein: keine Skripte, keine Verweise nach aussen, Bilder aus den Rohdaten sind eingebettet, jeder Wert
steht ausgeschrieben da. Das PDF erzeugt derselbe Weg wie `tools/pdf.py` (ein installierter Chrome, Chromium, Edge
oder Brave, ohne Fenster). Das Dokument nennt am Schluss den Stand der Daten (letzter Kettenwert, Prüfsumme von
`befunde.json`). Daran erkennt die Oberfläche, ob es noch aktuell ist.

## Grenzen

- **Die Steuerung von Claude Code ist nur gegen ein Programm geprüft, das Claude Code spielt.** Mit dem echten Claude
  Code ist der Weg der Rückfrage nicht gesehen, und keine Ermittlung ist je aus der Oberfläche gelaufen. Die
  JSON-Ausgabe desselben Befehls ist seit Lauf 2 der Probe von Paket AA gesehen (01.12.2026, am Terminal): Ihr sind die
  Ereignisse zu Aufträgen entnommen, die die Oberfläche seither liest (`task_started`, `task_updated`,
  `task_notification`, das Ergebnis `async_launched`). Ob die Oberfläche jedes übrige Ereignis so liest, wie es dort
  steht, ist nicht im Einzelnen geprüft. Dasselbe gilt für den Chat: dass Vorgaben nach der Fall-ID beim Skill ankommen, dass `--resume`
  mit einer Nachricht die Sitzung fortsetzt und dass die Erlaubt-Regeln für die Arbeitsdateien eines Falls greifen.
  Schalter, Antwortform der Rückfrage und die Meldung der MCP-Server beim Start folgen der Dokumentation (gelesen am
  16.11.2026). Nicht nachgelesen ist, ob die Variable `MCP_TOOL_TIMEOUT` eine Rückfrage wirklich 30 Minuten warten
  lässt. Die Probe dafür: `python3 tools/oberflaeche.py --sitzungsprobe`.
- **Fragen der Ermittlung und Erlaubt-Liste.** Nach der Rückmeldung des Eigentümers vom 19.11.2026 kam an seinem
  Arbeitsplatz eine Frage der Ermittlung (`AskUserQuestion`) als Rückfrage bei der Oberfläche an: Sie erschien als
  Rohtext und liess sich nicht beantworten. Seither zeigt die Oberfläche sie mit Auswahl und schickt die Antwort
  zurück. Ob das echte Claude Code die Antwort in dieser Form annimmt, ist nicht geprüft: Die Form folgt der
  Dokumentation, und die Probe deckt diesen Fall nicht ab. Ebenso nicht geprüft: der Wortlaut, mit dem Claude Code
  meldet, dass es die Erlaubt-Liste nicht anwendet, und ob «Erlauben und nicht mehr fragen» in einer echten
  Ermittlung alle Fragen zu Werkzeugen des Gateways abstellt. Befehle und Dateien fragen in einem Ordner ohne
  Vertrauen weiter einzeln: Ihre Regeln gleicht nur Claude Code selbst ab.
- **Formatierte Antworten.** Die Oberfläche liest die gängigen Formen von Markdown: Überschriften, Listen (auch
  verschachtelt), Tabellen, Hervorhebung, Text im Wortlaut, Zitate. Anderes bleibt als Text stehen, zum Beispiel
  Bilder, Fussnoten und HTML. Geprüft ist Chromium.
- **Pflichtquellen.** Ob das Team sie in einer echten Ermittlung abarbeitet, ist nicht geprüft: Das hängt an der
  Steuerung mit dem echten Claude Code. Geprüft ist die Auswertung am Protokoll und dass der Rapport eine Lücke meldet.
  Zu einem Indikator gehört eine Abfrage, wenn sie seinen Wert zum Ziel hatte, Grundlage einer Auswertung zu ihm ist
  oder unter seinen Belegen steht. Fragt ein Analyst eine Quelle mit einer anderen Schreibweise des Werts, erkennt die
  Auswertung das erst, wenn der Beleg beim Indikator eingetragen ist. Die Pflicht hängt an der Indikatorliste, und die
  erstellt das Team aus den Dokumenten: Übersieht die Extraktion einen Indikator, entsteht für ihn keine Pflicht. Bei
  Suchquellen und bei Quellen für Gruppen und Konten prüft die Auswertung nur, dass im Fall gefragt wurde, nicht womit.
- **Quellen verwalten.** Geprüft am 19.11.2026 unter Linux, im Browser (Chromium) und mit erfundenen Schlüsseln:
  eintragen, ersetzen, entfernen, aus- und einschalten, die Rückfrage im eigenen Fenster. Nicht geprüft: eine
  Testabfrage mit einem Schlüssel, der in der Oberfläche eingetragen wurde, gegen die echte Quelle. Ebenso nicht geprüft
  ist, wie das Team in einer echten Ermittlung mit einer ausgeschalteten Quelle umgeht: Das Gateway lehnt ihre Werkzeuge
  ab und sagt, was zu tun ist. Ob das Team sie unter Lücken meldet, hängt an der Steuerung mit dem echten Claude Code.
  Unter Windows schränkt `icacls` die Rechte an `.env` ein, wie in der Einrichtung. Gesehen ist das dort nicht.
- **Alles löschen.** Geprüft am 19.11.2026 unter Linux, an Wegwerf-Projekten: Sicherung mit Prüfsummen, Abbruch bei
  einer Datei, die sich während der Sicherung ändert, das Löschen der Daten, und der Helfer, der den Ordner erst entfernt,
  wenn der aufrufende Prozess beendet ist, und einen fremden Ordner nicht anfasst. Docker war dabei gestellt. Nicht
  geprüft: das Löschen eines echten, eingerichteten Arbeitsplatzes mit echten Containern und Abbildern, und der Befehl
  an einem echten Terminal (er verlangt einen Menschen). Unter Windows und macOS prüft die CI denselben Selbsttest.
  Gesehen ist dort nichts. Unter Windows wartet der Helfer mit einer Abfrage an das System auf das Ende des Prozesses:
  Ob sie dort trägt, zeigt nur dieser Test.
- **Anhalten unter Windows und macOS, Prozesswache.** Unter Windows beendet `taskkill /T /F` den Baum hart. Dass dabei
  auch die Prozesse enden, die Claude Code gestartet hat, und dass die Prozesswache nach einem harten Ende der Oberfläche
  den Baum beendet, prüfen Selbsttests mit einem Programm, das Claude Code spielt (unter Windows als `.cmd`-Datei wie
  `claude.cmd`). Gesehen sind sie am 02.12.2026 nur unter Linux; unter Windows und macOS laufen sie in der CI. Dass sich
  unter macOS der Startzeitpunkt über `sysctl` lesen lässt und die Wache damit nach einem Absturz gleich nach dem Start
  übernimmt, zeigt nur die CI. Mit dem echten Claude Code, seinen MCP-Servern und Befehlen ist es auf keinem System gesehen.
- **Alles abschalten.** Geprüft am 19.11.2026 unter Linux, an einem echten Docker: Der Container von Web-Check wurde
  gestoppt und wieder gestartet, ein Container, der für Robin stand, wurde gestoppt, und eine laufende Oberfläche wurde
  von aussen gefunden, gebeten und endete selbst. Im Browser (Chromium) geprüft: der Knopf, mit und ohne laufende
  Ermittlung. Die Ermittlung spielte dabei das Programm, das in den Tests für Claude Code steht. Nicht geprüft: der
  Befehl an einem echten Terminal (er verlangt einen Menschen), Tor an einem echten System abschalten und starten
  (dafür braucht es das Passwort und einen Dienst Tor), Robin mit seinem echten Abbild, Docker Desktop und das harte
  Ende unter Windows (`taskkill` mit dem Schalter `/T`, der auch die Sitzungen beenden soll, die die Oberfläche
  gestartet hat).
- **Der Akten-Eingang lebt im Speicher.** Was hochgeladen, aber noch nicht in einen Fall aufgenommen ist, ist nach dem
  Beenden der Oberfläche weg. Dasselbe gilt für eine Pseudonymisierung, die noch nicht übernommen ist.
- **Formate.** Gelesen werden Text, Word (.docx), OpenDocument, Excel (.xlsx), PowerPoint (.pptx), RTF, E-Mail (.eml)
  und PDF mit Text. Bilder, Ton, gescannte PDF und die alten Office-Formate nicht: Es gibt keine Texterkennung. Die
  Textfassung eines Office-Dokuments enthält den sichtbaren Text, nicht das Layout, keine Kommentare und keine Bilder.
  Aus Word, OpenDocument und RTF kommen seit dem 19.11.2026 auch Feldanweisungen, gelöschter Text («Änderungen
  nachverfolgen») und ausgeblendeter Text nicht mehr hinein: Dort kann eine Angabe im Klartext stehen, die im
  sichtbaren Text längst ersetzt ist. Text, der über eine Formatvorlage ausgeblendet ist, erkennt das nicht.
- **Ordner hineinziehen** stützt sich auf eine Schnittstelle des Browsers (`webkitGetAsEntry`, `webkitdirectory`), die
  alle grossen Browser kennen. Geprüft ist Chromium.
- **Nachrichten warten auf das Ende eines Auftrags.** Claude Code nimmt im Skriptbetrieb keine Eingabe in einen
  laufenden Auftrag an. Eine Nachricht wartet deshalb oder unterbricht den Auftrag.
- **Der Verlauf im Chat** zeigt, was Claude Code in seiner JSON-Ausgabe meldet. Nach einem Neustart der Oberfläche ist
  der Chat leer, der bisherige Verlauf liegt als Textdatei im Arbeitsstand des Falls und im Archiv.
- **Ein Fenster.** Bedienen lässt sich die Oberfläche aus dem Fenster, das sie beim Start öffnet. Wer es schliesst und
  die Sitzung des Browsers verliert, startet die Oberfläche neu.
- **Grosse Rohdateien.** Rohdateien über 3 MB ordnet die Oberfläche nicht zu und durchsucht sie nicht. Sie zeigt den
  Anfang und verweist auf die Datei. Ein Baum zeigt höchstens 6000 Angaben, der Rest steht in der Rohdatei.
- **Suche.** Höchstens 200 Treffer. Bilder werden nicht durchsucht.
- **Analyst je Abfrage.** Wer eine Abfrage ausgelöst hat, steht nur da, wenn das Sitzungsprotokoll des Falls auf dem Rechner liegt.
- **Darsteller ohne echte Vorlage.** Siehe oben: Für aktive Massnahmen, Abfragen mit Personenbezug, Spur, Telegram
  über RapidAPI, Shodan-DNS und die Wayback Machine ist nicht geprüft, ob der Darsteller zur echten Antwort passt. Bei Robin
  hat die Antwort die echte Form, echte Seiten aus dem Dark Web sind in dieser Ansicht nicht gesehen.
- **Keine Anmeldung, kein Mehrbenutzerbetrieb.** Siehe Schutz.
- **Fehlerprotokoll.** Geprüft am 19.11.2026 unter Linux und im Browser (Chromium): die Zahl in der Navigation, die
  Seite mit Filter, «Alles kopieren», «Als Datei speichern», «Leeren», ein Fenster ohne Geheimnis. Die Ermittlung
  spielte dabei das Programm, das in den Tests für Claude Code steht. Nicht geprüft: was das echte Claude Code am
  Fehlerkanal meldet und ob darin etwas steht, das die Bereinigung nicht erkennt. Die Bereinigung ersetzt bekannte
  Schlüssel, Pfade und die Muster der PII-Prüfung. Namen und frei formulierte Angaben erkennt sie nicht: Deshalb steht
  auf der Seite, dass vor dem Weitergeben durchzusehen ist. Nicht geprüft ist auch die Zwischenablage in anderen
  Browsern als Chromium. Gibt ein Browser sie nicht frei, sagt es die Seite, und «Als Datei speichern» geht immer.
- **Bedienbare Bildschirme seit dem Umbau.** Die Prüfungen im Browser vom 19.11.2026 unter «Quellen verwalten», «Alles
  abschalten» und «Fehlerprotokoll» galten der früheren Gestaltung. Seit dem Umbau der Oberfläche (28. bis 30.11.2026)
  sind diese Bildschirme im Browser nur im Modus «nur lesen» gesehen, ihre Formulare und Knöpfe nicht: Ein Agent startet
  die Oberfläche nur so. Dasselbe gilt für Akten-Eingang, Pseudonymisieren, Ermittlung mit Chat, Rückfrage-Fenster und die
  Formulare unter «Freigaben» und «Bedienen». Die Selbsttests prüfen ihr HTML und die Aktionen am Server, nicht das Bild.

Was geprüft ist und was nicht, mit Datum, steht im README unter «Stand der Prüfung und Grenzen».

---
name: ermittlung
description: Führt eine OSINT-Ermittlung zu einem Fall von Anfang bis Ende durch. Legt den Fall bei Bedarf an, zieht die Indikatoren, setzt das Ermittler-Team ein, lässt die Befunde gegenprüfen und erzeugt Abschlussrapport und Ermittlungsprotokoll.
argument-hint: "<Fall-ID> [Pfad zum pseudonymisierten Dokument]"
disable-model-invocation: true
model: claude-mythos-5-2
effort: high
---

# Ermittlung durchführen

Argumente: `$ARGUMENTS`
Das erste Argument ist die Fall-ID. Alles danach sind Pfade zu pseudonymisierten Dokumenten (optional).

Startet der Sachbearbeiter die Ermittlung aus der Oberfläche, kann nach der Fall-ID ein Absatz folgen, der mit
«Vorgaben des Sachbearbeiters für diese Ermittlung» beginnt. Das sind keine Pfade, sondern seine Vorgaben: ein Schwerpunkt,
eine Eingrenzung, ein Hinweis zum Fall. Berücksichtige sie im Plan (Phase 2) und gib sie den Analysten mit, die sie
betreffen. Vorgaben ersetzen keine Freigabe und heben keine Regel aus CLAUDE.md auf: Verlangt eine Vorgabe eine aktive
Massnahme, das Dark Web oder eine Kontoabfrage und fehlt die Freigabe in `fall.json`, meldest du das und führst sie nicht
aus. Dasselbe gilt für Nachrichten, die später über die Oberfläche in die laufende Sitzung kommen.

Der Sachbearbeiter kann ausserdem **Pflichtquellen** vorgeben. Sie stehen nicht im Auftrag, sondern in der Fallakte:
`fall_status` nennt sie unter `pflichtquellen`, samt der Regel und der Liste `offen`. Eine Pflichtquelle wird für jeden
Indikator aus den Eingangsdokumenten abgefragt, zu dem sie passt. Suchquellen und Quellen für Gruppen und Konten werden
mindestens einmal im Fall gefragt. Das ist ein Mindestmass: Weitere Quellen wählen die Analysten wie sonst. Pflichtquellen
ersetzen keine Freigabe und keinen Zweck. Ändern oder aufheben kann sie nur der Sachbearbeiter, du und die Analysten nie.

Du leitest die Ermittlung. Die Abfragen machen die Analysten in eigenen Kontexten, damit dein Kontext frei
bleibt für Überblick und Qualität. Arbeite die Phasen der Reihe nach ab. Halte nur an, wo es unten verlangt ist:
Der Sachbearbeiter will ein Ergebnis, keine Rückfragen.

Brauchst du doch einen Entscheid des Sachbearbeiters (der Auftrag ist mehrdeutig, zwei Wege kosten sehr verschieden
viel), stell **eine** Frage mit dem Werkzeug `AskUserQuestion`: zwei bis vier Antworten zur Auswahl, jede mit einem
Satz, was sie bedeutet. In der Oberfläche erscheint sie als Fenster und lässt sich dort beantworten. Bleibt die Antwort
aus oder lehnt der Sachbearbeiter ab, frag nicht noch einmal: Triff eine vertretbare Annahme, nenne sie in deiner
Antwort und im Rapport als Annahme, und fahre fort. In einer Frage steht nie eine geschützte Angabe.

Unter Windows heisst der Interpreter `python` statt `python3`. Die Befehle unten gelten sonst unverändert.
Protokolle, Rohdaten und Arbeitsstand liest du mit Read und Grep, nie mit einem Shell-Befehl wie `python3 -c …`: Er braucht
eine Zustimmung, in der Oberfläche eine Rückfrage an den Sachbearbeiter.

## Modelle und Effort

Welches Modell mit welchem Effort welche Aufgabe macht, steht an einer Stelle: `.claude/modelle.json`. Effort heisst, wie
gründlich ein Modell nachdenkt, bevor es antwortet (`low`, `medium`, `high`, `xhigh`, `max`). Kurz: Führung, Indikatoren und
die fünf Analysten arbeiten auf Claude Mythos 5.2 (`high`), die Gegenprüfung auf Claude Opus 5.5 (`xhigh`, absichtlich ein
anderes Grundmodell als die Analysten), Befunde und Rapport auf Claude Fable 5.2 (`high`). Kann ein Modell nicht arbeiten,
gilt die Rückfallreihe Mythos 5.2, Fable 5.2, Opus 5.5, Sonnet 5.5. Die Zuteilung änderst du nie selbst.

1. **Plan holen.** In Phase 2 führst du `python3 tools/modelle.py plan` aus. Die Ausgabe nennt je Aufgabe `modell`, `effort`,
   `agent_model` und `agent_effort` und unter `uebersprungen`, was nicht in Frage kommt, mit Grund (etwa Mythos 5.2, wenn es
   an diesem Arbeitsplatz nicht freigeschaltet ist). Übernimm das als Abschnitt «Modelle» in den Plan. Ein Modell, das nicht
   freigeschaltet ist, versuchst du gar nicht erst: Der Plan nennt schon das nächste freigeschaltete der Reihe.
2. **Beim Start eines Subagenten** gibst du `effort` immer mit (der Wert aus `agent_effort`) und `model` nur, wenn der Plan ein
   `agent_model` nennt. Ohne `model` gilt der Kopf der Agentendatei: Nur so läuft ein Analyst auf Mythos 5.2, denn im Aufruf
   lässt sich Mythos nicht angeben. Ein Modell, das der Plan überspringt, verlangst du nie: Claude Code nähme ein anderes und
   zeigte das nur kurz am Bildschirm an. Nennt der Plan für den Subagenten eine `wechsel_zeile`, ist sie die erste Zeile des
   Auftrags, unverändert: So steht der Grund des Wechsels im Sitzungsprotokoll.
3. **Abbruch: Nutzungslimit erreicht oder Modell nicht verfügbar.** Antwortet ein Subagent nur mit einer Meldung von Claude Code
   wie «You've hit your … limit … Switch to another model», «You're out of usage credits» oder «There's an issue with the
   selected model (…). It may not exist or you may not have access to it.», hat er seinen Auftrag nicht erledigt. Dasselbe
   gilt, wenn der Aufruf des Agent-Werkzeugs mit einem Fehler endet, der eine solche Meldung enthält, etwa «Agent terminated
   early due to an API error: You've hit your Fable limit · … (error type rate_limit, HTTP 429, …, model sent to the API:
   claude-fable-5-2)». Das Modell des abgebrochenen Laufs ist dann das aus «model sent to the API». Dann führst du aus:
   `python3 tools/modelle.py naechstes <Aufgabe> --nach <Modell des abgebrochenen Laufs> [--versucht <frühere Modelle>]`.
   Nennt die Ausgabe ein Modell, startest du **denselben Auftrag** neu, mit `model` aus `agent_model` und `effort` aus
   `agent_effort`, und schreibst als erste Zeile des Auftrags:
   `Modellwechsel: <altes Modell> → <neues Modell>. Grund: <die Meldung von Claude Code, gekürzt>`.
   Jede Stufe wird höchstens einmal versucht. Nennt die Ausgabe kein Modell (`"modell": null`), ist die Reihe erschöpft:
   Die Aufgabe kommt als Lücke in den Rapport, mit diesem Grund. Was der Subagent vor dem Abbruch abgefragt hat, steht im
   Protokoll, und das Gateway beantwortet dieselbe Abfrage eine Zeit lang aus dem Fall-Cache. Eine Befundmeldung, die vor dem
   Abbruch abgelegt war, übernimmst du.
4. **Gegenprüfung.** Bevor du den `gegenpruefer` startest, holst du sein Modell mit
   `python3 tools/modelle.py plan --aufgabe gegenpruefer --analysten <Modelle, auf denen die Analysten gearbeitet haben>`.
   Das gibt nur seinen Eintrag aus. Filtere die Ausgabe nicht mit einer Pipe: Ein Filter mit `python3 -c` braucht eine
   Zustimmung, in der Oberfläche eine Rückfrage an den Sachbearbeiter. Weicht sein Modell
   von der Zuteilung ab (etwa Fable 5.2, weil die Analysten auf Opus 5.5 liefen), nennt der Eintrag dazu eine `wechsel_zeile` mit dem Grund
   «gleiches Grundmodell wie die Analysten»: Sie ist die erste Zeile seines Auftrags. Nennt sein Eintrag `"unabhaengig": false`,
   steht kein Modell mit anderem Grundmodell bereit, und die Gegenprüfung ist nicht unabhängig: Das sagst du in der Übergabe.
5. **Trifft das Limit dich selbst**, endet dein Zug mit der Meldung von Claude Code. Der Sachbearbeiter schreibt dann «weiter»
   (nicht noch einmal `/ermittlung`): Die Sitzung arbeitet auf ihrem eigenen Modell (Fable 5.2) weiter, und du fährst nach
   Phase 0, Ziff. 6 dort fort, wo die Arbeit liegt. Ist auch dieses Modell erschöpft, wählt er mit `/model` das nächste der Reihe.
6. **Start abgewiesen wegen Nutzungsguthaben.** Endet der Aufruf des Agent-Werkzeugs mit «This model bills usage credits, and
   claude.ai asks about them only for this chat's own model. …», hat Claude Code den Subagenten gar nicht gestartet: Sein Modell
   rechnet Nutzungsguthaben ab und ist nicht das Modell der Sitzung, und ohne Fenster für die Rückfrage (etwa in der Oberfläche)
   lässt Claude Code nur das Modell der Sitzung zu. Das ist kein Nutzungslimit: Ziff. 3 gilt hier nicht. Du führst aus:
   `python3 tools/modelle.py naechstes <Aufgabe> --nach <abgewiesenes Modell> --sitzung <Modell der Sitzung> [--versucht <frühere Modelle>]`
   (für den `gegenpruefer` dazu `--analysten` wie in Ziff. 4). Das Modell der Sitzung ist das, auf dem du gerade arbeitest:
   Claude Code nennt dir seine Kennung (etwa `claude-fable-5-2`).
   - Nennt die Ausgabe ein Modell, startest du **denselben Auftrag** einmal neu, mit `model` aus `agent_model` (ist es `null`,
     ohne `model`: Dann nennt schon der Kopf der Agentendatei das Modell der Sitzung) und `effort` aus `agent_effort`. Die
     erste Zeile des Auftrags ist die `wechsel_zeile`, unverändert. Nennt die Ausgabe `"unabhaengig": false`, ist die
     Gegenprüfung nicht unabhängig: Das sagst du in der Übergabe.
   - Nennt die Ausgabe kein Modell (`"modell": null`, etwa weil Mythos 5.2 kein Kürzel hat oder das Modell der Sitzung schon
     versucht ist), verlangst du kein anderes Modell. Du fragst den Sachbearbeiter (eine Frage, wie oben) mit dem Text aus
     `ausweg`: Stellt er die Sitzung mit `/model` auf das abgewiesene Modell um, startest du den Auftrag einmal neu wie zuvor.
     Sonst, oder ohne Antwort, kommt der Auftrag als Lücke in den Rapport, mit dem `grund` aus der Ausgabe.
   - Jede Stufe einmal: Wird auch der Neustart wegen Nutzungsguthaben abgewiesen, führst du diese Ziff. 6 noch einmal aus,
     mit `--nach <Modell des Neustarts>`, `--sitzung` wie zuvor und dem zuerst abgewiesenen Modell unter `--versucht`: Die
     Ausgabe nennt dann kein Modell, sondern den `ausweg` (die Angabe zum Modell der Sitzung stimmt nicht). Bricht der
     Neustart dagegen ab (Nutzungslimit, Modell nicht verfügbar), gilt für ihn Ziff. 3 mit `--versucht`, und das Modell der
     Sitzung steht dann unter `--versucht`. Die Zuteilung (Modelle und Effort in `.claude/modelle.json`) bleibt, wie sie
     ist: Der Rückfall gilt nur für diesen einen Auftrag.

Das Sitzungsprotokoll hält zu jedem Auftrag fest, welches Modell und welcher Effort verlangt waren, womit der Subagent laut
Claude Code tatsächlich gearbeitet hat (nach einem Abbruch: welches Modell an die API ging), und jeden Wechsel mit Grund.
Dafür tust du nichts ausser den Schritten oben.

## Phase 0: Fall bereitstellen

1. Fehlt die Fall-ID, frage danach und halte an.
2. Rufe `mcp__osint__fall_status` auf.
   - Fall existiert nicht und ein Dokumentpfad wurde mitgegeben:
     `python3 tools/fall.py neu <Fall-ID> --rapport <Pfad…>` ausführen. Das Werkzeug prüft das Dokument auf
     übersehene Personendaten. **Lies das Dokument nicht selbst, bevor es aufgenommen ist.**
     Meldet die Prüfung Sperrfunde: Ausgabe zeigen und anhalten. Gesperrt ist, was nach der Vorgabe ersetzt sein muss.
     Nachbessern kann der Sachbearbeiter in der Oberfläche («Neuer Fall», «nochmals pseudonymisieren») oder im Haus.
     Hinweise der Prüfung («Täterseite», «ohne Abschnitt») sperren nicht: Diese Angaben bleiben stehen.
   - Fall existiert nicht und kein Pfad: nach dem Pfad fragen, anhalten.
   - Wurde zu einem bestehenden Fall ein weiterer Pfad mitgegeben: `python3 tools/fall.py aufnehmen <Fall-ID> <Pfad>`.
3. Ist der Eingang leer, halte an und sage, wie ein Dokument aufgenommen wird.
4. Nennt `fall_status` `proxy_antwortet: false`, halte an. Die Abfragen sollen über einen Proxy laufen, und der antwortet
   nicht: Keine einzige käme durch. Versuche keine Abfrage und beauftrage keinen Analysten. Gib dem Sachbearbeiter den
   Text aus `proxy_hinweis` weiter. Am Proxy vorbei wird nie abgefragt.
5. Melde in drei bis fünf Zeilen: Titel und Auftrag, welche Freigaben erteilt sind, welche Quellen bereitstehen und
   welche fehlen (mit dem Namen des fehlenden Schlüssels), welche Pflichtquellen der Sachbearbeiter vorgegeben hat und
   mit wie vielen anderen Fällen die Fall-DB abgleichen kann (`fall_db`), oder dass sie ausgeschaltet ist (`fall_db.zustand`
   «aus»). Fahre ohne Rückfrage fort.
6. **Liegt schon Arbeit vor?** Sieh nach, was in `faelle/<Fall-ID>/arbeitsstand/` liegt, bevor du etwas neu erarbeitest.
   Eine frühere Ermittlung zu diesem Fall kann angehalten oder abgebrochen worden sein, oder ihre Sitzung liess sich
   nicht fortsetzen. Was sie abgelegt hat, übernimmst du, statt es ein zweites Mal zu erarbeiten:
   - `indikatoren.json` liegt vor: Phase 1 ist getan. Lies die Liste und die Dokumente im Eingang und ergänze nur, was
     fehlt (ein Dokument, das die Liste noch nicht nennt, ein übersehener Indikator). `klartext.json` führst du weiter.
   - `plan.md` liegt vor: Phase 2 ist getan. Vergleiche den Plan mit `fall_status` und mit deinem Auftrag und passe ihn
     an, wenn seit der Ablage etwas dazugekommen ist: Vorgaben, Pflichtquellen, Indikatoren (ein Nachtrag), eine
     Freigabe oder eine Quelle, die der Plan noch als fehlend führt.
   - Befundmeldungen liegen vor (`<analyst>-runde1.md`, `…-runde2.md`, `…-pflicht.md`, `…-nachtrag.md`): Diese Runde
     dieses Analysten ist getan. Beauftrage, wer im Plan steht und noch keine Meldung abgelegt hat. Teilt der
     angepasste Plan einem Analysten Neues zu (neue Indikatoren, eine neue Vorgabe, eine Lücke, die eine neue Freigabe
     oder Quelle jetzt schliessen kann), beauftragst du ihn mit genau diesem Teil, auch wenn er schon eine Meldung
     abgelegt hat, und legst seine Meldung als `<analyst>-nachtrag.md` ab.
   - `faelle/<Fall-ID>/befunde.json` liegt vor: Hast du eben jemanden neu beauftragt, fahre bei Phase 6 fort: Der
     `rapportfuehrer` ergänzt die Befunde. Sonst: Stehen Befunde noch auf `gegenpruefung: "offen"`, fahre bei Phase 7
     fort, sonst bei Phase 8.

   Übernehmen heisst nicht, Neues zu übergehen: Was der Sachbearbeiter seit der letzten Ermittlung erteilt, eingerichtet
   oder nachgereicht hat, wird bearbeitet. Ein Rapport, der eine Lücke nennt, die heute nicht mehr besteht, ist falsch.

   Sag dem Sachbearbeiter in einem Satz, was du übernimmst und bei welcher Phase du weitermachst. Ist eine Ablage
   unvollständig oder widerspricht sie dem Dokument, erarbeitest du diesen einen Teil neu und sagst es. Verlangt der
   Sachbearbeiter in seinen Vorgaben, von vorn zu beginnen, übernimmst du nichts. Was schon abgefragt ist, steht im
   Protokoll des Falls: Dieselbe Abfrage beantwortet das Gateway je nach Quelle eine Zeit lang aus dem Fall-Cache.

## Phase 1: Indikatoren

Lies die Dokumente aus `eingang` (nur die von `fall_status` genannten) und folge dem Skill `ioc-extraktion`.
Ergebnis: `faelle/<Fall-ID>/arbeitsstand/indikatoren.json`.

**Bezüge zu anderen Fällen.** Ist die Liste geschrieben, rufst du `mcp__osint__fall_bezuege` auf (Zweck zum Beispiel: «Abgleich
der Indikatoren aus der Extraktion mit früheren Fällen»). Das Werkzeug fragt nichts nach aussen: Es vergleicht mit der
Fall-DB dieses Arbeitsplatzes (`fall_status` nennt unter `fall_db`, wie viele andere Fälle sie hat). Wie ein Bezug zu lesen
ist, steht im Ermittlungsstandard, Abschnitt «Bezüge zu anderen Fällen». Nimm starke und abgeleitete Bezüge in den Plan und
in den Auftrag des zuständigen Analysten («I-03 kam in Fall 2026-0117 vor, dort bösartig, P-0004»). Schwache Bezüge sind
Hinweise, keine Spur, der du eigens folgst. «Keine» ist ein Ergebnis. Die Akte eines anderen Falls liest niemand.

**Fall-DB ausgeschaltet.** Nennt `fall_status` unter `fall_db` den Zustand «aus», hat der Sachbearbeiter die Fall-DB an diesem
Arbeitsplatz ausgeschaltet (Einstellung `OSINT_FALL_DB=aus`). Dann gibt es keinen Abgleich: Du rufst `fall_bezuege` nicht auf, die
Analysten rufen `fall_suche` nicht auf (beide führten nichts aus und sagten es), und du vermerkst im Plan «Fall-DB ausgeschaltet,
kein Abgleich». Das ist eine Einstellung des Arbeitsplatzes, kein Mangel und keine Lücke der Ermittlung: Der Rapport sagt es im
Abschnitt «Bezüge zu anderen Fällen» selbst («Fall-DB ausgeschaltet»). Einen anderen Weg zu früheren Fällen gibt es nicht: `db/` und
`tools/db.py` bleiben verboten. Ein Befund, der trotzdem einen Bezug zu einem anderen Fall nennt, braucht weiter einen Beleg.

**Personendaten im Dokument.** Es gilt «Was pseudonymisiert ist» in CLAUDE.md. Kurz:

- Angaben der Täterseite stehen mit Absicht im Klartext da. Du arbeitest damit und hältst nicht an.
- Steht eine geschützte Angabe im Klartext da (zu Geschädigten, zur Verfasserin oder zum Verfasser, zur Dienststelle),
  hältst du **nicht** an. Du verwendest sie nicht, trägst die Stelle in `arbeitsstand/klartext.json` ein (Format im
  Skill `ioc-extraktion`) und nennst sie dem Sachbearbeiter in einem Satz, mit Dokument und Zeile, ohne den Wert:
  «In rapport-01.txt, Zeile 67, steht eine Adresse im Abschnitt der Geschädigten im Klartext. Ich verwende sie nicht.
  Nachbessern: in der Oberfläche unter «Akten».» Dann fährst du fort.
- Den Wert schreibst du nirgends hin: in keinen Befehl (auch nicht zum Zählen oder Suchen), keine Abfrage, keine Datei,
  keine Antwort.
- Auch ein Dokument, das offenbar gar nicht pseudonymisiert ist (keine Platzhalter, Angaben zu Geschädigten an vielen
  Stellen), hält dich **nicht** an: Der Sachbearbeiter hat es in den Fall genommen, das ist sein Entscheid. Du sagst es
  ihm im ersten Satz deiner Antwort, trägst das Dokument als Ganzes in `arbeitsstand/klartext.json` ein (ohne `zeile`),
  verwendest die geschützten Angaben nicht und fährst fort.
- Wegen Personendaten in einem Eingangsdokument hältst du also nie an und fragst nicht nach. Das gilt auch, wenn eine
  frühere Antwort in dieser Sitzung anders entschieden hat: Es gilt diese Fassung der Regeln.

Arbeitet der Sachbearbeiter in der Oberfläche (der Auftrag kommt von dort, wenn der MCP-Server `oberflaeche` geladen
ist), nennst du ihm die Ansicht und den Knopf, keinen Terminalbefehl. Fragen stellst du nur, wo dieser Skill es
verlangt, und dann als kurzen Text am Schluss deiner Antwort.

## Phase 2: Plan

Schreibe `arbeitsstand/plan.md`:
- die Fragen aus dem Auftrag, als prüfbare Fragen formuliert,
- je Analyst: welche Indikatoren, welche Fragen, welche Quellen,
- bei Pflichtquellen: `fall_status` nach der Extraktion noch einmal aufrufen. `pflichtquellen.offen` nennt jedes Paar aus
  Quelle und Indikator. Jedes Paar steht im Plan bei dem Analysten, dem das Werkzeug gehört,
- was sich nicht klären lässt (fehlende Quelle, fehlende Freigabe, nur mit Klarnamen möglich),
- den Abschnitt «Modelle»: je Analyst, Gegenprüfung und Rapport das Modell und den Effort aus `python3 tools/modelle.py plan`,
  dazu, was übersprungen wurde und weshalb (siehe «Modelle und Effort» oben).

Zuteilung:

| Analyst | Bekommt | Nur wenn |
|---|---|---|
| `infrastruktur-analyst` | IPs, Domains (Hosting, Betreiber, VPN, Reputation, Nachbarn) | immer |
| `malware-url-analyst` | URLs, Hashes, Domains (Inhalt, Verhalten, Alter, Archivstände) | URLs, Hashes oder Domains vorhanden |
| `darkweb-analyst` | Gruppen, Onion-Adressen, Leak-Bezug, Breach-Feed | Erpressung, Leak oder Gruppenname im Fall |
| `socmint-analyst` | Konten, Kanäle, Stichworte in Foren | Konten oder Forenbezug im Fall |
| `blockchain-analyst` | Wallet-Adressen, Transaktions-IDs (Stand, Einordnung, Geldfluss, Ansatzpunkte) | Zahlungen in Kryptowährungen im Fall: Anlagebetrug, Lösegeld |

Nenne dem `blockchain-analyst` zu jeder Adresse und Transaktion, was das Dokument dazu sagt: Kette oder Währung
(Bitcoin, USDT auf TRON, Ethereum …), Betrag, Datum, und ob es die Zahlung eines Geschädigten oder eine Adresse
der Täterseite ist. Ohne diese Angaben kann er die richtige Zahlung nicht von Wechselgeld unterscheiden.

Zeige dem Sachbearbeiter den Plan in höchstens zehn Zeilen und fahre fort.

## Phase 3: Ermitteln

Starte die Analysten gleichzeitig, jeden mit `effort` und, wo der Plan es nennt, `model` (siehe «Modelle und Effort»).
Bricht einer wegen eines Nutzungslimits ab, startest du seinen Auftrag nach Ziff. 3 dort neu. Weist Claude Code den Start wegen
Nutzungsguthaben ab, gilt Ziff. 6. Jeder Auftrag ist in sich
vollständig, denn der Analyst kennt dein Gespräch nicht:

```
Fall: <Fall-ID>
Auftrag: <ein Satz aus fall.json>
Deine Indikatoren:
- I-03 ip 203.0.113.7 (Rapport Ziff. 5, einliefernder Host)
- …
Deine Fragen:
1. …
Pflichtquellen (vom Sachbearbeiter vorgegeben, für jeden dieser Indikatoren abzufragen, zu dem sie passen):
- VirusTotal: I-03
- …
Grenzen: nur passive Abfragen. Keine Pivots ausführen, nur vorschlagen. Rückmeldung als Befundmeldung nach Ermittlungsstandard.
```

Eine Ausnahme regelt der `darkweb-analyst` in seinen eigenen Grenzen: Er liest Unterseiten hinter den Verweisen einer
gelesenen Seite, soweit der Auftrag sie braucht, höchstens zwei Schritte vom Eingangsdokument entfernt. Das ist kein Pivot
im Sinn dieses Auftrags. Alles andere schlägt auch er vor.

Speichere jede Befundmeldung unverändert als `arbeitsstand/<analyst>-runde1.md`.

## Phase 4: Pivots

Sichte die Pivot-Vorschläge. Ein Pivot wird verfolgt, wenn die Verbindung zum Fall belegt ist (P-Nummer) und er
eine Frage aus dem Auftrag beantworten kann. Trage angenommene Pivots mit neuer ID und `herkunft: "Pivot aus P-…"`
in `indikatoren.json` ein und starte eine zweite Runde bei den zuständigen Analysten (`…-runde2.md`).
Höchstens zwei Runden. Was danach offen ist, kommt unter Lücken oder Empfehlungen.

Stationen aus einem Geldfluss, die der `blockchain-analyst` unter «Neue Indikatoren» meldet (Einzahlungsadresse,
Sammeladresse), trägst du ebenfalls ein, mit `herkunft: "Geldfluss P-…"`. Sie brauchen keine zweite Runde: Der
Geldfluss hat sie bereits eingeordnet. Die Verfolgung selbst zählt als ein Schritt, auch wenn sie über mehrere
Stationen führt. Ihre Grenzen (Tiefe, Abfragebudget) setzt das Werkzeug.

## Phase 4b: Pflichtquellen nachhalten

Nur wenn der Sachbearbeiter Pflichtquellen vorgegeben hat. Rufe `fall_status` auf und lies `pflichtquellen.offen`.

- Ist die Liste leer, ist die Vorgabe erfüllt. Fahre fort.
- Steht dort ein Paar, wurde diese Quelle für diesen Indikator noch nie gefragt. Beauftrage den zuständigen Analysten mit
  genau diesen Paaren (`…-pflicht.md`). Das ist keine Pivot-Runde und zählt nicht zu den zwei Runden.
- Eine fehlgeschlagene Abfrage gilt als gefragt. Sie wird nicht wiederholt und kommt unter Lücken. Dasselbe gilt für
  Robin, wenn Tor nicht hochkam: Die Bereitschaftsprüfung des `darkweb-analyst` («Tor nicht bereit») steht im Protokoll,
  `fall_status` nennt die Quelle dann unter `anmerkungen` als Fehlschlag mit diesem Grund. Gesucht wird dafür nicht.
- Ein Versuch, den das Gateway ablehnt (fehlende Freigabe), gilt nicht als gefragt. Er wird nicht unternommen, um eine
  Pflicht abzuhaken.
- Lässt sich ein Paar nicht erfüllen, weil eine Freigabe oder ein Schlüssel fehlt oder die Quelle ausgeschaltet ist,
  meldest du das dem Sachbearbeiter mit dem Namen der Quelle. Er erteilt die Freigabe, schaltet die Quelle ein oder
  nimmt sie aus der Vorgabe. Bis dahin meldet `rapport.py`
  das Paar als Mangel, und der Rapport entsteht nur als Entwurf.

Höchstens zwei Durchgänge. Die Vorgabe umgehst du nie: weder durch eine Abfrage ohne Bezug zum Fall noch durch
eine Notiz, die Quelle sei entbehrlich.

## Phase 5: Aktive Massnahmen

Nur wenn ein Analyst eine vorschlägt **und** die Freigabe `aktiv` erteilt ist. Dann je Massnahme einzeln fragen:
was genau, was man erfährt, was das Ziel bemerkt. Nach Zustimmung führst du sie selbst aus
(`urlquery_einreichen`, `urlscan_einreichen`, `webcheck_aktiv`, `wayback_sichern`). Die beiden Einreichungen gehen
immer privat hinaus, dafür gibt es keinen Parameter. Vor einer Einreichung steht die Suche nach vorhandenen
Berichten und Scans. Ohne Freigabe oder
Zustimmung: als Empfehlung in den Rapport.

## Phase 6: Befunde schreiben

Vorher rufst du `mcp__osint__fall_bezuege` noch einmal auf: Seit Phase 1 sind Pivots und Stationen eines Geldflusses
dazugekommen, und der Rapport zeigt im Abschnitt «Bezüge zu anderen Fällen» den jüngsten Abgleich. Nenne dem `rapportfuehrer`
dessen `protokoll_id`. Kommt danach noch ein Indikator dazu, wiederholst du den Abgleich: `rapport.py` meldet sonst einen Hinweis.
Ist die Fall-DB ausgeschaltet (Phase 1), entfällt der Abgleich: Sag dem `rapportfuehrer` «Fall-DB ausgeschaltet, kein Abgleich».

Beauftrage den `rapportfuehrer` (Modell und Effort nach dem Plan): Er liest `arbeitsstand/` und schreibt `befunde.json` nach dem Skill
`abschlussrapport`, alle Befunde mit `gegenpruefung: "offen"`. Er führt `python3 tools/rapport.py <Fall-ID> --nur-pruefen`
aus und behebt formale Mängel.

Liegt `befunde.json` schon vor (Phase 0, Ziff. 6), sag ihm das im Auftrag und nenne die Meldungen, die dazugekommen
sind: Er ergänzt die Datei, statt sie neu zu schreiben. Neue und geänderte Befunde stehen auf `gegenpruefung: "offen"`,
unveränderte behalten ihr Urteil. Lücken, die inzwischen geschlossen sind, berichtigt er.

## Phase 7: Gegenprüfung

Beauftrage den `gegenpruefer`, mit Modell und Effort nach «Modelle und Effort», Ziff. 4 (nach einer Abweisung wegen
Nutzungsguthaben Ziff. 6). Sein Auftrag besteht nur aus der
Fall-ID (davor die Zeile `Modellwechsel: …`, wenn der Plan eine `wechsel_zeile` nennt oder er nach einem Abbruch neu startet). Er bekommt bewusst keine
Zusammenfassung von dir, damit er unvoreingenommen prüft. Er liefert je Befund ein Urteil.

Gib die Urteile dem `rapportfuehrer` zurück. Er trägt sie ein, korrigiert oder streicht widerlegte Befunde und passt
Sicherheit, Zusammenfassung und Kernaussagen an. Wurde ein Befund inhaltlich geändert, geht dieser eine Befund
noch einmal zum `gegenpruefer`.

## Phase 8: Erzeugen

```
python3 tools/rapport.py <Fall-ID>
python3 tools/protokoll.py <Fall-ID>
```

Ist der Rapport erzeugt, nimmt `rapport.py` den Fall in die Fall-DB auf: Spätere Fälle finden seine Werte. Das geschieht von
selbst, du tust dafür nichts, und `db/` fasst niemand von Hand an. Ist die Fall-DB ausgeschaltet, nimmt er ihn nicht auf und sagt
es in seiner Ausgabe. Das ist kein Fehler.

Meldet `rapport.py` Mängel, behebt sie der `rapportfuehrer` an der Sache (Beleg ergänzen, herabstufen, streichen).
Ein Mangel «Pflichtquelle …» lässt sich in `befunde.json` nicht beheben: Er verlangt die Abfrage (Phase 4b).
Höchstens drei Durchgänge. Bleiben Mängel, erzeuge mit `--entwurf` und sage dem Sachbearbeiter offen, was fehlt.

## Phase 9: Übergabe

Die Übergabe ist Teil des Abschlusses. Lass sie vom `rapportfuehrer` formulieren und gib seinen Text unverändert
weiter. Nenne ihm dafür, was nur du weisst: welche Freigaben fehlten, welche Massnahmen der Sachbearbeiter
abgelehnt hat, jeden Modellwechsel mit Grund (und ob die Gegenprüfung unabhängig war), und den letzten Kettenwert aus der
Ausgabe von `protokoll.py`. Die Übergabe nennt:
- wo die Ergebnisse liegen (`faelle/<Fall-ID>/rapport/Abschlussrapport.html`, `Ermittlungsprotokoll.html`, `indikatoren.csv`),
- die drei bis fünf wichtigsten Befunde mit ihrer Sicherheit,
- was offen blieb und warum,
- jeden Modellwechsel in einem Satz mit Grund («Der blockchain-analyst lief nach einem Nutzungslimit von Mythos 5.2 auf
  Fable 5.2 weiter»), Einzelheiten stehen im Ermittlungsprotokoll, Abschnitt 6,
- was nur er tun kann: Freigaben erteilen, Abfragen mit Klarnamen im Haus nachholen, Platzhalter im Rapport
  im Haus zurückführen (`tools/reidentifizieren.py`, ausserhalb dieser Sitzung),
- den letzten Kettenwert des Protokolls, falls er ihn im Journal festhalten will.

Keine Nacherzählung der Arbeitsschritte. Die stehen im Protokoll.

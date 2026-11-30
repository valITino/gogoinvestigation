#!/usr/bin/env python3
"""Den Arbeitsplatz von diesem Rechner entfernen: zeigen, was dazugehört, und alles löschen oder vollständig deinstallieren.

    python3 tools/loeschen.py                             zeigt, was «Alles löschen» entfernen würde und was bleibt. Ändert nichts
    python3 tools/loeschen.py alles                       löscht den Arbeitsplatz. Sichert vorher die Fallakten und fragt nach
    python3 tools/loeschen.py alles --sicherung <Ordner>  legt die Sicherung in diesen Ordner (Vorgabe: OSINT-Sicherung im Benutzerordner)
    python3 tools/loeschen.py deinstallieren              zeigt, was «Vollständig deinstallieren» entfernen würde und was bleibt. Ändert nichts
    python3 tools/loeschen.py deinstallieren jetzt        deinstalliert vollständig (dasselbe: ./setup.sh --deinstallieren, unter Windows
                                                          .\\setup.cmd --deinstallieren). Sichert vorher und fragt nach, wie «alles»

«Vollständig deinstallieren» tut alles, was «alles» tut, und dazu:

  - Bei Docker: auch die Volumes ohne Namen, die in den Containern von Web-Check und Robin hingen, das Netz, das Docker Compose
    für Web-Check angelegt hat (nur, wenn Web-Check daran hängt und kein fremder Container), und übrig gebliebene Container der
    Prüfung von Robin. Erkannt an Name, Label und den eigenen Containern, nie über einen Sammelbefehl: Was nicht nachweislich
    zum Arbeitsplatz gehört, bleibt.
  - Claude Code: die Gesprächsverläufe, die es zu diesem Projektordner führt, sein Eintrag zu diesem Ordner in ~/.claude.json
    und seine Zeilen im Verlauf der Eingaben. Alles davon kommt vorher in ein zweites geprüftes Archiv im Ordner der Sicherung.
  - Was die Einrichtung im System installiert hat, aber nur, was im Verzeichnis der Installationen steht (tools/verzeichnis.py):
    Pakete, ein Snap, Dienste, die Aufnahme in die Gruppe docker, Claude Code. Ein Paket bleibt, wenn die Paketverwaltung beim
    Entfernen etwas Fremdes mitnähme, Docker bleibt, solange es Container, Abbilder oder Volumes anderer Herkunft gibt, und
    Claude Code bleibt, solange es Verläufe zu anderen Ordnern führt. Alles bleibt, wenn ein weiterer Arbeitsplatz auf diesem
    Rechner eingerichtet ist. Zuletzt verschwindet das Verzeichnis selbst.
  - Der Bericht nennt jeden Ort, der bleibt, mit dem Befehl, mit dem es von Hand ginge.

Am Terminal fragt es einmal nach dem Passwort (sudo), wenn es für das System eines braucht. In der Oberfläche fragt es nie
danach: Was ein Passwort bräuchte, bleibt dort und steht im Bericht.

Was «alles» tut, in dieser Reihenfolge:

  1. Der Bericht wird angelegt, im Ordner der Sicherung. Lässt er sich nicht schreiben, geschieht nichts.
  2. Was läuft, wird beendet: die Oberfläche samt laufender Ermittlung, Robin und Web-Check.
  3. Die Fallakten, die Sitzungsprotokolle und die Fall-DB (db/) werden gesichert: ein Archiv ausserhalb des Projekts, mit der
     Prüfsumme jeder Datei. Das Archiv wird geprüft, bevor irgendetwas gelöscht wird. Scheitert die Sicherung, bleibt alles, wie es ist.
  4. Gelöscht werden: die Schlüsseldatei, Fallakten, Sitzungsprotokolle und Fall-DB im Projekt, die Einstellungen des Arbeitsplatzes,
     die Container und Abbilder von Web-Check und Robin, und am Schluss der Projektordner selbst, mit Code und Python-Umgebung.
     Gibt es aus einer früheren Einrichtung noch das Docker-Volume, in das Robin eigene Recherchen ablegen konnte, kommt sein
     Inhalt in den Sicherungsordner, dann wird es entfernt. Nach jedem Schritt schreibt das Werkzeug den Bericht fort: Bricht
     es ab (Strg+C, ein Fehler, ein Absturz), steht dort, was schon entfernt ist, was noch offen ist und wie es weitergeht.

Was bleibt: die Sicherung der Fallakten, die Ablage des Sachbearbeiters (Klartext und Zuordnungstabellen), die
Gesprächsverläufe, die Claude Code selbst führt, und was die Einrichtung im System installiert hat (Claude Code, Docker,
Tor, ein Browser). Der Bericht am Schluss nennt jeden dieser Orte.

Es beginnt gar nicht erst, wenn in den Fallakten ein Verweis auf einen anderen Ort liegt (gelöscht würde nur er) oder
wenn die Ablage im Projektordner liegt (sie würde mit entfernt). Dann steht da, woran es liegt, und nichts ist geändert.

Fallakten und Protokolle sind Beweismittel. Einen Weg, sie ohne Sicherung zu löschen, gibt es deshalb nicht: Wer auch
die Sicherung nicht mehr braucht, entfernt sie selbst und bewusst.

«alles» und «deinstallieren jetzt» verlangen ein Terminal und laufen nicht aus Claude Code heraus: Das entscheidet ein
Mensch. Zur Bestätigung tippt er den Namen des Projektordners ein. In der Oberfläche gibt es dasselbe auf der Seite
«Arbeitsplatz», nur aus dem bedienbaren Fenster. Rückgabewert 0: erledigt. 1: Etwas liess sich nicht löschen, oder es wurde
abgebrochen, nachdem schon etwas entfernt war. 2: nicht ausgeführt (falscher Aufruf, kein Terminal, abgebrochen, bevor etwas
gelöscht war, Sicherung gescheitert).

Den Projektordner selbst entfernt ein kleiner Helfer, sobald dieses Werkzeug beendet ist: Ein Programm kann den Ordner,
aus dem es läuft, nicht auf jedem System selbst entfernen. Der Helfer prüft vorher noch einmal, dass der Ordner dieses
Projekt ist und nichts Fremdes.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway import plattform  # noqa: E402

if __name__ == "__main__":
    plattform.start(venv=False)     # nur die Standardbibliothek: Das Werkzeug läuft nie aus der Python-Umgebung, die es entfernt

from gateway.plattform import AUS, FEHLT, GUT, PY, SETUP, WINDOWS  # noqa: E402
from tools import dienste, einrichten, verzeichnis  # noqa: E402

PROJEKT = plattform.PROJEKT
Zeile = tuple[str, str, str]        # Zeichen, was, wie
ALLES, DEINSTALLIEREN = "Alles löschen", "Vollständig deinstallieren"
JETZT = "jetzt"                     # «deinstallieren jetzt» führt aus. Ohne dieses Wort zeigt «deinstallieren» nur, was geschähe
SICHERUNG = "OSINT-Sicherung"       # Vorgabe: dieser Ordner im Benutzerordner
ABLAGE = "OSINT-Ablage"             # die Vorgabe der Oberfläche für Klartext und Zuordnungstabellen. Sie bleibt immer
# Woran der Projektordner erkannt wird, bevor er entfernt wird: Diese Dateien gibt es nur hier
KENNZEICHEN = ("gateway/kern.py", "tools/loeschen.py", "tools/fall.py", ".mcp.json", ".claude/settings.json")
SCHLUESSELDATEIEN = (".env", ".env.local")
# Neben faelle/ gehört in die Sicherung: protokoll/ (die Sitzungsprotokolle aller Fälle liegen dort), intern/ (ein Ordner,
# den das Repository für eigene Unterlagen ausspart) und db/ (die Fall-DB: die Indikatoren aller Fälle für den Abgleich, samt
# Suchindex). Nichts davon steht im Repository, und alles verschwände mit dem Projektordner.
SICHERN_AUCH = ("protokoll", "intern", "db")
PLAN_SICHERN = "Fallakten, Sitzungsprotokolle und Fall-DB"      # die Zeile im Plan, die sagt, was gesichert und dann gelöscht wird
BLOCK = 1024 * 1024


class Fehler(Exception):
    """Etwas, das dem Menschen gesagt werden muss. Nach einem solchen Fehler ist nichts gelöscht."""


# --------------------------------------------------------------------------- Was dazugehört

def innerhalb(pfad: Path, ordner: Path) -> bool:
    """Liegt `pfad` in `ordner` oder ist er dieser Ordner? Beide werden vorher aufgelöst: Ein Verweis täuscht nicht."""
    try:
        Path(pfad).resolve().relative_to(Path(ordner).resolve())
    except ValueError:
        return False
    return True


def nicht_loeschbar(ordner: Path, bericht: Path | None = None) -> str:
    """Warum sich dieser Ordner nicht als Projektordner entfernen lässt. Leer, wenn nichts dagegen spricht.
    Dieselbe Prüfung macht der Helfer noch einmal, unmittelbar bevor er löscht."""
    ordner = Path(ordner)
    if not ordner.is_absolute() or ordner != ordner.resolve():
        return f"{ordner} ist kein aufgelöster, vollständiger Pfad."
    if not ordner.is_dir() or ordner.is_symlink():
        return f"{ordner} ist kein Ordner."
    if ordner.parent == ordner:
        return "Das ist die Wurzel des Dateisystems."
    fehlend = [k for k in KENNZEICHEN if not (ordner / k).is_file()]
    if fehlend:
        return f"{ordner} ist nicht der Projektordner dieses Arbeitsplatzes: {', '.join(fehlend)} fehlt."
    if innerhalb(Path.home(), ordner):
        return f"Der Benutzerordner liegt in {ordner}."
    if bericht is not None and innerhalb(bericht, ordner):
        return "Der Bericht läge im Ordner, der entfernt wird."
    return ""


def sicherungsordner(wunsch: str | os.PathLike | None, projekt: Path = PROJEKT) -> Path:
    """Wohin die Fallakten gesichert werden. Nie in den Projektordner: Der wird entfernt."""
    ordner = Path(wunsch).expanduser() if wunsch else Path.home() / SICHERUNG
    ordner = ordner if ordner.is_absolute() else Path.cwd() / ordner
    if innerhalb(ordner, projekt):
        raise Fehler(f"Die Sicherung darf nicht im Projektordner liegen ({ordner}): Er wird entfernt. Bitte einen Ordner ausserhalb angeben.")
    if ordner.exists() and not ordner.is_dir():
        raise Fehler(f"{ordner} ist kein Ordner.")
    return ordner


def ist_muster(fall: Path) -> bool:
    """Der Musterfall gehört zum Repository und ist erfunden. Er wird nicht gesichert."""
    try:
        return json.loads((fall / "fall.json").read_text(encoding="utf-8")).get("muster") is True
    except (OSError, ValueError, AttributeError):
        return False


def _zeilenzahl(datei: Path) -> int:
    try:
        with open(datei, "rb") as f:
            return sum(1 for zeile in f if zeile.strip())
    except OSError:
        return 0


def fallakten(projekt: Path = PROJEKT) -> list[dict]:
    """Die Fallakten im Projekt: je Fall die Zahl der Protokolleinträge, der Dateien und die Grösse. Titel und Inhalt
    stehen hier nicht: Der Plan wird gezeigt und in den Bericht geschrieben."""
    aus = []
    wurzel = projekt / "faelle"
    for ordner in sorted(p for p in wurzel.iterdir() if p.is_dir()) if wurzel.is_dir() else []:
        dateien = [d for d in ordner.rglob("*") if d.is_file() and not d.is_symlink()]
        aus.append({"id": ordner.name, "muster": ist_muster(ordner), "dateien": len(dateien), "bytes": sum(d.stat().st_size for d in dateien),
                    "eintraege": _zeilenzahl(ordner / "protokoll" / "abfragen.jsonl") + _zeilenzahl(ordner / "protokoll" / "extern.jsonl")})
    return aus


def zu_sichern(projekt: Path = PROJEKT) -> list[Path]:
    """Jede Datei, die Beweismittel sein kann und nicht zum Repository gehört: alle Fallakten unter faelle/ ausser dem
    Musterfall (auch lose Dateien), die Sitzungsprotokolle unter protokoll/ und, falls vorhanden, die Ordner intern/ und db/
    (Fall-DB)."""
    dateien: list[Path] = []
    wurzel = projekt / "faelle"
    if wurzel.is_dir():
        muster = [p.resolve() for p in wurzel.iterdir() if p.is_dir() and ist_muster(p)]
        dateien += [d for d in wurzel.rglob("*") if d.is_file() and not d.is_symlink() and d != wurzel / "README.md"
                    and not any(m in d.resolve().parents for m in muster)]
    for name in SICHERN_AUCH:
        if (projekt / name).is_dir():
            dateien += [d for d in (projekt / name).rglob("*") if d.is_file() and not d.is_symlink()]
    return sorted(dateien)


def verweise(projekt: Path = PROJEKT) -> list[str]:
    """Verweise in dem, was gesichert wird: die Ordner selbst (etwa faelle als Verweis auf ein anderes Laufwerk) und alles
    darin. Ein Verweis zeigt irgendwohin: Gelöscht würde nur er, und was hinter ihm liegt, bliebe an seinem Ort."""
    gefunden: list[str] = []
    for name in ("faelle", *SICHERN_AUCH):
        wurzel = projekt / name
        if plattform.ist_verweis(wurzel):
            gefunden.append(name)
        elif wurzel.is_dir():
            gefunden += [d.relative_to(projekt).as_posix() for d in wurzel.rglob("*") if plattform.ist_verweis(d)]
    return sorted(gefunden)


def ablageort(wunsch: str | os.PathLike | None = None) -> Path:
    """Wo die Ablage des Sachbearbeiters liegt, soweit dieses Werkzeug es wissen kann: die der laufenden Oberfläche
    (`wunsch`), sonst OSINT_ABLAGE, sonst die Vorgabe im Benutzerordner."""
    eigen = os.environ.get("OSINT_ABLAGE", "").strip()
    return Path(wunsch).expanduser() if wunsch else Path(eigen).expanduser() if eigen else Path.home() / ABLAGE


def hindernis(projekt: Path, ablage: Path) -> str:
    """Was dagegen spricht, diesen Arbeitsplatz zu löschen, bevor irgendetwas geschieht. Leer, wenn nichts dagegen spricht."""
    grund = nicht_loeschbar(projekt)
    if grund:
        return grund
    if innerhalb(ablage, projekt):      # sie würde mit dem Ordner entfernt, samt den Zuordnungstabellen
        return (f"Die Ablage des Sachbearbeiters liegt im Projektordner ({ablage}). Sie würde mit entfernt, samt den Zuordnungstabellen. "
                "Bitte zuerst an einen Ort ausserhalb verschieben.")
    fremd = verweise(projekt)
    if fremd:                           # die Sicherung nähme mit, was dahinter liegt, das Löschen aber nur den Verweis
        return (f"In den Fallakten liegt ein Verweis auf einen anderen Ort ({', '.join(fremd[:3])}). Bitte zuerst von Hand klären, was dahinter liegt: "
                "Gelöscht würde nur der Verweis.")
    return ""


def schluesselzahl(projekt: Path = PROJEKT) -> int:
    """Wie viele Einträge mit einem Wert die Schlüsseldateien haben. Gelesen wird nur, ob ein Wert dasteht."""
    zahl = 0
    for name in SCHLUESSELDATEIEN:
        zahl += len(einrichten.env_lesen(projekt / name))
    return zahl


def git_offen(projekt: Path = PROJEKT) -> int | None:
    """Wie viele Dateien im Projektordner verändert oder neu sind und nicht im Repository stehen (ohne das, was das
    Repository absichtlich auslässt: Fallakten, Schlüsseldatei, Python-Umgebung). None: lässt sich nicht sagen."""
    if not (projekt / ".git").exists():
        return None
    code, text = einrichten.lauf(["git", "-C", str(projekt), "status", "--porcelain", "--untracked-files=all"], 30)
    return len([z for z in text.splitlines() if z.strip()]) if code == 0 else None


def webcheck_abbild(projekt: Path = PROJEKT) -> str:
    """Das Abbild von Web-Check, wie docker-compose.yml es festlegt."""
    try:
        m = re.search(r"^\s*image:\s*(\S+)", (projekt / "docker-compose.yml").read_text(encoding="utf-8"), re.M)
    except OSError:
        return ""
    return m.group(1) if m else ""


def groesse(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / (1024 * 1024):.1f} MB".replace(".", ",")


def plan(projekt: Path = PROJEKT, sicherung: str | os.PathLike | None = None, mit_oberflaeche: bool = True, laeuft: dict | None = None,
         ablage: str | os.PathLike | None = None, deinstallieren: bool = False, interaktiv: bool = True) -> dict:
    """Was «Alles löschen» täte, ohne etwas zu ändern: für die Anzeige am Terminal und in der Oberfläche.
    `hindernis`: weshalb es gar nicht ginge (leer, wenn nichts dagegen spricht). `laeuft`: der Stand der Dienste, wenn der
    Aufrufer ihn schon kennt (dienste.stand()). Die Oberfläche fragt sich dabei nicht selbst (mit_oberflaeche=False) und
    nennt ihre eigene Ablage (`ablage`). Mit `deinstallieren` dazu, was «Vollständig deinstallieren» darüber hinaus täte, unter
    "deinstallieren", und "bleibt" nennt, was dann bleibt. `interaktiv`: Am Terminal lässt sich nach dem Passwort fragen, in der
    Oberfläche nicht."""
    projekt = Path(projekt).resolve()
    grund = hindernis(projekt, ablageort(ablage))
    try:
        ordner: Path | None = sicherungsordner(sicherung, projekt)
    except Fehler as e:
        ordner, grund = None, grund or str(e)
    akten = fallakten(projekt)
    dateien = zu_sichern(projekt)
    p = {"projekt": str(projekt), "name": projekt.name, "hindernis": grund,
         "sicherung": str(ordner) if ordner else "", "faelle": akten,
         "sichern": {"faelle": [f["id"] for f in akten if not f["muster"]], "dateien": len(dateien), "bytes": sum(d.stat().st_size for d in dateien)},
         "schluessel": schluesselzahl(projekt), "git_offen": git_offen(projekt), "laeuft": laeuft if laeuft is not None else dienste.stand(mit_oberflaeche),
         "abbilder": [a for a in (webcheck_abbild(projekt), dienste.robin_abbild()) if a],
         "bleibt": bleibt(ordner, ablage)}
    if deinstallieren:
        p["deinstallieren"] = deinstallation_plan(projekt, p["laeuft"]["docker"], interaktiv)
        p["bleibt"] = bleibt_deinstallieren(ordner, ablage, p["deinstallieren"])
    return p


def bleibt(sicherung: Path | None, ablage: str | os.PathLike | None = None) -> list[tuple[str, str]]:
    """Was nach dem Löschen auf dem Rechner bleibt, mit dem Ort. Nichts davon fasst das Werkzeug an."""
    # Ohne Angabe kennt das Werkzeug nur die Vorgabe: Wer die Oberfläche mit --ablage startet, hat die Ablage an dem dort genannten Ort
    vorgabe = "" if ablage or os.environ.get("OSINT_ABLAGE", "").strip() else " Wer die Oberfläche mit --ablage startet, hat sie am dort genannten Ort."
    konto = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    return [("Sicherung der Fallakten", str(sicherung) if sicherung else "(kein Ordner festgelegt)"),
            ("Ablage des Sachbearbeiters", f"{ablageort(ablage)} (Klartext, Zuordnungstabellen, Fehlerprotokoll).{vorgabe} Ohne die Zuordnungstabellen lassen sich "
                                           "die gesicherten Rapporte nicht mehr zurückführen"),
            ("Claude Code", f"das Programm, eure Anmeldung und seine Gesprächsverläufe ({konto / 'projects'})"),
            ("Im System installiert", "Docker, Tor, ein Browser für PDF, pdftotext: was die Einrichtung dort installiert hat, bleibt")]


def plan_zeilen(p: dict) -> list[Zeile]:
    """Der Plan in Zeilen, für das Terminal und den Bericht."""
    zeilen: list[Zeile] = []
    echt = [f for f in p["faelle"] if not f["muster"]]
    if p["sichern"]["dateien"]:
        abgefragt = sum(1 for f in echt if f["eintraege"])
        # Die Zeile nennt alles, was zu_sichern() mitnimmt, auch die Fall-DB (db/). Bis zum 30.11.2026 hiess sie «Fallakten und Sitzungsprotokolle»
        wie = (f"{len(echt)} {'Fall' if len(echt) == 1 else 'Fälle'}, davon {abgefragt} mit Abfragen" if echt else "kein Fall, aber Sitzungsprotokolle, Fall-DB oder lose Dateien")
        zeilen.append((GUT, PLAN_SICHERN, f"{wie} ({p['sichern']['dateien']} Dateien, {groesse(p['sichern']['bytes'])}): "
                                          "werden gesichert, dann aus dem Projekt gelöscht"))
        zeilen.append((GUT, "Sicherung", f"{p['sicherung']} (Archiv mit Prüfsummen, geprüft vor dem Löschen)"))
    else:
        zeilen.append((AUS, PLAN_SICHERN, "keine ausser dem Musterfall: nichts zu sichern"))
    zeilen.append((GUT, "Schlüsseldatei", f"{p['schluessel']} {'Eintrag' if p['schluessel'] == 1 else 'Einträge'}: wird gelöscht, nicht gesichert")
                  if p["schluessel"] else (AUS, "Schlüsseldatei", "kein Schlüssel eingetragen"))
    laeuft = p["laeuft"]
    offen = laeuft.get("oberflaechen")
    if offen:
        zeilen.append((GUT, "Oberfläche", f"läuft auf Port {', '.join(str(o['port']) for o in offen)}: wird beendet, laufende Ermittlungen werden angehalten"))
    docker = laeuft["docker"]
    if not docker["installiert"]:
        zeilen.append((AUS, "Docker", "nicht installiert: keine Container und Abbilder"))
    elif not docker["laeuft"]:
        zeilen.append((FEHLT, "Docker", "läuft nicht oder ist von hier nicht erreichbar: Container und Abbilder von Web-Check und Robin bleiben. "
                                        "Der Bericht nennt die Befehle dafür"))
    else:
        zeilen.append((GUT, "Web-Check und Robin", "Container werden entfernt, die Abbilder ebenso"))
        ablage = laeuft.get("robin_ablage")
        if ablage:      # ein Docker-Volume aus einer früheren Einrichtung: Dort konnte Robin eigene Recherchen ablegen, ausserhalb der Fallakte
            zeilen.append((GUT, "Ablage von Robin", f"Docker-Volume {dienste.ROBIN_VOLUME} aus einer früheren Einrichtung: "
                           + ("leer, wird entfernt" if ablage["dateien"] == 0 else "wird in die Sicherung gelegt und dann entfernt")))
    zeilen.append((GUT, "Projektordner", f"{p['projekt']}: wird am Schluss entfernt, mit Code, Einstellungen und Python-Umgebung"))
    if p["git_offen"]:
        zeilen.append((FEHLT, "Achtung", f"Im Projektordner liegen {p['git_offen']} Dateien, die verändert oder neu sind und nicht im Repository stehen. "
                                         "Sie gehen verloren"))
    elif p["git_offen"] is None:
        zeilen.append((AUS, "Eigene Dateien", "Ob im Projektordner eigene Dateien liegen, lässt sich hier nicht feststellen (kein Git-Arbeitsverzeichnis, oder "
                                              "Git antwortet nicht). Gesichert wird nur, was unter faelle/, protokoll/, intern/ und db/ liegt"))
    return zeilen


# --------------------------------------------------------------------------- Sichern

def _summe(datei: Path) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    with open(datei, "rb") as f:
        while block := f.read(BLOCK):
            h.update(block)
            n += len(block)
    return h.hexdigest(), n


LIESMICH = """Sicherung der Fallakten des OSINT-Ermittlungsarbeitsplatzes

Angelegt am {zeit} ({weg}), bevor der Arbeitsplatz von diesem Rechner entfernt wurde («Alles löschen» oder
«Vollständig deinstallieren»: Der Bericht daneben sagt, welches von beiden).
Projektordner: {projekt}

Inhalt: jede Datei unter faelle/ ausser dem erfundenen Musterfall, die Sitzungsprotokolle aller Fälle unter protokoll/
und, falls vorhanden, die Ordner intern/ und db/ (Fall-DB: die Indikatoren der Fälle für den Abgleich zwischen Fällen).
INHALT.txt nennt je Datei SHA-256, Grösse und Pfad.
Die Protokollkette jedes Falls ist unverändert: Sie lässt sich nach dem Zurückspielen prüfen.

Zurückspielen in einen neu eingerichteten Arbeitsplatz:
  1. Dieses Archiv im Projektordner entpacken. Die Ordner landen unter faelle/, protokoll/ und db/.
  2. Je Fall prüfen:  python3 tools/audit_pruefen.py <Fall-ID>
  3. Den Suchindex der Fall-DB neu aufbauen:  python3 tools/db.py neu-aufbauen

Fallakten und Protokolle sind Beweismittel. Wer diese Sicherung löscht, entscheidet das bewusst und nach den Regeln
seiner Dienststelle. Zum Zurückführen der Rapporte braucht es zusätzlich die Zuordnungstabellen aus der Ablage.
"""


def ordner_anlegen(ordner: Path) -> None:
    """Legt den Ordner für Sicherung und Bericht an. Einen neuen nur für das eigene Konto (Linux, macOS). An einem Ordner,
    den es schon gibt, ändert das Werkzeug nichts: Er gehört ihm nicht."""
    neu = not ordner.exists()
    ordner.mkdir(parents=True, exist_ok=True)
    if neu and not WINDOWS:
        os.chmod(ordner, 0o700)


def sichern(projekt: Path, ordner: Path, zeit: datetime, weg: str = "Terminal") -> dict | None:
    """Sichert die Fallakten in ein Archiv im Sicherungsordner und prüft es: Jede Datei im Archiv hat die Prüfsumme ihrer
    Quelle, und die Quelle hat sich seit dem Lesen nicht verändert. Gibt None zurück, wenn es nichts zu sichern gibt.
    Bei jedem Fehler bleibt kein halbes Archiv liegen, und es wird nichts gelöscht."""
    dateien = zu_sichern(projekt)
    fremd = verweise(projekt)
    if fremd:           # die Sicherung nähme mit, was dahinter liegt, das Löschen aber nur den Verweis
        raise Fehler(f"In den Fallakten liegt ein Verweis auf einen anderen Ort ({', '.join(fremd[:3])}). Bitte zuerst von Hand klären, was dahinter liegt.")
    if not dateien:
        return None
    try:
        ordner_anlegen(ordner)
    except OSError as e:
        raise Fehler(f"Der Ordner für die Sicherung liess sich nicht anlegen ({ordner}): {e}") from e
    archiv = ordner / f"fallakten-{zeit.strftime('%Y%m%d-%H%M%S')}.zip"
    if archiv.exists():
        raise Fehler(f"{archiv} gibt es schon. Bitte in einer Sekunde noch einmal versuchen.")
    summen: dict[str, tuple[str, int]] = {}
    try:
        # Unter Linux und macOS von Anfang an nur für das eigene Konto lesbar. Unter Windows gelten die Rechte des Ordners.
        # O_BINARY: Unter Windows verfälschte der Textmodus sonst jeden Zeilenumbruch im Archiv
        griff = os.open(archiv, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(griff, "wb") as roh, zipfile.ZipFile(roh, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
            for datei in dateien:
                name = datei.relative_to(projekt).as_posix()
                eintrag = zipfile.ZipInfo.from_file(datei, name, strict_timestamps=False)
                eintrag.compress_type = zipfile.ZIP_DEFLATED
                h, n = hashlib.sha256(), 0
                with open(datei, "rb") as quelle, z.open(eintrag, "w", force_zip64=True) as ziel:
                    while block := quelle.read(BLOCK):
                        h.update(block)
                        n += len(block)
                        ziel.write(block)
                summen[name] = (h.hexdigest(), n)
            inhalt = "".join(f"{summe}  {zahl:>12}  {name}\n" for name, (summe, zahl) in summen.items())
            z.writestr("INHALT.txt", inhalt)
            z.writestr("LIESMICH.txt", LIESMICH.format(zeit=zeit.astimezone().isoformat(timespec="seconds"), weg=weg, projekt=projekt))
        # Prüfen, bevor irgendetwas gelöscht wird: das Archiv gegen die gelesenen Prüfsummen, die Quellen gegen sich selbst
        with zipfile.ZipFile(archiv) as z:
            if sorted(z.namelist()) != sorted([*summen, "INHALT.txt", "LIESMICH.txt"]):
                raise Fehler("Die Sicherung ist unvollständig: Im Archiv stehen nicht dieselben Dateien wie im Projekt.")
            for name, (summe, zahl) in summen.items():
                h, n = hashlib.sha256(), 0
                with z.open(name) as f:
                    while block := f.read(BLOCK):
                        h.update(block)
                        n += len(block)
                if (h.hexdigest(), n) != (summe, zahl):
                    raise Fehler(f"Die Sicherung stimmt nicht: {name} hat im Archiv eine andere Prüfsumme als im Projekt.")
        for datei in dateien:
            name = datei.relative_to(projekt).as_posix()
            if not datei.is_file() or _summe(datei) != summen[name]:
                raise Fehler(f"Während der Sicherung hat sich {name} verändert. Läuft noch eine Ermittlung? Bitte beenden und noch einmal versuchen.")
        if sorted(d.relative_to(projekt).as_posix() for d in zu_sichern(projekt)) != sorted(summen):
            raise Fehler("Während der Sicherung sind in den Fallakten Dateien dazugekommen oder verschwunden. Läuft noch eine Ermittlung? "
                         "Bitte beenden und noch einmal versuchen.")
        gesamt = _summe(archiv)[0]
        plattform.text_schreiben(Path(str(archiv) + ".sha256"), f"{gesamt}  {archiv.name}\n")
    except (OSError, zipfile.BadZipFile, Fehler) as e:
        with contextlib.suppress(OSError):
            archiv.unlink()
        if isinstance(e, Fehler):
            raise
        raise Fehler(f"Die Sicherung liess sich nicht schreiben ({archiv}): {e}") from e
    except BaseException:       # abgebrochen (Strg+C): Auch dann bleibt kein halbes Archiv liegen
        for datei in (archiv, Path(str(archiv) + ".sha256")):
            with contextlib.suppress(OSError):
                datei.unlink()
        raise
    return {"archiv": str(archiv), "sha256": gesamt, "dateien": len(summen), "bytes": sum(n for _, n in summen.values()),
            "faelle": sorted({name.split("/")[1] for name in summen if name.startswith("faelle/") and name.count("/") >= 2})}


# --------------------------------------------------------------------------- Löschen

def robin_ablage_sichern(docker: dict, ziel: Path) -> str:
    """Sichert den Inhalt des Volumes als tar-Archiv nach `ziel` und prüft, dass es sich lesen lässt. Gibt den Grund zurück, wenn es
    nicht ging, sonst ''."""
    befehl = docker["vor"] + ["docker", "run", "--rm", "--network", "none", "--entrypoint", "tar", "-v", f"{dienste.ROBIN_VOLUME}:/v:ro", dienste.robin_abbild(), "-C", "/v", "-cf", "-", "."]
    try:
        with open(ziel, "wb") as f:
            r = subprocess.run(befehl, stdout=f, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=600)
        if r.returncode != 0:
            raise OSError((r.stderr.decode("utf-8", "replace").strip().splitlines() or ["Docker meldet einen Fehler"])[-1])
        with tarfile.open(ziel) as archiv:
            archiv.getmembers()
    except (OSError, subprocess.TimeoutExpired, tarfile.TarError) as e:
        with contextlib.suppress(OSError):
            ziel.unlink()
        return f"{type(e).__name__}: {e}"
    return ""


def robin_ablage_entfernen(docker: dict) -> bool:
    return einrichten.lauf(docker["vor"] + ["docker", "volume", "rm", dienste.ROBIN_VOLUME], 60, "docker.log")[0] == 0


def docker_entfernen(projekt: Path = PROJEKT, ordner: Path | None = None, zeit: datetime | None = None) -> tuple[list[Zeile], bool]:
    """Entfernt die Container und Abbilder von Web-Check und Robin, und das Docker-Volume, in das Robin früher eigene Recherchen
    ablegen konnte: Was darin liegt, kommt zuerst in den Sicherungsordner (`ordner`). Docker selbst bleibt: Es kann auch anderem dienen."""
    docker = dienste.docker_kurz()
    abbilder = [a for a in (webcheck_abbild(projekt), dienste.robin_abbild()) if a]
    von_hand = f"docker rm -f {dienste.WEBCHECK}; docker image rm {' '.join(abbilder)}"
    if not docker["installiert"]:
        return [(AUS, "Docker", "nicht installiert: keine Container und Abbilder")], True
    if not docker["laeuft"]:
        return [(FEHLT, "Docker", f"läuft nicht oder ist von hier nicht erreichbar. Container und Abbilder bleiben. Später von Hand: {von_hand}")], False
    zeilen: list[Zeile] = []
    gelungen = True
    # Auch angehaltene Container: «rm -f» beendet und entfernt in einem Schritt
    code, text = einrichten.lauf(docker["vor"] + ["docker", "ps", "-aq", "--filter", f"ancestor={dienste.robin_abbild()}"], 20)
    container = (text.split() if code == 0 else []) + ([dienste.WEBCHECK] if dienste.webcheck(docker) in ("laeuft", "aus") else [])
    if container:
        code, _ = einrichten.lauf(docker["vor"] + ["docker", "rm", "-f", *container], 180, "docker.log")
        zeilen.append((GUT, "Container", f"entfernt ({len(container)})") if code == 0 else
                      (FEHLT, "Container", f"liessen sich nicht entfernen. Von Hand: docker rm -f {' '.join(container)}"))
        gelungen = gelungen and code == 0
    else:
        zeilen.append((AUS, "Container", "keine vorhanden"))
    # Die Ablage von Robin: vor den Abbildern, denn sichern lässt sich ein Volume nur mit einem Container
    ablage = dienste.robin_ablage(docker)
    if ablage:
        von_hand_ablage = f"docker volume rm {dienste.ROBIN_VOLUME}"
        grund, archiv = "", None
        if ablage["dateien"] != 0:      # Dateien darin, oder sie liessen sich nicht zählen: sichern, bevor etwas entfernt wird
            if ordner is None:
                grund = "kein Sicherungsordner"
            else:
                archiv = ordner / f"robin-ablage-{(zeit or datetime.now()).strftime('%Y%m%d-%H%M%S')}.tar"
                grund = robin_ablage_sichern(docker, archiv)
        if grund:
            zeilen.append((FEHLT, "Ablage von Robin", f"Das Docker-Volume {dienste.ROBIN_VOLUME} liess sich nicht sichern ({grund}). Es bleibt. "
                                                      f"Später von Hand ansehen und entfernen: {von_hand_ablage}"))
            gelungen = False
        elif robin_ablage_entfernen(docker):
            zeilen.append((GUT, "Ablage von Robin", f"Docker-Volume {dienste.ROBIN_VOLUME} entfernt"
                           + (f", Inhalt gesichert: {archiv} ({groesse(archiv.stat().st_size)})" if archiv else " (es war leer)")))
        else:
            zeilen.append((FEHLT, "Ablage von Robin", f"Das Docker-Volume {dienste.ROBIN_VOLUME} liess sich nicht entfernen"
                           + (f" (sein Inhalt ist gesichert: {archiv})" if archiv else "") + f". Von Hand: {von_hand_ablage}"))
            gelungen = False
    for abbild in abbilder:
        if einrichten.lauf(docker["vor"] + ["docker", "image", "inspect", abbild], 20)[0] != 0:
            continue                    # nie geladen
        code, _ = einrichten.lauf(docker["vor"] + ["docker", "image", "rm", abbild], 180, "docker.log")
        kurz = abbild.split("@")[0]
        zeilen.append((GUT, "Abbild", f"{kurz} entfernt") if code == 0 else
                      (FEHLT, "Abbild", f"{kurz} liess sich nicht entfernen (wird es noch gebraucht?). Von Hand: docker image rm {abbild}"))
        gelungen = gelungen and code == 0
    return zeilen, gelungen


def _weg(pfad: Path) -> str:
    """Entfernt eine Datei oder einen Ordner. Gibt den Grund zurück, wenn es nicht ging, sonst ''."""
    try:
        if pfad.is_dir() and not pfad.is_symlink():
            plattform.baum_loeschen(pfad)
        elif pfad.exists() or pfad.is_symlink():
            pfad.unlink()
    except OSError as e:
        return f"{type(e).__name__}: {e.strerror or e}"
    return "" if not pfad.exists() else "ist noch da"


def daten_loeschen(projekt: Path = PROJEKT) -> tuple[list[Zeile], bool]:
    """Löscht, was schützenswert ist, sofort und in dieser Reihenfolge: Schlüssel, Fallakten, Einstellungen des Arbeitsplatzes.
    Der Rest des Projektordners (Code, Python-Umgebung) folgt mit dem Ordner selbst."""
    zeilen: list[Zeile] = []
    gelungen = True
    for was, pfade in (("Schlüsseldatei", [projekt / n for n in SCHLUESSELDATEIEN]),
                       (f"{PLAN_SICHERN} im Projekt", [projekt / "faelle", *(projekt / n for n in SICHERN_AUCH)]),
                       ("Einstellungen des Arbeitsplatzes", [projekt / ".claude" / "settings.local.json"]),
                       ("Geladene Listen", [projekt / "listen"])):
        da = [p for p in pfade if p.exists() or p.is_symlink()]
        if not da:
            zeilen.append((AUS, was, "nichts vorhanden"))
            continue
        gruende = [f"{p.name}: {g}" for p in da if (g := _weg(p))]
        zeilen.append((FEHLT, was, "liess sich nicht löschen (" + "; ".join(gruende) + ")") if gruende else (GUT, was, "gelöscht"))
        gelungen = gelungen and not gruende
    if WINDOWS:     # die Einrichtung hat dem Konto gesagt, wo das Python des Gateways liegt. Der Ort verschwindet jetzt
        wert = einrichten.benutzervariable("OSINT_PYTHON")
        if wert and innerhalb(Path(wert), projekt):
            code, _ = einrichten.lauf(["reg", "delete", r"HKCU\Environment", "/v", "OSINT_PYTHON", "/f"], 30)
            zeilen.append((GUT, "Umgebungsvariable OSINT_PYTHON", "entfernt") if code == 0 else
                          (FEHLT, "Umgebungsvariable OSINT_PYTHON", r"liess sich nicht entfernen. Von Hand: reg delete HKCU\Environment /v OSINT_PYTHON /f"))
            gelungen = gelungen and code == 0
    return zeilen, gelungen


# --------------------------------------------------------------------------- Vollständig deinstallieren

SITZUNG_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Ordner von Claude Code, deren Einträge nach einer Sitzung heissen. Je nach Fassung von Claude Code gibt es nicht jeden
NACH_SITZUNG = ("session-env", "tasks", "todos", "file-history", "debug")
ROBIN_PRUEFUNG = "osint-robin-pruefung-"        # so heissen die Container, mit denen die Prüfung Robin startet (tools/dienste.py)
TITEL = {"venv": "venv und pip", "pdftotext": "pdftotext", "git": "Git for Windows", "tor": "Tor", "browser": "Browser für PDF", "docker": "Docker"}
# Entfernen, je Paketverwaltung. dnf und yum nehmen dabei nichts weiter mit, apt nie (kein autoremove)
ENTFERNEN = {"apt": einrichten.APT + ["remove", "-y"], "dnf": ["dnf", "remove", "-y", "--setopt=clean_requirements_on_remove=0"],
             "yum": ["yum", "remove", "-y", "--setopt=clean_requirements_on_remove=0"], "pacman": ["pacman", "-R", "--noconfirm"],
             "zypper": ["zypper", "--non-interactive", "remove"], "apk": ["apk", "del"], "brew": ["brew", "uninstall"],
             "winget": ["winget", "uninstall", "-e", "--silent", "--accept-source-agreements", "--id"]}
VON_HAND = {"apt": "sudo apt-get remove", "dnf": "sudo dnf remove", "yum": "sudo yum remove", "pacman": "sudo pacman -R", "zypper": "sudo zypper remove",
            "apk": "sudo apk del", "brew": "brew uninstall", "snap": "sudo snap remove"}
MIT_ROOT = ("apt", "dnf", "yum", "pacman", "zypper", "apk")


def _letzte(text: str) -> str:
    return ((text or "").strip().splitlines() or ["ohne Meldung"])[-1][:200]


def _zahl(n: int, einzahl: str, mehrzahl: str) -> str:
    return f"{n} {einzahl if n == 1 else mehrzahl}"


def von_hand(verwaltung: str, pakete: list[str]) -> str:
    """Der Befehl, mit dem ein Mensch die Pakete selbst entfernt."""
    if verwaltung == "winget":
        return "; ".join(f"winget uninstall --id {p} -e" for p in pakete)
    return f"{VON_HAND.get(verwaltung, 'von Hand entfernen:')} {' '.join(pakete)}"


def _gleich(pfad: str | os.PathLike) -> str:
    """Ein Pfad zum Vergleichen: Windows schreibt denselben Ordner mit / oder \\ und in beliebiger Grossschreibung."""
    pfad = str(pfad).replace("\\", "/").rstrip("/")
    return pfad.lower() if WINDOWS else pfad


def _pfade(projekt: Path) -> set[str]:
    """Der Projektordner so, wie er geschrieben sein kann: wie übergeben und aufgelöst."""
    pfade = {str(projekt)}
    with contextlib.suppress(OSError, RuntimeError):
        pfade.add(str(Path(projekt).resolve()))
    return pfade


def _dateien(pfad: Path) -> list[Path]:
    """Die Dateien unter einem Pfad. Keinem Verweis wird gefolgt: Was hinter ihm liegt, gehört nicht dazu."""
    if plattform.ist_verweis(pfad):
        return []
    if pfad.is_file():
        return [pfad]
    gefunden: list[Path] = []
    for wurzel, _ordner, namen in os.walk(pfad, followlinks=False):
        gefunden += [Path(wurzel) / n for n in namen if not plattform.ist_verweis(Path(wurzel) / n)]
    return sorted(gefunden)


def _ersetzen(datei: Path, inhalt: bytes) -> None:
    """Schreibt eine Datei in einem Zug neu: erst daneben, dann an ihren Platz. Ihre Rechte bleiben."""
    griff, name = tempfile.mkstemp(prefix="." + datei.name + "-", suffix=".tmp", dir=str(datei.parent))
    try:
        with os.fdopen(griff, "wb") as f:
            f.write(inhalt)
        with contextlib.suppress(OSError):
            shutil.copymode(datei, name)
        os.replace(name, datei)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(name)
        raise


# ---- Claude Code: was es zu diesem Projektordner führt

def claude_konto() -> Path:
    """Der Ordner, in dem Claude Code seine Daten führt: ~/.claude, oder der Ordner in CLAUDE_CONFIG_DIR."""
    eigen = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    return Path(eigen).expanduser() if eigen else Path.home() / ".claude"


def claude_zustand() -> list[Path]:
    """Die Dateien, in denen Claude Code Angaben je Ordner führt (Vertrauen, Erlaubnisse, früher auch die Eingaben): ~/.claude.json
    und, mit eigenem CLAUDE_CONFIG_DIR, die Datei dort. Dieselben Orte liest plattform.ordner_vertraut()."""
    orte = [Path.home() / ".claude.json"]
    eigen = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    if eigen:
        orte.insert(0, Path(eigen).expanduser() / ".claude.json")
    return list(dict.fromkeys(orte))


def kodiert(pfad: str | os.PathLike) -> str:
    """So benennt Claude Code den Ordner mit den Verläufen eines Arbeitsordners: Jedes Zeichen ausser Buchstaben und Ziffern wird
    ein Bindestrich. Aus /home/a/osint wird -home-a-osint."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(pfad))


def _startordner(verlauf: Path, zeilen: int = 200) -> str | None:
    """Der Arbeitsordner (cwd), in dem eine Sitzung begann: der erste, den ihr Verlauf nennt. Nach ihm benennt Claude Code den Ordner."""
    try:
        with open(verlauf, encoding="utf-8", errors="replace") as f:
            for _nr, zeile in zip(range(zeilen), f):
                with contextlib.suppress(ValueError):
                    e = json.loads(zeile)
                    if isinstance(e, dict) and isinstance(e.get("cwd"), str):
                        return e["cwd"]
    except OSError:
        pass
    return None


def claude_daten(projekt: Path) -> dict:
    """Was Claude Code zu diesem Projektordner führt. Ändert nichts.
      ordner     die Ordner unter <Konto>/projects mit den Verläufen dieses Ordners. Der eines Unterordners nur, wenn seine Verläufe
                 selbst sagen, dass sie dort begannen: Am Namen allein ist /a/osint/alt nicht von /a/osint-alt zu unterscheiden. Ebenso
                 bleibt ein Ordner mit dem eigenen Namen, wenn darin ein Verlauf liegt, der anderswo begann (/a/b-c und /a/b/c heissen
                 bei Claude Code gleich)
      beiwerk    Einträge in weiteren Ordnern von Claude Code, die nach einer dieser Sitzungen heissen
      eintraege  (Datei, Schlüssel): die Angaben zu diesem Ordner in ~/.claude.json
      verlauf    die Zeilen dieses Ordners im Verlauf der Eingaben (<Konto>/history.jsonl)
      fremd      wie viele Ordner Claude Code sonst noch führt. Dann dient es noch anderem"""
    konto, pfade = claude_konto(), _pfade(projekt)
    namen = {_gleich(kodiert(p)) for p in pfade}
    gesucht = {_gleich(p) for p in pfade}
    ordner: list[Path] = []
    fremd = 0
    wurzel = konto / "projects"
    for d in sorted(wurzel.iterdir()) if wurzel.is_dir() and not plattform.ist_verweis(wurzel) else []:
        if plattform.ist_verweis(d) or not d.is_dir():
            continue
        name = _gleich(d.name)
        exakt = name in namen
        if not exakt and not any(name.startswith(n + "-") for n in namen):
            fremd += 1              # ein anderer Ordner: Seine Verläufe werden nicht einmal gelesen
            continue
        orte = {o for o in (_startordner(v) for v in d.glob("*.jsonl")) if o is not None}
        if (exakt or orte) and all(innerhalb(Path(o), projekt) for o in orte):
            ordner.append(d)
        else:
            fremd += 1
    sitzungen = sorted({v.stem for d in ordner for v in d.glob("*.jsonl") if SITZUNG_RE.fullmatch(v.stem)}
                       | {u.name for d in ordner for u in d.iterdir() if u.is_dir() and SITZUNG_RE.fullmatch(u.name)})
    beiwerk: list[Path] = []
    for name in NACH_SITZUNG:
        o = konto / name
        if o.is_dir() and not plattform.ist_verweis(o):
            beiwerk += [e for e in sorted(o.iterdir()) if any(e.name == s or e.name.startswith((s + "-", s + ".")) for s in sitzungen)]
    eintraege: list[tuple[Path, str]] = []
    unlesbar: list[Path] = []
    for datei in claude_zustand():
        if not datei.is_file():
            continue
        try:
            daten = json.loads(datei.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            unlesbar.append(datei)
            continue
        projekte = daten.get("projects") if isinstance(daten, dict) else None
        eintraege += [(datei, k) for k in (projekte if isinstance(projekte, dict) else {}) if _gleich(k) in gesucht]
    verlauf: list[bytes] = []
    with contextlib.suppress(OSError):
        for z in (konto / "history.jsonl").read_bytes().splitlines(keepends=True):
            with contextlib.suppress(ValueError, UnicodeDecodeError):
                e = json.loads(z)
                if isinstance(e, dict) and isinstance(e.get("project"), str) and _gleich(e["project"]) in gesucht:
                    verlauf.append(z)
    dateien = [f for p in ordner + beiwerk for f in _dateien(p)]
    return {"konto": konto, "ordner": ordner, "beiwerk": beiwerk, "sitzungen": sitzungen, "dateien": dateien, "bytes": sum(f.stat().st_size for f in dateien),
            "eintraege": eintraege, "unlesbar": unlesbar, "verlauf": verlauf, "fremd": fremd}


LIESMICH_CLAUDE = """Sicherung der Gesprächsverläufe von Claude Code zu einem Projektordner des OSINT-Ermittlungsarbeitsplatzes

Angelegt am {zeit} ({weg}) von «Vollständig deinstallieren», bevor diese Verläufe gelöscht wurden.
Projektordner: {projekt}
Ordner von Claude Code: {konto}

Inhalt: unter claude/ die Dateien so, wie sie im Ordner von Claude Code lagen (die Verläufe der Sitzungen in diesem
Projektordner und was nach diesen Sitzungen benannt war). Dazu claude/claude.json-eintraege.json (die Angaben zu diesem
Ordner aus ~/.claude.json) und claude/history-dieser-ordner.jsonl (die Eingaben in diesem Ordner). INHALT.txt nennt je
Datei SHA-256, Grösse und Pfad.

In den Verläufen steht, was in den Sitzungen geschah, auch Angaben aus Fällen. Sie gehören zu den Unterlagen der Fälle.
Wer diese Sicherung löscht, entscheidet das bewusst und nach den Regeln seiner Dienststelle.
"""


def _archiv(archiv: Path, inhalte: list[tuple[str, Path | bytes]], liesmich: str) -> tuple[dict[str, tuple[str, int]], str]:
    """Schreibt ein Archiv mit der Prüfsumme jeder Datei und prüft es: jede Datei im Archiv gegen die gelesene Prüfsumme, jede Quelle
    gegen sich selbst. Gibt (Prüfsummen je Name, Prüfsumme des Archivs) zurück. Bei jedem Fehler bleibt kein halbes Archiv liegen.
    Wie sichern(), für Inhalte von ausserhalb des Projekts."""
    if archiv.exists():
        raise Fehler(f"{archiv} gibt es schon. Bitte in einer Sekunde noch einmal versuchen.")
    summen: dict[str, tuple[str, int]] = {}
    try:
        griff = os.open(archiv, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(griff, "wb") as roh, zipfile.ZipFile(roh, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
            for name, quelle in inhalte:
                if isinstance(quelle, bytes):
                    z.writestr(name, quelle)
                    summen[name] = (hashlib.sha256(quelle).hexdigest(), len(quelle))
                    continue
                eintrag = zipfile.ZipInfo.from_file(quelle, name, strict_timestamps=False)
                eintrag.compress_type = zipfile.ZIP_DEFLATED
                h, n = hashlib.sha256(), 0
                with open(quelle, "rb") as q, z.open(eintrag, "w", force_zip64=True) as ziel:
                    while block := q.read(BLOCK):
                        h.update(block)
                        n += len(block)
                        ziel.write(block)
                summen[name] = (h.hexdigest(), n)
            z.writestr("INHALT.txt", "".join(f"{summe}  {zahl:>12}  {name}\n" for name, (summe, zahl) in summen.items()))
            z.writestr("LIESMICH.txt", liesmich)
        with zipfile.ZipFile(archiv) as z:
            if sorted(z.namelist()) != sorted([*summen, "INHALT.txt", "LIESMICH.txt"]):
                raise Fehler("Die Sicherung ist unvollständig: Im Archiv stehen nicht dieselben Dateien wie an ihrem Ort.")
            for name, (summe, zahl) in summen.items():
                h, n = hashlib.sha256(), 0
                with z.open(name) as f:
                    while block := f.read(BLOCK):
                        h.update(block)
                        n += len(block)
                if (h.hexdigest(), n) != (summe, zahl):
                    raise Fehler(f"Die Sicherung stimmt nicht: {name} hat im Archiv eine andere Prüfsumme als an seinem Ort.")
        for name, quelle in inhalte:
            if not isinstance(quelle, bytes) and (not quelle.is_file() or _summe(quelle) != summen[name]):
                raise Fehler(f"Während der Sicherung hat sich {quelle} verändert. Läuft noch eine Sitzung von Claude Code in diesem Ordner? "
                             "Bitte beenden und noch einmal versuchen.")
        gesamt = _summe(archiv)[0]
        plattform.text_schreiben(Path(str(archiv) + ".sha256"), f"{gesamt}  {archiv.name}\n")
    except (OSError, zipfile.BadZipFile, Fehler) as e:
        with contextlib.suppress(OSError):
            archiv.unlink()
        if isinstance(e, Fehler):
            raise
        raise Fehler(f"Die Sicherung liess sich nicht schreiben ({archiv}): {e}") from e
    except BaseException:       # abgebrochen (Strg+C): Auch dann bleibt kein halbes Archiv liegen
        for datei in (archiv, Path(str(archiv) + ".sha256")):
            with contextlib.suppress(OSError):
                datei.unlink()
        raise
    return summen, gesamt


def claude_sichern(projekt: Path, daten: dict, ordner: Path, zeit: datetime, weg: str) -> dict | None:
    """Sichert, was Claude Code zu diesem Projektordner führt (claude_daten), in ein zweites Archiv im Sicherungsordner und prüft es.
    None: Es gibt nichts. Scheitert es, bleibt kein halbes Archiv liegen, und es wird nichts gelöscht."""
    konto = daten["konto"]
    eintraege: dict[str, dict] = {}
    for datei, k in daten["eintraege"]:
        try:
            eintraege.setdefault(str(datei), {})[k] = json.loads(datei.read_text(encoding="utf-8"))["projects"][k]
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise Fehler(f"Die Angaben zu diesem Ordner in {datei} liessen sich nicht lesen ({type(e).__name__}). Gelöscht wurde nichts.") from e
    if not daten["dateien"] and not eintraege and not daten["verlauf"]:
        return None
    inhalte: list[tuple[str, Path | bytes]] = [(f"claude/{f.relative_to(konto).as_posix()}", f) for f in daten["dateien"]]
    if eintraege:
        inhalte.append(("claude/claude.json-eintraege.json", json.dumps(eintraege, ensure_ascii=False, indent=1).encode("utf-8")))
    if daten["verlauf"]:
        inhalte.append(("claude/history-dieser-ordner.jsonl", b"".join(daten["verlauf"])))
    try:
        ordner_anlegen(ordner)
    except OSError as e:
        raise Fehler(f"Der Ordner für die Sicherung liess sich nicht anlegen ({ordner}): {e}") from e
    archiv = ordner / f"claude-verlauf-{zeit.strftime('%Y%m%d-%H%M%S')}.zip"
    summen, gesamt = _archiv(archiv, inhalte, LIESMICH_CLAUDE.format(zeit=zeit.astimezone().isoformat(timespec="seconds"), weg=weg, projekt=projekt, konto=konto))
    return {"archiv": str(archiv), "sha256": gesamt, "dateien": len(summen), "bytes": sum(n for _, n in summen.values()), "summen": summen,
            "quellen": {name: q for name, q in inhalte if not isinstance(q, bytes)}, "eintraege": eintraege, "verlauf": list(daten["verlauf"])}


def claude_entfernen(projekt: Path, daten: dict, gesichert: dict | None) -> tuple[list[Zeile], bool]:
    """Löscht, was gesichert ist: die Verläufe dieses Ordners, was nach ihren Sitzungen heisst, den Eintrag zu diesem Ordner in
    ~/.claude.json und seine Zeilen im Verlauf der Eingaben. Hat Claude Code seit der Sicherung weitergeschrieben, bleiben die
    Verläufe: Dann läuft noch eine Sitzung in diesem Ordner, und ihr neuster Stand ist nicht gesichert."""
    was = "Gesprächsverläufe von Claude Code"
    if not gesichert:
        return [(AUS, was, "Claude Code führte zu diesem Ordner nichts")], True
    jetzt = claude_daten(projekt)
    neu = set(jetzt["dateien"]) - set(gesichert["quellen"].values())
    anders = [q for name, q in gesichert["quellen"].items() if q.is_file() and _summe(q) != gesichert["summen"][name]]
    if neu or anders:
        return [(FEHLT, was, f"Claude Code hat seit der Sicherung weitergeschrieben ({len(neu) + len(anders)} Dateien). Läuft noch eine Sitzung in diesem Ordner? "
                             f"Die Verläufe bleiben. Gesichert ist der Stand davor: {gesichert['archiv']}. Die Sitzung beenden und von Hand entfernen: "
                             + ", ".join(str(o) for o in daten["ordner"]))], False
    zeilen: list[Zeile] = []
    gelungen = True
    weg = daten["ordner"] + daten["beiwerk"]
    if weg:
        gruende = [f"{p.name}: {g}" for p in weg if (g := _weg(p))]
        zeilen.append((FEHLT, was, "liessen sich nicht löschen (" + "; ".join(gruende) + ")") if gruende else
                      (GUT, was, f"gelöscht ({len(daten['ordner'])} Ordner mit Verläufen, {_zahl(len(daten['beiwerk']), 'Eintrag', 'Einträge')} dazu)"))
        gelungen = not gruende
    for datei, schluessel in sorted(gesichert["eintraege"].items()):
        pfad = Path(datei)
        try:
            inhalt = json.loads(pfad.read_text(encoding="utf-8"))
            projekte = inhalt["projects"]
            gleich = [k for k, wert in schluessel.items() if k in projekte and projekte[k] == wert]
            for k in gleich:
                del projekte[k]
            if gleich:
                _ersetzen(pfad, (json.dumps(inhalt, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            if len(gleich) == len(schluessel):
                zeilen.append((GUT, "Eintrag in den Einstellungen von Claude Code", f"zu diesem Ordner entfernt ({pfad}). Alles andere darin bleibt"))
            else:
                zeilen.append((FEHLT, "Eintrag in den Einstellungen von Claude Code", f"hat sich seit der Sicherung verändert und bleibt ({pfad}). "
                                                                                       "Von Hand: Claude Code beenden, dann den Eintrag zu diesem Ordner unter «projects» entfernen"))
                gelungen = False
        except (OSError, ValueError, KeyError, TypeError) as e:
            zeilen.append((FEHLT, "Eintrag in den Einstellungen von Claude Code", f"liess sich nicht entfernen ({pfad}: {type(e).__name__}). Er bleibt"))
            gelungen = False
    if gesichert["verlauf"]:
        datei = daten["konto"] / "history.jsonl"
        try:
            gesicherte = set(gesichert["verlauf"])
            alle = datei.read_bytes().splitlines(keepends=True)
            _ersetzen(datei, b"".join(z for z in alle if z not in gesicherte))
            zeilen.append((GUT, "Eingaben in diesem Ordner", f"aus dem Verlauf der Eingaben von Claude Code entfernt ({len(alle) - sum(1 for z in alle if z not in gesicherte)} Zeilen)"))
        except OSError as e:
            zeilen.append((FEHLT, "Eingaben in diesem Ordner", f"liessen sich nicht aus {datei} entfernen ({type(e).__name__}). Sie bleiben"))
            gelungen = False
    if daten["unlesbar"]:
        zeilen.append((FEHLT, "Einstellungen von Claude Code", f"liessen sich nicht lesen: {', '.join(str(d) for d in daten['unlesbar'])}. Ein Eintrag zu diesem Ordner "
                                                               "darin bleibt"))
        gelungen = False
    return zeilen, gelungen


# ---- Docker: was über «Alles löschen» hinaus zum Arbeitsplatz gehört

def compose_name(projekt: Path) -> str:
    """So nennt Docker Compose das Projekt dieses Ordners, wenn nichts anderes eingestellt ist: der Name des Ordners, klein, ohne Sonderzeichen."""
    return re.sub(r"[^a-z0-9_-]", "", Path(projekt).name.lower()).lstrip("_-")


def _docker_liste(docker: dict, *befehl: str) -> list[str] | None:
    """Eine Frage an Docker, die nichts ändert. Die Zeilen der Antwort, None wenn Docker nicht antwortet."""
    code, text = einrichten.lauf(docker["vor"] + ["docker", *befehl], 30)
    return [z.strip() for z in text.splitlines() if z.strip()] if code == 0 else None


NETZE_VON = "{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}"       # die Netze, an denen ein Container hängt


def _netz_fremde(docker: dict, netz: str, eigene: list[str]) -> list[str] | None:
    """Welche Container ausser den eigenen an einem Netz hängen, auch angehaltene. None: Docker antwortet nicht."""
    namen = _docker_liste(docker, "ps", "-a", "--filter", f"network={netz}", "--format", "{{.Names}}")
    return None if namen is None else sorted(set(namen) - set(eigene))


def docker_bestand(projekt: Path, docker: dict | None = None) -> dict:
    """Was der Arbeitsplatz bei Docker über «Alles löschen» hinaus angelegt hat, erkannt an Name oder Label, nie über einen
    Sammelbefehl: übrig gebliebene Container der Prüfung von Robin (Name osint-robin-pruefung-…), die Volumes ohne Namen, die in
    den eigenen Containern hängen (Docker legt sie für ein Abbild an), und das Netz, das Docker Compose für Web-Check anlegte.
    Das Netz gilt nur als eigenes, wenn alles zusammenkommt: Es heisst <Ordnername>_default, trägt das Label des Compose-Projekts,
    der Container von Web-Check hängt jetzt daran, und kein fremder Container hängt daran. Name und Label allein beweisen nichts:
    Eine fremde Anwendung in einem Ordner mit demselben Namen bekäme dasselbe. Volumes nur mit diesem Label gehören nie dazu (die
    docker-compose.yml des Arbeitsplatzes legt keine an). Ein Netz mit Name und Label, aber ohne diesen Nachweis, steht unter
    "bleibt", mit dem Befehl von Hand. Dazu "fremd": wie viele Container, Abbilder und Volumes es sonst gibt (None: nicht
    feststellbar). Ändert nichts. Muss vor docker_entfernen() laufen: Danach hängt an Volumes und Netz kein eigener Container mehr."""
    docker = docker if docker is not None else dienste.docker_kurz()
    b: dict = {"laeuft": bool(docker.get("laeuft")), "installiert": bool(docker.get("installiert", True)), "vor": list(docker.get("vor") or []),
               "pruefung": [], "volumes": [], "netze": [], "eigene": [], "bleibt": [], "fremd": None}
    if not b["laeuft"]:
        return b
    name, label = compose_name(projekt), f"label=com.docker.compose.project={compose_name(projekt)}"
    b["pruefung"] = [n for n in _docker_liste(docker, "ps", "-a", "--filter", f"name={ROBIN_PRUEFUNG}", "--format", "{{.Names}}") or [] if n.startswith(ROBIN_PRUEFUNG)]
    robin = _docker_liste(docker, "ps", "-a", "--filter", f"ancestor={dienste.robin_abbild()}", "--format", "{{.Names}}") or []
    webcheck = dienste.webcheck(docker) in ("laeuft", "aus")
    eigene = sorted(set(robin + b["pruefung"] + ([dienste.WEBCHECK] if webcheck else [])))
    b["eigene"] = eigene
    if eigene:
        haengt = _docker_liste(docker, "inspect", "-f", '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}', *eigene) or []
        b["volumes"] = sorted({v for z in haengt for v in z.split() if re.fullmatch(r"[0-9a-f]{64}", v)})
    angebunden = {n for z in (_docker_liste(docker, "inspect", "-f", NETZE_VON, dienste.WEBCHECK) or [] if webcheck else []) for n in z.split()}
    for netz in [n for n in _docker_liste(docker, "network", "ls", "--filter", label, "--format", "{{.Name}}") or [] if n == f"{name}_default"]:
        fremde = _netz_fremde(docker, netz, eigene) if netz in angebunden else []
        if netz in angebunden and fremde == []:
            b["netze"].append(netz)
        elif netz not in angebunden:
            b["bleibt"].append((f"Netz {netz} bei Docker", f"Es heisst wie das Netz, das Docker Compose für diesen Ordner anlegt, aber kein Container des Arbeitsplatzes "
                                                          f"hängt daran: Es kann einer anderen Anwendung in einem Ordner mit demselben Namen gehören. Bleibt. "
                                                          f"Von Hand, wenn es doch von hier stammt: docker network rm {netz}"))
        else:
            b["bleibt"].append((f"Netz {netz} bei Docker", (f"Daran hängen auch Container, die nicht zum Arbeitsplatz gehören ({', '.join(fremde[:3])}). Bleibt. "
                                                           if fremde else "Docker sagt nicht, welche Container daran hängen. Bleibt. ")
                                + f"Wenn sie es nicht mehr brauchen, von Hand: docker network rm {netz}"))
    container, abbilder, volumes = (_docker_liste(docker, "ps", "-a", "--format", "{{.Names}}"), _docker_liste(docker, "image", "ls", "-q", "--no-trunc"),
                                    _docker_liste(docker, "volume", "ls", "-q"))
    eigene_abbilder: set[str] = set()
    for abbild in (webcheck_abbild(projekt), dienste.robin_abbild()):
        if abbild:
            eigene_abbilder |= set(_docker_liste(docker, "image", "inspect", "-f", "{{.Id}}", abbild) or [])
    if container is not None and abbilder is not None and volumes is not None:
        b["fremd"] = (len(set(container) - set(eigene)) + len(set(abbilder) - eigene_abbilder)
                      + len(set(volumes) - set(b["volumes"]) - {dienste.ROBIN_VOLUME}))
    return b


def docker_rest_entfernen(bestand: dict) -> tuple[list[Zeile], bool]:
    """Entfernt, was docker_bestand() vor «Alles löschen» gefunden hat und jenes nicht entfernt: übrig gebliebene Container der
    Prüfung von Robin, die Volumes ohne Namen aus den eigenen Containern und das Netz von Docker Compose, an dem Web-Check hing.
    Das Netz erst, nachdem Docker noch einmal sagt, dass kein fremder Container daran hängt, auch kein angehaltener: Sonst bleibt
    es und steht unter «bleibt». Was noch gebraucht wird, lehnt Docker selbst ab: Es bleibt, und die Zeile nennt den Befehl von Hand."""
    if not bestand["laeuft"]:
        return [], True         # docker_entfernen() hat schon gesagt, dass Docker nicht erreichbar ist
    docker = {"laeuft": True, "vor": bestand["vor"]}
    pruefung = [n for n in _docker_liste(docker, "ps", "-a", "--filter", f"name={ROBIN_PRUEFUNG}", "--format", "{{.Names}}") or [] if n.startswith(ROBIN_PRUEFUNG)]
    zeilen: list[Zeile] = []
    gelungen = True
    for was, befehl, namen in (("Container der Prüfung von Robin", ["rm", "-f"], pruefung),
                               ("Volumes ohne Namen von Web-Check und Robin", ["volume", "rm"], bestand["volumes"])):
        if not namen:
            continue
        misslungen = [n for n in namen if einrichten.lauf(bestand["vor"] + ["docker", *befehl, n], 120, "docker.log")[0] != 0]
        zeilen.append((GUT, was, f"entfernt ({len(namen)})") if not misslungen else
                      (FEHLT, was, f"{len(misslungen)} von {len(namen)} liessen sich nicht entfernen (noch in Gebrauch?). Von Hand: docker {' '.join(befehl)} {' '.join(misslungen)}"))
        gelungen = gelungen and not misslungen
    for netz in bestand["netze"]:
        fremde = _netz_fremde(docker, netz, bestand.get("eigene") or [])
        if fremde:      # seit dem Plan hängt ein fremder Container daran: Das Netz dient ihm
            zeilen.append((AUS, "Netz von Docker Compose", f"{netz} bleibt: Daran hängen auch Container, die nicht zum Arbeitsplatz gehören ({', '.join(fremde[:3])})"))
            bestand.setdefault("bleibt", []).append((f"Netz {netz} bei Docker", f"Daran hängen auch Container, die nicht zum Arbeitsplatz gehören ({', '.join(fremde[:3])}). "
                                                                               f"Bleibt. Wenn sie es nicht mehr brauchen, von Hand: docker network rm {netz}"))
        elif fremde is None:
            zeilen.append((FEHLT, "Netz von Docker Compose", f"{netz}: Docker sagt nicht, welche Container daran hängen. Es bleibt. Von Hand: docker network rm {netz}"))
            bestand.setdefault("bleibt", []).append((f"Netz {netz} bei Docker", f"Docker sagte nicht, wer es noch braucht. Bleibt. Von Hand: docker network rm {netz}"))
            gelungen = False
        elif einrichten.lauf(bestand["vor"] + ["docker", "network", "rm", netz], 120, "docker.log")[0] == 0:
            zeilen.append((GUT, "Netz von Docker Compose", f"{netz} entfernt"))
        else:
            zeilen.append((FEHLT, "Netz von Docker Compose", f"{netz} liess sich nicht entfernen (noch in Gebrauch?). Von Hand: docker network rm {netz}"))
            gelungen = False
    return zeilen or [(AUS, "Weiteres bei Docker", "keine Volumes ohne Namen und kein eigenes Netz von Docker Compose")], gelungen


def docker_fremd_nachher(docker: dict) -> int | None:
    """Wie viele Container, Abbilder und Volumes es bei Docker noch gibt, nachdem die eigenen entfernt sind: Alles, was bleibt, ist
    fremd. None: Docker antwortet nicht. 0, wenn Docker nicht installiert ist: Dann dient es auch nichts anderem."""
    if not docker.get("installiert", True):
        return 0
    if not docker.get("laeuft"):
        return None
    listen = [_docker_liste(docker, "ps", "-aq"), _docker_liste(docker, "image", "ls", "-q", "--no-trunc"), _docker_liste(docker, "volume", "ls", "-q")]
    return None if any(liste is None for liste in listen) else sum(len(set(liste)) for liste in listen)


# ---- Was die Einrichtung im System installiert hat (Verzeichnis der Installationen, tools/verzeichnis.py)

def claude_ort() -> Path:
    """Wohin der Installer von Claude Code das Programm legt, unter Linux, macOS und Windows."""
    return Path.home() / ".local" / "bin" / ("claude.exe" if WINDOWS else "claude")


def claude_von_hand() -> str:
    if WINDOWS:
        return 'Remove-Item "$env:USERPROFILE\\.local\\bin\\claude.exe"; Remove-Item -Recurse "$env:USERPROFILE\\.local\\share\\claude"'
    return "rm -f ~/.local/bin/claude && rm -rf ~/.local/share/claude"


def eintrag_titel(e: dict) -> str:
    art = e["art"]
    if art == "paket":
        return f"{TITEL.get(e['wofuer'], e['wofuer'])} (Paket {e['paket']}, {e['verwaltung']})"
    if art == "snap":
        return f"{TITEL.get(e['wofuer'], e['wofuer'])} (Snap {e['paket']})"
    if art == "dienst":
        return f"Dienst {e['name']} ({e['system']})"
    if art == "gruppe":
        return f"Konto {e['konto']} in der Gruppe {e['gruppe']}"
    return f"Claude Code ({e['pfad']})"


def eintrag_von_hand(e: dict) -> str:
    art = e["art"]
    if art == "paket":
        return von_hand(e["verwaltung"], [e["paket"]])
    if art == "snap":
        return von_hand("snap", [e["paket"]])
    if art == "dienst":
        return {"systemd": f"sudo systemctl disable --now {e['name']}", "openrc": f"sudo rc-service {e['name']} stop; sudo rc-update del {e['name']}",
                "brew": f"brew services stop {e['name']}"}[e["system"]]
    if art == "gruppe":
        return f"sudo gpasswd -d {e['konto']} {e['gruppe']}"
    return claude_von_hand()


def braucht_root(e: dict) -> bool:
    if WINDOWS:
        return False
    return ((e["art"] == "paket" and e["verwaltung"] in MIT_ROOT) or e["art"] in ("snap", "gruppe")
            or (e["art"] == "dienst" and e["system"] != "brew"))


def _docker_teil(e: dict) -> bool:
    return (e["art"] == "paket" and e["wofuer"] == "docker") or (e["art"] == "dienst" and e["name"] == "docker") or (e["art"] == "gruppe" and e["gruppe"] == "docker")


def root_moeglich(interaktiv: bool) -> bool | None:
    """Kommt die Deinstallation an die Rechte für das System? True: ja, ohne zu fragen (root, oder sudo kennt das Passwort noch).
    None: Am Terminal fragt sudo einmal danach. False: nein (kein sudo, oder die Oberfläche: Sie kann nicht fragen)."""
    if WINDOWS or os.geteuid() == 0:
        return True
    if not shutil.which("sudo"):
        return False
    if einrichten.lauf(["sudo", "-n", "true"], 15)[0] == 0:
        return True
    return None if interaktiv else False


def root_vorspann(interaktiv: bool) -> list[str] | None:
    """Vorspann für Befehle, die root brauchen. None: Es geht nicht. In der Oberfläche fragt sudo nie: Ihr Server hängt an einem
    Terminal, in das niemand schaut, und wartete dort auf ein Passwort."""
    if WINDOWS or os.geteuid() == 0:
        return []
    if not shutil.which("sudo"):
        return None
    if einrichten.lauf(["sudo", "-n", "true"], 15)[0] == 0:
        return ["sudo", "-n"]
    return einrichten.root_praefix("das Entfernen dessen, was die Einrichtung im System installiert hat") if interaktiv else None


def andere_arbeitsplaetze(projekt: Path, projekte: list[str]) -> list[str]:
    """Weitere Projektordner aus dem Verzeichnis, die es noch gibt. Was die Einrichtung installiert hat, brauchen auch sie.
    Verglichen wird auf beiden Seiten aufgelöst: Derselbe Ordner, einmal über einen Verweis eingetragen, ist kein weiterer."""
    return [p for p in projekte if not verzeichnis.gleicher_ordner(p, projekt) and all((Path(p) / k).is_file() for k in KENNZEICHEN)]


def system_plan(projekt: Path, interaktiv: bool, docker_fremd: int | None, claude_fremd: int) -> dict:
    """Was im System entfernt würde und was bleibt, je Eintrag im Verzeichnis der Installationen, mit dem Grund. Ändert nichts."""
    stand = verzeichnis.lesen()
    andere = andere_arbeitsplaetze(projekt, stand["projekte"])
    root = root_moeglich(interaktiv) if any(braucht_root(e) for e in stand["eintraege"]) else True
    punkte = []
    for e in stand["eintraege"]:
        grund = ""
        if andere:
            grund = f"Ein weiterer Arbeitsplatz auf diesem Rechner braucht es ({andere[0]})."
        elif _docker_teil(e) and docker_fremd is None:
            grund = "Docker antwortet nicht. Ob es noch anderem dient, lässt sich so nicht prüfen."
        elif _docker_teil(e) and docker_fremd:
            grund = f"Docker dient noch anderem: {docker_fremd} Container, Abbilder oder Volumes gehören nicht zum Arbeitsplatz."
        elif e["art"] == "claude" and claude_fremd:
            grund = f"Claude Code führt Verläufe zu {claude_fremd} {'anderem Ordner' if claude_fremd == 1 else 'anderen Ordnern'}: Es dient noch anderem."
        elif e["art"] == "claude" and _gleich(e["pfad"]) != _gleich(claude_ort()):
            grund = f"Claude Code liegt nicht dort, wo sein Installer es ablegt ({claude_ort()})."
        elif e["art"] == "paket" and e["verwaltung"] == "brew" and not WINDOWS and os.geteuid() == 0:
            grund = "Homebrew läuft nicht als root."
        elif braucht_root(e) and root is False:
            grund = ("Dafür braucht es Rechte (sudo), und die Oberfläche kann nicht nach dem Passwort fragen. Ganz ohne Rest: am Terminal "
                     f"{SETUP} --deinstallieren." if not interaktiv else "Dafür braucht es Rechte (sudo), und sudo gibt es hier nicht.")
        punkte.append({"e": e, "titel": eintrag_titel(e), "tun": not grund, "grund": grund, "von_hand": eintrag_von_hand(e), "root": braucht_root(e)})
    # Was apt beim Entfernen mitnähme, lässt sich ohne Rechte durchspielen: Dann sagt schon der Plan, was deshalb bleibt
    apt = [p for p in punkte if p["tun"] and p["e"]["art"] == "paket" and p["e"]["verwaltung"] == "apt"]
    for p, grund in (_probe("apt", [], apt)[1] if apt else []):
        p.update(tun=False, grund=grund)
    return {"datei": stand["datei"], "gibt_es": Path(stand["datei"]).is_file(), "fehler": stand["fehler"], "ungueltig": stand["ungueltig"],
            "andere": andere, "root": root, "punkte": punkte}


def nicht_im_verzeichnis(eintraege: list[dict]) -> list[tuple[str, str]]:
    """Was die Einrichtung installiert haben könnte, hier vorhanden ist und nicht im Verzeichnis steht. Es bleibt: Es gab es schon
    vorher, oder es kam vor dem 30.11.2026 (seither führt die Einrichtung das Verzeichnis). Mit dem Befehl von Hand."""
    v = einrichten.system()["paketverwaltung"] or ""
    hat = {e.get("wofuer") or e["art"] for e in eintraege}
    vorher = "Nicht im Verzeichnis der Installationen: Es war schon vorher da, oder die Einrichtung lief vor dem 30.11.2026. Bleibt."

    def befehl(was: str) -> str:
        pakete = einrichten.PAKETE.get(was, {}).get(v)
        return von_hand(v, pakete[:1]) if pakete else "so, wie es installiert wurde"
    aus: list[tuple[str, str]] = []
    if "tor" not in hat and plattform.tor_installiert():
        aus.append(("Tor", f"{vorher} Von Hand: {befehl('tor')}"))
    if "pdftotext" not in hat and plattform.programm("pdftotext"):
        aus.append(("pdftotext", f"{vorher} Von Hand: {befehl('pdftotext')}"))
    if "docker" not in hat and shutil.which("docker"):
        aus.append(("Docker", f"{vorher} Von Hand, so wie es installiert wurde: unter Debian und Ubuntu etwa sudo apt-get remove docker.io, "
                              "Docker Desktop über die Programmverwaltung des Systems"))
    if "browser" not in hat and Path("/snap/bin/chromium").exists():
        aus.append(("Browser für PDF (Chromium als Snap)", f"{vorher} Von Hand: sudo snap remove chromium"))
    if "claude" not in hat and plattform.programm("claude"):
        ort = Path(plattform.programm("claude") or "")
        aus.append(("Claude Code", f"{vorher} Von Hand: " + (claude_von_hand() if _gleich(ort) == _gleich(claude_ort()) else f"so, wie es installiert wurde ({ort})")))
    if WINDOWS and "git" not in hat and shutil.which("git"):
        aus.append(("Git for Windows", f"{vorher} Von Hand: winget uninstall --id Git.Git -e"))
    return aus


def deinstallation_plan(projekt: Path, docker: dict, interaktiv: bool) -> dict:
    """Was «Vollständig deinstallieren» über «Alles löschen» hinaus täte. Ändert nichts."""
    bestand = docker_bestand(projekt, docker)
    claude = claude_daten(projekt)
    fremd = 0 if not docker.get("installiert", True) else (bestand["fremd"] if bestand["laeuft"] else None)
    system = system_plan(projekt, interaktiv, fremd, claude["fremd"])
    return {"docker": bestand, "claude": claude, "system": system, "docker_fremd": fremd,
            "nicht_im_verzeichnis": nicht_im_verzeichnis([p["e"] for p in system["punkte"]])}


def _probe(verwaltung: str, vor: list[str], punkte: list[dict]) -> tuple[list[dict], list[tuple[dict, str]]]:
    """Würde die Paketverwaltung beim Entfernen etwas mitnehmen, das nicht von der Einrichtung stammt? apt und zypper entfernen
    sonst stillschweigend alles, was von einem Paket abhängt. Gibt (was sich entfernen lässt, [(was bleibt, warum)]) zurück.
    pacman, apk, Homebrew und winget lehnen das von selbst ab oder kennen es nicht."""
    namen = [p["e"]["paket"] for p in punkte]
    if verwaltung == "apt":
        def mit(pakete: list[str]) -> set[str] | None:
            code, text = einrichten.lauf(einrichten.APT + ["-s", "remove", *pakete], 120)      # nur durchspielen: ändert nichts, braucht kein root
            return {z.split()[1] for z in text.splitlines() if z.startswith("Remv ") and len(z.split()) > 1} if code == 0 else None
        alle = mit(namen)
        if alle is not None and alle <= set(namen):
            return punkte, []
        frei: list[dict] = []
        gesperrt: list[tuple[dict, str]] = []
        for p in punkte:
            einzeln = mit([p["e"]["paket"]])
            fremd = None if einzeln is None else sorted(einzeln - set(namen))
            if fremd == []:
                frei.append(p)
            else:
                gesperrt.append((p, f"Die Paketverwaltung nähme dabei mit, was nicht von der Einrichtung stammt: {', '.join(fremd[:6])}." if fremd else
                                 "Die Paketverwaltung lässt sich nicht fragen, was sie dabei mit entfernen würde."))
        return frei, gesperrt
    if verwaltung in ("dnf", "yum", "zypper"):
        frei, gesperrt = [], []
        for p in punkte:
            code, text = einrichten.lauf(vor + ["rpm", "-e", "--test", p["e"]["paket"]], 120)
            if code == 0:
                frei.append(p)
            else:
                gesperrt.append((p, f"Andere Pakete brauchen es ({_letzte(text)})."))
        return frei, gesperrt
    return punkte, []


def system_entfernen(plan: dict, interaktiv: bool) -> tuple[list[Zeile], bool, set[str]]:
    """Entfernt, was der Plan (system_plan) zum Entfernen vorsieht, in dieser Reihenfolge: Dienste ausschalten, das Konto aus der
    Gruppe docker nehmen, Pakete (ohne etwas Fremdes mitzunehmen), den Snap, zuletzt Claude Code. Jeder Punkt wird danach geprüft.
    Was bleibt, bekommt im Plan den Grund: Der Bericht nennt es mit dem Befehl von Hand. Gibt (Zeilen, gelungen, erledigte
    Schlüssel des Verzeichnisses) zurück."""
    zeilen: list[Zeile] = []
    erledigt: set[str] = set()
    gelungen = True
    tun = [p for p in plan["punkte"] if p["tun"]]
    vor = root_vorspann(interaktiv) if any(p["root"] for p in tun) else []

    def fertig(p: dict, wie: str) -> None:
        p["entfernt"] = True
        erledigt.add(verzeichnis.schluessel(p["e"]))
        zeilen.append((GUT, p["titel"], wie))

    def bleibt_(p: dict, grund: str, fehler: bool = True) -> None:
        """Es bleibt. `fehler`: Es hätte entfernt werden sollen und ging nicht. Sonst bleibt es mit Absicht (es nähme Fremdes mit)."""
        nonlocal gelungen
        p.update(tun=False, grund=grund)
        zeilen.append((FEHLT if fehler else AUS, p["titel"], f"bleibt: {grund} Von Hand: {p['von_hand']}"))
        gelungen = gelungen and not fehler

    for p in tun:
        if p["root"] and vor is None:
            bleibt_(p, "Die Rechte (sudo) fehlten.")
    tun = [p for p in tun if p["tun"]]
    # 1. Dienste, die die Einrichtung eingeschaltet hat
    for p in (p for p in tun if p["e"]["art"] == "dienst"):
        e = p["e"]
        if e["system"] == "systemd":
            if einrichten.lauf(["systemctl", "is-enabled", e["name"]], 15)[1].strip() not in ("enabled", "enabled-runtime"):
                fertig(p, "war schon ausgeschaltet")
                continue
            code, text = einrichten.lauf(vor + ["systemctl", "disable", "--now", e["name"]], 120, "dienste.log")
        elif e["system"] == "openrc":
            einrichten.lauf(vor + ["rc-service", e["name"], "stop"], 120, "dienste.log")
            code, text = einrichten.lauf(vor + ["rc-update", "del", e["name"]], 60, "dienste.log")
        else:
            code, text = einrichten.lauf(["brew", "services", "list"], 60)
            if code == 0 and not any(z.split()[:2] == [e["name"], "started"] for z in text.splitlines()):
                fertig(p, "lief schon nicht mehr")
                continue
            code, text = einrichten.lauf(["brew", "services", "stop", e["name"]], 120, "dienste.log")
        if code == 0:
            fertig(p, "ausgeschaltet")
        else:
            bleibt_(p, f"Liess sich nicht ausschalten ({_letzte(text)}).")
    # 2. Das Konto aus der Gruppe docker. Das gilt ab der nächsten Anmeldung
    for p in (p for p in tun if p["e"]["art"] == "gruppe"):
        e = p["e"]
        if not einrichten.konto_in_gruppe(e["konto"], e["gruppe"]):
            fertig(p, "stand schon nicht mehr darin")
            continue
        code, text = einrichten.lauf(vor + ["gpasswd", "-d", e["konto"], e["gruppe"]], 60, "dienste.log")
        if code == 0 and not einrichten.konto_in_gruppe(e["konto"], e["gruppe"]):
            fertig(p, "herausgenommen. Das gilt ab der nächsten Anmeldung")
        else:
            bleibt_(p, f"Liess sich nicht herausnehmen ({_letzte(text)}).")
    # 3. Pakete, je Paketverwaltung. Erst fragen, ob es noch da ist und was die Paketverwaltung mitnähme
    verwaltungen: dict[str, list[dict]] = {}
    for p in (p for p in tun if p["e"]["art"] == "paket"):
        verwaltungen.setdefault(p["e"]["verwaltung"], []).append(p)
    for verwaltung, liste in verwaltungen.items():
        da = []
        for p in liste:
            stand = verzeichnis.paket_da(verwaltung, p["e"]["paket"])
            if stand is False:
                fertig(p, "war schon entfernt")
            elif stand is None:
                bleibt_(p, "Die Paketverwaltung lässt sich nicht fragen, ob es noch installiert ist.")
            else:
                da.append(p)
        frei, gesperrt = _probe(verwaltung, vor or [], da) if da else ([], [])
        for p, grund in gesperrt:
            bleibt_(p, grund, fehler=False)
        if not frei:
            continue
        pakete = [p["e"]["paket"] for p in frei]
        if verwaltung == "winget":
            for paket in pakete:
                if einrichten.lauf(ENTFERNEN["winget"] + [paket, "--disable-interactivity"], 900, "pakete.log", anzeige=f"{paket} wird entfernt (winget)")[0] != 0:
                    einrichten.lauf(ENTFERNEN["winget"] + [paket], 900, "pakete.log", anzeige=f"{paket} wird entfernt (winget)")      # ältere winget ohne den Schalter
            text = ""
        else:
            vorspann = (vor or []) if verwaltung in MIT_ROOT else []        # Homebrew nie mit sudo
            befehl = vorspann + (["env", "DEBIAN_FRONTEND=noninteractive"] if verwaltung == "apt" and vorspann else []) + ENTFERNEN[verwaltung] + pakete
            _code, text = einrichten.lauf(befehl, 1800, "pakete.log", {**os.environ, "DEBIAN_FRONTEND": "noninteractive"},
                                          anzeige=f"{' '.join(pakete)} wird entfernt ({verwaltung})")
        for p in frei:
            if verzeichnis.paket_da(verwaltung, p["e"]["paket"]) is False:
                fertig(p, "entfernt")
            else:
                bleibt_(p, f"Liess sich nicht entfernen ({_letzte(text)}).")
    # 4. Der Snap
    for p in (p for p in tun if p["e"]["art"] == "snap"):
        name = p["e"]["paket"]
        if verzeichnis.paket_da("snap", name) is False:
            fertig(p, "war schon entfernt")
            continue
        _code, text = einrichten.lauf(vor + ["snap", "remove", name], 900, "pakete.log", anzeige=f"{name} wird entfernt (Snap)")
        if verzeichnis.paket_da("snap", name) is False:
            fertig(p, "entfernt. Snap hebt eine Sicherung seiner Daten 31 Tage lang auf")
        else:
            bleibt_(p, f"Liess sich nicht entfernen ({_letzte(text)}).")
    # 5. Claude Code, zuletzt: Das Programm und seine Fassungen. Konto und Einstellungen (~/.claude) bleiben, sie dienen nicht nur hier
    for p in (p for p in tun if p["e"]["art"] == "claude"):
        ziel, fassungen = Path(p["e"]["pfad"]), Path.home() / ".local" / "share" / "claude"
        if not ziel.exists() and not ziel.is_symlink():
            fertig(p, "war schon entfernt")
            continue
        mit = fassungen.is_dir() and not plattform.ist_verweis(fassungen)
        gruende = [g for g in (_weg(ziel), _weg(fassungen) if mit else "") if g]
        if gruende:
            bleibt_(p, f"Liess sich nicht entfernen ({'; '.join(gruende)}).")
        else:
            fertig(p, f"entfernt ({ziel}" + (f" und {fassungen})" if mit else ")"))
    return zeilen, gelungen, erledigt


def merker_aufraeumen() -> None:
    """Der Ordner, in dem laufende Oberflächen sich vermerken (tools/dienste.py): die Merker dieses Projekts, und der Ordner selbst,
    wenn er danach leer ist. Andere Arbeitsplätze desselben Kontos nutzen ihn auch."""
    ordner = dienste._merker_ordner()
    if ordner is None:
        return
    for datei in ordner.glob(f"oberflaeche-{dienste.kennung()}-*"):
        with contextlib.suppress(OSError):
            datei.unlink()
    with contextlib.suppress(OSError):
        ordner.rmdir()


def bleibt_deinstallieren(sicherung: Path | None, ablage: str | os.PathLike | None, d: dict) -> list[tuple[str, str]]:
    """Was nach «Vollständig deinstallieren» auf dem Rechner bleibt: jeder Ort, mit dem Grund und, wo es einen gibt, dem Befehl von
    Hand. Sicherung und Ablage nennt es ohne Befehl: Sie sind Beweismittel und Klartext, und wer sie entfernt, entscheidet das selbst."""
    alles = dict(bleibt(sicherung, ablage))
    rest = [("Sicherung der Fallakten und Gesprächsverläufe", f"{alles['Sicherung der Fallakten']} (mit dem Bericht). Beweismittel: Entfernen nur von Hand, "
                                                              "bewusst und nach den Regeln der Dienststelle"),
            ("Ablage des Sachbearbeiters", f"{alles['Ablage des Sachbearbeiters']}. Entfernen nur von Hand, aus demselben Grund")]
    fremd = d["claude"]["fremd"]
    orte = [claude_konto(), *(z for z in claude_zustand() if z.is_file() and not innerhalb(z, claude_konto()))]
    von_hand_konto = ("; ".join(f'Remove-Item -Recurse "{o}"' for o in orte) if WINDOWS else "rm -rf " + " ".join(f"'{o}'" for o in orte))
    rest.append(("Konto und Einstellungen von Claude Code", f"{', '.join(str(o) for o in orte)}: eure Anmeldung"
                 + (f" und die Verläufe zu {fremd} {'anderem Ordner' if fremd == 1 else 'anderen Ordnern'}" if fremd else "")
                 + f". Sie dienen nicht nur diesem Arbeitsplatz. Von Hand: {von_hand_konto}"))
    rest += list((d.get("docker") or {}).get("bleibt") or [])
    s = d["system"]
    for p in s["punkte"]:
        if not p["tun"]:
            rest.append((p["titel"], f"bleibt. {p['grund']} Von Hand: {p['von_hand']}"))
    rest += d["nicht_im_verzeichnis"]
    if s["fehler"]:
        rest.append(("Verzeichnis der Installationen", f"liess sich nicht lesen ({s['datei']}: {s['fehler']}). Es bleibt, und mit ihm alles, was es nennt"))
    elif not s["gibt_es"]:
        rest.append(("Verzeichnis der Installationen", f"keines gefunden ({s['datei']}). Die Einrichtung führt es seit dem 30.11.2026: Was sie davor im "
                                                       "System installiert hat, bleibt"))
    elif s["andere"]:
        rest.append(("Verzeichnis der Installationen", f"{s['datei']}: bleibt für den weiteren Arbeitsplatz ({', '.join(s['andere'])})"))
    venv = [p["e"]["paket"] for p in s["punkte"] if p["e"].get("wofuer") == "venv"]
    rest.append(("Python", "bleibt: Die Deinstallation läuft selbst damit, und oft braucht das System es. Was die Startskripte (setup.sh, setup.cmd) "
                           "für Python installiert haben, steht nicht im Verzeichnis. "
                           + (f"Die Pakete für venv und pip ({', '.join(venv)}) hat die Einrichtung installiert: Sie werden entfernt, wenn nichts dagegen "
                              "spricht (siehe «venv und pip»)" if venv else
                              "Pakete für venv und pip entfernt die Deinstallation nur, wenn sie im Verzeichnis stehen. Hier steht keines darin")))
    entfernt = [p for p in s["punkte"] if p.get("entfernt", p["tun"])]
    verwaltungen = sorted({p["e"]["verwaltung"] for p in entfernt if p["e"]["art"] == "paket"})
    if verwaltungen:
        aufraeumen = {"apt": "sudo apt-get autoremove", "dnf": "sudo dnf autoremove", "yum": "sudo yum autoremove", "pacman": "sudo pacman -Qdtq, dann sudo pacman -Rs …",
                      "zypper": "sudo zypper packages --unneeded, dann sudo zypper remove …", "brew": "brew autoremove"}
        befehle = "; ".join(aufraeumen[v] for v in verwaltungen if v in aufraeumen)
        rest.append(("Mitinstallierte Abhängigkeiten", "Was die Paketverwaltung zusammen mit einem Paket installiert hat, bleibt"
                     + (f". Von Hand, mit Bedacht, denn es entfernt alles, was nichts mehr braucht, auch Fremdes: {befehle}" if befehle else "")))
    if any(_docker_teil(p["e"]) and p["e"]["art"] == "paket" for p in entfernt):
        rest.append(("Daten von Docker", "/var/lib/docker: Was Docker dort noch hält, bleibt beim Entfernen des Pakets. Von Hand: sudo rm -rf /var/lib/docker"))
    if any(p["e"]["art"] == "snap" for p in entfernt):
        rest.append(("Sicherung von Snap", "Snap hebt beim Entfernen die Daten von Chromium 31 Tage lang auf. Von Hand: sudo snap saved, dann sudo snap forget <Nummer>"))
    return rest


def plan_zeilen_deinstallieren(p: dict) -> list[Zeile]:
    """Der Plan von «Vollständig deinstallieren» in Zeilen: was «Alles löschen» täte, und davor, was dazukommt."""
    zeilen = plan_zeilen(p)
    d = p["deinstallieren"]
    mehr: list[Zeile] = []
    b = d["docker"]
    if b["laeuft"]:
        teile = [_zahl(len(b["volumes"]), "Volume ohne Namen", "Volumes ohne Namen") if b["volumes"] else "",
                 f"das Netz {', '.join(b['netze'])}" if b["netze"] else "", f"{len(b['pruefung'])} Container der Prüfung von Robin" if b["pruefung"] else ""]
        teile = [t for t in teile if t]
        mehr.append((GUT, "Weiteres bei Docker", ", ".join(teile) + ": wird entfernt") if teile else (AUS, "Weiteres bei Docker", "keine Volumes ohne Namen, kein eigenes Netz von Docker Compose"))
    c = d["claude"]
    if c["dateien"] or c["eintraege"] or c["verlauf"]:
        mehr.append((GUT, "Gesprächsverläufe von Claude Code", f"{len(c['ordner'])} Ordner mit {_zahl(len(c['dateien']), 'Datei', 'Dateien')} ({groesse(c['bytes'])}), "
                     f"{_zahl(len(c['eintraege']), 'Eintrag', 'Einträge')} in den Einstellungen, {_zahl(len(c['verlauf']), 'Eingabe', 'Eingaben')}: "
                     "werden in ein eigenes Archiv gesichert, dann gelöscht"))
    else:
        mehr.append((AUS, "Gesprächsverläufe von Claude Code", "Claude Code führt zu diesem Ordner nichts"))
    s = d["system"]
    if s["fehler"]:
        mehr.append((FEHLT, "Im System installiert", f"Das Verzeichnis der Installationen lässt sich nicht lesen: Im System wird nichts entfernt ({s['fehler']})"))
    elif not s["punkte"]:
        mehr.append((AUS, "Im System installiert", "Das Verzeichnis der Installationen nennt nichts: Im System wird nichts entfernt" if s["gibt_es"] else
                     "Kein Verzeichnis der Installationen: Im System wird nichts entfernt. Was bleibt, steht unten"))
    for punkt in s["punkte"]:
        frage = punkt["root"] and s["root"] is None
        mehr.append((GUT, punkt["titel"], "wird entfernt" + (" (sudo fragt einmal nach eurem Passwort)" if frage else "")) if punkt["tun"] else
                    (AUS, punkt["titel"], f"bleibt: {punkt['grund']}"))
    if s["gibt_es"] and not s["fehler"]:
        mehr.append((GUT, "Verzeichnis der Installationen", f"{s['datei']}: wird zuletzt entfernt") if not s["andere"] else
                    (AUS, "Verzeichnis der Installationen", f"{s['datei']}: bleibt für den weiteren Arbeitsplatz"))
    stelle = next((i for i, z in enumerate(zeilen) if z[1] == "Projektordner"), len(zeilen))
    return zeilen[:stelle] + mehr + zeilen[stelle:]


# Der Helfer: ein eigenes kleines Programm, das ausserhalb des Projekts liegt und läuft. Es wartet, bis der Prozess beendet ist,
# der es gestartet hat, prüft den Ordner noch einmal und entfernt ihn dann. Was es tat, hängt es an den Bericht.
HELFER = r'''
"""Entfernt den Projektordner des OSINT-Ermittlungsarbeitsplatzes, sobald das Programm beendet ist, das diesen Helfer
gestartet hat. Gestartet von tools/loeschen.py, aus einer Kopie ausserhalb des Projekts."""
import json, os, shutil, stat, sys, threading, time
from pathlib import Path

a = json.loads(sys.argv[1])
ordner, bericht = Path(a["ordner"]), Path(a["bericht"])
selbst = Path(__file__).resolve()


def beendet(sekunden):
    """Wartet, bis das Programm beendet ist, das diesen Helfer gestartet hat. Zwischen beiden liegt eine Leitung, an der
    nie etwas kommt: Endet das Programm, schliesst das System sie, auf jedem System gleich. Das gilt auch für einen
    Prozess, der zwar beendet, aber noch nicht abgeräumt ist. Gibt zurück, ob das Ende in der Frist kam."""
    fertig = threading.Event()

    def lesen():
        try:
            while sys.stdin.buffer.read(4096):
                pass
        except (OSError, ValueError, AttributeError):
            pass
        fertig.set()
    threading.Thread(target=lesen, daemon=True).start()
    return fertig.wait(sekunden)


def drin(pfad, in_ordner):
    try:
        Path(pfad).resolve().relative_to(Path(in_ordner).resolve())
    except ValueError:
        return False
    return True


def hindernis():
    """Dieselbe Prüfung wie vor dem Start, unmittelbar vor dem Löschen: Ist das wirklich der Projektordner, und nichts Fremdes?"""
    if not ordner.is_absolute() or ordner != ordner.resolve():
        return "kein aufgelöster, vollständiger Pfad"
    if not ordner.is_dir() or ordner.is_symlink():
        return "kein Ordner"
    if ordner.parent == ordner:
        return "die Wurzel des Dateisystems"
    fehlend = [k for k in a["kennzeichen"] if not (ordner / k).is_file()]
    if fehlend:
        return "nicht der Projektordner dieses Arbeitsplatzes: " + ", ".join(fehlend) + " fehlt"
    if drin(Path.home(), ordner):
        return "der Benutzerordner liegt darin"
    if drin(bericht, ordner) or drin(selbst, ordner):
        return "der Bericht oder dieses Programm liegt darin"
    return ""


def schreiben(zeile):
    try:
        with open(bericht, "a", encoding="utf-8", newline="\n") as f:
            f.write(zeile + "\n")
    except OSError:
        pass


def verweis(pfad):
    """Ein symbolischer Link oder, unter Windows, eine Verknüpfung des Dateisystems (Junction)."""
    try:
        st = os.lstat(pfad)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                                            and getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))


def nochmal(funktion, ziel, fehler):
    """Schreibgeschützt ist kein Hindernis (Rohdaten sind es mit Absicht): Rechte öffnen und noch einmal versuchen. Nur beim
    Entfernen selbst, und nie durch einen Verweis hindurch: Sein Ziel liegt vielleicht ausserhalb und gehört nicht dazu."""
    if funktion not in (os.unlink, os.rmdir) or verweis(ziel):
        raise fehler[1] if isinstance(fehler, tuple) else fehler
    os.chmod(ziel, stat.S_IRWXU if os.path.isdir(ziel) else stat.S_IWRITE | stat.S_IREAD)
    funktion(ziel)


von_hand = ('rmdir /s /q "' + str(ordner) + '"') if os.name == "nt" else ("rm -rf '" + str(ordner) + "'")


def entfernen():
    """Prüft, wartet, prüft noch einmal und entfernt dann den Ordner. Gibt die Zeile für den Bericht zurück."""
    frist = float(a.get("warten", 120))
    grund = hindernis()
    if grund:
        return "NICHT ENTFERNT  Projektordner " + str(ordner) + ": " + grund + ". Es wurde nichts angefasst."
    if not beendet(frist):
        # Das Programm läuft noch: Unter ihm wird nichts weggeräumt. Die Daten sind schon gelöscht, es bleibt der Code
        return ("NICHT ENTFERNT  Projektordner " + str(ordner) + ": Das Programm, das gelöscht hat, lief nach " + str(int(frist))
                + " Sekunden noch. Es beenden und den Ordner von Hand entfernen: " + von_hand)
    grund = hindernis()
    if grund:
        return "NICHT ENTFERNT  Projektordner " + str(ordner) + ": " + grund + ". Es wurde nichts angefasst."
    letzter = ""
    for _versuch in range(int(a.get("versuche", 15))):     # unter Windows gibt ein eben beendeter Prozess seine Dateien nicht sofort frei
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(ordner, onexc=nochmal)
            else:
                shutil.rmtree(ordner, onerror=nochmal)
        except OSError as e:
            letzter = type(e).__name__ + ": " + str(e.strerror or e)
        if not ordner.exists():
            break
        time.sleep(1)
    if not ordner.exists():
        return "ENTFERNT        Projektordner " + str(ordner) + " (mit Code, Einstellungen und Python-Umgebung)"
    rest = sum(1 for _ in ordner.rglob("*"))
    return ("NICHT VOLLSTÄNDIG  Projektordner " + str(ordner) + ": " + str(rest) + " Einträge bleiben (" + (letzter or "in Gebrauch")
            + "). Steht noch ein Terminal in dem Ordner? Dann den Ordner verlassen und von Hand entfernen: " + von_hand)


try:
    ergebnis = entfernen()
except Exception as e:      # was auch immer geschah: Der Bericht sagt es, statt ohne seine letzte Zeile zu enden
    ergebnis = ("NICHT VOLLSTÄNDIG  Projektordner " + str(ordner) + ": unerwarteter Fehler (" + type(e).__name__ + ": " + str(e)
                + "). Nachsehen, ob der Ordner noch da ist, und ihn von Hand entfernen: " + von_hand)
schreiben(ergebnis)
schreiben("Ende des Berichts.")
try:
    selbst.unlink()
except OSError:
    pass
# Nicht über das gewöhnliche Ende von Python: Wartet der Thread noch an der Leitung (die Frist lief ab), endete das Aufräumen
# des Interpreters in einem Absturz, mit Absturzmeldung des Systems
os._exit(0)
'''


def basis_python() -> str:
    """Das Python, mit dem der Helfer läuft: nie das der Python-Umgebung im Projekt, denn die wird entfernt."""
    return getattr(sys, "_base_executable", None) or sys.executable


LAUFENDE_HELFER: list[subprocess.Popen] = []       # solange dieses Programm läuft, bleibt die Leitung zu jedem Helfer offen


def helfer_starten(projekt: Path, bericht: Path, warten: float = 120, versuche: int = 15) -> subprocess.Popen:
    """Startet den Helfer, der den Projektordner entfernt, sobald dieses Programm beendet ist. Woran er das merkt: An seiner
    Eingabe hängt eine Leitung zu diesem Programm, an der nie etwas kommt. Endet das Programm, schliesst das System sie.
    Das trägt auf jedem System und auch dann, wenn der beendete Prozess noch nicht abgeräumt ist.
    Löst Fehler aus, wenn der Ordner nicht der Projektordner ist. Gibt den Prozess des Helfers zurück."""
    grund = nicht_loeschbar(projekt, bericht)
    if grund:
        raise Fehler(f"Der Projektordner wird nicht entfernt: {grund}")
    griff, name = tempfile.mkstemp(prefix="osint-loeschen-", suffix=".py")
    with os.fdopen(griff, "w", encoding="utf-8", newline="\n") as f:
        f.write(HELFER)
    if innerhalb(Path(name), projekt):
        Path(name).unlink()
        raise Fehler("Der temporäre Ordner des Systems liegt im Projektordner. So lässt er sich nicht von selbst entfernen.")
    angaben = {"ordner": str(projekt), "bericht": str(bericht), "kennzeichen": list(KENNZEICHEN), "warten": warten, "versuche": versuche}
    # Nur, was ein Python zum Laufen braucht: Schlüssel aus der Umgebung dieses Terminals erbt der Helfer nicht
    umgebung = {n: w for n, w in os.environ.items() if n.upper() in ("PATH", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR",
                                                                     "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "COMSPEC", "PATHEXT")}
    mehr = {"creationflags": 0x00000008 | 0x00000200} if WINDOWS else {"start_new_session": True}      # losgelöst vom Terminal: Er überlebt dessen Ende
    helfer = subprocess.Popen([basis_python(), "-I", name, json.dumps(angaben)], cwd=tempfile.gettempdir(), env=umgebung, stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, **mehr)
    LAUFENDE_HELFER.append(helfer)      # nicht loslassen: Räumte Python das Objekt weg, schlösse sich die Leitung zu früh
    return helfer


def _berichtskopf(zeit: datetime, projekt: Path, weg: str, titel: str = ALLES) -> list[str]:
    return [f"{titel} · OSINT-Ermittlungsarbeitsplatz", f"Zeit: {zeit.astimezone().isoformat(timespec='seconds')}", f"Projektordner: {projekt}",
            f"Ausgelöst: {weg}", ""]


def bericht_anlegen(datei: Path, zeit: datetime, projekt: Path, weg: str, titel: str = ALLES) -> None:
    """Legt den Bericht an, bevor irgendetwas geschieht: Nach dem Löschen ist er der einzige Beleg dafür. Lässt er sich nicht
    schreiben, wird nicht gelöscht. Unter Linux und macOS von Anfang an nur für das eigene Konto lesbar."""
    try:
        ordner_anlegen(datei.parent)
        # O_BINARY: Unter Windows machte der Textmodus des Systems sonst aus jedem Zeilenende zwei Zeichen
        griff = os.open(datei, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(griff, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(_berichtskopf(zeit, projekt, weg, titel) + ["Begonnen. Gelöscht ist noch nichts. Dieser Bericht wird am Schluss vervollständigt."]) + "\n")
    except FileExistsError as e:
        raise Fehler(f"{datei} gibt es schon. Bitte in einer Sekunde noch einmal versuchen.") from e
    except OSError as e:
        raise Fehler(f"Der Bericht liess sich nicht anlegen ({datei}): {e}") from e


def _berichtsanfang(zeit: datetime, projekt: Path, weg: str, zeilen: list[Zeile], sicherung: dict | None, verlauf: dict | None, titel: str) -> list[str]:
    """Kopf, Sicherungen und die Zeilen bis hierher: der Anfang des Berichts, ob er fertig ist, unterwegs oder abgebrochen."""
    wort = {GUT: "ERLEDIGT", FEHLT: "NICHT ERLEDIGT"}
    text = _berichtskopf(zeit, projekt, weg, titel)
    if sicherung:
        text += [f"Sicherung der Fallakten: {sicherung['archiv']}", f"  SHA-256 des Archivs: {sicherung['sha256']}",
                 f"  {sicherung['dateien']} Dateien, {groesse(sicherung['bytes'])}, Fälle: {', '.join(sicherung['faelle']) or '(lose Dateien)'}", ""]
    else:
        text += ["Sicherung der Fallakten: keine. Ausser dem Musterfall gab es weder Fallakten noch Sitzungsprotokolle noch eine Fall-DB.", ""]
    if verlauf:
        text += [f"Sicherung der Gesprächsverläufe von Claude Code zu diesem Ordner: {verlauf['archiv']}", f"  SHA-256 des Archivs: {verlauf['sha256']}",
                 f"  {verlauf['dateien']} Dateien, {groesse(verlauf['bytes'])}", ""]
    elif titel == DEINSTALLIEREN:
        text += ["Sicherung der Gesprächsverläufe von Claude Code: keine. Claude Code führte zu diesem Ordner nichts.", ""]
    return text + [f"{wort.get(zeichen, 'HINWEIS'):<15} {was}: {wie}" for zeichen, was, wie in zeilen]


def bericht_schreiben(datei: Path, zeit: datetime, projekt: Path, weg: str, zeilen: list[Zeile], sicherung: dict | None, rest: list[tuple[str, str]],
                      verlauf: dict | None = None, titel: str = ALLES) -> None:
    """Der Bericht im Sicherungsordner: was gelöscht wurde, wo die Sicherung liegt, was bleibt. Den letzten Schritt hängt der Helfer an.
    `verlauf`: die Sicherung dessen, was Claude Code zu diesem Ordner führte (nur beim vollständigen Deinstallieren)."""
    text = _berichtsanfang(zeit, projekt, weg, zeilen, sicherung, verlauf, titel)
    text += ["", "Was bleibt:"] + [f"  {was}: {wo}" for was, wo in rest] + ["", "Letzter Schritt (der Projektordner selbst):"]
    plattform.text_schreiben(datei, "\n".join(text) + "\n")      # die Datei gibt es schon (bericht_anlegen): Ihre Rechte bleiben


def bericht_zwischenstand(datei: Path, zeit: datetime, projekt: Path, weg: str, zeilen: list[Zeile], sicherung: dict | None, verlauf: dict | None,
                          titel: str, offen: list[str], von_hand_: list[str], abbruch: str = "") -> None:
    """Der Bericht, während entfernt wird: was schon geschah (die Zeilen) und was noch offen ist, mit dem Befehl von Hand. Nach jedem
    Schritt neu geschrieben: Bricht der Vorgang ab, durch Strg+C, einen Fehler oder einen Absturz, sagt der Bericht trotzdem, wie
    weit es kam. `abbruch`: der Grund, wenn der Vorgang eben abgebrochen ist."""
    nochmal = f"{SETUP} --deinstallieren" if titel == DEINSTALLIEREN else f"{PY} tools/loeschen.py alles"
    text = _berichtsanfang(zeit, projekt, weg, zeilen, sicherung, verlauf, titel) + [""]
    if abbruch:
        text += [f"ABGEBROCHEN     {abbruch}. Ein Teil ist entfernt (die Zeilen oben), der Rest nicht.", "Noch nicht erledigt: " + "; ".join(offen) + "."]
    else:
        text += ["Läuft noch. Noch nicht erledigt: " + "; ".join(offen) + ".",
                 "Endet der Bericht hier, brach der Vorgang ab: Was oben steht, ist geschehen, der Rest nicht."]
    text += [f"Den Rest erledigt ein neuer Aufruf am Terminal: {nochmal}. Er sichert, was noch da ist, prüft wieder, was anderem dient, und fragt nach."]
    if von_hand_:
        text += ["Von Hand, mit Bedacht:"] + [f"  {z}" for z in von_hand_]
    plattform.text_schreiben(datei, "\n".join(text) + "\n")


def _abbruchgrund(e: BaseException) -> str:
    if isinstance(e, KeyboardInterrupt):
        return "Abgebrochen mit Strg+C"
    return f"Abgebrochen durch einen Fehler ({type(e).__name__}{': ' + str(e)[:200] if str(e) else ''})"


def _ordner_von_hand(pfade: list[Path]) -> str:
    if WINDOWS:
        return "; ".join(f'Remove-Item -Recurse -Force "{p}"' for p in pfade)
    return "rm -rf " + " ".join(f"'{p}'" for p in pfade)


def ausfuehren(projekt: Path = PROJEKT, sicherung: str | os.PathLike | None = None, *, weg: str = "Terminal", aus_oberflaeche: bool = False,
               zeit: datetime | None = None, ablage: str | os.PathLike | None = None, deinstallieren: bool = False, interaktiv: bool = False) -> dict:
    """Löscht den Arbeitsplatz. Reihenfolge: den Bericht anlegen. Beenden, was läuft. Fallakten sichern und die Sicherung
    prüfen. Container und Abbilder entfernen. Schlüssel, Fallakten und Einstellungen löschen. Den Helfer starten, der den
    Projektordner entfernt.
    Löst Fehler aus, solange noch nichts gelöscht ist (Hindernis, Bericht oder Sicherung gescheitert). Danach berichtet jede Zeile für sich.
    Nach jedem Schritt wird der Bericht fortgeschrieben. Bricht der Vorgang danach ab (Strg+C, ein unerwarteter Fehler), hält der
    Bericht fest, was geschah und was noch offen ist, und der Abbruch geht weiter an den Aufrufer, mit dem Ort des Berichts als
    Merkmal `osint_bericht`. Bricht er während der Sicherung ab, bleibt wie bei einem Fehler nichts davon liegen.
    `aus_oberflaeche`: Die Oberfläche ruft selbst auf. Sie hat ihre Ermittlungen schon angehalten und beendet sich danach.
    Weitere Oberflächen desselben Projekts werden in beiden Fällen beendet, die aufrufende nie. `ablage`: die Ablage der
    aufrufenden Oberfläche, für die Angabe, was bleibt.
    `deinstallieren`: «Vollständig deinstallieren». Mit den Fallakten werden auch die Gesprächsverläufe von Claude Code zu diesem
    Ordner gesichert und geprüft, bevor irgendetwas gelöscht wird. Nach «Alles löschen» kommen dazu: weitere Reste bei Docker, die
    Verläufe, was die Einrichtung im System installiert hat (Verzeichnis der Installationen), zuletzt das Verzeichnis selbst.
    `interaktiv`: Am Terminal darf sudo nach dem Passwort fragen, aus der Oberfläche nie."""
    zeit = zeit or datetime.now().astimezone()
    projekt = Path(projekt).resolve()       # der Ordner selbst, nicht ein Verweis auf ihn
    titel = DEINSTALLIEREN if deinstallieren else ALLES
    grund = hindernis(projekt, ablageort(ablage))
    if grund:
        raise Fehler(grund)
    ordner = sicherungsordner(sicherung, projekt)
    bericht = ordner / f"bericht-{zeit.strftime('%Y%m%d-%H%M%S')}.txt"
    bericht_anlegen(bericht, zeit, projekt, weg, titel)
    zeilen: list[Zeile] = []
    gelungen = True
    # 1. Beenden, was läuft: Eine Oberfläche hält dabei ihre Ermittlungen an. Erst danach steht fest, was in den Fallakten steht
    beendet = dienste.oberflaeche_beenden()
    zeilen += beendet or ([] if aus_oberflaeche else [(AUS, "Oberfläche", "läuft nicht")])
    gelungen = gelungen and all(zeichen != FEHLT for zeichen, _, _ in beendet)
    # 2. Sichern und prüfen. Scheitert das, endet hier alles: Gelöscht ist noch nichts, und der angefangene Bericht verschwindet wieder
    claude = claude_daten(projekt) if deinstallieren else None
    gesichert, verlauf = None, None
    try:
        gesichert = sichern(projekt, ordner, zeit, weg)
        if claude is not None:
            verlauf = claude_sichern(projekt, claude, ordner, zeit, weg)
    except BaseException:       # auch bei Strg+C: Gelöscht ist noch nichts, und was eben angelegt wurde, verschwindet wieder
        if gesichert:       # die Fallakten sind gesichert, die Verläufe nicht: Gelöscht wird nichts, und die eben angelegte Kopie verschwindet wieder
            for datei in (Path(gesichert["archiv"]), Path(gesichert["archiv"] + ".sha256")):
                with contextlib.suppress(OSError):
                    datei.unlink()
        with contextlib.suppress(OSError):
            bericht.unlink()
        raise
    zeilen.append((GUT, "Fallakten gesichert", f"{gesichert['archiv']} ({gesichert['dateien']} Dateien, {groesse(gesichert['bytes'])}, geprüft)") if gesichert else
                  (AUS, "Fallakten gesichert", "nichts zu sichern: Ausser dem Musterfall gab es weder Fallakten noch Sitzungsprotokolle noch eine Fall-DB"))
    if deinstallieren:
        zeilen.append((GUT, "Gesprächsverläufe gesichert", f"{verlauf['archiv']} ({verlauf['dateien']} Dateien, {groesse(verlauf['bytes'])}, geprüft)") if verlauf else
                      (AUS, "Gesprächsverläufe gesichert", "nichts zu sichern: Claude Code führte zu diesem Ordner nichts"))
    # Ab hier wird entfernt. Der Bericht hält nach jedem Schritt fest, was geschah und was noch offen ist. Bricht der Vorgang ab
    # (Strg+C während sudo oder apt, ein Fehler, ein Absturz), sagt er das, statt weiter «Gelöscht ist noch nichts»
    s_docker, s_rest, s_daten = "Container und Abbilder bei Docker", "Weiteres bei Docker", "Schlüssel, Fallakten und Einstellungen im Projekt"
    s_claude, s_system, s_vz, s_ordner = ("Gesprächsverläufe von Claude Code zu diesem Ordner", "Was die Einrichtung im System installiert hat",
                                          "Verzeichnis der Installationen", "Projektordner")
    offen = [s_docker, *([s_rest] if deinstallieren else []), s_daten, *([s_claude, s_system, s_vz] if deinstallieren else []), s_ordner]
    abbilder = [a for a in (webcheck_abbild(projekt), dienste.robin_abbild()) if a]
    unterwegs: dict = {"vorab": None, "system": None}

    def offen_von_hand() -> list[str]:
        """Für jeden offenen Schritt der Befehl von Hand, soweit er sich ohne weitere Fragen an das System sagen lässt."""
        hand: list[str] = []
        try:
            for schritt in offen:
                if schritt == s_docker:
                    hand.append(f"{schritt}: docker rm -f {dienste.WEBCHECK}; docker image rm {' '.join(abbilder)}")
                elif schritt == s_rest and unterwegs["vorab"] and (unterwegs["vorab"]["volumes"] or unterwegs["vorab"]["netze"]):
                    b = unterwegs["vorab"]
                    hand.append(f"{schritt}: " + "; ".join([f"docker volume rm {v}" for v in b["volumes"]] + [f"docker network rm {n}" for n in b["netze"]]))
                elif schritt == s_claude and claude and claude["ordner"]:
                    hand.append(f"{schritt} (gesichert in {verlauf['archiv'] if verlauf else ordner}): {_ordner_von_hand(claude['ordner'])}, dazu den Eintrag "
                                "zu diesem Ordner unter «projects» in ~/.claude.json")
                elif schritt == s_system:
                    punkte = (unterwegs["system"] or {}).get("punkte")
                    if punkte is None:
                        punkte = [{"titel": eintrag_titel(e), "von_hand": eintrag_von_hand(e)} for e in verzeichnis.lesen()["eintraege"]]
                    hand += [f"{p['titel']}: {p['von_hand']}" for p in punkte if not p.get("entfernt")]
                elif schritt == s_vz and Path(verzeichnis.ort()).exists():
                    hand.append(f"{schritt}, zuletzt: {_ordner_von_hand([verzeichnis.ort()])}")
                elif schritt == s_ordner:
                    hand.append(f"{schritt}: " + (f'rmdir /s /q "{projekt}"' if WINDOWS else f"rm -rf '{projekt}'"))
        except Exception:       # noqa: BLE001  der Bericht zählt mehr als jeder einzelne Befehl
            pass
        return hand

    def stand(abbruch: str = "") -> None:
        with contextlib.suppress(OSError):
            bericht_zwischenstand(bericht, zeit, projekt, weg, zeilen, gesichert, verlauf, titel, offen, offen_von_hand(), abbruch)

    def weiter() -> None:
        offen.pop(0)
        stand()

    rest_plan: dict | None = None
    try:
        stand()
        # 3. Container und Abbilder, dann die Daten: Schlüssel zuerst. Was zu den eigenen Containern gehört, wird vorher festgestellt
        vorab = unterwegs["vorab"] = docker_bestand(projekt) if deinstallieren else None
        entfernt, ok = docker_entfernen(projekt, ordner, zeit)
        zeilen += entfernt
        gelungen = gelungen and ok
        weiter()
        if vorab is not None:
            mehr, ok = docker_rest_entfernen(vorab)
            zeilen += mehr
            gelungen = gelungen and ok
            weiter()
        geloescht, ok = daten_loeschen(projekt)
        zeilen += geloescht
        gelungen = gelungen and ok
        weiter()
        if deinstallieren:
            # 4. Claude Code, dann was die Einrichtung im System installiert hat, zuletzt das Verzeichnis dazu
            mehr, ok = claude_entfernen(projekt, claude, verlauf)
            zeilen += mehr
            gelungen = gelungen and ok
            weiter()
            docker = dienste.docker_kurz()
            nachher = claude_daten(projekt)
            system = unterwegs["system"] = system_plan(projekt, interaktiv, docker_fremd_nachher(docker), nachher["fremd"])
            mehr, ok, erledigt = system_entfernen(system, interaktiv)
            zeilen += mehr
            gelungen = gelungen and ok
            merker_aufraeumen()
            weiter()
            lage, grund = verzeichnis.abschliessen(projekt, erledigt) if system["gibt_es"] else ("fehlt", "")
            zeilen.append({"entfernt": (GUT, "Verzeichnis der Installationen", f"entfernt ({system['datei']})"),
                           "aktualisiert": (AUS, "Verzeichnis der Installationen", f"bleibt für den weiteren Arbeitsplatz ({system['datei']})"),
                           "fehlt": (AUS, "Verzeichnis der Installationen", "gab es nicht"),
                           "fehler": (FEHLT, "Verzeichnis der Installationen", f"liess sich nicht entfernen ({grund}). Von Hand: {system['datei']}")}[lage])
            gelungen = gelungen and lage != "fehler"
            weiter()
            rest_plan = {"claude": nachher, "system": system, "docker": vorab, "nicht_im_verzeichnis": nicht_im_verzeichnis([p["e"] for p in system["punkte"]])}
        with contextlib.suppress(OSError):
            plattform.baum_loeschen(einrichten.LOGS)        # die Protokolle der Einrichtung im temporären Ordner des Systems
        rest = bleibt(ordner, ablage) if rest_plan is None else bleibt_deinstallieren(ordner, ablage, rest_plan)
        try:
            bericht_schreiben(bericht, zeit, projekt, weg, zeilen, gesichert, rest, verlauf, titel)
        except OSError as e:        # gelöscht ist schon: Jetzt wird gemeldet, nicht mehr abgebrochen
            gelungen = False
            zeilen.append((FEHLT, "Bericht", f"liess sich nicht vervollständigen ({bericht}): {e}"))
    except BaseException as e:      # abgebrochen, nachdem schon entfernt wurde: Der Bericht sagt, wie weit es kam, dann weiter wie zuvor
        stand(_abbruchgrund(e))
        with contextlib.suppress(AttributeError, TypeError):
            e.osint_bericht = str(bericht)      # type: ignore[attr-defined]  für den Aufrufer: Es ist schon etwas entfernt, und hier steht was
        raise
    # 4. Der Ordner selbst: Das übernimmt der Helfer, sobald dieser Prozess beendet ist
    try:
        helfer_starten(projekt, bericht)
        zeilen.append((GUT, "Projektordner", "wird entfernt, sobald dieses Programm beendet ist (wenige Sekunden). Der Bericht hält das Ergebnis fest"))
    except (Fehler, OSError) as e:
        gelungen = False
        befehl = f'rmdir /s /q "{projekt}"' if WINDOWS else f"rm -rf '{projekt}'"
        zeilen.append((FEHLT, "Projektordner", f"liess sich nicht von selbst entfernen ({e}). Von Hand: {befehl}"))
        with contextlib.suppress(OSError), open(bericht, "a", encoding="utf-8", newline="\n") as f:
            f.write(f"NICHT ENTFERNT  Projektordner {projekt}: {e}. Von Hand: {befehl}\nEnde des Berichts.\n")
    try:
        text = bericht.read_text(encoding="utf-8")
    except OSError:
        text = ""
    return {"gelungen": gelungen, "zeilen": zeilen, "sicherung": gesichert, "bericht": str(bericht), "ordner": str(ordner), "bleibt": rest,
            "verlauf": verlauf, "bericht_text": text}


# --------------------------------------------------------------------------- Aufruf

def abgebrochen(e: KeyboardInterrupt, wie: str) -> int:
    """Strg+C während «alles» oder «deinstallieren jetzt»: sagen, ob schon etwas entfernt ist und wo der Bericht steht, statt
    eines Tracebacks. 2: Gelöscht wurde nichts. 1: Ein Teil ist entfernt, der Rest nicht."""
    bericht = getattr(e, "osint_bericht", None)
    if not bericht:
        print("\n  Abgebrochen (Strg+C). Gelöscht wurde nichts.", file=sys.stderr)
        return 2
    nochmal = f"{SETUP} --deinstallieren" if wie == "deinstallieren" else f"{PY} tools/loeschen.py alles"
    print(f"\n  ABGEBROCHEN (Strg+C). Ein Teil ist schon entfernt, der Rest nicht.\n  Was geschah und was noch offen ist: {bericht}\n"
          f"  Den Rest erledigt ein neuer Aufruf: {nochmal}", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    hilfe = argv[:1] in (["-h"], ["--help"], ["--hilfe"])
    sicherung = None
    if "--sicherung" in argv:
        i = argv.index("--sicherung")
        if i + 1 >= len(argv):
            print(__doc__)
            return 2
        sicherung = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if hilfe or argv not in ([], ["plan"], ["alles"], ["deinstallieren"], ["deinstallieren", JETZT]):
        print(__doc__)
        return 0 if hilfe else 2
    if argv[:1] == ["deinstallieren"]:
        return main_deinstallieren(sicherung, ausfuehren_=argv[1:] == [JETZT])
    ui = einrichten.ui
    wunsch = argv[0] if argv else "plan"
    p = plan(PROJEKT, sicherung)
    if wunsch == "plan":
        ui.kopf("OSINT-Ermittlungsarbeitsplatz · Was «Alles löschen» täte", "Diese Anzeige ändert nichts.")
        for zeichen, was, wie in plan_zeilen(p):
            ui.zeile(zeichen, was, wie)
        ui.paare("Was bleibt", p["bleibt"])
        if p["hindernis"]:
            ui.zeile(FEHLT, "So geht es nicht", p["hindernis"])
        ui.paare("Löschen", [("Alles löschen", f"{PY} tools/loeschen.py alles"), ("Nur abschalten, nichts löschen", f"{PY} tools/dienste.py aus")])
        return 0
    if not plattform.terminal(sys.stdin, sys.stdout) or os.environ.get("CLAUDECODE") or os.environ.get("CLAUDE_CODE_ENTRYPOINT"):
        print("FEHLER: Den Arbeitsplatz löschen entscheidet ein Mensch am Terminal. Ohne Terminal und aus Claude Code heraus "
              f"läuft nur die Anzeige: {PY} tools/loeschen.py", file=sys.stderr)
        return 2
    ui.kopf("OSINT-Ermittlungsarbeitsplatz · Alles löschen", "Der Arbeitsplatz wird von diesem Rechner entfernt. Das lässt sich nicht rückgängig machen.")
    for zeichen, was, wie in plan_zeilen(p):
        ui.zeile(zeichen, was, wie)
    ui.paare("Was bleibt", p["bleibt"])
    if p["hindernis"]:
        ui.zeile(FEHLT, "So geht es nicht", p["hindernis"])
        return 2
    print(f"\n  Zur Bestätigung den Namen des Projektordners eintippen: {p['name']}\n  Alles andere bricht ab, und nichts wird geändert.")
    try:
        antwort = input("  > ").strip()
    except (EOFError, KeyboardInterrupt):
        antwort = ""
    if antwort != p["name"]:
        print("\n  Abgebrochen. Nichts wurde geändert.")
        return 2
    try:
        r = ausfuehren(PROJEKT, sicherung, weg="Terminal")
    except Fehler as e:
        print(f"\n  FEHLER: {e}\n  Gelöscht wurde nichts.", file=sys.stderr)
        return 2
    except KeyboardInterrupt as e:
        return abgebrochen(e, "alles")
    print()
    for zeichen, was, wie in r["zeilen"]:
        ui.zeile(zeichen, was, wie)
    ui.paare("Danach", [("Bericht", r["bericht"]), ("Dieses Terminal", "steht noch im Projektordner. Bitte in einen anderen Ordner wechseln: cd ..")])
    return 0 if r["gelungen"] else 1


def main_deinstallieren(sicherung: str | None, ausfuehren_: bool) -> int:
    """«deinstallieren»: zeigen, was entfernt würde und was bleibt. «deinstallieren jetzt»: dasselbe, dann die Bestätigung mit
    dem Namen des Projektordners, dann ausführen. Nur ein Mensch am Terminal, nie aus Claude Code heraus."""
    ui = einrichten.ui
    if ausfuehren_ and (not plattform.terminal(sys.stdin, sys.stdout) or os.environ.get("CLAUDECODE") or os.environ.get("CLAUDE_CODE_ENTRYPOINT")):
        print("FEHLER: Den Arbeitsplatz deinstallieren entscheidet ein Mensch am Terminal. Ohne Terminal und aus Claude Code heraus "
              f"läuft nur die Anzeige: {PY} tools/loeschen.py deinstallieren", file=sys.stderr)
        return 2
    p = plan(PROJEKT, sicherung, deinstallieren=True, interaktiv=True)
    if not ausfuehren_:
        ui.kopf("OSINT-Ermittlungsarbeitsplatz · Was «Vollständig deinstallieren» täte", "Diese Anzeige ändert nichts.")
    else:
        ui.kopf("OSINT-Ermittlungsarbeitsplatz · Vollständig deinstallieren",
                "Der Arbeitsplatz wird von diesem Rechner entfernt, samt dem, was die Einrichtung im System installiert hat. Das lässt sich nicht rückgängig machen.")
    for zeichen, was, wie in plan_zeilen_deinstallieren(p):
        ui.zeile(zeichen, was, wie)
    ui.paare("Was bleibt", p["bleibt"])
    if p["hindernis"]:
        ui.zeile(FEHLT, "So geht es nicht", p["hindernis"])
    if not ausfuehren_:
        ui.paare("Deinstallieren", [("Vollständig deinstallieren", f"{SETUP} --deinstallieren   (oder {PY} tools/loeschen.py deinstallieren {JETZT})"),
                                    ("Nur den Arbeitsplatz löschen", f"{PY} tools/loeschen.py alles"), ("Nur abschalten, nichts löschen", f"{PY} tools/dienste.py aus")])
        return 0
    if p["hindernis"]:
        return 2
    print(f"\n  Zur Bestätigung den Namen des Projektordners eintippen: {p['name']}\n  Alles andere bricht ab, und nichts wird geändert.")
    try:
        antwort = input("  > ").strip()
    except (EOFError, KeyboardInterrupt):
        antwort = ""
    if antwort != p["name"]:
        print("\n  Abgebrochen. Nichts wurde geändert.")
        return 2
    try:
        r = ausfuehren(PROJEKT, sicherung, weg="Terminal", deinstallieren=True, interaktiv=True)
    except Fehler as e:
        print(f"\n  FEHLER: {e}\n  Gelöscht wurde nichts.", file=sys.stderr)
        return 2
    except KeyboardInterrupt as e:
        return abgebrochen(e, "deinstallieren")
    print()
    for zeichen, was, wie in r["zeilen"]:
        ui.zeile(zeichen, was, wie)
    ui.paare("Was bleibt", r["bleibt"])
    ui.paare("Danach", [("Bericht", r["bericht"]), ("Dieses Terminal", "steht noch im Projektordner. Bitte in einen anderen Ordner wechseln: cd ..")])
    return 0 if r["gelungen"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

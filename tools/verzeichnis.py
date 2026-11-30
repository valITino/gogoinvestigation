#!/usr/bin/env python3
"""Das Verzeichnis dessen, was die Einrichtung im System installiert hat. Nur so kann «Vollständig deinstallieren» später
genau das entfernen und nichts anderes.

Die Einrichtung (tools/einrichten.py) trägt hier nur ein, was sie nachweislich selbst installiert hat: Die Paketverwaltung
kannte das Paket vorher nicht als installiert, die Einrichtung hat es installiert, und danach war es installiert. Was es
schon vorher gab, steht nicht darin. Ebenso ein Dienst, den sie eingeschaltet hat (er war es vorher nicht), die
Aufnahme des Kontos in die Gruppe docker (es stand vorher nicht darin) und Claude Code (es fehlte vorher).

Das Verzeichnis liegt ausserhalb des Projekts, im Ordner des Kontos. So überlebt es das Löschen des Projektordners:

    Linux, WSL   ${XDG_STATE_HOME:-~/.local/state}/osint-arbeitsplatz/installiert.json
    macOS        ~/Library/Application Support/osint-arbeitsplatz/installiert.json
    Windows      %LOCALAPPDATA%\\osint-arbeitsplatz\\installiert.json

Die Deinstallation entfernt es zuletzt selbst. Es enthält keine Schlüssel und keine Angaben aus einem Fall: nur Namen von
Paketen und Diensten, den Namen des Kontos bei der Gruppe docker, den Ort von Claude Code, die Zeit und die Projektordner,
für die eingerichtet wurde. Was es nicht kennt, nimmt es nicht auf, und was beim Lesen nicht passt, gilt nicht: Ein von
Hand ergänztes Paket entfernt die Deinstallation deshalb nie.

Nur die Standardbibliothek: Die Deinstallation liest das Verzeichnis, nachdem die Python-Umgebung des Projekts fort ist.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

WINDOWS = os.name == "nt"
ORT_VARIABLE = "OSINT_VERZEICHNIS"      # ein anderer Ort für die Datei. Die Selbsttests legen sie damit in ihren Wegwerf-Ordner
ORDNER, DATEI = "osint-arbeitsplatz", "installiert.json"
ART, FASSUNG = "osint-arbeitsplatz/installiert", 1
HINWEIS = ("Was die Einrichtung des OSINT-Ermittlungsarbeitsplatzes im System installiert hat. Gelesen von «Vollständig deinstallieren» "
           "(tools/loeschen.py deinstallieren). Keine Schlüssel, keine Angaben aus einem Fall.")

VERWALTUNGEN = ("apt", "dnf", "yum", "pacman", "zypper", "apk", "brew", "winget")
WOFUER = ("venv", "pdftotext", "git", "tor", "browser", "docker")
DIENSTE = ("tor", "docker")
SYSTEME = ("systemd", "openrc", "brew")
GRUPPEN = ("docker",)
KONTO_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?")       # so, wie useradd einen Namen zulässt
VENV_RE = re.compile(r"python3\.\d{1,2}-venv")                    # ein Python neben dem der Distribution braucht sein eigenes Paket
# Was die Einrichtung für Docker installiert (tools/einrichten.py, docker_installieren). Sie liest diese Liste selbst
DOCKER_PAKETE = {"apt": ["docker.io"]}
COMPOSE_PAKETE = {"apt": ["docker-compose-v2", "docker-compose-plugin", "docker-compose"]}
FELDER = {"paket": ("verwaltung", "paket", "wofuer"), "snap": ("paket", "wofuer"), "dienst": ("name", "system"),
          "gruppe": ("gruppe", "konto"), "claude": ("pfad",)}
SNAPS = ("chromium",)
# winget meldet «kein installiertes Paket gefunden» mit diesem Rückgabewert, in jeder Sprache gleich (als Zahl mit und ohne Vorzeichen)
WINGET_FEHLT = (0x8A150014, 0x8A150014 - 2 ** 32)


def ort() -> Path:
    """Wo das Verzeichnis liegt: im Ordner des Kontos, nie im Projekt."""
    eigen = os.environ.get(ORT_VARIABLE, "").strip()
    if eigen:
        return Path(eigen).expanduser()
    if WINDOWS:
        basis = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        basis = Path.home() / "Library" / "Application Support"
    else:
        zustand = os.environ.get("XDG_STATE_HOME", "").strip()
        basis = Path(zustand) if zustand and Path(zustand).is_absolute() else Path.home() / ".local" / "state"
    return basis / ORDNER / DATEI


# --------------------------------------------------------------------------- Was gültig ist

def erlaubte_pakete(verwaltung: str) -> set[str]:
    """Die Pakete, die die Einrichtung über diese Paketverwaltung installieren kann. Nur sie nimmt das Verzeichnis auf."""
    from tools import einrichten        # erst hier: Die Einrichtung lädt dieses Modul selbst
    namen = {p for liste in einrichten.PAKETE.values() for p in liste.get(verwaltung, [])}
    return namen | set(DOCKER_PAKETE.get(verwaltung, [])) | set(COMPOSE_PAKETE.get(verwaltung, []))


def schluessel(e: dict) -> str:
    """Woran ein Eintrag zu erkennen ist: Zweimal dasselbe steht nur einmal im Verzeichnis."""
    art = e.get("art")
    if art == "paket":
        return f"paket:{e['verwaltung']}:{e['paket']}"
    if art == "snap":
        return f"snap:{e['paket']}"
    if art == "dienst":
        return f"dienst:{e['system']}:{e['name']}"
    if art == "gruppe":
        return f"gruppe:{e['gruppe']}:{e['konto']}"
    return "claude"


def gueltig(e: object) -> str:
    """Warum ein Eintrag nicht gilt. Leer, wenn er gilt. Was die Einrichtung nicht selbst installieren kann, gilt nie."""
    if not isinstance(e, dict) or e.get("art") not in FELDER:
        return "unbekannte Art"
    for feld in FELDER[e["art"]]:
        if not isinstance(e.get(feld), str) or not e[feld] or len(e[feld]) > 300:
            return f"Feld {feld} fehlt"
    art = e["art"]
    if art == "paket":
        if e["verwaltung"] not in VERWALTUNGEN or e["wofuer"] not in WOFUER:
            return "unbekannte Paketverwaltung"
        if e["paket"] not in erlaubte_pakete(e["verwaltung"]) and not (e["verwaltung"] == "apt" and e["wofuer"] == "venv" and VENV_RE.fullmatch(e["paket"])):
            return f"{e['paket']} installiert die Einrichtung nicht"
    elif art == "snap" and (e["paket"] not in SNAPS or e["wofuer"] != "browser"):
        return f"{e['paket']} installiert die Einrichtung nicht"
    elif art == "dienst" and (e["name"] not in DIENSTE or e["system"] not in SYSTEME):
        return "unbekannter Dienst"
    elif art == "gruppe" and (e["gruppe"] not in GRUPPEN or not KONTO_RE.fullmatch(e["konto"])):
        return "unbekannte Gruppe"
    elif art == "claude" and Path(e["pfad"]).name.lower() not in ("claude", "claude.exe"):
        return "kein Claude Code"
    return ""


def projekt_pfad(projekt: str | os.PathLike) -> str:
    """Ein Projektordner so, wie ihn das Verzeichnis festhält: aufgelöst. Derselbe Ordner, über einen Verweis erreicht
    (unter macOS etwa /var und /private/var), steht so nur einmal darin."""
    with contextlib.suppress(OSError, RuntimeError, ValueError):
        return str(Path(projekt).resolve())
    return str(projekt)


def gleicher_ordner(a: str | os.PathLike, b: str | os.PathLike) -> bool:
    """Ob zwei Pfade denselben Projektordner meinen: beide aufgelöst verglichen, unter Windows ohne Rücksicht auf Gross-
    und Kleinschreibung und auf / oder \\. Ein Vergleich, der nur eine Seite auflöst, hielte denselben Ordner für zwei."""
    return os.path.normcase(projekt_pfad(a)) == os.path.normcase(projekt_pfad(b))


def bereinigt(e: dict) -> dict:
    """Nur die Felder, die zu einem Eintrag gehören: Was sonst mitkäme, schreibt das Verzeichnis nie."""
    return {"art": e["art"], **{f: e[f] for f in FELDER[e["art"]]},
            **{f: str(e[f])[:300] for f in ("am", "projekt") if isinstance(e.get(f), str)}}


# --------------------------------------------------------------------------- Lesen und schreiben

def lesen(datei: Path | None = None) -> dict:
    """{"projekte": [...], "eintraege": [...], "ungueltig": Zahl, "fehler": ""}. Eine fehlende Datei ist ein leeres
    Verzeichnis. Lässt sie sich nicht lesen, steht der Grund unter "fehler", und es gilt nichts daraus."""
    datei = datei or ort()
    leer = {"projekte": [], "eintraege": [], "ungueltig": 0, "fehler": "", "datei": str(datei)}
    try:
        daten = json.loads(datei.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return leer
    except (OSError, ValueError) as e:
        return {**leer, "fehler": f"{type(e).__name__}: {e}"}
    if not isinstance(daten, dict) or daten.get("art") != ART:
        return {**leer, "fehler": "Die Datei ist kein Verzeichnis der Installationen."}
    eindeutig: dict[str, str] = {}      # derselbe Ordner, einmal über einen Verweis eingetragen, zählt einmal
    for p in daten.get("projekte") or []:
        if isinstance(p, str) and p:
            eindeutig.setdefault(os.path.normcase(projekt_pfad(p)), p)
    projekte = list(eindeutig.values())
    roh = daten.get("eintraege") if isinstance(daten.get("eintraege"), list) else []
    eintraege, gesehen = [], set()
    for e in roh:
        if gueltig(e) or schluessel(e) in gesehen:
            continue
        gesehen.add(schluessel(e))
        eintraege.append(bereinigt(e))
    return {**leer, "projekte": list(dict.fromkeys(projekte)), "eintraege": eintraege, "ungueltig": len(roh) - len(eintraege)}


def schreiben(projekte: list[str], eintraege: list[dict], datei: Path | None = None) -> None:
    """Schreibt das Verzeichnis in einem Zug: erst eine Datei daneben, dann an ihren Platz. Nur für das eigene Konto lesbar."""
    datei = datei or ort()
    neu = not datei.parent.exists()
    datei.parent.mkdir(parents=True, exist_ok=True)
    if neu and not WINDOWS:
        os.chmod(datei.parent, 0o700)
    text = json.dumps({"art": ART, "fassung": FASSUNG, "hinweis": HINWEIS, "projekte": list(dict.fromkeys(projekte)),
                       "eintraege": [bereinigt(e) for e in eintraege if not gueltig(e)]}, ensure_ascii=False, indent=1) + "\n"
    griff, name = tempfile.mkstemp(prefix=".installiert-", suffix=".tmp", dir=str(datei.parent))
    try:
        with os.fdopen(griff, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        if not WINDOWS:
            os.chmod(name, 0o600)
        os.replace(name, datei)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(name)
        raise


def projekt_eintragen(projekt: Path, datei: Path | None = None) -> str:
    """Hält fest, dass für diesen Projektordner eingerichtet wurde. Gibt den Grund zurück, wenn es nicht ging, sonst ''."""
    return eintragen(None, projekt, datei)


def eintragen(eintrag: dict | None, projekt: Path, datei: Path | None = None) -> str:
    """Nimmt einen Eintrag auf (oder mit None nur den Projektordner). Gibt den Grund zurück, wenn es nicht ging, sonst ''."""
    if eintrag is not None:
        grund = gueltig(eintrag)
        if grund:
            return grund
    stand = lesen(datei)
    if stand["fehler"]:
        return f"Das Verzeichnis lässt sich nicht lesen ({stand['fehler']}). Es bleibt, wie es ist."
    pfad = projekt_pfad(projekt)
    schon = any(gleicher_ordner(p, pfad) for p in stand["projekte"])
    projekte, eintraege = stand["projekte"] + ([] if schon else [pfad]), stand["eintraege"]
    neu = eintrag is not None and schluessel(eintrag) not in {schluessel(e) for e in eintraege}
    if not neu and schon:
        return ""           # steht schon da
    if neu:
        eintraege = eintraege + [{**eintrag, "am": datetime.now().astimezone().isoformat(timespec="seconds"), "projekt": pfad}]
    try:
        schreiben(projekte, eintraege, datei)
    except OSError as e:
        return f"{type(e).__name__}: {e}"
    return ""


def abschliessen(projekt: Path, erledigt: set[str], datei: Path | None = None) -> tuple[str, str]:
    """Nach der Deinstallation: Die erledigten Einträge und dieser Projektordner verschwinden aus dem Verzeichnis. Bleibt
    danach kein Projektordner, verschwindet die Datei samt ihrem Ordner. Was nicht entfernt werden konnte, nennt dann der
    Bericht, mit dem Befehl von Hand. Gibt (Lage, Grund) zurück: Lage "entfernt", "aktualisiert", "fehlt" oder "fehler"."""
    datei = datei or ort()
    stand = lesen(datei)
    if not Path(datei).exists():
        return "fehlt", ""
    if stand["fehler"]:
        return "fehler", stand["fehler"]
    projekte = [p for p in stand["projekte"] if not gleicher_ordner(p, projekt)]
    try:
        if not projekte:
            datei.unlink()
            with contextlib.suppress(OSError):
                datei.parent.rmdir()        # nur, wenn er leer ist
            return "entfernt", ""
        schreiben(projekte, [e for e in stand["eintraege"] if schluessel(e) not in erledigt], datei)
    except OSError as e:
        return "fehler", f"{type(e).__name__}: {e}"
    return "aktualisiert", ""


# --------------------------------------------------------------------------- Fragen an die Paketverwaltung (nur lesen)

def _fragen(befehl: list[str], zeit: int = 120) -> tuple[int, str]:
    """Führt eine Abfrage aus, die nichts ändert. 127: Das Programm gibt es nicht."""
    try:
        r = subprocess.run(befehl, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=zeit, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, ""
    except (OSError, subprocess.SubprocessError) as e:
        return 126, f"{type(e).__name__}: {e}"
    return r.returncode, (r.stdout + r.stderr).strip()


fragen = _fragen        # die Selbsttests setzen hier eine Attrappe ein: Sie fragen keine echte Paketverwaltung


def paket_da(verwaltung: str, paket: str) -> bool | None:
    """Ist das Paket installiert? True, False oder None (lässt sich nicht feststellen). Ändert nichts."""
    if verwaltung == "apt":
        code, text = fragen(["dpkg-query", "-W", "-f=${Status}", paket])
        return (text.strip().endswith(" installed") and "not-installed" not in text) if code in (0, 1) else None
    if verwaltung in ("dnf", "yum", "zypper"):
        code, _ = fragen(["rpm", "-q", paket])
        return {0: True, 1: False}.get(code)
    if verwaltung == "pacman":
        code, _ = fragen(["pacman", "-Q", paket])
        return {0: True, 1: False}.get(code)
    if verwaltung == "apk":
        code, _ = fragen(["apk", "info", "-e", paket])
        return {0: True, 1: False}.get(code)
    if verwaltung == "brew":
        code, text = fragen(["brew", "list", "--versions", paket])
        return bool(text.strip()) if code in (0, 1) else None
    if verwaltung == "winget":
        code, text = fragen(["winget", "list", "--id", paket, "-e", "--accept-source-agreements", "--disable-interactivity"], 180)
        if code == 0:
            return paket.lower() in text.lower()
        return False if code in WINGET_FEHLT else None
    if verwaltung == "snap":
        code, _ = fragen(["snap", "list", paket])
        return {0: True, 1: False}.get(code)
    return None


def pakete_da(verwaltung: str, pakete: list[str]) -> dict[str, bool | None]:
    return {p: paket_da(verwaltung, p) for p in pakete}

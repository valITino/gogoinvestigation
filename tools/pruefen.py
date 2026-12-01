#!/usr/bin/env python3
"""Prüft die Einrichtung des Arbeitsplatzes und sagt, was noch fehlt.

    python3 tools/pruefen.py            Umgebung, Konfiguration, Modelle, Quellen, Selbsttests (ohne Netz)
    python3 tools/pruefen.py --live     zusätzlich je eingerichteter Quelle eine harmlose Testabfrage, ein Start von Robin
                                        (erreicht Tor im Container das Netz? Gesucht wird nichts) und
                                        je freigeschaltetem Modell der Rückfallreihe (Mythos 5.2 wenn erklärt, Fable 5.2,
                                        Opus 5.5, Sonnet 5.5) ein kurzer Testaufruf.
                                        Jede Testabfrage geht hinaus, nie aus dem Fall-Cache: Sie prüft Schlüssel und Netz jetzt.
                                        Wo der Anbieter es erlaubt, liest sie nur das Kontingent und verbraucht nichts.
    python3 tools/pruefen.py --live --mit-knappen   auch Quellen, deren Testabfrage ein knappes Kontingent kostet (Chainabuse)
    python3 tools/pruefen.py --kurz     nur die Übersicht, ohne Selbsttests
    python3 tools/pruefen.py --nur-live nur die Testabfragen und Testaufrufe

Unter Windows heisst der Interpreter python statt python3.

Rückgabewert 0: einsatzbereit (fehlende Schlüssel einzelner Quellen sind kein Fehler). 1: etwas Nötiges fehlt.

Die Live-Abfragen (8.8.8.8, example.com und Ähnliches) landen in der Fallakte SELBSTTEST und werden
dort wie jede Abfrage protokolliert. Sie verbrauchen je Quelle einen Abruf aus eurem Kontingent.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

PROJEKT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJEKT))

from gateway import plattform  # noqa: E402

if __name__ == "__main__":
    plattform.start()

from gateway.plattform import AUS, FEHLT, GUT, PY, SETUP, WINDOWS  # noqa: E402
from gateway.quellen import EINSTELLUNG_AUS, QUELLEN, aus_namen  # noqa: E402
from tools.einrichten import (CLAUDE_MIN, MODELLE, SNAP_GRUND, anmeldung, benutzervariable, claude_stand, docker_gruppe,  # noqa: E402
                              git_bash, modell_testen, modellzuteilung, snap_lage, snap_unsichtbar, ui)

VENV = plattform.venv_python(PROJEKT)
noetig_fehlt: list[str] = []
schritte: list[str] = []
gemeldet: list[tuple[str, str, str, str]] = []     # alles, was gemeldet wurde: (Abschnitt, gut | aus | fehlt, was, wie)
still = False                                       # nur sammeln, nichts ausgeben (für die Kurzfassung in der Einrichtung)
_abschnitt = ""


def abschnitt(titel: str) -> None:
    global _abschnitt
    _abschnitt = titel.split(" (")[0]
    if not still:
        ui.abschnitt(titel)


def zeile(zeichen: str, was: str, wie: str = "", satz: bool = False) -> None:
    """Meldet eine Zeile. Mit satz=True ist 'was' ein ganzer Satz (Name eines Tests) und 'wie' die Erläuterung darunter."""
    gemeldet.append((_abschnitt, {GUT: "gut", FEHLT: "fehlt"}.get(zeichen, "aus"), was, wie))
    if still:
        return
    if satz:
        ui.punkt(zeichen, was, wie)
    else:
        ui.zeile(zeichen, was, wie, breit=30)


def env_lesen() -> dict[str, str]:
    werte: dict[str, str] = {}
    datei = PROJEKT / ".env"
    if datei.is_file():
        for z in datei.read_text(encoding="utf-8").splitlines():
            z = z.strip()
            if z and not z.startswith("#") and "=" in z:
                name, _, wert = z.partition("=")
                wert = wert.strip().strip('"').strip("'")
                if wert:
                    werte[name.strip()] = wert
    for name, wert in os.environ.items():
        if wert.strip():
            werte[name] = wert.strip()      # wie im Gateway: Was in der Umgebung gesetzt ist, gilt vor der Datei
    return werte


def lauf(befehl: list[str], zeit: int = 20) -> tuple[int, str]:
    try:
        r = subprocess.run(befehl, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=zeit,
                           stdin=subprocess.DEVNULL)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def erreichbar(url: str) -> bool:
    teile = urlsplit(url)
    try:
        with socket.create_connection((teile.hostname or "127.0.0.1", teile.port or 80), timeout=2):
            return True
    except OSError:
        return False


def fassung_melden(fern: bool = False) -> None:
    """Welche Fassung des Arbeitsplatzes hier liegt. Mit `fern` (bei --live): ob im Repository eine neuere liegt, ausser die
    Nachfrage beim Git-Server ist abgestellt (OSINT_STAND_PRUEFEN=0)."""
    from tools import dienste
    abgestellt = fern and not dienste.fassung_fragen()
    s = dienste.fassung_stand(fern=fern and not abgestellt)
    if not s["text"]:
        zeile(AUS, "Fassung", "nicht feststellbar (kein Git-Arbeitsverzeichnis)")
    elif s["neuer"]:
        zeile(FEHLT, "Fassung", s["text"] + ". " + s["hinweis"], satz=True)
        schritte.append("git pull ausführen, dann " + SETUP)
    else:
        zeile(GUT, "Fassung", s["text"] + (", im Repository liegt keine neuere" if s["neuer"] is False else
                                          f". Die Nachfrage nach einer neueren ist abgestellt ({dienste.STAND_PRUEFEN}=0)" if abgestellt else
                                          ". Ob es eine neuere gibt, zeigt --live" if not fern else ". Ob es eine neuere gibt, liess sich nicht feststellen"))


def umgebung(env: dict[str, str]) -> None:
    abschnitt("Umgebung")
    fassung_melden("--live" in sys.argv or "--nur-live" in sys.argv)
    v = sys.version_info
    if v >= (3, 10):
        zeile(GUT, "Python", f"{v.major}.{v.minor}.{v.micro}")
    else:
        zeile(FEHLT, "Python", f"{v.major}.{v.minor} ist zu alt, nötig ist 3.10 oder neuer")
        noetig_fehlt.append("Python 3.10+")
    if VENV.is_file():
        code, _ = lauf([str(VENV), "-c", "import mcp, httpx, pydantic"])
        if code == 0:
            zeile(GUT, "Python-Pakete (.venv)", "mcp, httpx, pydantic")
        else:
            zeile(FEHLT, "Python-Pakete (.venv)", "unvollständig")
            noetig_fehlt.append("Python-Pakete")
            schritte.append(f"{SETUP} ausführen (installiert die Pakete neu)")
    else:
        zeile(FEHLT, "Python-Umgebung (.venv)", "fehlt")
        noetig_fehlt.append(".venv")
        schritte.append(f"{SETUP} ausführen")
    pfad, version, text = claude_stand()
    if not pfad:
        zeile(FEHLT, "Claude Code", "nicht gefunden")
        noetig_fehlt.append("Claude Code")
        schritte.append(f"{SETUP} ausführen (installiert Claude Code), oder von Hand: https://code.claude.com/docs")
    elif version and version < CLAUDE_MIN:
        zeile(AUS, "Claude Code", f"{text}   veraltet")
        schritte.append(f"Claude Code aktualisieren (claude update). Geprüft ist der Arbeitsplatz ab {'.'.join(map(str, CLAUDE_MIN))}.")
    else:
        zeile(GUT, "Claude Code", text or "installiert")
    if pfad:
        vertraut = plattform.ordner_vertraut(PROJEKT)
        if vertraut:
            zeile(GUT, "Projektordner", "in Claude Code bestätigt")
        elif vertraut is False:
            zeile(AUS, "Projektordner", "in Claude Code noch nicht bestätigt: einmal 'claude' im Projektordner starten und mit Ja "
                                        "bestätigen. " + plattform.OHNE_VERTRAUEN)
    if WINDOWS:
        bash = git_bash()
        if bash:
            zeile(GUT, "Git for Windows", f"Git Bash: {bash}")
        else:
            zeile(FEHLT, "Git for Windows", "fehlt. Ohne Git Bash läuft das Sitzungsprotokoll nicht.")
            noetig_fehlt.append("Git for Windows")
            schritte.append(f"{SETUP} ausführen (installiert Git for Windows über winget)")
    if not shutil.which("docker"):
        zeile(AUS, "Docker", "nicht installiert: Web-Check und Robin (Dark Web) bleiben aus")
    else:
        code, _ = lauf(["docker", "info"], 15)
        lage, konto = docker_gruppe() if code != 0 else ("", "")
        if lage == "neu_anmelden":      # das Konto steht in der Gruppe docker, die Anmeldung dieses Terminals ist aber älter
            zeile(AUS, "Docker", "installiert, aber dieses Terminal hat noch keinen Zugriff: Die Gruppe docker gilt erst nach einer neuen Anmeldung")
            schritte.append(plattform.schritt_terminal([f"der Zugriff des Kontos {konto} auf Docker (Gruppe docker). Robin braucht ihn"]))
        elif code != 0:
            zeile(AUS, "Docker", "installiert, aber der Dienst läuft nicht oder ihr habt keinen Zugriff")
            schritte.append(f"Docker starten, dann {SETUP} erneut (für Web-Check und Robin)")
        else:
            zeile(GUT, "Docker", "läuft")
            abbild = env.get("ROBIN_IMAGE") or plattform.ROBIN_ABBILD
            code, _ = lauf(["docker", "image", "inspect", abbild], 15)
            # Das geladene Abbild sagt nicht, dass Robin sucht: Dafür muss Tor im Container das Netz erreichen. Das zeigt nur ein Start
            zeile(GUT if code == 0 else AUS, "Robin-Abbild", f"geladen ({abbild}). Ob Robin das Tor-Netz erreicht, zeigt: {PY} tools/pruefen.py --live"
                  if code == 0 else f"{abbild} nicht geladen ({SETUP} holt es)")
    adresse = env.get("WEBCHECK_URL", "http://127.0.0.1:3000")
    if erreichbar(adresse):
        zeile(GUT, "Web-Check", f"erreichbar unter {adresse}")
    else:
        zeile(AUS, "Web-Check", f"nicht erreichbar unter {adresse} (Start: docker compose up -d webcheck)")
    from tools.pdf import browser_finden, von_windows
    browser = browser_finden()
    # Ein Browser aus einem Snap kann installiert sein und in diesem Terminal trotzdem fehlen: Sein Inhalt ist dann hier nicht zu sehen
    lage_snap = snap_lage(Path(browser).name) if browser and browser.startswith("/snap/") else ""
    if lage_snap == "anderswo":
        zeile(AUS, "Browser für PDF", snap_unsichtbar(Path(browser).name, plattform.wsl()))
        schritte.append(plattform.schritt_terminal([SNAP_GRUND]))
    elif lage_snap == "nicht":
        zeile(AUS, "Browser für PDF", f"{Path(browser).name} ist als Snap installiert, aber nicht eingehängt. {SETUP} sagt, was zu versuchen ist. "
                                      "PDF bis dahin über 'Drucken' im Browser.")
    elif browser:
        zeile(GUT, "Browser für PDF", Path(browser).name + (" (Browser von Windows)" if von_windows(browser) else ""))
    else:
        zeile(AUS, "Browser für PDF", f"kein Chrome, Chromium, Edge oder Brave: PDF dann über 'Drucken' im Browser. {SETUP} installiert "
                                      "Chromium, wo die Paketverwaltung es anbietet.")
    if plattform.programm("pdftotext"):
        zeile(GUT, "pdftotext", "PDF-Dokumente können aufgenommen werden")
    else:
        zeile(AUS, "pdftotext", f"fehlt: PDF nicht aufnehmbar ({SETUP} holt es nach). .txt, .md, .docx gehen.")


def konfiguration(env: dict[str, str]) -> None:
    abschnitt("Konfiguration")
    if (PROJEKT / ".env").is_file():
        zeile(GUT, ".env", "vorhanden")
    else:
        zeile(FEHLT, ".env", "fehlt")
        schritte.append(f"{SETUP} ausführen (legt .env aus .env.example an), dann Schlüssel eintragen")
    for name in (".mcp.json", ".claude/settings.json"):
        try:
            json.loads((PROJEKT / name).read_text(encoding="utf-8"))
            zeile(GUT, name, "gültig")
        except (OSError, json.JSONDecodeError) as e:
            zeile(FEHLT, name, f"fehlerhaft: {e}")
            noetig_fehlt.append(name)
    for hook in ("start.sh", "protokoll_hook.py"):
        datei = PROJEKT / ".claude" / "hooks" / hook
        if not datei.is_file():
            zeile(FEHLT, f"Hook {hook}", "fehlt")
            noetig_fehlt.append(hook)
    lokal = PROJEKT / ".claude" / "settings.local.json"
    daten: dict = {}
    if lokal.is_file():
        try:
            daten = json.loads(lokal.read_text(encoding="utf-8"))
            zeile(GUT, "MCP-Server freigeschaltet", ", ".join(daten.get("enabledMcpjsonServers") or []) or "keine")
        except json.JSONDecodeError:
            zeile(FEHLT, ".claude/settings.local.json", "kein gültiges JSON")
            schritte.append(f"{SETUP} ausführen (schreibt die Datei neu)")
    else:
        zeile(AUS, "MCP-Server freigeschaltet", f"noch nicht ({SETUP} erledigt das, sonst fragt Claude Code beim Start)")
    if WINDOWS:     # .mcp.json startet das Gateway über OSINT_PYTHON, weil es unter Windows kein python3 gibt
        gesetzt = benutzervariable("OSINT_PYTHON")
        if gesetzt and Path(gesetzt).is_file():
            zeile(GUT, "Python fürs Gateway", f"OSINT_PYTHON = {gesetzt}")
            if os.environ.get("OSINT_PYTHON") != gesetzt:
                schritte.append("Neues Terminal öffnen, bevor ihr 'claude' startet: Dieses Fenster kennt OSINT_PYTHON noch nicht.")
        else:
            zeile(FEHLT, "Python fürs Gateway", "Umgebungsvariable OSINT_PYTHON fehlt oder zeigt ins Leere")
            noetig_fehlt.append("OSINT_PYTHON")
            schritte.append(f"{SETUP} ausführen (setzt die Variable)")
    modelle(nur_merken=False)
    proxy_melden(env)


def proxy_melden(env: dict[str, str]) -> bool:
    """Meldet den Proxy für die Abfragen und ob er antwortet. Gibt zurück, ob Abfragen hinauskönnen.
    Ein Proxy, der nicht antwortet, ist kein Schönheitsfehler: Über ihn ginge jede Abfrage, also käme keine durch."""
    proxy = env.get("OSINT_PROXY", "")
    if not proxy:
        zeile(AUS, "Proxy für Abfragen", "keiner: Quellen sehen eure Internetadresse (OSINT_PROXY in .env)")
        return True
    name = ("Tor auf diesem Rechner, " if plattform.proxy_ist_tor(proxy) else "") + plattform.proxy_zeigen(proxy)
    if plattform.proxy_antwortet(proxy, 2.0) is False:
        zeile(FEHLT, "Proxy für Abfragen", f"{name} antwortet nicht. So kommt keine einzige Abfrage durch.")
        noetig_fehlt.append("ein Proxy, der antwortet")
        schritte.append(plattform.proxy_rat(proxy))
        return False
    zeile(GUT, "Proxy für Abfragen", f"{name} antwortet")
    return True


def modelle(nur_merken: bool) -> dict:
    """Zeigt Modell und Effort je Aufgabe, wie .claude/modelle.json sie zuteilt, und welche Modelle der Rückfallreihe
    freigeschaltet sind. Ob ein Modell laufen darf, entscheidet die Liste availableModels (siehe tools/einrichten.py)."""
    z = modellzuteilung()
    if nur_merken:
        return z
    fable = MODELLE["fable"]
    if z["mythos_frei"]:
        zeile(GUT, "Mythos 5.2", "freigeschaltet: Die Ermittlung schaltet von selbst um")
    else:
        zeile(AUS, "Mythos 5.2", f"nicht freigeschaltet, die Ermittlung läuft auf Fable 5.2. Wer Mythos hat: {SETUP} --mythos")
    if z["reihe_frei"]:
        zeile(GUT, "Rückfallreihe", "freigeschaltet: " + ", ".join(z["reihe_frei"]))
    else:
        zeile(FEHLT, "Rückfallreihe", "kein Modell der Reihe freigeschaltet (availableModels)")
        noetig_fehlt.append("Rückfallreihe der Modelle")
    for p in z["plan"]:
        if p["aufgabe"] == "ioc-extraktion":
            continue        # läuft in der Führung, mit deren Modell
        text = f"{p['name'] or 'kein Modell frei'}, Effort {p['effort']}   ({p['wer']})"
        if p["rueckfall"]:
            text += f"   statt {p['zugeteilt']}: " + "; ".join(u["grund"] for u in p["uebersprungen"])
        if p.get("unabhaengig") is False:
            text += "   nicht unabhängig: gleiches Grundmodell wie die Analysten"
        zeile(GUT if p["modell"] and p.get("unabhaengig") is not False else AUS, f"Modell {p['titel']}", text)
    if z["abweichungen"]:
        for fehler in z["abweichungen"]:
            zeile(FEHLT, "Zuteilung", fehler)
        noetig_fehlt.append("Zuteilung der Modelle")
    if z["sitzung"] != fable:     # eigene Wahl in .claude/settings.local.json: erlaubt, aber nicht der Zuschnitt des Projekts
        zeile(AUS, "Sitzungsmodell", f"{z['sitzung']} statt {fable}")
        schritte.append("In .claude/settings.local.json steht ein eigenes \"model\". Soll ausserhalb der Ermittlung Fable 5.2 "
                        "laufen, diese Zeile entfernen.")
    if z.get("effort_lokal") and z.get("effort_fuehrung") and z["effort_lokal"] != z["effort_fuehrung"]:
        # Ebenso eine eigene Wahl: Der Effort der Führung in jedem Zug steht in .claude/settings.json (Lauf 3 der Probe vom 01.12.2026)
        zeile(AUS, "Effort der Führung", f"{z['effort_lokal']} statt {z['effort_fuehrung']} (.claude/settings.local.json)")
        schritte.append(f"In .claude/settings.local.json steht ein eigenes \"effortLevel\" ({z['effort_lokal']}). Soll die Führung in jedem "
                        f"Zug mit {z['effort_fuehrung']} arbeiten, wie die Zuteilung es verlangt, diese Zeile entfernen.")
    return z


def quellen(env: dict[str, str]) -> list:
    abschnitt("Quellen")
    bereit = []
    abgeschaltet = aus_namen(env.get(EINSTELLUNG_AUS))     # vom Sachbearbeiter ausgeschaltet: weder bereit noch ein fehlender Schlüssel
    for q in QUELLEN:
        if q.name in abgeschaltet:
            zeile(AUS, q.name, "ausgeschaltet (einschalten: Oberfläche, Seite «Quellen»)")
            continue
        if q.name == "ransomware.live":
            ok = bool(env.get(q.env)) or env.get("RANSOMWARE_LIVE_V2") == "1"
        elif q.name == "Web-Check":
            ok = erreichbar(env.get("WEBCHECK_URL", "http://127.0.0.1:3000"))
        else:
            ok = q.env is None or q.auch_ohne or bool(env.get(q.env))
        if ok:
            bereit.append(q)
            zeile(GUT, q.name, "bereit" + (" (kein Schlüssel nötig)" if not q.env else "" if env.get(q.env)
                                           else f" (ohne Schlüssel gedrosselt, mit {q.env} schneller)"))
        elif q.name == "Web-Check":
            zeile(AUS, q.name, "aus: Instanz läuft nicht")
        else:
            zeile(AUS, q.name, f"aus: {q.env} fehlt in .env  →  {q.woher}")
    fehlend = len(QUELLEN) - len(bereit) - len(abgeschaltet)
    if fehlend:
        schritte.append(f"Schlüssel für {fehlend} Quelle(n) eintragen, wenn ihr sie braucht: {SETUP} und «Einstellungen ändern», "
                        "oder direkt in .env. Jede Quelle ist für sich optional.")
    return bereit


def selbsttests() -> tuple[int, int]:
    """Lässt die Selbsttests laufen. Gibt (bestanden, gesamt) zurück."""
    abschnitt("Selbsttests (ohne Netz)")
    python = str(VENV) if VENV.is_file() else sys.executable
    with ui.arbeit(None if still else "Selbsttests laufen"):
        r = subprocess.run([python, str(PROJEKT / "tools" / "selbsttest.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900, stdin=subprocess.DEVNULL)
    bestanden = gesamt = 0
    zeilen = r.stdout.splitlines()
    for nr, z in enumerate(zeilen):
        for zeichen in (GUT, FEHLT):
            if z.startswith(zeichen + " "):
                gesamt += 1
                bestanden += zeichen == GUT
                grund = zeilen[nr + 1].strip() if zeichen == FEHLT and nr + 1 < len(zeilen) and zeilen[nr + 1].startswith("    ") else ""
                zeile(zeichen, z[len(zeichen) + 1:], grund, satz=True)
    if r.returncode != 0 or not gesamt:
        noetig_fehlt.append("Selbsttests")
        if not gesamt or bestanden == gesamt:       # abgebrochen, bevor ein Test etwas melden konnte
            zeile(FEHLT, "Selbsttests", ((r.stderr.strip() or r.stdout.strip()).splitlines() or ["ohne Ergebnis abgebrochen"])[-1])
    elif not still:
        ui.text(f"{bestanden} von {gesamt} Selbsttests bestanden.", "matt")
    return bestanden, gesamt


def live_modelle() -> None:
    """Je Modell ein kurzer Testaufruf über Claude Code: Darf dieses Konto das Modell nutzen?"""
    abschnitt("Testaufrufe der Modelle (je ein kurzer Aufruf über Claude Code, ausserhalb des Projekts)")
    z = modelle(nur_merken=True)
    angemeldet = anmeldung()[0]
    if not angemeldet:
        zeile(AUS, "Modelle", "nicht getestet: " + ("Claude Code fehlt" if angemeldet is None else "Claude Code ist nicht angemeldet"))
        return
    # Jedes freigeschaltete Modell der Rückfallreihe: Ein Rückfall auf ein Modell, das das Konto nicht hat, brächte nichts
    for modell in z["reihe_frei"] or [MODELLE["fable"]]:
        with ui.arbeit(f"{modell} wird gefragt"):
            ergebnis, text = modell_testen(modell)
        if ergebnis == "ok":
            zeile(GUT, modell, "antwortet")
        elif ergebnis == "unbekannt":
            zeile(AUS, modell, f"nicht prüfbar: {text}")
        else:
            zeile(FEHLT, modell, text)
            if modell == MODELLE["mythos"]:
                schritte.append(f"Mythos 5.2 ist freigeschaltet, antwortet aber nicht. Anmeldung prüfen. Hat das Konto keinen "
                                f"Zugang: {SETUP} --ohne-mythos")
            elif modell != MODELLE["fable"]:
                schritte.append(f"{modell} antwortet nicht. Ein Rückfall auf dieses Modell würde scheitern, die Ermittlung nimmt dann "
                                "das nächste der Reihe. Anmeldung und Konto prüfen.")
    if not z["mythos_frei"]:
        zeile(AUS, MODELLE["mythos"], f"nicht freigeschaltet, deshalb nicht getestet ({SETUP} --mythos)")


# Die Testabfragen laufen in einem eigenen Prozess mit den Paketen des Gateways. Dasselbe Skript nutzt die Oberfläche
# für den Test einer einzelnen Quelle (tools/ui/bedienung.py).
LIVE_SKRIPT = r'''
import asyncio, json, sys
sys.path.insert(0, sys.argv[1])
from gateway import server, kern
from tools import fall as f
from gateway.akte import FAELLE
pfad = FAELLE / "SELBSTTEST"
if not (pfad / "fall.json").is_file():
    for o in f.UNTERORDNER: (pfad / o).mkdir(parents=True, exist_ok=True)
    f.schreiben(pfad / "fall.json", {"fall_id": "SELBSTTEST", "titel": "Live-Test der Quellen", "freigaben": {}})
werkzeuge = {fn.__name__: fn for fn in kern.REGISTER}
kern.ohne_fall_cache = True     # eine Testabfrage prüft Schlüssel und Netz jetzt, nicht den Stand von gestern
async def alle():
    for p in json.loads(sys.argv[2]):
        try:
            r = await werkzeuge[p["werkzeug"]]("SELBSTTEST", zweck="Live-Test der Einrichtung mit harmlosem Testwert", **p["argumente"])
        except Exception as e:
            r = {"ergebnis": "fehler", "fehler": f"{type(e).__name__}: {e}"}
        # Ein Werkzeug, das mehrere Quellen bündelt, meldet «ok», auch wenn die eine gefragte Quelle ausfiel. Ihr Stand sagt es.
        stand = (r.get("befund") or {}).get("quellenstand", {}).get(p["quelle"]) if isinstance(r.get("befund"), dict) else None
        if isinstance(stand, dict) and stand.get("ergebnis") in ("fehler", "aus"):
            r = {"ergebnis": "fehler", "fehler": stand.get("hinweis") or "Die Quelle hat nicht verwertbar geantwortet.", "protokoll_id": r.get("protokoll_id")}
        kurz = r["befund"].get("kurz") if isinstance(r.get("befund"), dict) else None
        print(json.dumps({"quelle": p["quelle"], "werkzeug": p["werkzeug"], "ergebnis": r.get("ergebnis"), "fehler": r.get("fehler"), "id": r.get("protokoll_id"), "kurz": kurz}, ensure_ascii=False), flush=True)
asyncio.run(alle())
'''


def proxy_bereit(env: dict[str, str]) -> str:
    """Leer, wenn Abfragen hinauskönnen. Sonst der Grund, weshalb jede Testabfrage scheitern würde, in einem Satz mit Rat.
    Tor nimmt Verbindungen an, sobald es läuft, baut aber erst nach bis zu zwei Minuten welche ins Netz auf: Auch das zählt."""
    proxy = env.get("OSINT_PROXY", "")
    if not proxy:
        return ""
    if plattform.proxy_antwortet(proxy, 2.0) is False:
        return f"Der Proxy {plattform.proxy_zeigen(proxy)} antwortet nicht. {plattform.proxy_rat(proxy)}"
    if plattform.proxy_ist_tor(proxy):
        with ui.arbeit("Tor wird geprüft (baut es Verbindungen auf?)"):
            bereit = any(plattform.tor_verbindet(proxy, 20.0) for _ in range(3))
        if not bereit:
            return ("Tor läuft, baut aber noch keine Verbindungen ins Netz auf. Kurz nach dem Start dauert das bis zu zwei Minuten. "
                    f"Dann erneut: {PY} tools/pruefen.py --live   Bleibt es dabei, lässt das Netz Tor nicht zu.")
    return ""


def live_plan(bereit: list, mit_knappen: bool = False) -> tuple[list[dict], list]:
    """Welche Testabfragen laufen, und welche Quellen ausgelassen werden: Eine Testabfrage, die ein knappes Kontingent kostet, läuft
    nicht ungefragt mit (Chainabuse: einer der laut Anbieter 10 Aufrufe im Monat)."""
    knapp = [q for q in bereit if q.test and q.test_knapp and not mit_knappen]
    return [{"quelle": q.name, "werkzeug": q.test[0], "argumente": q.test[1]} for q in bereit if q.test and q not in knapp], knapp


def live(bereit: list, env: dict[str, str] | None = None) -> None:
    abschnitt("Testabfragen (eine harmlose Abfrage je eingerichteter Quelle, Fallakte SELBSTTEST)")
    if not VENV.is_file():
        zeile(FEHLT, "Live-Test", f"braucht .venv ({SETUP})")
        return
    grund = proxy_bereit(env_lesen() if env is None else env)
    if grund:       # eine klare Zeile statt einer Fehlermeldung je Quelle: Die Ursache ist dieselbe
        zeile(FEHLT, "Testabfragen", "ausgelassen: Jede würde scheitern. " + grund, satz=True)
        return
    plan, knapp = live_plan(bereit, "--mit-knappen" in sys.argv)
    for q in knapp:
        zeile(AUS, q.name, f"Testabfrage ausgelassen: {q.test_knapp}. Auf Wunsch: {PY} tools/pruefen.py --live --mit-knappen")
    p = subprocess.Popen([str(VENV), "-X", "utf8", "-c", LIVE_SKRIPT, str(PROJEKT), json.dumps(plan)], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    offen = [eintrag["quelle"] for eintrag in plan]
    rat = " " + plattform.RAT_VERBINDUNG      # hängt das Gateway an jeden Verbindungsfehler an
    ohne_verbindung = 0
    while True:
        with ui.arbeit(f"{offen[0]} wird abgefragt" if offen else None):     # die Antworten kommen in der Reihenfolge des Plans
            z = p.stdout.readline()
        if not z:
            break
        try:
            e = json.loads(z)
        except json.JSONDecodeError:
            continue
        if e["quelle"] in offen:
            offen.remove(e["quelle"])
        if e["ergebnis"] in ("ok", "kein_treffer"):
            zeile(GUT, e["quelle"], f"{e['werkzeug']} antwortet ({e['ergebnis']}, {e['id']})" + (f". {e['kurz']}" if e.get("kurz") else ""))
        else:
            fehler = str(e["fehler"])
            ohne_verbindung += rat in fehler
            zeile(FEHLT, e["quelle"], f"{e['werkzeug']}: {fehler.replace(rat, '')}")
    p.wait()
    if p.returncode != 0:
        zeile(FEHLT, "Testabfragen", (p.stderr.read().strip().splitlines() or ["abgebrochen"])[-1])
    if ohne_verbindung:
        ui.text(f"{ohne_verbindung} Quelle(n) ohne Verbindung:{rat}", "matt")
    ui.text(f"Protokoll der Testabfragen: {PY} tools/protokoll.py SELBSTTEST", "matt")


def live_robin(env: dict[str, str] | None = None) -> None:
    """Startet Robin einmal und fragt, ob Tor im Container bereit ist und wie viele Suchmaschinen antworten. Es wird nichts
    gesucht und keine Seite gelesen. Ohne diesen Test hiesse «Abbild geladen» schon «bereit», auch wo das Netz Tor nicht zulässt."""
    from gateway import pflichtquellen
    from tools import dienste
    abschnitt("Testaufruf Robin (Dark Web über Tor: Start des Containers, keine Suche)")
    eingeschaltet, grund = pflichtquellen._robin_bereit()
    if not eingeschaltet:
        zeile(AUS, "Robin", f"ausgelassen: {grund}")
        return
    docker = dienste.docker_kurz()
    if not docker["laeuft"]:
        zeile(AUS, "Robin", "ausgelassen: Docker läuft nicht oder ist aus diesem Terminal nicht erreichbar")
        return
    if lauf(docker["vor"] + ["docker", "image", "inspect", dienste.robin_abbild()], 15)[0] != 0:
        zeile(AUS, "Robin", f"ausgelassen: Das Abbild ist nicht geladen ({SETUP} holt es)")
        return
    frist = 120
    with ui.arbeit("Robin wird gestartet, Tor im Container baut seine Verbindungen auf (bis zu zwei Minuten)"):
        r = dienste.robin_bereitschaft(docker, frist)
    if r["fehler"]:
        zeile(FEHLT, "Robin", r["fehler"], satz=True)
    elif not r["tor"]:
        zeile(FEHLT, "Robin", f"Tor im Container war nach {r['sekunden']} Sekunden nicht bereit. So sucht und liest Robin nicht: Auf jede Suche antwortet es "
                              "mit «Tor ist noch nicht bereit». Meist lässt das Netz dieses Rechners Tor nicht zu (Firewall, Proxy, der nur Port 443 "
                              f"durchlässt). Später noch einmal: {PY} tools/pruefen.py --nur-live", satz=True)
    else:
        maschinen = r["maschinen"]
        keine = bool(maschinen) and maschinen.startswith("0 ")
        zeile(FEHLT if keine else GUT, "Robin", f"Tor im Container ist bereit (nach {r['sekunden']} Sekunden)"
              + (f", Suchmaschinen erreichbar: {maschinen}" if maschinen else "")
              + (". Ohne Suchmaschine findet Robin nichts" if keine else ". Gesucht wird erst in einem Fall mit Freigabe darkweb"), satz=True)


def kurzfassung(bereit: list, tests: tuple[int, int]) -> list[list[str]]:
    """Die Prüfung in wenigen Zeilen, für die Einrichtung: Was in Ordnung ist, wird zusammengefasst,
    jeder Fehler steht einzeln da."""
    zeilen: list[list[str]] = []
    for bereich, titel, gut in (("Umgebung", "", ""), ("Konfiguration", "Einstellungen", "Protokoll, MCP-Server und Modelle sind eingerichtet")):
        fehler = [[art, was, wie] for abschnitt_, art, was, wie in gemeldet if abschnitt_ == bereich and art == "fehlt"]
        zeilen += fehler or ([["gut", titel, gut]] if titel else [])
    fehler = [[art, was, wie] for abschnitt_, art, was, wie in gemeldet if abschnitt_ == "Selbsttests" and art == "fehlt"]
    zeilen.append(["fehlt" if fehler else "gut", "Selbsttests", f"{tests[0]} von {tests[1]} bestanden"])
    zeilen += fehler
    zeilen.append(["gut" if bereit else "aus", "Quellen", f"{len(bereit)} von {len(QUELLEN)} bereit"])
    namen = {q.name for q in bereit}
    abgeschaltet = aus_namen(plattform.einstellung(EINSTELLUNG_AUS))       # vom Sachbearbeiter ausgeschaltet: Dort fehlt nichts
    ohne = [q.name for q in QUELLEN if q.name not in namen and q.env and q.name not in abgeschaltet]
    if ohne:
        zeilen.append(["aus", "Ohne Schlüssel", ", ".join(ohne)])
    if abgeschaltet:
        zeilen.append(["aus", "Ausgeschaltet", ", ".join(q.name for q in QUELLEN if q.name in abgeschaltet)])
    if "Web-Check" not in namen and "Web-Check" not in abgeschaltet:
        zeilen.append(["aus", "Web-Check", "aus: Die Instanz läuft nicht"])
    return zeilen


def main() -> int:
    global still
    if "-h" in sys.argv or "--help" in sys.argv or "--hilfe" in sys.argv:
        print(__doc__)
        return 0
    env = env_lesen()
    if "--eingebettet" in sys.argv:     # Aufruf aus der Einrichtung: Sie zeigt die Kurzfassung und zieht das Fazit selbst
        still = True
        umgebung(env)
        konfiguration(env)
        bereit = quellen(env)
        tests = selbsttests()
        print(json.dumps({"osint_pruefung": 1, "zeilen": kurzfassung(bereit, tests), "fehlt": list(dict.fromkeys(noetig_fehlt)),
                          "bereit": len(bereit), "quellen": len(QUELLEN)}, ensure_ascii=False))
        return 1 if noetig_fehlt else 0
    if "--nur-live" in sys.argv:
        still = True
        bereit = quellen(env)
        still = False
        live(bereit, env)
        live_robin(env)
        live_modelle()
        return 1 if any(art == "fehlt" for bereich, art, _, _ in gemeldet if bereich.startswith("Test")) else 0
    ui.kopf("OSINT-Ermittlungsarbeitsplatz · Prüfung der Einrichtung")
    umgebung(env)
    konfiguration(env)
    bereit = quellen(env)
    if "--kurz" not in sys.argv:
        selbsttests()
    if "--live" in sys.argv:
        live(bereit, env)
        live_robin(env)
        live_modelle()
    ui.leer()
    ui.linie()
    if noetig_fehlt:
        ui.erledigt("NICHT einsatzbereit.", f"Es fehlt: {', '.join(dict.fromkeys(noetig_fehlt))}", FEHLT, breit=0)
    else:
        ui.erledigt("Einsatzbereit", f"mit {len(bereit)} von {len(QUELLEN)} Quellen", breit=0)
    ui.liste("Nächste Schritte", list(dict.fromkeys(schritte)), nummeriert=True)
    if not noetig_fehlt:
        ui.liste("So geht es weiter", plattform.weiter(ordner=plattform.ordner_vertraut(PROJEKT)), nummeriert=True)
        ui.paare("Ausserdem", [("Am Terminal statt im Browser", f"{PY} tools/fall.py neu <Fall-ID> --titel \"…\" --rapport <Dokument>   dann   claude   und dort   /ermittlung <Fall-ID>"),
                               ("Einstellungen ändern", SETUP)])
    return 1 if noetig_fehlt else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Der Prozessbaum einer Ermittlung: Wie die Oberfläche ihn beim Anhalten beendet, und die Prozesswache, die ihn beendet,
wenn die Oberfläche selbst ohne Aufräumen endet.

Wozu: Die Oberfläche startet Claude Code als eigenes Programm (tools/ui/sitzung.py). Claude Code startet seinerseits
Programme: die MCP-Server des Projekts (etwa das Gateway), Befehle, Aufträge im Hintergrund. Ein laufendes Programm heisst
Prozess; Claude Code und alle Prozesse, die es und seine Kinder gestartet haben, sind sein Prozessbaum. Bis zum 02.12.2026
beendete «Anhalten» nur den obersten Prozess dieses Baums, und nach einem Absturz der Oberfläche arbeitete die Ermittlung
unbeobachtet weiter (Paket AA, Entscheid 14). Paket AE.

Anhalten (beenden), je System:
  - Linux und macOS: Claude Code läuft in einer eigenen Prozessgruppe. Die Oberfläche startet es dafür als eigene Sitzung
    des Systems, ohne Terminal (start_new_session, eigene_gruppe); was es startet, erbt die Gruppe. Zuerst geht SIGTERM an
    Claude Code allein, wie bis dahin, und die Oberfläche wartet bis zu 15 Sekunden (FRIST): So bricht Claude Code den
    laufenden Schritt ab und schliesst seine MCP-Server selbst, und das Gateway schreibt keinen Eintrag halb. Danach geht
    SIGTERM an die ganze Gruppe, nach bis zu 3 Sekunden (GRUPPE_FRIST) SIGKILL an die Gruppe. SIGTERM bittet einen Prozess,
    sich zu beenden; SIGKILL beendet ihn sofort, ohne dass er etwas dagegen tun kann.
  - Windows: taskkill /PID <Nummer> /T /F beendet den Prozess samt allen Prozessen, die von ihm abstammen, sofort (/T: der
    Baum, /F: erzwungen). Popen.terminate() ist dort TerminateProcess und träfe nur den obersten Prozess: Ist Claude Code
    eine .cmd-Datei, ist das cmd.exe, und node liefe weiter. Einen sanfteren Schritt davor gibt es nicht (Entscheid vom
    02.12.2026): Ctrl+Break (CTRL_BREAK_EVENT an eine eigene Prozessgruppe, CREATE_NEW_PROCESS_GROUP) erreicht nur Prozesse
    an derselben Konsole. node startet Programme ohne sichtbares Fenster mit einer eigenen Konsole oder ohne, die MCP-Server
    erreichte es also nicht; cmd.exe fragt bei einer .cmd-Datei «Terminate batch job (Y/N)?» und liest die Antwort von einer
    leeren Eingabe; und die Wache, die ohne Konsole läuft, könnte es gar nicht senden. Unter Windows endete Claude Code
    schon bis dahin sofort (TerminateProcess), jetzt endet sein ganzer Baum.
  - Endet Claude Code von selbst und läuft in seiner Gruppe noch etwas, räumt das Ende des Laufs es weg (reste_beenden), unter
    Linux und macOS. Unter Windows gibt es diese Gruppe nicht: taskkill /T findet die Nachkommen nur über den Prozess, der
    sie gestartet hat, und der ist dann schon beendet.

Welche Gruppe: Eine Prozessgruppe trägt die Nummer des Prozesses, der sie angelegt hat, hier Claude Code. Solange in ihr ein
Prozess lebt, vergibt das System diese Nummer nicht neu (POSIX, fork: «The child process ID also shall not match any active
process group ID»). Signale an die Gruppe gehen deshalb nur, solange darin ein Prozess lebt (gruppe_lebt): So erreichen sie
nur den Baum von Claude Code. Ein Zombie (ein beendeter Prozess, den noch niemand abgeräumt hat) zählt dabei nicht als lebend.
Ein Rest bleibt: Stirbt der letzte Prozess der Gruppe zwischen der Prüfung und dem Signal, und bekommt ein neuer Prozess in
diesem Augenblick dieselbe Nummer und legt damit eine Gruppe an, träfe ihn das Signal. Linux und macOS vergeben Nummern
aufsteigend; dafür müsste der Zähler in dieser Zeit einmal ganz herum laufen.

Die Wache (main, ein eigener kleiner Prozess): Die Oberfläche startet sie mit jedem Lauf von Claude Code mit (starten),
losgelöst vom Terminal: unter Linux und macOS als eigene Sitzung des Systems, unter Windows ohne Konsole (DETACHED_PROCESS).
Ctrl+C im Terminal oder ein geschlossenes Fenster trifft sie so nicht. Sie kennt die Oberfläche und Claude Code.
  - Endet die Oberfläche, auch hart (Absturz, SIGKILL, Fenster zu, TerminateProcess), beendet die Wache den Baum von Claude
    Code wie beim Anhalten und endet dann selbst. Erkannt wird das, ohne einer Prozessnummer zu trauen, die das System
    inzwischen neu vergeben haben könnte: An der Eingabe der Wache hängt eine Leitung (pipe), deren anderes Ende nur die
    Oberfläche hält; endet sie, schliesst das System die Leitung (wie beim Helfer von tools/loeschen.py). Dazu unter Linux
    und macOS os.getppid(): Nach dem Ende der Oberfläche hat die Wache einen anderen Elternprozess. Unter Windows ein Griff
    (Handle) auf den Prozess der Oberfläche, den die Oberfläche ihr vererbt (WaitForSingleObject). Nie os.kill(pid, 0): Unter
    Windows beendet das den Prozess.
  - Claude Code kennt sie unter Windows ebenfalls über einen vererbten Griff: Solange er offen ist, vergibt Windows die Nummer
    nicht neu, taskkill trifft also Claude Code. Unter Linux und macOS über seine Gruppe (oben).
  - Endet Claude Code samt seiner Gruppe, oder meldet die Oberfläche das Ende des Laufs («ende» an der Leitung), endet sie
    ohne etwas zu tun.
  - Sie beendet nie etwas ausserhalb des Baums von Claude Code. In die Fallakte schreibt sie nichts. Was sie nach einem Ende
    der Oberfläche getan hat, trägt sie ins Fehlerprotokoll der Oberfläche ein (in der Ablage, ausserhalb des Projekts; der
    nächste Start zeigt es unter «Fehlerprotokoll», beim früheren Lauf). Nicht ins Sitzungsprotokoll: Dort steht jeder
    Eintrag der Oberfläche als Schritt des Sachbearbeiters, und das hier ist keiner.

Nur Standardbibliothek. Die Wache startet tools/ui/sitzung.py, nie ein Mensch und nie ein Agent.
"""
from __future__ import annotations

import argparse
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

WINDOWS = os.name == "nt"
SKRIPT = Path(__file__).resolve()
PROJEKT = SKRIPT.parents[2]
FRIST = 15.0                # Sekunden nach SIGTERM an Claude Code allein, bevor die ganze Gruppe drankommt (wie bis Paket AD)
GRUPPE_FRIST = 3.0          # Sekunden nach SIGTERM an die Gruppe, bevor SIGKILL folgt
WINDOWS_FRIST = 10.0        # so lange wartet beenden() unter Windows nach taskkill auf das Ende von Claude Code
TAKT = 0.25                 # so oft schaut die Wache nach
# Windows: Zugriffsrechte, Rückgabewerte und Schalter beim Start (winnt.h, winbase.h)
SYNCHRONIZE, PROCESS_QUERY_LIMITED_INFORMATION = 0x00100000, 0x00001000
WAIT_OBJECT_0, WAIT_TIMEOUT = 0x0, 0x102
DETACHED_PROCESS, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW = 0x00000008, 0x00000200, 0x08000000
# Was die Wache aus der Umgebung braucht, um zu laufen und ins Fehlerprotokoll zu schreiben. Schlüssel erbt sie nicht
UMGEBUNG = ("PATH", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
            "COMSPEC", "PATHEXT", "OSINT_PROJEKT")
PROC = Path("/proc/self/stat").is_file()       # Linux: Zustand und Gruppe jedes Prozesses stehen unter /proc
# Die Wachen dieses Prozesses, bis ihr Lauf zu Ende ist. Nicht loslassen: Räumte Python das Objekt weg, schlösse sich die Leitung,
# und die Wache hielte die Oberfläche für beendet
LAUFENDE: set = set()


# --------------------------------------------------------------------------- Linux und macOS: Prozess und Gruppe

def _stat(pid: int) -> tuple[str, int, int, int] | None:
    """Unter Linux: Zustand, Elternprozess, Gruppe und Sitzung eines Prozesses, aus /proc/<pid>/stat. None: Es gibt ihn nicht."""
    try:
        roh = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    teile = roh[roh.rfind(b")") + 2:].split()      # der Name in Klammern kann Leerzeichen und Klammern enthalten
    try:
        return teile[0].decode("ascii", "replace"), int(teile[1]), int(teile[2]), int(teile[3])
    except (IndexError, ValueError):
        return None


def lebt(pid: int, gruppe: int | None = None) -> bool:
    """Läuft der Prozess (ein Zombie läuft nicht)? Mit `gruppe`: und führt er diese Gruppe als eigene Sitzung, wie Claude Code,
    das die Oberfläche mit eigene_gruppe() startet. Nur Linux und macOS."""
    if WINDOWS or pid <= 1:
        return False
    if PROC:
        st = _stat(pid)
        return st is not None and st[0] not in ("Z", "X", "x") and (gruppe is None or st[2] == st[3] == gruppe)
    try:
        eigene = os.getpgid(pid)
    except ProcessLookupError:
        return False
    except OSError:
        return True             # es gibt ihn, aber er gehört einem anderen Konto
    if gruppe is not None:
        if eigene != gruppe:
            return False
        try:
            if os.getsid(pid) != gruppe:
                return False
        except ProcessLookupError:
            return False
        except OSError:
            pass
    return True


def gruppe_lebt(gruppe: int) -> bool:
    """Lebt in der Prozessgruppe noch ein Prozess, der kein Zombie ist? Nur Linux und macOS."""
    if WINDOWS or gruppe <= 1:
        return False
    if lebt(gruppe, gruppe):        # Claude Code selbst: der häufige Fall, ohne alle Prozesse durchzugehen
        return True
    if PROC:
        try:
            nummern = [int(e.name) for e in os.scandir("/proc") if e.name.isdigit()]
        except OSError:
            nummern = []
        for nummer in nummern:
            st = _stat(nummer)
            if st is not None and st[2] == gruppe and st[0] not in ("Z", "X", "x"):
                return True
        return False
    try:
        os.killpg(gruppe, 0)        # Signal 0 prüft nur, ob es die Gruppe gibt. macOS räumt Zombies über launchd sofort ab
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _an_gruppe(gruppe: int, zeichen: int) -> bool:
    """Ein Signal an die Gruppe. Nie an die eigene Gruppe dieses Prozesses."""
    if WINDOWS or gruppe <= 1 or gruppe in (os.getpgrp(), os.getpid()):
        return False
    try:
        os.killpg(gruppe, zeichen)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def gruppe_beenden(gruppe: int, frist: float = GRUPPE_FRIST) -> list[str]:
    """SIGTERM an die Gruppe, bis zu `frist` Sekunden warten, dann SIGKILL. Nur, solange darin ein Prozess lebt (siehe oben).
    Gibt zurück, was geschah. Unter Windows nichts."""
    if WINDOWS or not gruppe_lebt(gruppe):
        return []
    schritte = ["SIGTERM an die Prozessgruppe"] if _an_gruppe(gruppe, signal.SIGTERM) else []
    ende = time.monotonic() + frist
    while time.monotonic() < ende:
        if not gruppe_lebt(gruppe):
            return schritte
        time.sleep(0.05)
    if gruppe_lebt(gruppe) and _an_gruppe(gruppe, signal.SIGKILL):
        schritte.append(f"nach {_sekunden(frist)} SIGKILL an die Prozessgruppe")
    return schritte


def _sekunden(zahl: float) -> str:
    return f"{zahl:g} {'Sekunde' if zahl == 1 else 'Sekunden'}"


def eigene_gruppe() -> dict:
    """Wie die Oberfläche Claude Code startet (für subprocess.Popen): unter Linux und macOS in einer eigenen Sitzung des
    Systems und damit einer eigenen Prozessgruppe, ohne Terminal. Unter Windows wie bisher."""
    return {} if WINDOWS else {"start_new_session": True}


# --------------------------------------------------------------------------- Windows

def taskkill() -> str:
    """taskkill aus dem Systemordner von Windows, nicht aus dem Ordner, in dem gerade gearbeitet wird."""
    programm = Path(os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT") or r"C:\Windows") / "System32" / "taskkill.exe"
    return str(programm) if programm.is_file() else "taskkill"


def windows_baum(pid: int) -> bool:
    """taskkill /PID <pid> /T /F: der Prozess und alle, die von ihm abstammen, sofort. Ohne Fenster, auch aus der Wache, die ohne
    Konsole läuft. Gibt zurück, ob taskkill Erfolg meldete."""
    try:
        r = subprocess.run([taskkill(), "/PID", str(pid), "/T", "/F"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=30, creationflags=CREATE_NO_WINDOW if WINDOWS else 0)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def _griff_passt(griff: int, pid: int) -> bool:
    """Gehört der vererbte Griff zu diesem Prozess? (GetProcessId)"""
    try:
        import ctypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetProcessId.argtypes = [ctypes.c_void_p]
        kernel.GetProcessId.restype = ctypes.c_ulong
        return bool(griff) and int(kernel.GetProcessId(ctypes.c_void_p(griff))) == pid
    except (OSError, AttributeError, ValueError, TypeError):
        return False


# --------------------------------------------------------------------------- Was die Oberfläche aufruft

def beenden(prozess: subprocess.Popen, frist: float = FRIST, gruppe_frist: float = GRUPPE_FRIST) -> list[str]:
    """Beendet Claude Code samt seinem Baum (Anhalten, «Alles abschalten», Ende der Oberfläche). Linux und macOS: SIGTERM an
    Claude Code, bis zu `frist` Sekunden warten, dann die Gruppe (gruppe_beenden). Windows: taskkill /T /F. Kehrt zurück, wenn
    der Baum zu Ende ist oder die Fristen um sind. Gibt zurück, was geschah."""
    schritte: list[str] = []
    if WINDOWS:
        if prozess.poll() is None:      # Popen hält seinen Griff auf den Prozess: Die Nummer ist sicher noch seine
            schritte.append("taskkill /T /F" if windows_baum(prozess.pid) else "taskkill /T /F meldete einen Fehler")
        try:
            prozess.wait(timeout=WINDOWS_FRIST)
        except subprocess.TimeoutExpired:
            prozess.kill()              # wenigstens der oberste Prozess
            schritte.append("TerminateProcess")
            try:
                prozess.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        return schritte
    if prozess.poll() is None:
        prozess.terminate()             # SIGTERM an Claude Code allein, wie bis Paket AD
        schritte.append("SIGTERM an Claude Code")
        try:
            prozess.wait(timeout=frist)
        except subprocess.TimeoutExpired:
            schritte.append(f"nach {_sekunden(frist)} noch nicht beendet")
    schritte += gruppe_beenden(prozess.pid, gruppe_frist)
    try:
        prozess.wait(timeout=5)
    except subprocess.TimeoutExpired:   # nicht in seiner eigenen Gruppe gestartet: dann wenigstens er selbst, wie bis Paket AD
        prozess.kill()
        schritte.append("SIGKILL an Claude Code")
        try:
            prozess.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return schritte


def reste_beenden(pid: int, frist: float = GRUPPE_FRIST) -> list[str]:
    """Nach dem Ende von Claude Code: Was in seiner Gruppe noch lebt, wird beendet (Linux, macOS). Unter Windows nichts."""
    return [] if WINDOWS else gruppe_beenden(pid, frist)


def starten(claude: subprocess.Popen, fall: str = "", lauf: str = "", ablage: Path | str | None = None,
            python: str | None = None) -> subprocess.Popen | None:
    """Startet die Wache zu einem eben gestarteten Claude Code. None, wenn Claude Code schon zu Ende ist. Löst OSError aus, wenn
    sie sich nicht starten lässt."""
    if claude.poll() is not None:
        return None
    # Unter Windows das Python des Systems, wie beim Helfer von tools/loeschen.py: Der Starter einer Python-Umgebung (Scripts\python.exe)
    # startet das eigentliche Python als Kind, und ohne Konsole bekäme dieses ein eigenes Fenster. Die Wache braucht nur die Standardbibliothek
    ausfuehrbar = (getattr(sys, "_base_executable", None) or sys.executable) if WINDOWS else (python or sys.executable)
    befehl = [ausfuehrbar, "-I", "-X", "utf8", str(SKRIPT), "--oberflaeche", str(os.getpid()), "--claude", str(claude.pid),
              "--fall", str(fall or ""), "--lauf", str(lauf or "")]
    if ablage:
        befehl += ["--ablage", str(ablage)]
    umgebung = {n: w for n, w in os.environ.items() if n.upper() in UMGEBUNG}
    griffe: list[int] = []
    try:
        if WINDOWS:
            import _winapi
            # Griffe auf die Oberfläche und auf Claude Code, vererbbar, und nur an die Wache vererbt (handle_list). Den auf Claude Code
            # öffnet die Oberfläche, solange Popen den seinen hält: Die Nummer gehört dann sicher noch Claude Code
            zugriff = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
            griffe = [int(_winapi.OpenProcess(zugriff, True, os.getpid())), int(_winapi.OpenProcess(zugriff, True, claude.pid))]
            befehl += ["--griff-oberflaeche", str(griffe[0]), "--griff-claude", str(griffe[1])]
            mehr = {"creationflags": DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                    "startupinfo": subprocess.STARTUPINFO(lpAttributeList={"handle_list": list(griffe)})}
        else:
            mehr = {"start_new_session": True}
        wache = subprocess.Popen(befehl, cwd=tempfile.gettempdir(), env=umgebung, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, close_fds=True, **mehr)
    finally:
        if griffe:
            import _winapi
            for griff in griffe:
                try:
                    _winapi.CloseHandle(griff)
                except OSError:
                    pass
    LAUFENDE.add(wache)
    return wache


def verabschieden(wache: subprocess.Popen | None, warten: float = 5.0) -> None:
    """Sagt der Wache, dass der Lauf zu Ende ist und aufgeräumt: Sie endet, ohne etwas zu tun."""
    if wache is None:
        return
    try:
        if wache.stdin is not None:
            wache.stdin.write(b"ende\n")
            wache.stdin.flush()
    except (OSError, ValueError):
        pass
    try:
        if wache.stdin is not None:
            wache.stdin.close()
    except (OSError, ValueError):
        pass
    try:
        wache.wait(timeout=warten)
    except subprocess.TimeoutExpired:
        pass
    LAUFENDE.discard(wache)


# --------------------------------------------------------------------------- Die Wache

def _argumente(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Prozesswache einer Ermittlung. Startet tools/ui/sitzung.py, nie ein Mensch.")
    p.add_argument("--oberflaeche", type=int, required=True)
    p.add_argument("--claude", type=int, required=True)
    p.add_argument("--fall", default="")
    p.add_argument("--lauf", default="")
    p.add_argument("--ablage", default="")
    p.add_argument("--griff-oberflaeche", type=int, default=0)
    p.add_argument("--griff-claude", type=int, default=0)
    return p.parse_args(argv)


def festhalten(a: argparse.Namespace, stufe: str, meldung: str, einzelheiten: str = "") -> None:
    """Ins Fehlerprotokoll der Oberfläche, in ihrer Ablage. Scheitert still: Die Wache hat ihre Arbeit dann trotzdem getan."""
    if not a.ablage:
        return
    try:
        if str(PROJEKT) not in sys.path:
            sys.path.insert(0, str(PROJEKT))
        from tools.ui import fehlerbuch
        fehlerbuch.Fehlerbuch(Path(a.ablage), a.lauf or "prozesswache").eintragen("Ermittlung", stufe, meldung, einzelheiten, a.fall)
    except Exception:
        pass


def _bericht(a: argparse.Namespace, schritte: list[str], sekunden: float) -> None:
    festhalten(a, "fehler", "Die Oberfläche endete, ohne die Ermittlung anzuhalten (Absturz oder hart beendet). Die Prozesswache hat Claude Code "
                            "samt seinen Prozessen beendet.",
               f"Claude Code: Prozess {a.claude}. Was die Prozesswache tat: {', '.join(schritte)} (in {sekunden:.1f} Sekunden). "
               "Was die Ermittlung bis dahin abgefragt hat, steht im Protokoll des Falls; ihr Ende steht nicht im Sitzungsprotokoll. "
               "Fortsetzen: Oberfläche starten, dort «Ermittlung».")


def _abgelehnt(a: argparse.Namespace, grund: str) -> int:
    """Die Wache übernimmt nicht, weil sie nicht sicher ist, wen sie bewacht. Sie beendet dann nichts und sagt es."""
    festhalten(a, "hinweis", f"Die Prozesswache hat diesen Lauf von Claude Code (Prozess {a.claude}) nicht übernommen: {grund}. "
                             "Stürzt die Oberfläche ab, beendet sie ihn nicht.")
    return 2


def _posix(a: argparse.Namespace, ende: threading.Event, weg: threading.Event, wecker: threading.Event) -> int:
    # Nur als Wache dieser Oberfläche und dieses Claude Code: Die Oberfläche hat sie gestartet (Elternprozess), die Eingabe ist
    # ihre Leitung, und Claude Code führt seine eigene Sitzung (unter Linux auch: als Kind derselben Oberfläche). Sonst tut sie nichts
    try:
        leitung = stat.S_ISFIFO(os.fstat(0).st_mode)
    except OSError:
        leitung = False
    if os.getppid() != a.oberflaeche:
        return _abgelehnt(a, "Ihr Elternprozess ist nicht die Oberfläche, die sie nennt (oder die Oberfläche war beim Start der Wache schon beendet)")
    if not leitung or a.claude <= 1 or a.claude in (os.getpid(), a.oberflaeche):
        return _abgelehnt(a, "Ihre Eingabe ist keine Leitung von der Oberfläche, oder die Nummer von Claude Code ist ungültig")
    if PROC:
        st = _stat(a.claude)
        if st is None or st[0] in ("Z", "X", "x"):
            return 0            # Claude Code ist schon zu Ende: Was in seiner Gruppe bleibt, räumt die Oberfläche weg (reste_beenden)
        if st[1] != a.oberflaeche or not (st[2] == st[3] == a.claude):
            return _abgelehnt(a, "Der Prozess mit dieser Nummer ist kein Kind der Oberfläche mit eigener Gruppe")
    elif not lebt(a.claude, a.claude):
        return 0 if not gruppe_lebt(a.claude) else _abgelehnt(a, "Der Prozess mit dieser Nummer führt keine eigene Gruppe")
    if not gruppe_lebt(a.claude):
        return 0
    while True:
        if ende.is_set():
            return 0
        if weg.is_set() or os.getppid() != a.oberflaeche:
            break
        if not gruppe_lebt(a.claude):       # Claude Code ist samt seiner Gruppe zu Ende
            return 0
        wecker.wait(TAKT)
    if ende.is_set():
        return 0
    beginn, schritte = time.monotonic(), []
    if lebt(a.claude, a.claude):
        try:
            os.kill(a.claude, signal.SIGTERM)
            schritte.append("SIGTERM an Claude Code")
        except (ProcessLookupError, PermissionError):
            pass
        frist = time.monotonic() + FRIST
        while time.monotonic() < frist and lebt(a.claude, a.claude):
            time.sleep(0.1)
    schritte += gruppe_beenden(a.claude)
    if schritte:
        _bericht(a, schritte, time.monotonic() - beginn)
    return 0


def _windows(a: argparse.Namespace, ende: threading.Event, weg: threading.Event, wecker: threading.Event) -> int:
    import _winapi
    ui, claude = a.griff_oberflaeche, a.griff_claude
    # Nur mit den Griffen, die die Oberfläche vererbt hat, und nur, wenn sie zu den genannten Prozessen gehören
    if not (ui and claude and _griff_passt(ui, a.oberflaeche) and _griff_passt(claude, a.claude)):
        return _abgelehnt(a, "Ihr fehlen die Griffe, die die Oberfläche vererbt, oder sie gehören zu anderen Prozessen")
    while True:
        if ende.is_set():
            return 0
        if _winapi.WaitForSingleObject(claude, 0) == WAIT_OBJECT_0:      # Claude Code ist zu Ende
            return 0
        if weg.is_set() or _winapi.WaitForSingleObject(ui, int(TAKT * 1000)) == WAIT_OBJECT_0:
            break
    if ende.is_set():
        return 0
    beginn, schritte = time.monotonic(), []
    if _winapi.WaitForSingleObject(claude, 0) == WAIT_TIMEOUT:
        schritte.append("taskkill /T /F" if windows_baum(a.claude) else "taskkill /T /F meldete einen Fehler")
        _winapi.WaitForSingleObject(claude, int(WINDOWS_FRIST * 1000))
    if schritte:
        _bericht(a, schritte, time.monotonic() - beginn)
    return 0


def main(argv: list[str] | None = None) -> int:
    a = _argumente(argv)
    ende, weg, wecker = threading.Event(), threading.Event(), threading.Event()

    def lesen() -> None:
        """Die Leitung von der Oberfläche: «ende» heisst, der Lauf ist aufgeräumt. Schliesst sie sich ohne, ist die Oberfläche weg."""
        try:
            for zeile in sys.stdin.buffer:
                if zeile.strip() == b"ende":
                    ende.set()
                    break
        except (OSError, ValueError, AttributeError):
            pass
        if not ende.is_set():
            weg.set()
        wecker.set()
    threading.Thread(target=lesen, daemon=True).start()
    try:
        return (_windows if WINDOWS else _posix)(a, ende, weg, wecker)
    except Exception as e:      # was auch immer geschah: Es steht im Fehlerprotokoll der Oberfläche
        festhalten(a, "fehler", f"Die Prozesswache ist abgestürzt: {type(e).__name__}: {e}", traceback.format_exc())
        return 1


if __name__ == "__main__":
    # Nicht über das gewöhnliche Ende von Python: Liest der Faden noch an der Leitung (die Wache endet, weil Claude Code zu Ende ist),
    # bräche das Aufräumen des Interpreters ab (SIGABRT, unter Windows mit Absturzmeldung des Systems). So auch der Helfer von tools/loeschen.py
    os._exit(main())

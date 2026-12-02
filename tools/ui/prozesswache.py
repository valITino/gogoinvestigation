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
Nach SIGKILL an die Gruppe wartet gruppe_beenden bis zu 2 Sekunden (KILL_FRIST), bis darin nichts mehr lebt: Ein Prozess, der
gerade rechnet, verarbeitet das Signal erst einen Augenblick später.
Ein Rest bleibt: Stirbt der letzte Prozess der Gruppe zwischen der Prüfung und dem Signal, und bekommt ein neuer Prozess in
diesem Augenblick dieselbe Nummer und legt damit eine Gruppe an, träfe ihn das Signal. Linux und macOS vergeben Nummern
aufsteigend; dafür müsste der Zähler in dieser Zeit einmal ganz herum laufen.

Der Startzeitpunkt (startzeit): Wann ein Prozess gestartet wurde, ändert sich, wenn das System seine Nummer einem neuen Prozess
gibt. Die Oberfläche liest ihn für Claude Code, solange die Nummer sicher Claude Code gehört (Popen hat es noch nicht
abgeräumt), und gibt ihn der Wache mit (--claude-start). Linux: Feld 22 von /proc/<Nummer>/stat, in Takten seit dem Start des
Systems (meist hundert je Sekunde); macOS: sysctl KERN_PROC_PID, p_starttime, auf die Mikrosekunde. Unter Windows braucht die
Wache ihn nicht, sie hält Griffe.

Die Wache (main, ein eigener kleiner Prozess): Die Oberfläche startet sie mit jedem Lauf von Claude Code mit (starten),
losgelöst vom Terminal: unter Linux und macOS als eigene Sitzung des Systems, unter Windows ohne Konsole (DETACHED_PROCESS).
Ctrl+C im Terminal oder ein geschlossenes Fenster trifft sie so nicht. Sie kennt die Oberfläche und Claude Code. Hat sie
geprüft, wen sie bewacht, meldet sie «bereit» an ihrer Ausgabe; starten wartet darauf bis zu 10 Sekunden (BEREIT_FRIST).
  - Endet die Oberfläche, auch hart (Absturz, SIGKILL, Fenster zu, TerminateProcess), beendet die Wache den Baum von Claude
    Code wie beim Anhalten und endet dann selbst. Erkannt wird das, ohne einer Prozessnummer zu trauen, die das System
    inzwischen neu vergeben haben könnte: An der Eingabe der Wache hängt eine Leitung (pipe), deren anderes Ende nur die
    Oberfläche hält; endet sie, schliesst das System die Leitung (wie beim Helfer von tools/loeschen.py). Dazu unter Linux
    und macOS os.getppid(): Nach dem Ende der Oberfläche hat die Wache einen anderen Elternprozess. Unter Windows ein Griff
    (Handle) auf den Prozess der Oberfläche, den die Oberfläche ihr vererbt (WaitForSingleObject). Nie os.kill(pid, 0): Unter
    Windows beendet das den Prozess.
  - Auch wenn die Oberfläche endet, bevor die Wache zum ersten Mal hinsieht (in den ersten Augenblicken nach dem Start oder
    Fortsetzen; bis zur Nachbesserung vom 02.12.2026 übernahm die Wache dann nicht): Unter Linux und macOS übernimmt sie, wenn
    ihre Leitung ohne «ende» zu ist und der Prozess mit der Nummer von Claude Code seine eigene Sitzung führt und den
    Startzeitpunkt hat, den die Oberfläche mitgab. Unter Windows gilt der vererbte Griff auch dann.
  - Claude Code kennt sie unter Windows ebenfalls über einen vererbten Griff: Solange er offen ist, vergibt Windows die Nummer
    nicht neu, taskkill trifft also Claude Code. Unter Linux und macOS über seine Gruppe (oben) und den Startzeitpunkt.
  - Endet Claude Code samt seiner Gruppe, oder meldet die Oberfläche das Ende des Laufs («ende» an der Leitung), endet sie
    ohne etwas zu tun.
  - Sie beendet nie etwas ausserhalb des Baums von Claude Code. In die Fallakte schreibt sie nichts. Was sie nach einem Ende
    der Oberfläche getan hat, trägt sie ins Fehlerprotokoll der Oberfläche ein (in der Ablage, ausserhalb des Projekts; der
    nächste Start zeigt es unter «Fehlerprotokoll», beim früheren Lauf). Nicht ins Sitzungsprotokoll: Dort steht jeder
    Eintrag der Oberfläche als Schritt des Sachbearbeiters, und das hier ist keiner.
  - Grenzen: Zwischen dem Start von Claude Code und dem Start der Wache vergehen einige Millisekunden (gemessen am 02.12.2026
    unter Linux: rund 2, unter starker Last bis gegen 90). Endet die Oberfläche genau dann, gibt es keine Wache, und nichts
    steht im Fehlerprotokoll. Lässt sich die Wache nicht starten, meldet sie sich
    nicht bereit oder übernimmt sie nicht (sie ist nicht sicher, wen sie bewacht, etwa ohne Startzeitpunkt), steht das im
    Fehlerprotokoll; Claude Code ist nach einem Absturz dann von Hand zu beenden.

Nur Standardbibliothek. Die Wache startet tools/ui/sitzung.py, nie ein Mensch und nie ein Agent.
"""
from __future__ import annotations

import argparse
import os
import signal
import stat
import struct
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
KILL_FRIST = 2.0            # so lange wartet gruppe_beenden nach SIGKILL, bis in der Gruppe nichts mehr lebt
WINDOWS_FRIST = 10.0        # so lange wartet beenden() unter Windows nach taskkill auf das Ende von Claude Code
BEREIT_FRIST = 10.0         # so lange wartet starten() auf die Meldung «bereit» der Wache
ZU_FRIST = 5.0              # so lange wartet die Wache, die ihre Oberfläche schon beendet vorfindet, auf das Ende der Leitung
TAKT = 0.25                 # so oft schaut die Wache nach
# Windows: Zugriffsrechte, Rückgabewerte und Schalter beim Start (winnt.h, winbase.h)
SYNCHRONIZE, PROCESS_QUERY_LIMITED_INFORMATION = 0x00100000, 0x00001000
WAIT_OBJECT_0, WAIT_TIMEOUT = 0x0, 0x102
DETACHED_PROCESS, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW = 0x00000008, 0x00000200, 0x08000000
# Was die Wache aus der Umgebung braucht, um zu laufen und ins Fehlerprotokoll zu schreiben. Schlüssel erbt sie nicht
# Mit den Namen des Benutzers: Das Fehlerprotokoll ersetzt ihn durch «‹Benutzer›» und liest ihn über getpass.getuser(). Ohne USERNAME
# griff das unter Windows auf das Modul pwd zurück, das es dort nicht gibt, und der Eintrag der Wache liess sich nicht bereinigen (CI, PR 41)
UMGEBUNG = ("PATH", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
            "COMSPEC", "PATHEXT", "OSINT_PROJEKT", "USERNAME", "USER", "LOGNAME")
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
    """SIGTERM an die Gruppe, bis zu `frist` Sekunden warten, dann SIGKILL und bis zu KILL_FRIST Sekunden warten, bis darin nichts
    mehr lebt. Nur, solange darin ein Prozess lebt (siehe oben). Gibt zurück, was geschah. Unter Windows nichts."""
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
        # SIGKILL wirkt, sobald der Prozess wieder an der Reihe ist: Wer gerade rechnet, lebt noch einen Augenblick
        ende = time.monotonic() + KILL_FRIST
        while gruppe_lebt(gruppe) and time.monotonic() < ende:
            time.sleep(0.02)
    return schritte


def _sekunden(zahl: float) -> str:
    return f"{zahl:g} {'Sekunde' if zahl == 1 else 'Sekunden'}"


def startzeit(pid: int) -> str:
    """Wann ein Prozess gestartet wurde, als Kennzeichen: Vergibt das System seine Nummer neu, hat der neue Prozess einen anderen
    Startzeitpunkt. Linux: Feld 22 von /proc/<pid>/stat (Takte seit dem Start des Systems), macOS: sysctl KERN_PROC_PID,
    p_starttime (Sekunden und Mikrosekunden). Leer, wenn es den Prozess nicht gibt oder es sich nicht lesen lässt, und unter
    Windows (dort hält die Wache Griffe). Ein Zombie hat seinen Startzeitpunkt noch."""
    if WINDOWS or pid <= 0:
        return ""
    if PROC:
        try:
            roh = Path(f"/proc/{pid}/stat").read_bytes()
        except OSError:
            return ""
        teile = roh[roh.rfind(b")") + 2:].split()      # ab Feld 3 (Zustand): Feld 22 steht an Stelle 19
        try:
            return str(int(teile[19]))
        except (IndexError, ValueError):
            return ""
    if sys.platform != "darwin":
        return ""
    try:
        import ctypes
        import ctypes.util
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                                ctypes.c_void_p, ctypes.c_size_t]
        libc.sysctl.restype = ctypes.c_int
        anfrage = (ctypes.c_int * 4)(1, 14, 1, pid)             # CTL_KERN, KERN_PROC, KERN_PROC_PID
        puffer = ctypes.create_string_buffer(4096)              # struct kinfo_proc (648 Bytes)
        groesse = ctypes.c_size_t(ctypes.sizeof(puffer))
        if libc.sysctl(anfrage, 4, puffer, ctypes.byref(groesse), None, 0) != 0 or groesse.value < 16:
            return ""                                           # ohne Fehler, aber leer: Den Prozess gibt es nicht
        # kinfo_proc beginnt mit kp_proc (struct extern_proc), und das mit p_starttime: struct timeval {long tv_sec; int tv_usec}
        sekunden, mikro = struct.unpack_from("=qi", puffer.raw, 0)
        return f"{sekunden}.{mikro:06d}" if sekunden > 0 else ""
    except (OSError, AttributeError, ValueError, TypeError, struct.error):
        return ""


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
    Claude Code, bis zu `frist` Sekunden warten, dann die Gruppe (gruppe_beenden). Kehrt zurück, wenn in der Gruppe nichts mehr
    lebt (ein Zombie zählt nicht) oder die Fristen um sind. Windows: taskkill /T /F, dann warten, bis Claude Code (der oberste
    Prozess) zu Ende ist; den übrigen hat taskkill das Ende da schon gegeben (TerminateProcess wartet nicht auf das Ende, es
    folgt einen Augenblick später). Gibt zurück, was geschah."""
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
            python: str | None = None, bereit_frist: float = BEREIT_FRIST) -> subprocess.Popen | None:
    """Startet die Wache zu einem eben gestarteten Claude Code und wartet bis zu `bereit_frist` Sekunden, bis sie meldet, dass sie
    übernommen hat. Ob sie das tat, steht danach in `wache.bereit`. None, wenn Claude Code schon zu Ende ist. Löst OSError aus,
    wenn sie sich nicht starten lässt."""
    if claude.poll() is not None:
        return None
    # Unter Windows das Python des Systems, wie beim Helfer von tools/loeschen.py: Der Starter einer Python-Umgebung (Scripts\python.exe)
    # startet das eigentliche Python als Kind, und ohne Konsole bekäme dieses ein eigenes Fenster. Die Wache braucht nur die Standardbibliothek
    ausfuehrbar = (getattr(sys, "_base_executable", None) or sys.executable) if WINDOWS else (python or sys.executable)
    befehl = [ausfuehrbar, "-I", "-X", "utf8", str(SKRIPT), "--oberflaeche", str(os.getpid()), "--claude", str(claude.pid),
              "--fall", str(fall or ""), "--lauf", str(lauf or "")]
    # Der Startzeitpunkt von Claude Code, gelesen, solange Popen es nicht abgeräumt hat: Bis dahin gehört die Nummer sicher ihm. Damit
    # erkennt die Wache Claude Code auch dann, wenn die Oberfläche schon vor ihrem ersten Blick endete
    anker = startzeit(claude.pid)
    if anker:
        befehl += ["--claude-start", anker]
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
        wache = subprocess.Popen(befehl, cwd=tempfile.gettempdir(), env=umgebung, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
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
    wache.bereit = _bereit_abwarten(wache, bereit_frist)
    return wache


def _bereit_abwarten(wache: subprocess.Popen, frist: float) -> bool:
    """Wartet bis zu `frist` Sekunden auf die Zeile «bereit» an der Ausgabe der Wache. Falsch, wenn sie ohne endete (sie übernahm
    nicht, oder Claude Code war schon zu Ende) oder die Frist um ist. Ein Faden liest; er schliesst die Leitung danach."""
    gelesen: list[bytes] = []
    fertig = threading.Event()

    def lesen() -> None:
        try:
            if wache.stdout is not None:
                gelesen.append(wache.stdout.readline().strip())
        except (OSError, ValueError):
            pass
        finally:
            fertig.set()
            try:
                if wache.stdout is not None:
                    wache.stdout.close()
            except (OSError, ValueError):
                pass
    threading.Thread(target=lesen, daemon=True).start()
    fertig.wait(max(0.0, frist))
    return gelesen[:1] == [b"bereit"]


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
    p.add_argument("--claude-start", default="")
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


def _bericht(a: argparse.Namespace, schritte: list[str], sekunden: float, frueh: bool = False) -> None:
    anlass = ("Die Oberfläche endete gleich nach dem Start der Ermittlung, bevor die Prozesswache zum ersten Mal nachsah (Absturz oder hart "
              "beendet)." if frueh else "Die Oberfläche endete, ohne die Ermittlung anzuhalten (Absturz oder hart beendet).")
    festhalten(a, "fehler", f"{anlass} Die Prozesswache hat Claude Code samt seinen Prozessen beendet.",
               f"Claude Code: Prozess {a.claude}. Was die Prozesswache tat: {', '.join(schritte)} (in {sekunden:.1f} Sekunden). "
               "Was die Ermittlung bis dahin abgefragt hat, steht im Protokoll des Falls; ihr Ende steht nicht im Sitzungsprotokoll. "
               "Fortsetzen: Oberfläche starten, dort «Ermittlung».")


def _abgelehnt(a: argparse.Namespace, grund: str) -> int:
    """Die Wache übernimmt nicht, weil sie nicht sicher ist, wen sie bewacht. Sie beendet dann nichts und sagt es."""
    festhalten(a, "hinweis", f"Die Prozesswache hat diesen Lauf von Claude Code (Prozess {a.claude}) nicht übernommen: {grund}. "
                             "Stürzt die Oberfläche ab, beendet sie ihn nicht.")
    return 2


def _bereit() -> None:
    """Meldet der Oberfläche an der Ausgabe, dass die Wache übernommen hat (starten wartet darauf)."""
    try:
        sys.stdout.buffer.write(b"bereit\n")
        sys.stdout.buffer.flush()
    except (OSError, ValueError, AttributeError):
        pass


def _anders(a: argparse.Namespace) -> bool:
    """Gehört die Nummer von Claude Code inzwischen einem anderen Prozess? Ja, wenn sich ein anderer Startzeitpunkt lesen lässt als
    der, den die Oberfläche mitgab. Ohne mitgegebenen Startzeitpunkt nie."""
    if not a.claude_start:
        return False
    jetzt = startzeit(a.claude)
    return bool(jetzt) and jetzt != a.claude_start


def _ist_claude(a: argparse.Namespace) -> bool:
    """Läuft Claude Code noch: der Prozess mit seiner Nummer, mit eigener Sitzung und, wo mitgegeben, mit seinem Startzeitpunkt?"""
    return lebt(a.claude, a.claude) and not _anders(a)


def _posix(a: argparse.Namespace, ende: threading.Event, weg: threading.Event, wecker: threading.Event) -> int:
    # Nur als Wache dieser Oberfläche und dieses Claude Code: Die Eingabe ist die Leitung der Oberfläche, und Claude Code führt seine
    # eigene Sitzung (unter Linux auch: als Kind derselben Oberfläche) und hat den Startzeitpunkt, den die Oberfläche mitgab. Sonst tut sie nichts
    try:
        leitung = stat.S_ISFIFO(os.fstat(0).st_mode)
    except OSError:
        leitung = False
    if not leitung or a.claude <= 1 or a.claude in (os.getpid(), a.oberflaeche):
        return _abgelehnt(a, "Ihre Eingabe ist keine Leitung von der Oberfläche, oder die Nummer von Claude Code ist ungültig")
    frueh = os.getppid() != a.oberflaeche
    if frueh:
        # Die Oberfläche, die die Wache gestartet hat, endete vor deren erstem Blick (Absturz gleich nach dem Start oder Fortsetzen). Die
        # Wache übernimmt trotzdem, wenn sie sicher ist: Die Leitung ist ohne «ende» zu, und Claude Code erkennt sie am Startzeitpunkt
        if not a.claude_start:
            return _abgelehnt(a, "Die Oberfläche war beim Start der Wache schon beendet, und ohne den Startzeitpunkt von Claude Code ist nicht "
                                 "sicher, welcher Prozess es ist")
        wecker.wait(ZU_FRIST)
        if ende.is_set():
            return 0
        if not weg.is_set():
            return _abgelehnt(a, "Ihr Elternprozess ist nicht die Oberfläche, die sie nennt, und deren Leitung ist noch offen")
        if _anders(a):
            return 0            # die Nummer gehört einem neueren Prozess: Claude Code samt seiner Gruppe ist längst zu Ende (oben)
    else:
        if PROC:
            st = _stat(a.claude)
            if st is None or st[0] in ("Z", "X", "x"):
                return 0            # Claude Code ist schon zu Ende: Was in seiner Gruppe bleibt, räumt die Oberfläche weg (reste_beenden)
            if st[1] != a.oberflaeche or not (st[2] == st[3] == a.claude):
                return _abgelehnt(a, "Der Prozess mit dieser Nummer ist kein Kind der Oberfläche mit eigener Gruppe")
        elif not lebt(a.claude, a.claude):
            return 0 if not gruppe_lebt(a.claude) else _abgelehnt(a, "Der Prozess mit dieser Nummer führt keine eigene Gruppe")
        if _anders(a) or not gruppe_lebt(a.claude):
            return 0
        _bereit()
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
    if _ist_claude(a):
        try:
            os.kill(a.claude, signal.SIGTERM)
            schritte.append("SIGTERM an Claude Code")
        except (ProcessLookupError, PermissionError):
            pass
        frist = time.monotonic() + FRIST
        while time.monotonic() < frist and _ist_claude(a):
            time.sleep(0.1)
    schritte += gruppe_beenden(a.claude)
    if schritte:
        _bericht(a, schritte, time.monotonic() - beginn, frueh)
    return 0


def _windows(a: argparse.Namespace, ende: threading.Event, weg: threading.Event, wecker: threading.Event) -> int:
    import _winapi
    ui, claude = a.griff_oberflaeche, a.griff_claude
    # Nur mit den Griffen, die die Oberfläche vererbt hat, und nur, wenn sie zu den genannten Prozessen gehören
    if not (ui and claude and _griff_passt(ui, a.oberflaeche) and _griff_passt(claude, a.claude)):
        return _abgelehnt(a, "Ihr fehlen die Griffe, die die Oberfläche vererbt, oder sie gehören zu anderen Prozessen")
    # Die Griffe hat sie beim Erzeugen geerbt: Sie gelten auch, wenn die Oberfläche vor dem ersten Blick der Wache endete (frueh)
    frueh = _winapi.WaitForSingleObject(ui, 0) == WAIT_OBJECT_0
    if not frueh:
        _bereit()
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
        _bericht(a, schritte, time.monotonic() - beginn, frueh)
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

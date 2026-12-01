#!/usr/bin/env python3
"""Erzeugt das Ermittlungsprotokoll eines Falls: wann wurde was, wo, wozu und durch wen
abgefragt, und was kam zurück.

    python3 tools/protokoll.py <Fall-ID>

Ergebnis: faelle/<Fall-ID>/rapport/Ermittlungsprotokoll.html  (lesbar, druckbar)
          faelle/<Fall-ID>/rapport/Ermittlungsprotokoll.csv   (maschinenlesbar, Trennzeichen ;)

Quellen des Protokolls:
  - faelle/<Fall-ID>/protokoll/abfragen.jsonl   jede Abfrage des Gateways, hash-verkettet
  - faelle/<Fall-ID>/protokoll/extern.jsonl     gesicherte Antworten weiterer MCP-Server (Robin)
  - protokoll/sitzungen/*.jsonl                 Sitzungsprotokoll des Hooks: Aufträge des
                                                Sachbearbeiters, Agenten, übrige Werkzeugaufrufe,
                                                und was verlangt, aber nicht ausgeführt wurde
Rückgabewert 0: erzeugt, Kette unverändert. 1: erzeugt, aber Abweichungen in der Kette. 2: Fall fehlt.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway import plattform, robin  # noqa: E402

if __name__ == "__main__":
    plattform.start()

from gateway.akte import SITZUNGEN, extern_lesen, fall_daten, fall_pfad, ist_abfrage, jsonl_lesen, kette, kette_pruefen  # noqa: E402
from tools import modelle as modellwerkzeug  # noqa: E402
from tools._html import balken, csv_sicher, esc, kachel, kuerzen, seite  # noqa: E402

try:
    ZONE = plattform.zeitzone()
except plattform.Zeitzonenfehler as e:
    sys.exit(f"FEHLER: {e}")


def erstellt() -> datetime:
    """Erstellzeit des Dokuments. Für den Musterfall gestellt, damit er bei jedem Lauf gleich ausfällt."""
    if os.environ.get("OSINT_TESTZEIT"):
        return datetime.strptime(os.environ["OSINT_TESTZEIT"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)
ERGEBNIS = {"ok": ("✓ Treffer", "var(--gut)"), "kein_treffer": ("○ kein Treffer", "var(--neutral)"),
            "fehler": ("✕ Fehler", "var(--kritisch)"), "abgelehnt": ("⊘ abgelehnt", "var(--warnung)"),
            "nicht_ausgefuehrt": ("⊘ nicht ausgeführt", "var(--warnung)")}
# Ereignisse des Sitzungsprotokolls vor der Ausführung: was verlangt wurde, und ob Claude Code dafür nachfragte
VORAB = ("PreToolUse", "PermissionRequest")
ENDE = ("PostToolUse", "PostToolUseFailure")
AUFTRAG = ("Agent", "Task")       # das Werkzeug, mit dem ein Agent einen Subagenten beauftragt, unter beiden Namen (wie in tools/ui/sitzung.py)
# Der Beleg für das Modell eines Subagenten, der an einem Fehler der Schnittstelle endete (tools/modelle.py, gesendet_aus_fehler)
MODELL_GESENDET = "Fehlermeldung des Agent-Werkzeugs («model sent to the API»)"
_ERZEUGER = re.compile(r"tools[/\\]+protokoll\.py")


def lokal(utc: str | None) -> str:
    if not utc:
        return ""
    try:
        d = datetime.strptime(utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return utc
    return d.astimezone(ZONE).strftime("%d.%m.%Y %H:%M:%S")


def groesse(n: int | None) -> str:
    if not n:
        return "0 B"
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} kB" if n < 1 << 20 else f"{n / (1 << 20):.1f} MB"


KOPFZEILE = ("<thead><tr><th style='width:7.5%'>Nr.</th><th style='width:11%'>Zeit</th><th style='width:27%'>Quelle / Werkzeug</th>"
             "<th>Ziel und Zweck</th><th style='width:19.5%'>Ergebnis / durch</th></tr></thead>")


def eintrag(e: dict, quelle: str, ziel: str, ergebnis: str, durch: str | None, technik: list[str]) -> str:
    """Ein Protokolleintrag: Hauptzeile, darunter die technischen Angaben über die volle Breite.
    Die Bausteine sind bereits HTML und von der aufrufenden Stelle maskiert."""
    zeit = esc(lokal(e.get("zeit_utc"))).replace(" ", "<br>")
    return (f"<tbody class='eintrag' id='{esc(e['id'])}'><tr class='haupt'><td class='beleg'>{esc(e['id'])}</td>"
            f"<td title='{esc(e.get('zeit_utc', ''))} UTC'>{zeit}</td><td>{quelle}</td><td>{ziel}</td>"
            f"<td>{ergebnis}<div class='klein' style='margin-top:3px'>{esc(durch or '–')}</div></td></tr>"
            f"<tr class='technik'><td></td><td colspan='4' class='klein mono'>{'<br>'.join(technik)}</td></tr></tbody>")


def sitzungen_laden(fall_id: str, nur: set[str] | None = None) -> tuple[list[dict], list[str]]:
    """Alle Einträge der Sitzungen, die diesen Fall berührt haben, plus Meldungen zur Kettenprüfung.
    ``nur``: Es zählen allein diese Sitzungen. Das braucht der Musterfall: Er soll bei jedem Bau gleich ausfallen,
    auch wenn auf dem Rechner eine andere Sitzung seinen Ordner berührt hat (etwa beim Weiterbauen des Projekts)."""
    eintraege: list[dict] = []
    meldungen: list[str] = []
    for datei in sorted(SITZUNGEN.glob("*.jsonl")) if SITZUNGEN.is_dir() else []:
        if nur is not None and datei.stem not in nur:
            continue
        try:
            zeilen = jsonl_lesen(datei)
        except json.JSONDecodeError:
            meldungen.append(f"Sitzungsprotokoll {datei.name} ist beschädigt und wurde ausgelassen.")
            continue
        if not any(z.get("fall") == fall_id for z in zeilen):
            continue
        vorher = hashlib.sha256(f"sitzung|{datei.stem}".encode()).hexdigest()
        for z in zeilen:
            if z.get("vorher") != vorher or kette(z.get("vorher", ""), z) != z.get("kette"):
                meldungen.append(f"Sitzungsprotokoll {datei.name}: Eintrag {z.get('nr')} wurde verändert oder die Kette ist gebrochen.")
                break
            vorher = z.get("kette", "")
        eintraege.extend(zeilen)
    eintraege.sort(key=lambda z: (z.get("zeit_utc") or "", z.get("nr") or 0))
    return eintraege, meldungen


def mcp_eingabe(eingabe: object, n: int = 260) -> str:
    """Die Angaben eines MCP-Aufrufs in einer Zeile: zuerst wonach gefragt wurde, am Schluss der Zweck."""
    if not isinstance(eingabe, dict):
        return kuerzen(str(eingabe or ""), n)
    def wert(v: object) -> str:
        if isinstance(v, dict) and "anfang" in v and "sha256" in v:
            return str(v["anfang"]) + " …"
        return ", ".join(map(str, v)) if isinstance(v, list) else str(v)
    teile = [f"{k}: {wert(v)}" for k, v in eingabe.items() if k not in ("fall", "zweck") and v not in (None, "", [], {})]
    if eingabe.get("zweck"):
        teile.append(f"Zweck: {wert(eingabe['zweck'])}")
    return kuerzen(" · ".join(teile), n)


def nicht_ausgefuehrt(sitzung: list[dict]) -> list[dict]:
    """Was verlangt wurde und ohne Abschluss blieb, aus den Sitzungsprotokollen. Je Versuch ein Eintrag mit zeit_utc, agent, werkzeug,
    eingabe, art, grund und am_ende. Drei Arten:

        gateway     Das Gateway hat den Aufruf zurückgewiesen, ohne etwas abzufragen (Quelle ausgeschaltet, Schlüssel fehlt, Angabe
                    ungültig, Zweck fehlt). Solche Aufrufe bekommen keine Nummer im Abfrageprotokoll.
        rueckfrage  Claude Code hat für den Aufruf nachgefragt, ein Abschluss folgte nicht: abgelehnt oder nicht beantwortet.
        verboten    Ohne Rückfrage und ohne Abschluss: Eine Berechtigung verbot den Aufruf, oder er brach ab.

    Claude Code meldet einen abgelehnten Aufruf nicht eigens (gesehen am 20.11.2026 mit Claude Code 2.1.329). Erkennbar ist er
    daran, dass zu einem angekündigten Aufruf kein Abschluss folgt. Das trifft auch auf einen Aufruf zu, der beim Erzeugen dieses
    Protokolls noch läuft. ``am_ende`` trennt die beiden:

        False   Der Aufruf ist sicher vorbei und wurde nicht ausgeführt. Sein Agent hat danach geendet (Ende der Antwort bei der
                Hauptsitzung, Ende des Subagenten), oder er hat danach einen Schritt abgeschlossen und dann einen neuen angekündigt.
                Ein Agent stellt mehrere Aufrufe zugleich (so startet die Hauptsitzung die Analysten). Einen neuen Zug beginnt er
                erst, wenn alle Aufrufe des vorigen zurück sind: Erst der neue Zug zeigt, dass der alte vorbei ist.
        True    Der Aufruf steht am offenen Ende: Er läuft noch, wartet auf eine Antwort oder wurde abgelehnt. Das lässt sich nicht
                unterscheiden. Er gilt nicht als «nicht ausgeführt», und Protokoll und Oberfläche zählen ihn nicht dazu.

    Bis zum 23.11.2026 galt ein Aufruf als sicher vorbei, sobald sein Agent irgendeinen Schritt abgeschlossen hatte. Von zwei
    zugleich gestarteten Analysten stand damit der zweite als «nicht ausgeführt» da, sobald der erste zurück war.

    Kein Versuch ist, was nachweislich ausgeführt wird oder wurde: der Aufruf, der dieses Protokoll gerade erzeugt, und ein Auftrag
    an einen Subagenten, der danach gearbeitet hat (er ist gestartet oder hat einen eigenen Schritt gemacht). Das gilt auch, wenn
    die Sitzung angehalten wurde, bevor der Auftrag zurückkam: Seine Abfragen stehen im Protokoll, sein Start im Sitzungsverlauf.
    Alles andere am offenen Ende bleibt stehen. Bis zum 23.11.2026 fiel dort alles weg, sobald die Sitzung selbst das Protokoll
    erzeugte, auch ein Aufruf, den der Sachbearbeiter kurz davor abgelehnt hatte."""
    je: dict[str, list[dict]] = {}
    for z in sitzung:
        je.setdefault(str(z.get("sitzung") or ""), []).append(z)
    aus: list[dict] = []
    for zeilen in je.values():
        zeilen = sorted(zeilen, key=lambda z: z.get("nr") or 0)
        wer = lambda z: str(z.get("agent_id") or "")                          # noqa: E731
        gleich = lambda a, b: (a.get("werkzeug") == b.get("werkzeug") and a.get("eingabe") == b.get("eingabe") and wer(a) == wer(b))  # noqa: E731
        fertig = {z["tool_use_id"] for z in zeilen if z.get("ereignis") in ENDE and z.get("tool_use_id")}
        beendet: dict[str, int] = {}        # der Subagent ist fertig, oder die Hauptsitzung hat ihre Antwort beendet
        gestartet: set[int] = set()         # Aufträge, deren Subagent danach gearbeitet hat
        wartend: dict[str, list[int]] = {}  # je Art des Subagenten die Aufträge, zu denen noch keiner erschienen ist
        bekannt: set[str] = set()
        for i, z in enumerate(zeilen):
            if z.get("ereignis") in ("SubagentStop", "Stop", "StopFailure"):      # StopFailure: Der Zug brach ab, etwa am Nutzungslimit
                beendet[wer(z)] = i
            if wer(z) and wer(z) not in bekannt:
                # Der erste Eintrag eines Subagenten gehört zum jüngsten Auftrag seiner Art, zu dem noch keiner erschienen ist. Das
                # Sitzungsprotokoll nennt zum Subagenten nur die Art, nicht den Auftrag: Zugeordnet wird deshalb über sie.
                bekannt.add(wer(z))
                if wartend.get(str(z.get("agent") or "")):
                    gestartet.add(wartend[str(z.get("agent"))].pop())
            if z.get("ereignis") == "PreToolUse" and z.get("werkzeug") in AUFTRAG and isinstance(z.get("eingabe"), dict):
                wartend.setdefault(str(z["eingabe"].get("subagent_type") or ""), []).append(i)

        def vorbei(i: int, w: str) -> bool:
            """Ist der Zug vorbei, zu dem der Aufruf an Stelle i gehört?"""
            if beendet.get(w, -1) > i:
                return True
            abschluss = next((n for n in range(i + 1, len(zeilen)) if zeilen[n].get("ereignis") in ENDE and wer(zeilen[n]) == w), None)
            return abschluss is not None and any(z.get("ereignis") == "PreToolUse" and wer(z) == w for z in zeilen[abschluss + 1:])

        for i, z in enumerate(zeilen):
            if z.get("ereignis") != "PreToolUse" or not z.get("tool_use_id") or z["tool_use_id"] in fertig or i in gestartet:
                continue
            am_ende = not vorbei(i, wer(z))
            if am_ende and z.get("werkzeug") == "Bash" and _ERZEUGER.search(eingabe_kurz(z.get("eingabe"), 2000)):
                continue        # dieser Aufruf erzeugt gerade das Protokoll: Er läuft mit Sicherheit
            gefragt = any(r.get("ereignis") == "PermissionRequest" and gleich(r, z)
                          and not any(v.get("ereignis") == "PreToolUse" and gleich(v, z) for v in zeilen[i + 1:j])
                          for j, r in enumerate(zeilen) if j > i)
            if am_ende:
                grund = (("Claude Code hat für diesen Aufruf nachgefragt. Bis dieses Protokoll entstand, kam kein Abschluss: Die Rückfrage "
                          "war noch offen oder wurde abgelehnt, oder der Aufruf lief noch." if gefragt else
                          "Bis dieses Protokoll entstand, kam kein Abschluss: Der Aufruf lief noch, eine Berechtigung des Projekts verbietet "
                          "ihn, oder er brach ab.") + " Lief er noch, steht sein Ergebnis im nächsten Protokoll.")
            else:
                grund = ("Claude Code hat für diesen Aufruf nachgefragt. Er wurde danach nicht ausgeführt: abgelehnt oder nicht beantwortet."
                         if gefragt else
                         "Ohne Rückfrage nicht ausgeführt: Eine Berechtigung des Projekts verbietet den Aufruf, oder er brach ab, bevor er "
                         "abgeschlossen war.")
            aus.append({**z, "art": "rueckfrage" if gefragt else "verboten", "grund": grund, "am_ende": am_ende})
        for z in zeilen:
            # Nennt der Eintrag Nummern (belege), hat das Werkzeug nach diesen Abfragen abgebrochen: Es ging etwas hinaus. Der Aufruf
            # steht dann mit seiner Meldung im Sitzungsverlauf, die Abfragen stehen in Abschnitt 2
            if (z.get("ereignis") == "PostToolUse" and str(z.get("werkzeug") or "").startswith("mcp__osint__") and not z.get("protokoll_id")
                    and z.get("ergebnis") == "nicht_ausgefuehrt" and not z.get("belege")):
                aus.append({**z, "art": "gateway", "grund": z.get("meldung") or "Das Gateway hat den Aufruf nicht ausgeführt.", "am_ende": False})
    aus.sort(key=lambda z: (z.get("zeit_utc") or "", str(z.get("sitzung") or ""), z.get("nr") or 0))
    return aus


def extern_stand(e: dict, pfad: Path | None = None) -> dict:
    """Was ein Eintrag der weiteren Werkzeuge belegt: {"ergebnis", "text", "farbe", "meldung", "angaben"}.

    Robin antwortet auch dann, wenn es nichts getan hat (Tor noch nicht bereit, Untersuchungsbereich nicht angegeben). Der Eintrag
    sagt seit dem 20.11.2026 selbst, was die Antwort bedeutet. Bei älteren Einträgen wird die gesicherte Antwort gelesen: Dort
    stand bei jedem Aufruf «ok». Das besorgt robin.eingeordnet, an einer Stelle für alle, die Einträge auswerten: Wer sie über
    akte.extern_lesen holt, bekommt sie schon so. ``text`` ist leer, wenn sich nichts sagen lässt ausser «gesichert»."""
    name = str(e.get("werkzeug") or "")
    if ((e.get("anfrage") or {}).get("server") or "") != robin.SERVER:
        return {"ergebnis": e.get("ergebnis") or "ok", "text": "", "farbe": "var(--gut)", "meldung": e.get("fehler") or "", "angaben": []}
    if pfad is not None:
        e = robin.eingeordnet(e, pfad)
    stand = {**(e.get("robin") or {}), "ergebnis": e.get("ergebnis"), "fehler": e.get("fehler")} if "robin" in e else None
    if stand is None:
        return {"ergebnis": e.get("ergebnis") or "ok", "text": "", "farbe": "var(--gut)", "meldung": "", "angaben": []}
    ergebnis = stand.get("ergebnis") or "ok"
    text, farbe = ERGEBNIS.get(ergebnis, ("?", "var(--neutral)"))
    if ergebnis == "ok":
        if name == "robin_search":
            text = f"✓ {stand['treffer']} Treffer" if isinstance(stand.get("treffer"), int) else "✓ Treffer"
        elif name == "robin_scrape":
            text = (f"✓ {stand['seiten_gelesen']} von {stand['seiten_verlangt']} Seiten gelesen" if isinstance(stand.get("seiten_gelesen"), int)
                    else "✓ gelesen")
        elif name == "robin_health" and "tor" in stand:
            text, farbe = ("✓ Tor bereit", "var(--gut)") if stand["tor"] else ("⊘ Tor nicht bereit", "var(--warnung)")
        else:
            text = "✓ ausgeführt"
    eingabe = (e.get("anfrage") or {}).get("eingabe")
    aussen = name in robin.NACH_AUSSEN or (name == "robin_health" and isinstance(eingabe, dict) and bool(eingabe.get("check_engines")))
    angaben = ["Über Tor nach aussen" if aussen and ergebnis != "nicht_ausgefuehrt" else
               "Über Tor verlangt, es ging nichts hinaus" if aussen else "Im Container von Robin, ohne Abfrage nach aussen"]
    if stand.get("maschinen"):
        angaben.append(f"Suchmaschinen, die geantwortet haben: {stand['maschinen']}")
    return {"ergebnis": ergebnis, "text": text, "farbe": farbe, "meldung": stand.get("fehler") or stand.get("hinweis") or "", "angaben": angaben}


def eingabe_kurz(eingabe: object, n: int = 160) -> str:
    if isinstance(eingabe, dict):
        if "anfang" in eingabe and "sha256" in eingabe:
            return kuerzen(str(eingabe["anfang"]), n)
        for feld in ("command", "file_path", "pattern", "query", "url", "prompt", "description", "skill"):
            if eingabe.get(feld):
                wert = eingabe[feld]
                return kuerzen(str(wert.get("anfang") if isinstance(wert, dict) else wert), n)
        return kuerzen(json.dumps(eingabe, ensure_ascii=False), n)
    return kuerzen(str(eingabe or ""), n)


def kennzahlen(abfragen: list[dict], extern: list[dict] | None = None) -> dict:
    """Die Zahlen im Kopf des Ermittlungsprotokolls. Auch die Oberfläche nimmt sie von hier.
    ``extern``: die Einträge der weiteren Werkzeuge (Robin, von Hand Erfasstes). Sie zählen mit, wie im Abschlussrapport. Nicht
    dazu gehört, was Robin im Container erledigt, ohne nach aussen zu gehen, und was nicht ausgeführt wurde (akte.ist_abfrage):
    Das steht unter ``ohne_ausfuehrung``. So ergeben Treffer, kein Treffer, Fehlschlag und abgelehnt zusammen die Zahl der Abfragen.
    ``ohne_ausfuehrung`` umfasst zweierlei: Aufrufe von Robin, die nichts ausführten (Abschnitt 3), und Abfragen des Gateways, die
    nicht hinausgingen, weil die Quelle nach einer Abweisung ausgesetzt war (Abschnitt 2). Diese stehen zusätzlich unter ``ausgesetzt``."""
    auswertungen = [e for e in abfragen if e.get("art") == "auswertung"]
    alle = list(abfragen) + list(extern or [])
    echte = [e for e in alle if ist_abfrage(e)]                                                       # Abfragen bei Quellen
    return {"auswertungen": auswertungen, "echte": echte,
            "ohne_ausfuehrung": [e for e in alle if e.get("ergebnis") == "nicht_ausgefuehrt"],        # mit Beleg, aber es ging nichts hinaus
            "ausgesetzt": [e for e in abfragen if e.get("ergebnis") == "nicht_ausgefuehrt" and e.get("ausgesetzt")],
            "teil_von": {pid: e["id"] for e in auswertungen for pid in e.get("grundlage") or []},
            "ergebnis": Counter(e.get("ergebnis") for e in echte),
            "cache": sum(1 for e in echte if (e.get("antwort") or {}).get("aus_cache")),
            "aktiv": sum(1 for e in echte if e.get("art") == "aktiv" and e.get("ergebnis") != "abgelehnt"),
            "je_quelle": Counter(e.get("quelle") for e in echte)}


def akteure_aus(sitzung: list[dict], abfragen: list[dict], fall_id: str) -> dict[str, dict]:
    """Wer welche Abfrage ausgelöst hat: Nummer im Protokoll → Eintrag des Sitzungsprotokolls. Auch die Oberfläche nimmt es von hier."""
    akteure = {z["protokoll_id"]: z for z in sitzung if z.get("protokoll_id") and z.get("fall") == fall_id}
    for z in sitzung:           # ein gebündeltes Werkzeug, das scheiterte: Es gibt keine Auswertung, nur die Nummern der Abfragen dahinter
        if z.get("fall") == fall_id:
            for pid in z.get("belege") or []:
                akteure.setdefault(pid, z)
    for e in abfragen:          # die Abfragen hinter einer Auswertung hat derselbe Agent ausgelöst wie die Auswertung
        if e.get("art") == "auswertung" and e["id"] in akteure:
            for pid in e.get("grundlage") or []:
                akteure.setdefault(pid, akteure[e["id"]])
    return akteure


# --------------------------------------------------------------------------- Sprachmodelle und Effort

def zuteilung_laden() -> dict:
    """Die Zuteilung aus .claude/modelle.json, für die Namen der Modelle. Fehlt sie, bleiben die Kennungen stehen."""
    try:
        return modellwerkzeug.laden()
    except (OSError, ValueError):
        return {}


def _dazu(liste: list, wert: object) -> None:
    if isinstance(wert, str) and wert and wert not in liste:
        liste.append(wert)


def modelle_auswerten(sitzung: list[dict], zuteilung: dict | None = None) -> dict:
    """Welche Sprachmodelle mit welchem Effort gearbeitet haben, aus den Sitzungsprotokollen. Auch die Oberfläche nimmt es von hier.

        auftraege  je Auftrag an einen Subagenten: was verlangt war (Modell, Effort, woher die Angabe kam, Zuteilung, Rückfall)
                   und was belegt ist (verwendete Modelle und Effort laut Claude Code, Ausgang, Abbruch)
        haupt      je Sitzung die Hauptsitzung: Modell beim Start, Modelle, die geantwortet haben, Effort, Wechsel, Abbrüche
        agenten    je Subagent (agent_id) Modell und Effort, mit der Angabe, ob sie belegt («verwendet») oder nur «verlangt» sind
        haupt_bei  je Eintrag der Hauptsitzung (Sitzung, Nr.) das Modell, auf dem die Sitzung zu dieser Zeit stand: das zuletzt
                   belegte, oder nach einem Wechsel (PostModelSwitch) das neue, oder vor der ersten Antwort das Modell beim Start. Ein
                   abgebrochener Zug (StopFailure) belegt keines
        eingestellt_bei  je Eintrag der Hauptsitzung (Sitzung, Nr.) das Modell, auf das die Sitzung eingestellt war: beim Start
                   (SessionStart) oder zuletzt mit einem Wechsel (PostModelSwitch). Leer, wenn das Protokoll keines nennt

    «verwendet» heisst: Claude Code hat es festgehalten, im Verlauf des Subagenten, in der Antwort des Agent-Werkzeugs oder beim
    Werkzeugaufruf (effort). Was nur im Aufruf oder im Kopf der Agentendatei steht, heisst «verlangt». Was aus haupt_bei kommt, heisst
    «abgeleitet»: Zu diesem Schritt selbst hat Claude Code kein Modell gemeldet. Bis zum 30.11.2026 hiess es «verwendet», auch nach
    einem Wechsel mit /model, und nannte dann das alte Modell.

    Seit dem Nachtrag zu Paket AA (01.12.2026) zählt als «verwendet» auch das Modell im Fehler des Agent-Werkzeugs nach einem Abbruch
    («model sent to the API», Beleg MODELL_GESENDET). Dazu je Hauptsitzung zwei schwächere Angaben: «einstellung», das Modell aus
    der Einstellung des Projekts beim Start der Sitzung, heisst «verlangt (Einstellung des Projekts)». «laut_meldung», die
    Modellfamilie aus der Meldung eines abgebrochenen Zugs («your Fable limit»), heisst «laut Meldung». Beide sind nie «verwendet»
    und nie Grundlage von haupt_bei oder eingestellt_bei («abgeleitet»): Die Einstellung übersteuern --model, /model und andere
    Einstellungen, und die Meldung nennt nur eine Familie, ohne dass ein Modell geantwortet hätte. Belegt Claude Code ein anderes
    Modell, gilt der Beleg.

    Seit dem Nachtrag 3 zu Paket AA (01.12.2026) gilt beim Rückfall eines älteren Hooks ohne belegten Abbruch das Modell, von dem die
    erste Zeile des Auftrags wechselt («Modellwechsel: A → B»), wie im heutigen Hook (``zuteilung``: für die Schreibweisen der Modelle,
    ohne Angabe aus .claude/modelle.json)."""
    je: dict[str, list[dict]] = {}
    for z in sitzung:
        je.setdefault(str(z.get("sitzung") or ""), []).append(z)
    auftraege: list[dict] = []
    haupt: dict[str, dict] = {}
    agenten: dict[str, dict] = {}
    haupt_bei: dict[tuple, str] = {}
    eingestellt_bei: dict[tuple, str] = {}
    for sid, zeilen in je.items():
        zeilen = sorted(zeilen, key=lambda z: z.get("nr") or 0)
        h = {"sitzung": sid, "start": [], "modelle": [], "effort": [], "wechsel": [], "abbrueche": [], "einstellung": [], "laut_meldung": []}
        ergebnisse = {z["tool_use_id"]: z for z in zeilen if z.get("ereignis") in ENDE and z.get("werkzeug") in AUFTRAG and z.get("tool_use_id")}
        stops = {str(z["agent_id"]): z for z in zeilen if z.get("ereignis") == "SubagentStop" and z.get("agent_id")}
        # Der abgebrochene Zug eines Subagenten (StopFailure mit seiner Kennung): In der Probe vom 01.12.2026 (Claude Code 2.1.333) kam
        # danach kein SubagentStop. Bei einem Subagenten im Hintergrund kommt das Ergebnis des Aufrufs (async_launched), bevor er abbricht
        fehlstopps = {str(z["agent_id"]): z for z in zeilen if z.get("ereignis") == "StopFailure" and z.get("agent_id") and z.get("abbruch")}
        # Ein Auftrag, den Claude Code gestoppt hat: Kein Hook erfährt davon (Lauf 2 der Probe vom 01.12.2026, Claude Code 2.1.333). Die
        # Oberfläche sieht es in der Ausgabe von Claude Code und hält es mit der Kennung des Auftrags fest (Nachtrag 2 zu Paket AA)
        gestoppt = {str(z["tool_use_id"]): z for z in zeilen
                    if z.get("ereignis") == "Oberflaeche" and isinstance(z.get("auftrag_ende"), dict) and z.get("tool_use_id")}
        effort_je: dict[str, list[str]] = {}
        eigene: list[dict] = []
        wartend: dict[str, list[dict]] = {}
        bekannt: set[str] = set()
        aktuell = eingestellt = ""
        for z in zeilen:
            aid = str(z.get("agent_id") or "")
            if aid:
                _dazu(effort_je.setdefault(aid, []), z.get("effort"))
            else:
                if z.get("ereignis") == "SessionStart":
                    _dazu(h["start"], z.get("modell_start"))
                    _dazu(h["einstellung"], z.get("modell_einstellung"))       # nur «verlangt»: nie Grundlage von aktuell oder eingestellt
                    aktuell = z.get("modell_start") or aktuell
                    eingestellt = z.get("modell_start") or eingestellt
                elif z.get("modell") and z.get("ereignis") not in ("PostModelSwitch", "SubagentStop", "StopFailure"):
                    # StopFailure: Der abgebrochene Zug hat nicht geantwortet. Ein Hook vor der Nachbesserung des Nachtrags zu Paket AA schrieb
                    # dort das Modell der letzten echten Antwort hin, nach einem Wechsel mit /model das alte. Es belegt nichts und setzt nichts
                    _dazu(h["modelle"], z["modell"])
                    aktuell = z["modell"]
                _dazu(h["effort"], z.get("effort"))
                if z.get("ereignis") == "PostModelSwitch":
                    h["wechsel"].append(z)
                    aktuell = z.get("modell") or ""     # ab hier gilt das neue Modell; ohne Angabe ist nichts mehr bekannt
                    eingestellt = z.get("modell") or ""
                if z.get("ereignis") == "StopFailure":
                    h["abbrueche"].append(z)
                    _dazu(h["laut_meldung"], (z.get("abbruch") or {}).get("modell_laut_meldung"))    # nur «laut Meldung»
                if aktuell:
                    haupt_bei[(sid, z.get("nr"))] = aktuell
                if eingestellt:
                    eingestellt_bei[(sid, z.get("nr"))] = eingestellt
            if z.get("ereignis") == "PreToolUse" and z.get("werkzeug") in AUFTRAG and isinstance(z.get("auftrag"), dict):
                erg = (ergebnisse.get(z.get("tool_use_id")) or {}).get("auftrag_ergebnis") or {}
                a = {**z["auftrag"], "zeit_utc": z.get("zeit_utc"), "sitzung": sid, "nr": z.get("nr"), "durch": z.get("agent") or "hauptsitzung",
                     "tool_use_id": z.get("tool_use_id"), "agent_id": erg.get("agent_id"), "ergebnis": erg,
                     "abgeschlossen": z.get("tool_use_id") in ergebnisse,
                     "fehler_werkzeug": (ergebnisse.get(z.get("tool_use_id")) or {}).get("fehler")}
                r = a.get("rueckfall")
                if isinstance(r, dict) and not a.get("vorher_nr"):
                    # Ohne belegten Abbruch eines vorigen Versuchs nahm ein Hook vor dem Nachtrag 3 zu Paket AA die Zuteilung als «von», auch
                    # wenn die erste Zeile des Auftrags ein anderes Modell nannte (Lauf 3, 01.12.2026: «Modellwechsel: Fable 5.2 → Sonnet 5.5.
                    # Grund: You've hit your Fable limit …», festgehalten als «Rückfall von Opus 5.5 auf Sonnet 5.5»). Gelesen wird nach der
                    # Regel des heutigen Hooks: Nennt die Zeile ein Modell der Zuteilung, gilt es. Der Eintrag im Protokoll bleibt, wie er ist.
                    # Nicht berichtigt wird ein Rückfall, dessen Grund das nicht freigeschaltete zugeteilte Modell ist: Da passen «von» und
                    # Grund zusammen
                    if zuteilung is None:
                        zuteilung = zuteilung_laden()
                    zugeteilt = (a.get("zuteilung") or {}).get("modell")
                    angegeben = modellwerkzeug.von_aus_wechsel(zuteilung, a.get("wechsel_angabe"))
                    nicht_frei = f"{modellwerkzeug.name(zuteilung, zugeteilt)} ist {modellwerkzeug.NICHT_FREI}"
                    if angegeben and angegeben not in (r.get("von"), r.get("auf"), zugeteilt) and not str(r.get("grund") or "").startswith(nicht_frei):
                        a["rueckfall"] = {**r, "von": angegeben}
                eigene.append(a)
                if not a["agent_id"]:
                    wartend.setdefault(str(a.get("aufgabe") or ""), []).append(a)
            if aid and aid not in bekannt:
                # Ohne Kennung im Ergebnis gehört der erste Eintrag eines Subagenten zum jüngsten Auftrag seiner Art, zu dem noch keiner
                # erschienen ist (wie in nicht_ausgefuehrt)
                bekannt.add(aid)
                w = wartend.get(str(z.get("agent") or ""))
                if w and aid not in {a.get("agent_id") for a in eigene}:
                    w.pop()["agent_id"] = aid
        for a in eigene:
            stop = stops.get(str(a.get("agent_id") or "")) if a.get("agent_id") else None
            erg = a["ergebnis"]
            verlauf = (stop or {}).get("verlauf") or {}
            verwendet: list[str] = []
            for m in (verlauf.get("modelle") or []) + ([stop["modell"]] if stop and stop.get("modell") else []):
                _dazu(verwendet, m)
            beleg = "Verlauf des Subagenten" if verwendet else ""
            if not verwendet:
                for m in (erg.get("modelle") or []) + ([erg["modell"]] if erg.get("modell") else []):
                    _dazu(verwendet, m)
                beleg = "Antwort von Claude Code" if verwendet else ""
            # Endete der Subagent an einem Fehler der Schnittstelle, nennt der Fehler des Agent-Werkzeugs das Modell, das an die API ging:
            # Damit lief er bis zum Abbruch (gesehen am 01.12.2026 mit Claude Code 2.1.333). Ein Hook vor dem Nachtrag zu Paket AA hielt
            # nur den Fehler fest: Dann wird das Modell aus dessen Text gelesen
            gesendet = erg.get("modell_gesendet") or modellwerkzeug.gesendet_aus_fehler(a.get("fehler_werkzeug"))
            if not verwendet and gesendet:
                _dazu(verwendet, gesendet)
                beleg = MODELL_GESENDET
            efforts = list(verlauf.get("effort") or [])
            for e in effort_je.get(str(a.get("agent_id") or ""), []):
                _dazu(efforts, e)
            fehlstopp = fehlstopps.get(str(a.get("agent_id") or "")) if a.get("agent_id") else None
            abbruch = (stop or {}).get("abbruch") or erg.get("abbruch") or (fehlstopp or {}).get("abbruch")
            asynchron = erg.get("status") == "async_launched"
            ende = gestoppt.get(str(a.get("tool_use_id") or ""))
            # Claude Code ist ausgewichen: Geantwortet hat ein anderes Modell als verlangt (etwa weil das verlangte nicht freigeschaltet ist),
            # oder es wechselte mitten im Lauf
            a["abweichung"] = bool(verwendet and a.get("modell") and (a["modell"] not in verwendet or len(verwendet) > 1))
            # «abgewiesen»: Claude Code hat den Start abgewiesen (Nutzungsguthaben), der Subagent hat nie gearbeitet. «gestoppt»: Claude Code
            # hat ihn mitten in der Arbeit beendet, laut Oberfläche. Das geht «beendet» vor: Ein Ende, das ein Hook danach meldete, wäre der Stopp
            a.update({"verwendet": verwendet, "modell_beleg": beleg, "effort_verwendet": efforts, "abbruch": abbruch,
                      "gestoppt": {**ende["auftrag_ende"], "zeit_utc": ende.get("zeit_utc")} if ende else None,
                      "ausgang": ("abgewiesen" if (abbruch or {}).get("art") == "guthaben" else "abgebrochen") if abbruch
                      else "gestoppt" if ende else "beendet" if stop or (a["abgeschlossen"] and not asynchron) else "offen"})
            if a.get("agent_id"):
                agenten[str(a["agent_id"])] = {
                    "modell": verwendet[-1] if verwendet else a.get("modell"), "modell_art": "verwendet" if verwendet else "verlangt",
                    "effort": efforts[-1] if efforts else a.get("effort"), "effort_art": "verwendet" if efforts else "verlangt"}
        for aid, stop in stops.items():      # Subagenten ohne erfassten Auftrag (ältere Sitzungsprotokolle)
            if aid not in agenten and (stop.get("modell") or effort_je.get(aid)):
                agenten[aid] = {"modell": stop.get("modell"), "modell_art": "verwendet" if stop.get("modell") else "",
                                "effort": (effort_je.get(aid) or [None])[-1], "effort_art": "verwendet" if effort_je.get(aid) else ""}
        for aid, efforts in effort_je.items():
            if aid not in agenten and efforts:
                agenten[aid] = {"modell": None, "modell_art": "", "effort": efforts[-1], "effort_art": "verwendet"}
        auftraege += eigene
        if any(h[k] for k in ("start", "modelle", "effort", "wechsel", "abbrueche")):
            haupt[sid] = h
    auftraege.sort(key=lambda a: (a.get("zeit_utc") or "", a["sitzung"], a.get("nr") or 0))
    return {"auftraege": auftraege, "haupt": haupt, "agenten": agenten, "haupt_bei": haupt_bei, "eingestellt_bei": eingestellt_bei}


def modelle_kurz(mz: dict, zuteilung: dict) -> str:
    """Modelle und Wechsel in einem Satz, für die Oberfläche."""
    name = lambda m: modellwerkzeug.name(zuteilung, m)      # noqa: E731
    haupt = [m for x in mz["haupt"].values() for m in x["modelle"]]
    effort = [e for x in mz["haupt"].values() for e in x["effort"]]
    teile = [f"Hauptsitzung {', '.join(dict.fromkeys(name(m) for m in haupt)) or 'nicht belegt'}"
             + (f" (Effort {', '.join(dict.fromkeys(effort))})" if effort else "")]
    if mz["auftraege"]:
        teile.append(f"{len(mz['auftraege'])} {'Auftrag' if len(mz['auftraege']) == 1 else 'Aufträge'} an Subagenten")
    wechsel = [a for a in mz["auftraege"] if a.get("rueckfall")]
    if wechsel:
        teile.append(f"{len(wechsel)} {'Rückfall' if len(wechsel) == 1 else 'Rückfälle'}: " + "; ".join(
            f"{a.get('aufgabe')} von {name(a['rueckfall'].get('von'))} auf {name(a['rueckfall'].get('auf'))}" for a in wechsel))
    abweichend = [a for a in mz["auftraege"] if a.get("abweichung")]
    if abweichend:
        teile.append(f"{len(abweichend)} mit anderem Modell als verlangt")
    return "; ".join(teile) + ". Einzelheiten im Ermittlungsprotokoll, Abschnitt 6."


def modell_angabe(z: dict, mz: dict) -> dict:
    """Modell und Effort zu einem Eintrag des Sitzungsprotokolls: {"modell", "modell_art", "effort", "effort_art"}.
    Der Effort eines Eintrags ist der, den Claude Code bei genau diesem Schritt meldete."""
    aid = str(z.get("agent_id") or "")
    if aid:
        ag = mz["agenten"].get(aid) or {}
        modell, modell_art = ag.get("modell"), ag.get("modell_art") or ""
        effort, effort_art = (z["effort"], "verwendet") if z.get("effort") else (ag.get("effort"), ag.get("effort_art") or "")
    else:
        eigen = z.get("ereignis") not in ("PostModelSwitch", "SubagentStop", "SessionStart")
        # Ein abgebrochener Zug (StopFailure) hat nicht geantwortet: Ein Modell dort (von einem älteren Hook) belegt ihn nicht
        belegt = z.get("modell") if eigen and z.get("ereignis") != "StopFailure" else None
        modell, modell_art = (belegt, "verwendet") if belegt else (None, "")
        if not modell and eigen:
            # Zu diesem Schritt hat der Hook kein Modell gelesen (etwa vor einem Aufruf): genannt wird das Modell, auf dem die Sitzung
            # stand, als «abgeleitet». Ein Wechsel oder der Start der Sitzung ist kein Schritt eines Modells: Dort steht keines
            modell, modell_art = mz["haupt_bei"].get((str(z.get("sitzung") or ""), z.get("nr"))), "abgeleitet"
        effort, effort_art = (z.get("effort"), "verwendet") if z.get("effort") else (None, "")
    return {"modell": modell or "", "modell_art": modell_art if modell else "", "effort": effort or "", "effort_art": effort_art if effort else ""}


def modell_text(angabe: dict, zuteilung: dict | None = None) -> str:
    """«Mythos 5.2, Effort high». Was nur verlangt und nicht belegt ist, trägt den Zusatz «(verlangt)», was aus dem Stand der Sitzung
    abgeleitet ist, «(abgeleitet)»."""
    teile = []
    if angabe.get("modell"):
        teile.append(modellwerkzeug.name(zuteilung or {}, angabe["modell"])
                     + {"verlangt": " (verlangt)", "abgeleitet": " (abgeleitet)"}.get(angabe.get("modell_art") or "", ""))
    if angabe.get("effort"):
        teile.append(f"Effort {angabe['effort']}" + (" (verlangt)" if angabe.get("effort_art") == "verlangt" else ""))
    return ", ".join(teile)


def durch_text(z: dict | None, mz: dict, zuteilung: dict) -> str | None:
    """Wer einen Schritt gemacht hat, mit Modell und Effort: «infrastruktur-analyst · Mythos 5.2, Effort high»."""
    if not z or not z.get("agent"):
        return None
    text = modell_text(modell_angabe(z, mz), zuteilung)
    return f"{z['agent']} · {text}" if text else str(z["agent"])


def modelle_abschnitt(mz: dict, zuteilung: dict, sitzung: list[dict]) -> str:
    """Abschnitt 6 des Ermittlungsprotokolls: welches Modell mit welchem Effort verlangt war, welches gearbeitet hat, und jeder Wechsel."""
    name = lambda m: modellwerkzeug.name(zuteilung, m)      # noqa: E731
    h = ["<h2>6 Sprachmodelle und Effort</h2>"
         "<p class='klein'>Ein Sprachmodell ist das KI-Programm, das liest, plant und schreibt. Der Effort sagt, wie gründlich es vor einer "
         "Antwort nachdenkt, in fünf Stufen von «low» bis «max». Welches Modell mit welchem Effort welche Aufgabe übernimmt, legt die "
         "Zuteilung des Arbeitsplatzes fest (.claude/modelle.json). Kann ein Modell nicht arbeiten, etwa weil sein Nutzungslimit erreicht "
         "ist, übernimmt das nächste der Reihe Mythos 5.2, Fable 5.2, Opus 5.5, Sonnet 5.5. "
         "«Verlangt» heisst: So stand es im Auftrag oder im Kopf der Agentendatei. «Verwendet» heisst: So hat Claude Code es festgehalten, "
         "im Verlauf des Subagenten, in seiner Antwort oder bei einem Werkzeugaufruf. Was sich nicht belegen lässt, steht nur als «verlangt» da. "
         "«Abgeleitet» heisst: Zu diesem Schritt der Hauptsitzung hat Claude Code kein Modell gemeldet, etwa weil er vor dem Aufruf "
         "festgehalten wurde. Genannt ist das Modell, auf dem die Sitzung damals stand: das zuletzt belegte, nach einem Wechsel das neue. "
         "Dieselben Angaben stehen in den Abschnitten 2 bis 5 bei jedem Schritt unter «durch».</p>"]
    gleich = lambda m, n: bool(m and n) and modellwerkzeug.kennung(zuteilung, m) == modellwerkzeug.kennung(zuteilung, n)    # noqa: E731
    eingesetzt: dict[str, list[str]] = {}
    for z in sitzung:
        if z.get("modell") and z.get("ereignis") != "PostModelSwitch":
            if z.get("ereignis") == "StopFailure" and not (z.get("agent_id") and z.get("modell_quelle")):
                # Beim Abbruch eines Subagenten schrieb der Hook vor dem Nachtrag zu Paket AA das Modell der Hauptsitzung hin (gesehen am
                # 01.12.2026), beim Abbruch der Hauptsitzung bis zu dessen Nachbesserung das Modell der letzten echten Antwort. Gezählt
                # wird nur ein Modell aus dem Verlauf des Subagenten
                continue
            _dazu(eingesetzt.setdefault(z.get("agent") or "hauptsitzung", []), z["modell"])
    for a in mz["auftraege"]:
        for m in a.get("verwendet") or []:
            _dazu(eingesetzt.setdefault(str(a.get("aufgabe") or "?"), []), m)
    if eingesetzt:
        h.append("<p class='klein'><b>Eingesetzte Sprachmodelle:</b> "
                 + " · ".join(f"{esc(agent)}: <span class='mono'>{esc(', '.join(modelle))}</span>" for agent, modelle in sorted(eingesetzt.items()))
                 + "</p>")
    if not sitzung:
        h.append("<p class='klein'>Kein Sitzungsprotokoll vorhanden.</p>")
        return "\n".join(h)

    h.append("<h3>Hauptsitzung</h3>")
    if mz["haupt"]:
        h.append("<div class='tabelle-breit'><table><tr><th>Sitzung</th><th>Modell beim Start</th><th>Modell verwendet</th>"
                 "<th>Effort verwendet</th><th>Wechsel und Abbrüche</th></tr>")
        erklaeren: set[str] = set()
        for sid, x in sorted(mz["haupt"].items()):
            ereignisse = [f"{lokal(w.get('zeit_utc'))}: Modell gewechselt von {name(w.get('modell_vorher'))} auf {name(w.get('modell'))}"
                          + (f" ({w.get('anlass')})" if w.get("anlass") else "") for w in x["wechsel"]]
            # Ein abgebrochener Zug hat nicht geantwortet: Neben dem Abbruch steht nie ein Modell als belegt, nur die Familie laut Meldung.
            # Bis zur Nachbesserung des Nachtrags zu Paket AA stand hier «auf <Modell>», das Modell der letzten echten Antwort davor
            ereignisse += [f"{lokal(s.get('zeit_utc'))}: Zug abgebrochen, {modellwerkzeug.ARTEN.get((s.get('abbruch') or {}).get('art'), 'Fehler')}"
                           + (f", laut Meldung auf {(s.get('abbruch') or {}).get('modell_laut_meldung')}"
                              if (s.get("abbruch") or {}).get("modell_laut_meldung") else "")
                           + (f": {(s.get('abbruch') or {}).get('meldung')}" if (s.get("abbruch") or {}).get("meldung") else "") for s in x["abbrueche"]]
            # Schwächere Angaben, nur wo sie etwas sagen: die Einstellung des Projekts, wenn Claude Code beim Start nicht dasselbe Modell
            # nannte, und die Modellfamilie aus der Meldung eines Abbruchs. Belegt Claude Code ein anderes Modell, gilt der Beleg. «Laut
            # Meldung» steht nur bei den Abbrüchen, nicht unter «Modell verwendet»: Dort läse man sonst zwei verwendete Modelle
            belegt = x["start"] + x["modelle"] + [w.get("modell") for w in x["wechsel"] if w.get("modell")]
            beim_start = [f"verlangt: {name(m)} (Einstellung des Projekts)"
                          + (". Claude Code belegt ein anderes Modell, es gilt der Beleg" if belegt and not any(gleich(m, b) for b in belegt) else "")
                          for m in x.get("einstellung") or [] if not any(gleich(m, s) for s in x["start"])]
            erklaeren |= ({"einstellung"} if beim_start else set()) | ({"meldung"} if x.get("laut_meldung") else set())
            h.append(f"<tr><td class='mono'>{esc(kuerzen(sid, 14))}</td><td>{esc(', '.join(name(m) for m in x['start']) or '–')}"
                     + "".join(f"<div class='klein'>{esc(t)}</div>" for t in beim_start) + "</td>"
                     f"<td>{esc(', '.join(name(m) for m in x['modelle']) or 'nicht belegt')}</td>"
                     f"<td>{esc(', '.join(x['effort']) or 'nicht belegt')}</td><td class='klein'>{'<br>'.join(esc(t) for t in ereignisse) or 'keine'}</td></tr>")
        h.append("</table></div>")
        if erklaeren:
            # Erklärt, wo die Angaben vorkommen (seit dem Nachtrag zu Paket AA, 01.12.2026). Ohne sie bleibt der Abschnitt, wie er war
            saetze = {"einstellung": "«Verlangt (Einstellung des Projekts)» heisst: So stand das Modell beim Start der Sitzung in der "
                                     "Einstellung des Projekts (.claude/settings.json). Mit --model, /model oder einer anderen Einstellung lässt "
                                     "es sich übersteuern. Es ist deshalb nie «verwendet» und nie Grundlage von «abgeleitet»: Belegt Claude Code "
                                     "ein anderes Modell, gilt der Beleg.",
                      "meldung": "«Laut Meldung» heisst: Claude Code nennt in der Meldung eines Abbruchs eine Modellfamilie (etwa «your Fable "
                                 "limit»). Das ist schwächer als «verwendet»: Die Meldung nennt keine genaue Kennung, und kein Modell hat geantwortet."}
            h.append("<p class='klein'>" + esc(" ".join(saetze[k] for k in ("einstellung", "meldung") if k in erklaeren)) + "</p>")
    else:
        h.append("<p class='klein'>Keine Angaben. Das Sitzungsprotokoll hält Modell und Effort der Hauptsitzung seit dem 30.11.2026 fest.</p>")

    h.append("<h3>Aufträge an Subagenten</h3>")
    if mz["auftraege"]:
        h.append("<div class='tabelle-breit'><table><tr><th style='width:12%'>Zeit</th><th style='width:17%'>Aufgabe</th>"
                 "<th style='width:30%'>verlangt</th><th style='width:20%'>verwendet</th><th>Ausgang</th></tr>")
        for a in mz["auftraege"]:
            verlangt = modell_text({"modell": a.get("modell"), "modell_art": "", "effort": a.get("effort"), "effort_art": ""}, zuteilung) or "nichts angegeben"
            herkunft = f"Modell: {a.get('modell_herkunft') or '?'} · Effort: {a.get('effort_herkunft') or '?'}"
            zu = a.get("zuteilung") or {}
            zusatz = []
            if zu and (zu.get("modell") != a.get("modell") or zu.get("effort") != a.get("effort")):
                zusatz.append(f"Zuteilung: {name(zu.get('modell'))}, Effort {zu.get('effort')}")
            r = a.get("rueckfall")
            if r:
                zusatz.append(f"<b>Rückfall</b> von {esc(name(r.get('von')))} auf {esc(name(r.get('auf')))}. Grund: {esc(r.get('grund') or '?')}")
            verwendet = modell_text({"modell": ", ".join(name(m) for m in a["verwendet"]) if a["verwendet"] else "",
                                     "effort": ", ".join(a["effort_verwendet"])}) or "nicht belegt"
            beleg = f"laut {a['modell_beleg']}" if a.get("modell_beleg") else ""
            if a["ausgang"] == "abgebrochen":
                ab = a.get("abbruch") or {}
                ausgang = (f"<span class='marke'><span class='punkt' style='background:var(--kritisch)'></span>✕ abgebrochen</span> "
                           f"{esc(modellwerkzeug.ARTEN.get(ab.get('art'), 'Abbruch'))}" + (f": {esc(ab.get('meldung'))}" if ab.get("meldung") else ""))
            elif a["ausgang"] == "abgewiesen":
                ab = a.get("abbruch") or {}
                ausgang = (f"<span class='marke'><span class='punkt' style='background:var(--kritisch)'></span>⊘ nicht gestartet</span> "
                           f"{esc(modellwerkzeug.ARTEN['guthaben'])}. {esc(ab.get('grund') or modellwerkzeug.GUTHABEN_GRUND)}"
                           + (f" Meldung von Claude Code: «{esc(ab.get('meldung'))}»" if ab.get("meldung") else ""))
            elif a["ausgang"] == "gestoppt":
                g = a.get("gestoppt") or {}
                status = f"Status laut Claude Code: {', '.join(g.get('status') or [])}. " if g.get("status") else ""
                am = f"am {lokal(g.get('zeit_utc'))} " if g.get("zeit_utc") else ""
                ausgang = (f"<span class='marke'><span class='punkt' style='background:var(--kritisch)'></span>■ gestoppt</span> "
                           + esc((f"Mit dem Anhalten der Ermittlung {am}gestoppt" if g.get("anlass") == "angehalten" else
                                  f"Claude Code hat den Auftrag {am}gestoppt")
                                 + f", bevor er fertig war. {status}Der Subagent hat seine Arbeit nicht abgeschlossen. "
                                 "Festgehalten hat das die Oberfläche, die die Ausgabe von Claude Code las: Ein Hook erfährt davon nichts."))
            elif a["ausgang"] == "beendet":
                ausgang = "<span class='marke'><span class='punkt' style='background:var(--gut)'></span>✓ beendet</span>"
            else:
                ausgang = ("<span class='marke'><span class='punkt' style='background:var(--neutral)'></span>ohne Ende im Protokoll</span> "
                           "Lief noch, als das Protokoll entstand, oder die Sitzung endete vorher.")
            h.append(f"<tr><td>{esc(lokal(a.get('zeit_utc')))}</td><td class='mono'>{esc(a.get('aufgabe') or '?')}</td>"
                     f"<td>{esc(verlangt)}<div class='klein'>{esc(herkunft)}</div>"
                     + "".join(f"<div class='klein'>{t if t.startswith('<b>') else esc(t)}</div>" for t in zusatz) + "</td>"
                     f"<td>{esc(verwendet)}<div class='klein'>{esc(beleg)}</div></td><td class='klein'>{ausgang}</td></tr>")
        h.append("</table></div>")
    else:
        h.append("<p class='klein'>Keine Aufträge mit Angaben zu Modell und Effort erfasst. Das Sitzungsprotokoll hält sie seit dem "
                 "30.11.2026 fest.</p>")

    wechsel = [a for a in mz["auftraege"] if a.get("rueckfall")]
    abweichungen = [a for a in mz["auftraege"] if a.get("abweichung")]
    # Ein Start, den Claude Code wegen Nutzungsguthaben abwies: in Worten beim Rückfall, der darauf folgte, oder für sich, wenn keiner folgte
    vorher_je = {(a["sitzung"], a.get("nr")): a for a in mz["auftraege"]}
    nachgeholt = {(a["sitzung"], a.get("vorher_nr")) for a in wechsel if a.get("vorher_nr")}
    abgewiesen = [a for a in mz["auftraege"] if a["ausgang"] == "abgewiesen" and (a["sitzung"], a.get("nr")) not in nachgeholt]
    # Derselbe Auftrag noch einmal auf demselben Modell, nach einem Abbruch seines vorigen Versuchs (der Hook verknüpft sie über vorher_nr):
    # nach einer Abweisung der Ausweg, wenn der Sachbearbeiter die Sitzung umgestellt hat (Skill ermittlung, «Modelle und Effort», Ziff. 6)
    wiederholt = {(a["sitzung"], a.get("vorher_nr")): a for a in mz["auftraege"] if a.get("vorher_nr") and not a.get("rueckfall")}
    ausgang_wort = {"beendet": "beendet", "abgebrochen": "abgebrochen", "abgewiesen": "wieder abgewiesen", "gestoppt": "gestoppt",
                    "offen": "ohne Ende im Protokoll"}

    def in_worten(a: dict) -> str:
        """Nach einer Abweisung wegen Nutzungsguthaben: was geschah, in Worten. Sonst nichts. «Auf dem Modell der Sitzung» steht nur,
        wenn das Protokoll das Modell der Sitzung zu dieser Zeit belegt und es das Modell des Neustarts ist: eingestellt beim Start oder
        mit /model, oder das, auf dem die Sitzung zuletzt arbeitete. Vor Paket AA stand es ohne diesen Vergleich da."""
        vorher = vorher_je.get((a["sitzung"], a.get("vorher_nr"))) or {}
        if vorher.get("ausgang") != "abgewiesen":
            return ""
        punkt = "" if str(a["rueckfall"].get("grund") or "").endswith(".") else "."
        auf = a["rueckfall"].get("auf")
        schluessel = (a["sitzung"], a.get("nr"))
        eingestellt, zuletzt = (mz.get("eingestellt_bei") or {}).get(schluessel), mz["haupt_bei"].get(schluessel)
        gelaufen = a["ausgang"] in ("beendet", "abgebrochen", "gestoppt")
        if gleich(auf, eingestellt) or gleich(auf, zuletzt):
            folge = (f"Deshalb lief derselbe Auftrag auf dem Modell der Sitzung ({name(auf)})." if gelaufen
                     else f"Deshalb wurde derselbe Auftrag auf dem Modell der Sitzung ({name(auf)}) neu verlangt.")
        else:
            folge = f"Danach lief derselbe Auftrag auf {name(auf)}." if gelaufen else f"Danach wurde derselbe Auftrag auf {name(auf)} neu verlangt."
            teile = ([f"eingestellt: {name(eingestellt)}"] if eingestellt else []) + \
                ([f"zuletzt belegt: {name(zuletzt)}"] if zuletzt and not gleich(zuletzt, eingestellt) else [])
            folge += (f" Das ist nicht das Modell der Sitzung, soweit das Protokoll es belegt ({'; '.join(teile)})." if teile
                      else " Auf welchem Modell die Sitzung zu dieser Zeit stand, belegt das Protokoll nicht.")
        return f"{punkt} In Worten: {(vorher.get('abbruch') or {}).get('grund') or modellwerkzeug.GUTHABEN_GRUND} {folge}"

    def nach_abweisung(a: dict) -> str:
        """Was nach einer Abweisung ohne Rückfall auf ein anderes Modell geschah: derselbe Auftrag noch einmal auf demselben Modell
        (nach Umstellung der Sitzung, wenn das Protokoll sie belegt), oder nichts. Vor Paket AA hiess auch der Neustart nach dem
        Ausweg «Lücke»."""
        b = wiederholt.get((a["sitzung"], a.get("nr")))
        if not b:
            return "Ein Neustart auf einem anderen Modell steht nicht im Protokoll. Ohne Neustart ist der Auftrag eine Lücke."
        neu = (f"auf {name(b.get('modell'))} neu verlangt ({lokal(b.get('zeit_utc'))}; Ausgang: "
               f"{ausgang_wort.get(b['ausgang'], b['ausgang'])})")
        umgestellt = [w for w in (mz["haupt"].get(a["sitzung"]) or {}).get("wechsel") or []
                      if (a.get("nr") or 0) < (w.get("nr") or 0) < (b.get("nr") or 0) and gleich(w.get("modell"), b.get("modell"))]
        if umgestellt:
            return (f"Danach wurde die Sitzung auf {name(umgestellt[-1].get('modell'))} umgestellt ({lokal(umgestellt[-1].get('zeit_utc'))}), "
                    f"und derselbe Auftrag wurde {neu}.")
        return f"Danach wurde derselbe Auftrag {neu}. Eine Umstellung der Sitzung auf {name(b.get('modell'))} steht nicht im Protokoll."

    def nach_abbruch(x: dict, s: dict) -> str:
        """Wie es nach einem abgebrochenen Zug der Hauptsitzung weitergeht. Nennt die Meldung eines Nutzungslimits die Familie des Modells
        der Sitzung, ist dieses selbst am Limit, und die nächste Eingabe hilft nicht (so in Lauf 1 der Probe vom 01.12.2026: Sitzung auf
        Fable 5.2, «You've hit your Fable limit»). Das Modell der Sitzung ist das eingestellte (beim Start oder mit /model), sonst das
        der Einstellung des Projekts, wenn Claude Code kein anderes belegt. Lässt sich das nicht entscheiden, sagt der Satz das. Bis zur
        Nachbesserung des Nachtrags zu Paket AA stand immer, die Sitzung arbeite mit der nächsten Eingabe auf ihrem eigenen Modell weiter."""
        weiter = "Die Sitzung arbeitet mit der nächsten Eingabe auf ihrem eigenen Modell weiter (siehe Tabelle «Hauptsitzung»)."
        ab = s.get("abbruch") or {}
        if ab.get("art") != "nutzungslimit":
            return weiter
        familie = ab.get("modell_laut_meldung")
        eigen, quelle = (mz.get("eingestellt_bei") or {}).get((x["sitzung"], s.get("nr"))), "eingestellt"
        if not eigen:
            belegt = x["start"] + x["modelle"] + [w.get("modell") for w in x["wechsel"] if w.get("modell")]
            passend = [m for m in x.get("einstellung") or [] if not belegt or any(gleich(m, b) for b in belegt)]
            eigen, quelle = (passend[-1] if passend else None), "Einstellung des Projekts"
        if not (familie and eigen):
            return ("Ob das Modell der Sitzung selbst am Limit ist, belegt das Protokoll nicht. Ist es das nicht, arbeitet die Sitzung mit "
                    "der nächsten Eingabe darauf weiter, sonst erst, wenn der Sachbearbeiter mit /model ein anderes Modell der Reihe wählt "
                    "(siehe Tabelle «Hauptsitzung»).")
        eigen_name = name(modellwerkzeug.kennung(zuteilung, eigen))
        if eigen_name.split(" ")[0] != familie:
            return weiter
        return (f"Die Meldung nennt die Familie des Modells der Sitzung ({eigen_name}, {quelle}): Es ist selbst am Limit. Weiter geht es "
                "erst, wenn der Sachbearbeiter mit /model ein anderes Modell der Reihe wählt, oder nach Ablauf des Limits (siehe Tabelle "
                "«Hauptsitzung»).")
    h.append("<h3>Wechsel des Modells</h3>")
    if wechsel or abweichungen or abgewiesen or any(x["wechsel"] or x["abbrueche"] for x in mz["haupt"].values()):
        h.append("<ul>" + "".join(
            f"<li>{esc(lokal(a.get('zeit_utc')))}, {esc(a.get('aufgabe') or '?')}: Rückfall von {esc(name(a['rueckfall'].get('von')))} auf "
            f"{esc(name(a['rueckfall'].get('auf')))}. Grund: {esc(a['rueckfall'].get('grund') or '?')}{esc(in_worten(a))}</li>" for a in wechsel)
            + "".join(f"<li>{esc(lokal(a.get('zeit_utc')))}, {esc(a.get('aufgabe') or '?')}: Start auf {esc(name(a.get('modell')))} abgewiesen "
                      f"wegen Nutzungsguthaben. {esc((a.get('abbruch') or {}).get('grund') or modellwerkzeug.GUTHABEN_GRUND)} "
                      f"{esc(nach_abweisung(a))}</li>" for a in abgewiesen)
            + "".join(f"<li>{esc(lokal(a.get('zeit_utc')))}, {esc(a.get('aufgabe') or '?')}: verlangt war {esc(name(a.get('modell')))}, "
                      f"gearbeitet hat {esc(', '.join(name(m) for m in a['verwendet']))} ({esc(a.get('modell_beleg') or '')}). Claude Code ist "
                      "ausgewichen, etwa weil das verlangte Modell an diesem Arbeitsplatz nicht freigeschaltet ist.</li>" for a in abweichungen)
            + "".join(f"<li>{esc(lokal(s.get('zeit_utc')))}, Hauptsitzung: Zug abgebrochen, "
                      f"{esc(modellwerkzeug.ARTEN.get((s.get('abbruch') or {}).get('art'), 'Fehler'))}. {esc(nach_abbruch(x, s))}</li>"
                      for x in mz["haupt"].values() for s in x["abbrueche"]) + "</ul>")
    elif mz["auftraege"]:
        h.append("<p class='klein'>Keine. Jeder Auftrag lief auf dem Modell, das er verlangte, soweit das Protokoll es belegt.</p>")
    else:
        h.append("<p class='klein'>Keine erfasst.</p>")
    return "\n".join(h)


def bauen(fall_id: str, fall: dict, abfragen: list[dict], sitzung: list[dict], stand: dict,
          sitzungsmeldungen: list[str], akteure: dict[str, dict], extern: list[dict], pfad: Path | None = None) -> str:
    """``pfad``: der Ordner der Fallakte. Von dort kommen die Rohdateien, aus denen sich lesen lässt, was eine Prüfung gegen die
    Sperrliste ergab und was ein älterer Eintrag von Robin belegt."""
    h: list[str] = []
    versuche = nicht_ausgefuehrt([z for z in sitzung if z.get("fall") == fall_id])
    zuteilung = zuteilung_laden()
    mz = modelle_auswerten(sitzung, zuteilung)
    durch = lambda z: durch_text(z, mz, zuteilung)      # noqa: E731  wer, mit welchem Modell und Effort

    def durch_zelle(z: dict) -> str:
        """Wer, und darunter klein Modell und Effort: für die Tabellen der Abschnitte 4 und 5."""
        text = modell_text(modell_angabe(z, mz), zuteilung) if z.get("agent") else ""
        return esc(z.get("agent") or "") + (f"<div class='klein'>{esc(text)}</div>" if text else "")
    if pfad is not None:        # wer die Einträge roh übergibt, bekommt trotzdem ein Dokument, in dem Kopf und Zeilen dasselbe sagen
        extern = [robin.eingeordnet(e, pfad) for e in extern]
    staende = {e["id"]: extern_stand(e, pfad) for e in extern if e.get("art") != "von_hand"}
    if fall.get("muster"):
        h.append('<div class="banner">MUSTER – fiktiver Fall mit erfundenen Daten. Dient nur zur Veranschaulichung.</div>')
    h.append(f"<h1>Ermittlungsprotokoll</h1><p class='unter'>{esc(fall.get('titel') or fall_id)}</p>")
    # Erste und letzte Abfrage: Robins Suchen und gelesene Seiten zählen dazu. Bis zum 20.11.2026 standen hier nur die Zeiten des Gateways
    zeiten = sorted(str(e["zeit_utc"]) for e in list(abfragen) + [x for x in extern if ist_abfrage(x)] if e.get("zeit_utc"))
    erste = lokal(zeiten[0]) if zeiten else "–"
    letzte = lokal(zeiten[-1]) if zeiten else "–"
    h.append('<div class="kopf">'
             f"<div><b>Fall</b>{esc(fall_id)}</div><div><b>Erste Abfrage</b>{esc(erste)}</div>"
             f"<div><b>Letzte Abfrage</b>{esc(letzte)}</div>"
             f"<div><b>Erstellt</b>{esc(erstellt().astimezone(ZONE).strftime('%d.%m.%Y %H:%M'))}</div>"
             f"<div><b>Zeitzone</b>{esc(str(ZONE))}</div></div>")
    if stand["ok"] and not sitzungsmeldungen:
        h.append(f"<p><span class='marke'><span class='punkt' style='background:var(--gut)'></span>✓ Protokoll unverändert</span> "
                 f"{stand['anzahl'] + stand['anzahl_extern']} Einträge, Verkettung und Prüfsummen aller Rohdateien stimmen.</p>")
    else:
        h.append("<div class='banner'>✕ Die Integritätsprüfung hat Abweichungen ergeben:<ul>"
                 + "".join(f"<li>{esc(f)}</li>" for f in stand["fehler"] + sitzungsmeldungen) + "</ul></div>")

    k = kennzahlen(abfragen, extern)
    auswertungen, echte, teil_von, zaehler, cache, aktiv = k["auswertungen"], k["echte"], k["teil_von"], k["ergebnis"], k["cache"], k["aktiv"]
    # Was am offenen Ende einer Sitzung ohne Abschluss ist, kann noch laufen: Es zählt nicht als «nicht ausgeführt» und steht für sich
    offene = [v for v in versuche if v["am_ende"]]
    ohne_ausfuehrung = len(k["ohne_ausfuehrung"]) + len(versuche) - len(offene)       # mit Beleg (Abschnitte 2 und 3) und ohne (Abschnitt 4)
    h.append("<div class='kacheln'>")
    h.append(kachel(len(echte), "Abfragen", f"{cache} davon aus dem Fall-Cache"))
    h.append(kachel(zaehler["ok"], "mit Treffer"))
    h.append(kachel(zaehler["kein_treffer"], "ohne Treffer"))
    h.append(kachel(zaehler["fehler"], "fehlgeschlagen"))
    h.append(kachel(zaehler["abgelehnt"], "abgelehnt", "Freigabe fehlte"))
    if ohne_ausfuehrung:
        h.append(kachel(ohne_ausfuehrung, "nicht ausgeführt", "verlangt, es ging nichts hinaus"))
    h.append(kachel(aktiv, "aktive Massnahmen", "Ziel wurde kontaktiert"))
    if auswertungen:
        h.append(kachel(len(auswertungen), "Auswertungen", "aus mehreren Abfragen errechnet"))
    h.append("</div>")
    if ohne_ausfuehrung:        # damit die Zahlen aufgehen: Was nicht ausgeführt wurde, steht neben den Abfragen, nicht darin
        # Wo es steht, hängt davon ab, wer nicht ausgeführt hat: Was das Gateway nicht hinausschickte, weil die Quelle nach einer
        # Abweisung ausgesetzt war, steht bei den Abfragen des Gateways in Abschnitt 2, was Robin nicht ausführte, in Abschnitt 3. Bis
        # zum 29.11.2026 verwies der Kopf für beides auf Abschnitt 3
        zwei = len(k["ausgesetzt"])
        mit, ohne = len(k["ohne_ausfuehrung"]) - zwei, len(versuche) - len(offene)
        orte = ([f"{zwei} mit Beleg in Abschnitt 2 (nicht gefragt, weil die Quelle nach einer Abweisung ausgesetzt war)"] if zwei else []) \
            + ([f"{mit} mit Beleg in Abschnitt 3"] if mit else []) + ([f"{ohne} ohne Nummer in Abschnitt 4"] if ohne else [])
        wo = (", ".join(orte) if len(orte) > 1 else
              "Es steht mit Beleg in Abschnitt 2 (nicht gefragt, weil die Quelle nach einer Abweisung ausgesetzt war)" if zwei else
              "Es steht mit Beleg in Abschnitt 3" if mit else "Es steht ohne Nummer in Abschnitt 4")
        h.append("<p class='klein'>Treffer, ohne Treffer, fehlgeschlagen und abgelehnt ergeben zusammen die Zahl der Abfragen. "
                 f"Was nicht ausgeführt wurde, zählt nicht dazu: {wo}.</p>")
    if offene:
        h.append(f"<p class='klein'>{'1 Aufruf hatte' if len(offene) == 1 else f'{len(offene)} Aufrufe hatten'} keinen Abschluss, als dieses "
                 "Protokoll entstand: verlangt, aber weder beendet noch sicher abgelehnt. Ob ein solcher Aufruf noch lief, auf eine Antwort "
                 "wartete oder abgelehnt wurde, lässt sich am offenen Ende einer Sitzung nicht unterscheiden. Er zählt weder als Abfrage "
                 "noch als «nicht ausgeführt» und steht in Abschnitt 4 mit der Marke «ohne Abschluss».</p>")
    je_quelle = k["je_quelle"]
    if je_quelle:
        h.append("<figure>" + balken([{"name": q or "?", "wert": n, "anzeige": str(n)} for q, n in je_quelle.most_common()],
                                     beschriftung="Abfragen je Quelle") +
                 "<figcaption>Abfragen je Quelle, alle Ergebnisse eingeschlossen.</figcaption></figure>")

    # ---- 1 Aufträge
    auftraege = [z for z in sitzung if z.get("ereignis") == "UserPromptSubmit"]
    h.append("<h2>1 Aufträge des Sachbearbeiters</h2>")
    if auftraege:
        h.append("<table><tr><th>Zeit</th><th>Sitzung</th><th>Eingabe</th></tr>")
        for z in auftraege:
            h.append(f"<tr><td>{esc(lokal(z.get('zeit_utc')))}</td><td class='mono'>{esc(kuerzen(z.get('sitzung', ''), 12))}</td>"
                     f"<td>{esc(eingabe_kurz(z.get('eingabe'), 600))}</td></tr>")
        h.append("</table>")
    else:
        h.append("<p class='klein'>Kein Sitzungsprotokoll vorhanden. Es entsteht, sobald mit Claude Code im Projekt gearbeitet wird "
                 "(Hook .claude/hooks/protokoll_hook.py).</p>")

    # ---- 2 Abfragen
    h.append("<h2>2 Abfragen bei externen Quellen</h2>"
             "<p class='klein'>Jede Zeile ist eine Abfrage des OSINT-Gateways. «Passiv» heisst: Es wurde die Datenbank eines "
             "Dritten befragt, das Ziel selbst wurde nicht kontaktiert. «Aktiv» heisst: Das Ziel wurde aufgerufen. "
             "Schlüssel und Zugangsdaten sind in den Adressen unkenntlich gemacht."
             + (" «Auswertung» heisst: Das Gateway hat aus mehreren Abfragen ein Ergebnis errechnet, zum Beispiel einen Geldfluss. "
                "Der Eintrag nennt die Abfragen, auf denen es beruht, und das Ergebnis liegt wie eine Rohantwort in der Fallakte."
                if auswertungen else "")
             + (" «Nicht gefragt (ausgesetzt)» heisst: Die Quelle hatte zuvor abgewiesen, und das Gateway hat sie deshalb nicht mehr "
                "gefragt, je nach Quelle für den Rest des Aufrufs oder bis zum Neustart des Gateways (die Meldung des Eintrags sagt, was "
                "gilt). Der Eintrag hält fest, dass hier gefragt werden sollte, und nennt den Beleg der Abweisung. Es ging nichts hinaus: "
                "Er zählt nicht als Abfrage."
                if k["ausgesetzt"] else "") + "</p>")
    if abfragen:
        h.append("<div class='tabelle-breit'><table class='eintraege'>" + KOPFZEILE)
        for e in abfragen:
            antwort = e.get("antwort") or {}
            anfrage = e.get("anfrage") or {}
            text, farbe = ERGEBNIS.get(e.get("ergebnis"), ("?", "var(--neutral)"))
            if e.get("werkzeug") == "onion_sperrliste" and e.get("ergebnis") == "ok" and pfad is not None:
                # «Treffer» hiesse hier das Gegenteil: Die Liste wurde geladen. Ob die Adresse darauf steht, sagt die gesicherte Liste.
                # Lässt sie sich nicht lesen oder ist sie keine Liste (Einträge von vor dem 23.11.2026), belegt der Eintrag keine Prüfung.
                urteil = robin.sperrliste_urteil(pfad, e)
                text, farbe = {"frei": ("✓ nicht auf der Sperrliste", "var(--gut)"),
                               "gesperrt": ("⊘ auf der Sperrliste", "var(--kritisch)")}.get(urteil, ("? Liste nicht lesbar", "var(--neutral)"))
            akteur = akteure.get(e["id"]) or {}
            if e.get("art") == "auswertung":
                grundlage = e.get("grundlage") or []
                verweise = " ".join(f"<a href='#{esc(p_)}'>{esc(p_)}</a>" for p_ in grundlage[:60])
                technik = [f"Auswertung des Gateways, {groesse(antwort.get('bytes'))}, {antwort.get('dauer_ms')} ms"
                           + (f". Tatsachen aus: {esc(', '.join(e.get('quellen') or []))}" if e.get("quellen") else ""),
                           (f"Beruht auf {len(grundlage)} Abfrage(n): {verweise}" + (f" und {len(grundlage) - 60} weiteren" if len(grundlage) > 60 else ""))
                           if grundlage else "Ohne Abfrage nach aussen"]
            elif e.get("art") == "lokal":
                liste = antwort.get("stand") or {}       # nicht «stand»: So heisst der Stand der Protokollkette, den Abschnitt 7 braucht
                technik = [esc(f"Lokale Liste, keine Anfrage nach aussen. Stand {liste.get('stand', '?')} vom {liste.get('datum', '?')}, "
                               f"{liste.get('eintraege', '?')} Einträge ({liste.get('umfang', '?')}), SHA-256 der Liste: {antwort.get('sha256') or '?'}")]
                if e["id"] in teil_von:
                    technik.append(f"Teil der Auswertung <a href='#{esc(teil_von[e['id']])}'>{esc(teil_von[e['id']])}</a>")
            else:
                technik = [esc(f"{anfrage.get('methode', '')} {anfrage.get('url', '')}")]
                if antwort:
                    technik[0] += esc(f" → HTTP {antwort.get('status')}, {groesse(antwort.get('bytes'))}, {antwort.get('dauer_ms')} ms")
                if e.get("ergebnis") == "nicht_ausgefuehrt" and e.get("ausgesetzt"):
                    # Das Gateway hat diese Anfrage nicht hinausgeschickt: «nicht ausgeführt» allein liesse offen, wer nicht ausgeführt hat
                    text = "⊘ nicht gefragt (ausgesetzt)"
                    wegen = e["ausgesetzt"].get("wegen") if isinstance(e["ausgesetzt"], dict) else None
                    technik[0] += " → nicht gesendet"
                    technik.append("Nicht gefragt: Die Quelle war nach einer Abweisung ausgesetzt. "
                                   + (f"Beleg der Abweisung: <a href='#{esc(wegen)}'>{esc(wegen)}</a>" if wegen else
                                      "Die Abweisung steht im Protokoll einer anderen Fallakte dieses Laufs."))
                if e["id"] in teil_von:
                    technik.append(f"Teil der Auswertung <a href='#{esc(teil_von[e['id']])}'>{esc(teil_von[e['id']])}</a>")
            if antwort.get("rohdaten"):
                technik.append(f"Rohdaten: <a href='../{esc(antwort['rohdaten'])}'>{esc(antwort['rohdaten'])}</a>"
                               f" · SHA-256: {esc(antwort.get('sha256') or '')}")
            if antwort.get("aus_cache"):
                technik.append(f"Aus dem Fall-Cache, ursprüngliche Abfrage: <a href='#{esc(antwort['aus_cache'])}'>{esc(antwort['aus_cache'])}</a>")
            if e.get("fehler"):
                technik.append(f"Meldung: {esc(e['fehler'])}")
            art = {"aktiv": "aktiv", "auswertung": "Auswertung", "lokal": "lokale Liste"}.get(e.get("art"), "passiv")
            marken = f"<span class='marke'>{art}</span>" + (" <span class='marke'>über Proxy</span>" if anfrage.get("proxy") else "")
            h.append(eintrag(e, f"{esc(e.get('quelle', ''))}<br><span class='mono'>{esc(e.get('werkzeug', ''))}</span><br>{marken}",
                             f"<span class='mono'>{esc(e.get('ziel', ''))}</span><br>{esc(e.get('zweck', ''))}",
                             f"<span class='marke'><span class='punkt' style='background:{farbe}'></span>{esc(text)}</span>",
                             durch(akteur), technik))
        h.append("</table></div>")
    else:
        h.append("<p class='klein'>Noch keine Abfragen.</p>")

    # ---- 3 Weitere Werkzeuge
    h.append("<h2>3 Abfragen über weitere Werkzeuge</h2>"
             "<p class='klein'>Aufrufe von MCP-Servern ausserhalb des Gateways, zum Beispiel die Dark-Web-Suche Robin über Tor. "
             "Der Sitzungs-Hook sichert jede Antwort vollständig in der Fallakte und verkettet sie wie die Abfragen des Gateways. "
             "Bei Robin steht dabei, was die Antwort belegt: Robin antwortet auch dann, wenn es nichts gesucht oder gelesen hat, "
             "etwa weil Tor noch nicht bereit war. Ein solcher Eintrag heisst «nicht ausgeführt» und belegt keine Suche. Zu jeder "
             "gelesenen Seite steht, ob ihre Adresse vorher gegen die Sperrliste geprüft war. Lief ein Aufruf, ohne die Regeln des "
             "Falls einzuhalten (Freigabe, Untersuchungsbereich, Prüfung gegen die Sperrliste), trägt er die Marke «Regel verletzt». "
             "Hier stehen auch Abklärungen, die der Sachbearbeiter von Hand gemacht und mit tools/beleg.py erfasst hat. Sie sind als "
             "«von Hand erfasst» gekennzeichnet: Ihr Inhalt stammt nicht aus einer protokollierten Abfrage.</p>")
    if extern:
        h.append("<div class='tabelle-breit'><table class='eintraege'>" + KOPFZEILE.replace("Ziel und Zweck", "Eingabe"))
        for e in extern:
            antwort = e.get("antwort") or {}
            hand = e.get("art") == "von_hand"
            anfrage = e.get("anfrage") or {}
            s = staende.get(e["id"]) or {}
            technik = [esc(zeile) for zeile in s.get("angaben") or []]
            if s.get("meldung"):
                technik.append(f"{'Meldung' if s.get('ergebnis') in ('fehler', 'nicht_ausgefuehrt') else 'Hinweis'}: {esc(s['meldung'])}")
            if e.get("nachgelesen"):        # die gespeicherte Zeile nennt bei jedem solchen Eintrag «ok»: Wer sie daneben hält, soll den Unterschied verstehen
                technik.append("Eintrag aus der Zeit vor dem 20.11.2026: Damals hielt das Protokoll bei jeder Antwort «ok» fest. "
                               "Was dieser Eintrag belegt, ist aus der gesicherten Antwort gelesen.")
            if e.get("regel"):      # der Aufruf lief (am Terminal vom Sachbearbeiter zugelassen), hielt aber die Regeln des Falls nicht ein
                technik.append(f"<b>Nicht nach den Regeln für Robin:</b> {esc(e['regel'])}")
            for seite_ in e.get("seiten") or []:        # je Seite, die robin_scrape gelesen oder versucht hat
                gelesen = {"ok": "gelesen", "blocked": "von der Seite abgewiesen", "error": "nicht lesbar",
                           "refused_not_onion": "abgelehnt, keine Onion-Adresse"}.get(seite_.get("stand"), str(seite_.get("stand") or "?"))
                beleg = seite_.get("sperrliste_beleg")
                technik.append(f"Seite {esc(seite_.get('adresse', ''))}: {esc(gelesen)}"
                               + (f" (HTTP {esc(str(seite_['http']))})" if seite_.get("http") else "")
                               + f" · Sperrliste: {esc(seite_.get('sperrliste') or '?')}"
                               + (f" (<a href='#{esc(beleg)}'>{esc(beleg)}</a>)" if beleg else ""))
            technik.append(f"Rohdaten: <a href='../{esc(antwort.get('rohdaten', ''))}'>{esc(antwort.get('rohdaten', ''))}</a>"
                           f" · SHA-256: {esc(antwort.get('sha256') or '')}, {groesse(antwort.get('bytes'))}")
            if hand:
                marke = "<span class='marke'><span class='punkt' style='background:var(--warnung)'></span>✎ von Hand</span>"
            elif s.get("text"):
                marke = f"<span class='marke'><span class='punkt' style='background:{s['farbe']}'></span>{esc(s['text'])}</span>"
            else:
                marke = "<span class='marke'><span class='punkt' style='background:var(--gut)'></span>✓ gesichert</span>"
            h.append(eintrag(e, f"{esc(e.get('quelle', ''))}<br><span class='mono'>{esc(e.get('werkzeug', ''))}</span>"
                             + ("<br><span class='marke'>von Hand erfasst</span>" if hand else "")
                             + ("<br><span class='marke'><span class='punkt' style='background:var(--kritisch)'></span>Regel verletzt</span>" if e.get("regel") else ""),
                             f"<span class='mono'>{esc(e.get('ziel', ''))}</span>"
                             + (f"<br>Abgeklärt am {esc(lokal(anfrage.get('abgeklaert_am')))}, erfasst durch {esc(str(anfrage.get('erfasst_durch') or '?'))}" if hand else ""),
                             marke, (anfrage.get("erfasst_durch") if hand else None) or durch(akteure.get(e["id"])) or e.get("agent"), technik))
        h.append("</table></div>")
    else:
        h.append("<p class='klein'>Keine.</p>")

    # ---- 4 Nicht ausgeführt
    h.append("<h2>4 Aufrufe, die nicht ausgeführt wurden</h2>"
             "<p class='klein'>Was verlangt, aber nicht ausgeführt wurde. Das Gateway weist einen Aufruf zurück, wenn die Quelle "
             "ausgeschaltet ist, ihr Schlüssel fehlt, eine Angabe ungültig ist oder der Zweck fehlt: Dann geht nichts hinaus, und "
             "der Aufruf bekommt keine Nummer. Andere Aufrufe verbietet eine Berechtigung des Projekts, oder der Sachbearbeiter lehnt "
             "die Rückfrage ab. Abfragen, die das Gateway wegen fehlender Freigabe ablehnte"
             + (" oder nicht hinausschickte, weil die Quelle nach einer Abweisung ausgesetzt war" if k["ausgesetzt"] else "")
             + ", stehen mit Nummer in Abschnitt 2, Aufrufe von Robin, die nichts ausführten, in Abschnitt 3.</p>")
    if versuche:
        grenze = 400
        h.append("<div class='tabelle-breit'><table><tr><th style='width:13%'>Zeit</th><th style='width:15%'>Durch</th>"
                 "<th style='width:34%'>Verlangt</th><th>Weshalb nicht ausgeführt</th></tr>")
        for z in versuche[:grenze]:
            werkzeug = str(z.get("werkzeug") or "")
            angabe = mcp_eingabe(z.get("eingabe")) if werkzeug.startswith("mcp__") else eingabe_kurz(z.get("eingabe"), 260)
            marke = "<span class='marke'><span class='punkt' style='background:var(--neutral)'></span>ohne Abschluss</span> " if z.get("am_ende") else ""
            h.append(f"<tr><td>{esc(lokal(z.get('zeit_utc')))}</td><td>{durch_zelle(z)}</td>"
                     f"<td><span class='mono'>{esc(werkzeug)}</span><br><span class='klein'>{esc(angabe or 'ohne Angaben')}</span></td>"
                     f"<td class='klein'>{marke}{esc(z.get('grund') or '')}</td></tr>")
        h.append("</table></div>")
        if len(versuche) > grenze:
            h.append(f"<p class='klein'>{len(versuche) - grenze} weitere stehen in den Sitzungsprotokollen unter protokoll/sitzungen/.</p>")
    elif any(z.get("ereignis") in VORAB for z in sitzung):
        h.append("<p class='klein'>Keine.</p>")
    else:
        h.append("<p class='klein'>Keine erfasst. Das Sitzungsprotokoll hält erst seit dem 20.11.2026 fest, was verlangt wurde, bevor es "
                 "ausgeführt wird. In älteren Sitzungen hinterliess ein abgelehnter Aufruf keine Spur.</p>" if sitzung else
                 "<p class='klein'>Kein Sitzungsprotokoll vorhanden.</p>")

    # ---- 5 Sitzungsverlauf
    in_abschnitt_4 = {(z.get("sitzung"), z.get("nr")) for z in versuche}
    ereignisse = ("SubagentStart", "SubagentStop", "PostModelSwitch", "Oberflaeche", "Elicitation", "ElicitationResult", "SessionStart", "StopFailure")

    def im_verlauf(z: dict) -> bool:
        """Alles, was nicht schon weiter oben steht. Aufrufe über MCP mit Nummer stehen in Abschnitt 2 oder 3. Ohne Nummer gehören sie
        hierher: die Auskunft fall_status, Arbeitsmittel wie andere MCP-Server, und Aufrufe, die scheiterten, bevor sie eine bekamen."""
        if z.get("ereignis") in ereignisse:
            return True
        if z.get("ereignis") in VORAB or not z.get("werkzeug") or (z.get("sitzung"), z.get("nr")) in in_abschnitt_4:
            return False
        return not (z["werkzeug"].startswith("mcp__") and z.get("protokoll_id"))
    uebrige = [z for z in sitzung if im_verlauf(z)]
    auftrag_je = {a["tool_use_id"]: a for a in mz["auftraege"] if a.get("tool_use_id")}
    h.append("<h2>5 Sitzungsverlauf</h2>"
             "<p class='klein'>Alle übrigen Schritte der beteiligten Sitzungen: gelesene und geschriebene Dateien, "
             "ausgeführte Befehle, Einsatz der Subagenten, Auskünfte des Gateways ohne Abfrage (fall_status) und Rückfragen, "
             "die ein MCP-Server dem Sachbearbeiter selbst stellt. Welche Sprachmodelle gearbeitet haben, steht in Abschnitt 6.</p>")
    if uebrige:
        grenze = 600
        h.append("<div class='tabelle-breit'><table><tr><th style='width:12%'>Zeit</th><th style='width:19%'>Durch</th>"
                 "<th style='width:18%'>Schritt</th><th>Angabe</th></tr>")
        for z in uebrige[:grenze]:
            schritt = z.get("werkzeug") or {"SubagentStart": "Subagent gestartet", "SubagentStop": "Subagent beendet",
                                            "PostModelSwitch": "Modell der Sitzung gewechselt", "SessionStart": "Sitzung gestartet",
                                            # ein Subagent meldet seinen Abbruch mit seiner Kennung (gesehen am 01.12.2026)
                                            "StopFailure": "Zug des Subagenten abgebrochen" if z.get("agent_id") else "Zug der Sitzung abgebrochen",
                                            "Oberflaeche": f"Oberfläche: {z.get('schritt') or ''}",
                                            "Elicitation": f"Rückfrage von {z.get('server') or 'einem MCP-Server'} an den Sachbearbeiter",
                                            "ElicitationResult": f"Antwort auf die Rückfrage von {z.get('server') or 'einem MCP-Server'}",
                                            }.get(z.get("ereignis"), "")
            if z.get("ereignis") == "Oberflaeche":      # Entscheide des Sachbearbeiters, die über die Oberfläche kamen
                h.append(f"<tr><td>{esc(lokal(z.get('zeit_utc')))}</td><td>{esc(z.get('agent') or '')}</td>"
                         f"<td class='mono'>{esc(schritt)}</td><td class='klein'>{esc(eingabe_kurz(z.get('angabe'), 300))} "
                         "<span class='marke'>über die Oberfläche</span></td></tr>")
                continue
            if z.get("ereignis") in ("Elicitation", "ElicitationResult"):
                entscheid = {"accept": "beantwortet", "decline": "abgelehnt", "cancel": "abgebrochen, nicht beantwortet"}.get(z.get("entscheid"), str(z.get("entscheid") or ""))
                angabe = eingabe_kurz(z.get("frage"), 300) if z.get("ereignis") == "Elicitation" else \
                    entscheid + (f": {eingabe_kurz(z.get('angabe'), 200)}" if z.get("angabe") else "")
                h.append(f"<tr><td>{esc(lokal(z.get('zeit_utc')))}</td><td>{esc(z.get('agent') or '')}</td>"
                         f"<td>{esc(schritt)}</td><td class='klein'>{esc(angabe)}</td></tr>")
                continue
            fehler = (" ✕ abgebrochen" if z.get("abgebrochen") else " ✕ fehlgeschlagen") if z.get("ereignis") == "PostToolUseFailure" else ""
            mcp = str(z.get("werkzeug") or "").startswith("mcp__")
            angabe = mcp_eingabe(z.get("eingabe"), 200) if mcp else eingabe_kurz(z.get("eingabe"))
            if z.get("werkzeug") == "mcp__osint__fall_status":
                angabe = "Stand des Falls abgefragt. Keine Abfrage nach aussen."
            if mcp and z.get("ergebnis"):       # das Gateway hat ohne Nummer geantwortet, etwa nach einem Fehler in einem gebündelten Werkzeug
                wort = ERGEBNIS.get(z["ergebnis"], (z["ergebnis"],))[0]
                if z["ergebnis"] == "nicht_ausgefuehrt" and z.get("belege"):
                    # Das Werkzeug brach ab, nachdem Abfragen hinausgegangen waren: «nicht ausgeführt» hiesse hier, es sei nichts geschehen
                    nummern = z["belege"]
                    wort = f"⊘ abgebrochen nach {', '.join(nummern[:6])}{f' und {len(nummern) - 6} weiteren' if len(nummern) > 6 else ''} (Abschnitt 2)"
                angabe += f" → {wort}" + (f": {kuerzen(str(z.get('meldung') or ''), 200)}" if z.get("meldung") else "")
            elif z.get("ereignis") == "PostToolUseFailure" and z.get("fehler"):
                angabe += f" → {eingabe_kurz(z.get('fehler'), 200)}"
            zusatz = []
            if z.get("werkzeug") in AUFTRAG and z.get("tool_use_id") in auftrag_je:     # ein Auftrag an einen Subagenten: was verlangt war
                a = auftrag_je[z["tool_use_id"]]
                zusatz.append(f"{a.get('aufgabe')}: verlangt "
                              + (modell_text({"modell": a.get("modell"), "effort": a.get("effort")}, zuteilung) or "nichts angegeben")
                              + (f", Rückfall von {modellwerkzeug.name(zuteilung, a['rueckfall'].get('von'))} auf "
                                 f"{modellwerkzeug.name(zuteilung, a['rueckfall'].get('auf'))}" if a.get("rueckfall") else ""))
            if z.get("ereignis") == "SubagentStop":
                belegt = (z.get("verlauf") or {}).get("modelle") or ([z["modell"]] if z.get("modell") else [])
                if belegt or (z.get("verlauf") or {}).get("effort"):
                    zusatz.append("gearbeitet mit " + modell_text({"modell": ", ".join(modellwerkzeug.name(zuteilung, m) for m in belegt),
                                                                   "effort": ", ".join((z.get("verlauf") or {}).get("effort") or [])}))
            if z.get("ereignis") == "SessionStart" and z.get("modell_start"):
                zusatz.append(f"Modell beim Start: {modellwerkzeug.name(zuteilung, z['modell_start'])}" + (f" ({z['anlass']})" if z.get("anlass") else ""))
            if z.get("ereignis") in ("SubagentStop", "StopFailure") and z.get("abbruch"):
                zusatz.append(f"✕ {modellwerkzeug.ARTEN.get(z['abbruch'].get('art'), 'Abbruch')}"
                              + (f": {kuerzen(str(z['abbruch'].get('meldung')), 200)}" if z["abbruch"].get("meldung") else ""))
            if z.get("ereignis") == "PostModelSwitch":
                zusatz.append(f"von {z.get('modell_vorher') or '?'} auf {z.get('modell') or '?'}")
            angabe = " · ".join(t for t in [angabe] + zusatz if t)
            h.append(f"<tr><td>{esc(lokal(z.get('zeit_utc')))}</td><td>{durch_zelle(z)}</td>"
                     f"<td class='mono'>{esc(schritt)}{fehler}</td><td class='klein'>{esc(angabe)}</td></tr>")
        h.append("</table></div>")
        if len(uebrige) > grenze:
            h.append(f"<p class='klein'>{len(uebrige) - grenze} weitere Schritte stehen in den Sitzungsprotokollen unter protokoll/sitzungen/.</p>")
    else:
        h.append("<p class='klein'>Kein Sitzungsprotokoll vorhanden.</p>")

    # ---- 6 Sprachmodelle und Effort
    h.append(modelle_abschnitt(mz, zuteilung, sitzung))

    # ---- 7 Integrität
    h.append("<h2>7 Integrität und Aufbewahrung</h2>"
             "<p>Jeder Eintrag des Abfrageprotokolls enthält die Prüfsumme seines Vorgängers. Wird ein Eintrag nachträglich "
             "verändert, entfernt oder eingefügt, stimmt die Kette ab dieser Stelle nicht mehr. Jede Rohdatei ist über ihre "
             "SHA-256-Prüfsumme an ihren Eintrag gebunden. Die Sitzungsprotokolle, aus denen die Abschnitte 1, 4, 5 und 6 stammen, "
             "sind auf dieselbe Weise verkettet.</p>"
             f"<p class='klein'>Letzter Kettenwert: <span class='mono'>{esc(stand.get('letzter_hash') or '–')}</span><br>"
             + (f"Letzter Kettenwert der weiteren Werkzeuge: <span class='mono'>{esc(stand['letzter_hash_extern'])}</span><br>"
                if stand.get("letzter_hash_extern") else "") +
             f"Prüfung wiederholen: <code>python3 tools/audit_pruefen.py {esc(fall_id)}</code></p>"
             "<p class='klein'>Die Kette macht Veränderungen erkennbar, sie verhindert sie nicht. Wer den Stand verbindlich festhalten "
             "will, hinterlegt den letzten Kettenwert ausserhalb dieses Systems, etwa im Journal oder bei einem Zeitstempeldienst.</p>")
    h.append("<div class='fuss'>Erzeugt aus faelle/" + esc(fall_id) + "/protokoll/abfragen.jsonl und den Sitzungsprotokollen. "
             "Maschinenlesbare Fassung: Ermittlungsprotokoll.csv.</div>")
    return seite(f"Ermittlungsprotokoll {fall_id}", "\n".join(h))


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    fall_id = argv[0]
    try:
        fall = fall_daten(fall_id)
        pfad = fall_pfad(fall_id)
        stand = kette_pruefen(fall_id)
    except (ValueError, FileNotFoundError) as e:
        print(f"FEHLER: {e}", file=sys.stderr)
        return 2
    abfragen = jsonl_lesen(pfad / "protokoll" / "abfragen.jsonl")
    # Der Musterfall nennt in fall.json die eine Sitzung, aus der er besteht. Echte Fälle haben den Eintrag nicht:
    # Bei ihnen zählt jede Sitzung, die den Fall berührt hat.
    sitzung, sitzungsmeldungen = sitzungen_laden(fall_id, set(fall["sitzungen"]) if fall.get("muster") and fall.get("sitzungen") else None)
    akteure = akteure_aus(sitzung, abfragen, fall_id)
    extern = extern_lesen(pfad)         # ältere Einträge von Robin sind hier schon eingeordnet: Kopf, Zeilen und Tabelle sagen dasselbe

    ziel = pfad / "rapport"
    ziel.mkdir(exist_ok=True)
    plattform.text_schreiben(ziel / "Ermittlungsprotokoll.html",
                             bauen(fall_id, fall, abfragen, sitzung, stand, sitzungsmeldungen, akteure, extern, pfad))
    mz = modelle_auswerten(sitzung)

    def modellspalten(z: dict | None) -> list[str]:
        """Modell und Effort dessen, der den Schritt machte, und ob sie belegt («verwendet») oder nur «verlangt» sind."""
        if not z or not z.get("agent"):
            return ["", "", "", ""]
        m = modell_angabe(z, mz)
        return [m["modell"], m["modell_art"], m["effort"], m["effort_art"]]
    with open(ziel / "Ermittlungsprotokoll.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["nr", "zeit_utc", "zeit_lokal", "quelle", "werkzeug", "art", "freigabe", "ziel", "ziel_typ", "zweck",
                    "methode", "url", "ueber_proxy", "http_status", "ergebnis", "meldung", "bytes", "sha256", "rohdaten",
                    "dauer_ms", "aus_cache", "durch", "sitzung", "kettenwert", "grundlage", "modell", "modell_beleg", "effort", "effort_beleg"])
        for e in abfragen:
            a, q, wer = e.get("antwort") or {}, e.get("anfrage") or {}, akteure.get(e["id"]) or {}
            w.writerow(csv_sicher([
                e["id"], e.get("zeit_utc"), e.get("zeit_lokal"), e.get("quelle"), e.get("werkzeug"), e.get("art"),
                e.get("freigabe") or "", e.get("ziel"), e.get("ziel_typ"), e.get("zweck"), q.get("methode"), q.get("url"),
                "ja" if q.get("proxy") else "nein", a.get("status", ""), e.get("ergebnis"), e.get("fehler") or "",
                a.get("bytes", ""), a.get("sha256") or "", a.get("rohdaten") or "", a.get("dauer_ms", ""),
                a.get("aus_cache") or "", wer.get("agent") or "", wer.get("sitzung") or "", e.get("kette"),
                " ".join(e.get("grundlage") or [])] + modellspalten(wer)))
        for e in extern:
            a = e.get("antwort") or {}
            s = extern_stand(e, pfad) if e.get("art") != "von_hand" else {"ergebnis": e.get("ergebnis"), "meldung": ""}
            w.writerow(csv_sicher([
                e["id"], e.get("zeit_utc"), e.get("zeit_lokal"), e.get("quelle"), e.get("werkzeug"), e.get("art"),
                e.get("freigabe") or "", e.get("ziel"), e.get("ziel_typ"), "", "", "", "", "", s["ergebnis"],
                " ".join(teil for teil in (s["meldung"], f"Nicht nach den Regeln für Robin: {e['regel']}" if e.get("regel") else "") if teil),
                a.get("bytes", ""), a.get("sha256") or "", a.get("rohdaten") or "", "", "", e.get("agent") or "",
                e.get("sitzung") or "", e.get("kette"), ""] + modellspalten(akteure.get(e["id"]) if e.get("art") != "von_hand" else None)))
        # Was verlangt, aber nicht ausgeführt wurde (Abschnitt 4): ohne Nummer, denn es steht in keinem der beiden Abfrageprotokolle.
        # Ein Aufruf am offenen Ende einer Sitzung kann noch laufen: Er heisst «ohne_abschluss», nicht «nicht_ausgefuehrt»
        for z in nicht_ausgefuehrt([z for z in sitzung if z.get("fall") == fall_id]):
            werkzeug = str(z.get("werkzeug") or "")
            w.writerow(csv_sicher([
                "", z.get("zeit_utc"), z.get("zeit_lokal"), "", werkzeug, "versuch", "",
                mcp_eingabe(z.get("eingabe"), 400) if werkzeug.startswith("mcp__") else eingabe_kurz(z.get("eingabe"), 400), "", "",
                "", "", "", "", "ohne_abschluss" if z["am_ende"] else "nicht_ausgefuehrt", z.get("grund") or "", "", "", "", "", "",
                z.get("agent") or "", z.get("sitzung") or "", "", ""] + modellspalten(z)))
    print(f"Protokoll erzeugt: faelle/{fall_id}/rapport/Ermittlungsprotokoll.html ({len(abfragen)} Einträge)")
    print(f"Maschinenlesbar:   faelle/{fall_id}/rapport/Ermittlungsprotokoll.csv")
    if stand["ok"] and not sitzungsmeldungen:
        print("Integrität:        unverändert. " + (f"Letzter Kettenwert {stand['letzter_hash']}" if stand["letzter_hash"]
                                                    else "Noch keine Abfragen im Protokoll."))
        return 0
    print("Integrität:        ABWEICHUNGEN, siehe Kopf des Protokolls.")
    for m in stand["fehler"] + sitzungsmeldungen:
        print(f"  - {m}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

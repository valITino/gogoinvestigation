#!/usr/bin/env python3
"""Sitzungsprotokoll. Hält fest, was in einer Claude-Code-Sitzung verlangt und ausgeführt wurde:
Eingaben des Sachbearbeiters, jeder Werkzeugaufruf (auch der Subagenten), Start und Ende der
Subagenten, welches Sprachmodell mit welchem Effort verlangt war und welches gearbeitet hat, und
jeden Wechsel des Modells mit Grund (Nutzungslimit, Modell nicht freigeschaltet, Start abgewiesen
wegen Nutzungsguthaben). Schreibt nach
protokoll/sitzungen/<Sitzung>.jsonl, hash-verkettet.

Das Abfrageprotokoll der Fallakte führt das Gateway selbst. Dieser Hook ergänzt es um das
Wer (welcher Agent, welche Sitzung) und um alles, was nicht über das Gateway läuft.

Aufruf durch Claude Code (siehe .claude/settings.json). Die Ereignisdaten kommen als JSON über stdin.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJEKT = Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).resolve().parents[2])
sys.path.insert(0, str(PROJEKT))

from gateway import plattform, robin  # noqa: E402
from gateway.akte import FAELLE, SITZUNGEN, beiseite_legen, jsonl_lesen, kette, ursprung_extern  # noqa: E402
from tools import modelle  # noqa: E402

plattform.utf8()

# Unter Windows stehen Pfade mit \ in den Ereignisdaten, im JSON-Text verdoppelt. Beides wird wie / gelesen.
FALL_IM_PFAD = re.compile(r"faelle(?:/|\\{1,2})([A-Za-z0-9][A-Za-z0-9._-]{2,63})(?:/|\\)", re.I)
FALL_IM_BEFEHL = re.compile(r"/ermittlung\s+([A-Za-z0-9][A-Za-z0-9._-]{2,63})")
# Nur für Antworten, die sich nicht als JSON lesen lassen. Das Wort muss für sich stehen: «letzte_protokoll_id» aus fall_status
# nennt die jüngste Abfrage des Falls, nicht die dieses Aufrufs.
PROTOKOLL_ID = re.compile(r'(?<![A-Za-z_])protokoll_id\\*"\s*:\s*\\*"(P-\d{4,})')
LANG = 400
# MCP-Server, deren Antworten Beweismaterial sind und als Beleg X-… in die Fallakte kommen. Das Gateway (osint)
# sichert seine Antworten selbst. Alle anderen Server (GitHub, Dokumente, Steuerung der Sitzung) sind Arbeitsmittel:
# Ihre Aufrufe stehen mit Prüfsumme im Sitzungsprotokoll, ihre Antworten kommen nicht in die Fallakte. Sonst
# landet jede Antwort irgendeines Servers als «Beleg» in dem Fall, den die Sitzung zuletzt berührt hat.
# Wer eine weitere Quelle als MCP-Server anbindet, trägt ihren Namen hier ein.
BELEG_SERVER = ("robin",)
# Ereignisse vor der Ausführung: Sie halten fest, was verlangt wurde. Lehnt der Sachbearbeiter einen Aufruf ab oder verbietet ihn
# eine Berechtigung, meldet Claude Code kein Ende dazu (gesehen am 20.11.2026 mit Claude Code 2.1.329: PreToolUse, bei einer
# Rückfrage PermissionRequest, danach nichts). Ohne diese Einträge hinterliesse ein abgelehnter Aufruf keine Spur.
# Dieser Hook prüft dabei nichts und lehnt nichts ab: Er schreibt nur mit.
# Dazu gehört das Ende jeder Antwort der Hauptsitzung (Stop): Ein angekündigter Aufruf ohne Abschluss, auf den ein solches Ende
# folgt, läuft mit Sicherheit nicht mehr. Ohne es liesse sich ein abgelehnter Aufruf am Ende einer Sitzung nicht von einem
# unterscheiden, der noch läuft.
VORAB = ("PreToolUse", "PermissionRequest")
# Das Werkzeug, mit dem ein Agent einen Subagenten beauftragt, unter beiden Namen (wie in tools/protokoll.py)
AUFTRAG = ("Agent", "Task")


def kuerzen(wert, tiefe: int = 3):
    """Lange Texte durch Anfang, Länge und Hash ersetzen. Das Protokoll soll lesbar bleiben."""
    if isinstance(wert, str):
        if len(wert) <= LANG:
            return wert
        return {"anfang": wert[:LANG], "laenge": len(wert), "sha256": hashlib.sha256(wert.encode()).hexdigest()}
    if tiefe <= 0:
        return "…"
    if isinstance(wert, dict):
        return {k: kuerzen(v, tiefe - 1) for k, v in list(wert.items())[:40]}
    if isinstance(wert, list):
        return [kuerzen(v, tiefe - 1) for v in wert[:40]]
    return wert


def modell_aus(transkript: object) -> str | None:
    """Das Modell der letzten Antwort in einem Transkript von Claude Code (eine JSON-Zeile je Eintrag).
    So hält das Protokoll fest, welches Modell die Hauptsitzung und jeder Subagent tatsächlich benutzt hat."""
    if not isinstance(transkript, str) or not transkript:
        return None
    try:
        with open(os.path.expanduser(transkript), "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 400_000))
            zeilen = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    for zeile in reversed(zeilen):
        if '"assistant"' not in zeile:
            continue
        try:
            eintrag = json.loads(zeile)
        except json.JSONDecodeError:
            continue        # angeschnittene erste Zeile
        modell = (eintrag.get("message") or {}).get("model") if eintrag.get("type") == "assistant" else None
        if isinstance(modell, str) and modell.startswith("claude-"):
            return modell
    return None


# --------------------------------------------------------------------------- Modell und Effort
#
# Was Claude Code dazu meldet (Claude Code 2.1.332, gesehen am 30.11.2026 im Programm und in Verläufen, siehe README «Modelle und
# Effort»): Jedes Ereignis innerhalb eines Werkzeugaufrufs trägt «effort» mit dem Effort des laufenden Zugs (bei einem Subagenten
# dessen Effort). SessionStart nennt das Modell der Sitzung. Der Aufruf des Agent-Werkzeugs nennt model und effort, wenn die Führung
# sie mitgab, sonst gilt der Kopf der Agentendatei. Die Antwort des Agent-Werkzeugs nennt resolvedModel und, nach einem Wechsel
# mitten im Lauf, modelsUsed. Der Verlauf des Subagenten (SubagentStop) nennt je Antwort das Modell, das geantwortet hat, und den
# Effort. StopFailure meldet, weshalb ein Zug der Hauptsitzung abbrach (etwa rate_limit).
# Gesehen am 01.12.2026 mit dem echten Claude Code 2.1.333 (Skriptbetrieb): SessionStart ohne model, StopFailure auch für einen
# Subagenten (mit agent_id, transcript_path aber der Verlauf der Hauptsitzung), und der Fehler des Agent-Werkzeugs nennt nach einem
# Abbruch das Modell, das an die API ging («model sent to the API: …»).
# Was der Hook nicht belegen kann, schreibt er nicht als «verwendet»: Verlangtes steht unter «auftrag» und «modell_einstellung»,
# Belegtes unter «verlauf», «auftrag_ergebnis» und «effort», die Modellfamilie aus der Meldung eines Abbruchs unter
# «abbruch.modell_laut_meldung». Ein abgebrochener Zug der Hauptsitzung (StopFailure ohne agent_id) trägt kein «modell».

def effort_aus(ereignis: dict) -> str | None:
    wert = ereignis.get("effort")
    stufe = wert.get("level") if isinstance(wert, dict) else wert
    return stufe if isinstance(stufe, str) and stufe in modelle.EFFORTS else None


def zuteilung() -> dict:
    try:
        return modelle.laden(PROJEKT / ".claude" / "modelle.json")
    except (OSError, ValueError):
        return {}


def auftrag_angaben(eingabe: object) -> dict:
    """Was beim Start eines Subagenten verlangt wurde: Modell und Effort, und woher die Angabe stammt. Ohne Angabe im Aufruf gilt
    der Kopf der Agentendatei, ohne Kopf das Modell der Sitzung und der Standard-Effort von Claude Code."""
    if not isinstance(eingabe, dict):
        return {}
    z = zuteilung()
    typ = str(eingabe.get("subagent_type") or "general-purpose")[:80]
    kopf = modelle.kopf_agent(typ, PROJEKT)
    a: dict = {"aufgabe": typ}
    angabe = eingabe.get("model")
    if isinstance(angabe, str) and angabe.strip():
        a["modell"], a["modell_herkunft"] = modelle.aus_angabe(z, angabe), "Aufruf"
    elif kopf.get("model") and kopf["model"] != "inherit":
        a["modell"], a["modell_herkunft"] = kopf["model"], "Kopf des Agenten"
    else:
        a["modell"], a["modell_herkunft"] = None, "Modell der Sitzung"
    effort = eingabe.get("effort")
    if isinstance(effort, str) and effort.strip():
        a["effort"], a["effort_herkunft"] = effort.strip()[:20], "Aufruf"
    elif kopf.get("effort"):
        a["effort"], a["effort_herkunft"] = kopf["effort"], "Kopf des Agenten"
    else:
        a["effort"], a["effort_herkunft"] = None, "Standard von Claude Code"
    zu = (z.get("aufgaben") or {}).get(typ)
    if zu:
        a["zuteilung"] = {"modell": zu["modell"], "effort": zu["effort"]}
    auftrag = eingabe.get("prompt")
    erste = auftrag.strip().splitlines()[0] if isinstance(auftrag, str) and auftrag.strip() else ""
    if erste.lower().startswith("modellwechsel"):      # die Führung nennt den Grund eines Neustarts in der ersten Zeile
        a["wechsel_angabe"] = erste[:300]
        if modelle.NICHT_UNABHAENGIG in erste:        # die Gegenprüfung läuft auf dem Grundmodell der Analysten (tools/modelle.py)
            a["unabhaengig"] = False
    return a


def text_aus(inhalt: object) -> str:
    if isinstance(inhalt, str):
        return inhalt
    if isinstance(inhalt, list):
        return "\n".join(b["text"] for b in inhalt if isinstance(b, dict) and isinstance(b.get("text"), str))
    return ""


def fehler_text(fehler: object) -> str:
    """Der Text eines Fehlers, wie Claude Code ihn dem Hook gibt: meist eine Zeichenkette («Error: …»), sonst ein Objekt mit Meldung."""
    if isinstance(fehler, dict):
        return text_aus(fehler.get("message") or fehler.get("error") or fehler.get("content"))
    return text_aus(fehler)


def auftrag_ergebnis(antwort: object, fehler: object) -> dict:
    """Was Claude Code nach dem Start eines Subagenten zurückgab: seine Kennung, das Modell laut Claude Code, und ob die Antwort
    nur die Meldung eines erschöpften Kontingents ist. Im Fehler des Agent-Werkzeugs steht auch die Abweisung des Starts wegen
    Nutzungsguthaben («This model bills usage credits …»): Dann hat der Subagent nicht gearbeitet. Nennt die Antwort seine Kennung
    oder ist er beendet oder im Hintergrund gestartet, hat er gearbeitet: Zitiert seine Antwort die Meldung, ist das keine
    Abweisung (die kommt laut Programm nur als Fehler beim Start)."""
    aus: dict = {}
    inhalt = antwort
    if isinstance(antwort, dict):
        for quelle, ziel in (("agentId", "agent_id"), ("status", "status"), ("resolvedModel", "modell")):
            if isinstance(antwort.get(quelle), str):
                aus[ziel] = antwort[quelle][:120]
        if isinstance(antwort.get("modelsUsed"), list):
            aus["modelle"] = [m for m in antwort["modelsUsed"] if isinstance(m, str)][:10]
        inhalt = antwort.get("content")
    gearbeitet = bool(aus.get("agent_id")) or aus.get("status") in ("completed", "async_launched")
    # Endete der Subagent an einem Fehler der Schnittstelle, nennt der Fehler des Werkzeugs das Modell, das an die API ging. Nur der
    # Fehler zählt, nie die Antwort eines Subagenten (gesehen am 01.12.2026 mit Claude Code 2.1.333, siehe tools/modelle.py)
    gesendet = modelle.gesendet_aus_fehler(fehler_text(fehler))
    if gesendet:
        aus["modell_gesendet"] = gesendet
    abbruch = modelle.abbruch_aus_text(text_aus(inhalt), abweisung=not gearbeitet) or modelle.abbruch_aus_text(fehler_text(fehler))
    if abbruch:
        aus["abbruch"] = abbruch
    return aus


def _abbruch_nach(frueher: dict, bisher: list[dict]) -> dict | None:
    """Endete der Auftrag ``frueher`` mit einem Abbruch? Gesucht wird in den Einträgen danach: im Ergebnis des Aufrufs und beim Ende
    seines Subagenten (über dessen Kennung, sonst über die Art des Subagenten), auch beim abgebrochenen Zug des Subagenten
    (StopFailure mit seiner Kennung): Bei einem Subagenten im Hintergrund kommt das Ergebnis des Aufrufs (async_launched), bevor er
    abbricht."""
    nr, typ = frueher.get("nr") or 0, (frueher.get("auftrag") or {}).get("aufgabe")
    agent_id = None
    for z in bisher:
        if (z.get("nr") or 0) <= nr:
            continue
        ergebnis = z.get("auftrag_ergebnis") or {}
        if z.get("tool_use_id") == frueher.get("tool_use_id") and z.get("ereignis") in ("PostToolUse", "PostToolUseFailure"):
            if ergebnis.get("abbruch"):
                return ergebnis["abbruch"]
            agent_id = ergebnis.get("agent_id") or agent_id
    for z in bisher:
        if (z.get("nr") or 0) > nr and z.get("ereignis") in ("SubagentStop", "StopFailure") and z.get("abbruch") and \
                (z.get("agent_id") == agent_id if agent_id else z.get("agent") == typ):
            return z["abbruch"]
    return None


def rueckfall_bestimmen(eintrag: dict, bisher: list[dict]) -> None:
    """Weicht das verlangte Modell von der Zuteilung oder vom vorigen Versuch derselben Aufgabe ab, hält der Eintrag den Wechsel
    fest: von welchem Modell, auf welches, und weshalb. «Von» ist das Modell des vorigen Versuchs, wenn das Protokoll dessen
    Abbruch belegt; sonst das Modell A, wenn die erste Zeile des Auftrags «Modellwechsel: A → B» lautet und A ein Modell der
    Zuteilung ist (in jeder Schreibweise); sonst die Zuteilung. Der Grund kommt aus dem Protokoll (Abbruch des vorigen Versuchs,
    Modell nicht freigeschaltet, Start abgewiesen wegen Nutzungsguthaben), sonst aus der ersten Zeile des Auftrags. Nennt diese
    Zeile die Gegenprüfung «nicht unabhängig», steht das beim Grund.
    Bis zum Nachtrag 3 zu Paket AA (01.12.2026) galt ohne belegten Abbruch immer die Zuteilung: In Lauf 3 begann die zweite
    Gegenprüfung mit «Modellwechsel: Fable 5.2 → Sonnet 5.5. Grund: You've hit your Fable limit …», ihr voriger Versuch auf
    Sonnet 5.5 war beendet, und der Eintrag hiess «Rückfall von Opus 5.5 auf Sonnet 5.5» mit einem Grund, der zu Fable gehört."""
    a = eintrag["auftrag"]
    neu = a.get("modell")
    if not neu:
        return
    frueher = next((z for z in reversed(bisher) if z.get("ereignis") == "PreToolUse" and (z.get("auftrag") or {}).get("aufgabe") == a["aufgabe"]), None)
    von, grund = None, None
    if frueher is not None:
        abbruch = _abbruch_nach(frueher, bisher)
        if abbruch:
            von = frueher["auftrag"].get("modell")
            grund = f"{modelle.ARTEN.get(abbruch.get('art'), 'Abbruch')}: {abbruch.get('meldung') or ''}".strip(": ")
            a["vorher_nr"] = frueher.get("nr")
    zugeteilt = (a.get("zuteilung") or {}).get("modell")
    angegeben = modelle.von_aus_wechsel(zuteilung(), a.get("wechsel_angabe")) if von is None else None
    if angegeben and angegeben not in (neu, zugeteilt):
        von = angegeben         # die Führung nennt, wovon sie wechselt: Das gilt vor der Zuteilung
    elif von is None and zugeteilt and zugeteilt != neu:
        von = zugeteilt
        if not modelle.erlaubt(zugeteilt, modelle.freigeschaltet(PROJEKT)):
            grund = f"{modelle.name(zuteilung(), zugeteilt)} ist {modelle.NICHT_FREI}"
    if von and von != neu:
        # Die Zeile der Führung lautet «Modellwechsel: <alt> → <neu>. Grund: <Grund>» (tools/modelle.py plan, wechsel_zeile). Der
        # Eintrag nennt alt und neu schon selbst: Als Grund zählt, was nach «Grund:» steht
        angabe = a.get("wechsel_angabe") or ""
        teil = re.split(r"Grund\s*:", angabe, maxsplit=1)
        angabe = (teil[1] if len(teil) == 2 else angabe).strip()
        grund = grund or angabe or "Die Führung nannte keinen Grund."
        if a.get("unabhaengig") is False and modelle.NICHT_UNABHAENGIG not in grund:
            zusatz = modelle.NICHT_UNABHAENGIG
            grund = f"{grund} {zusatz[0].upper()}{zusatz[1:]}." if grund.endswith(".") else f"{grund}; {zusatz}"
        a["rueckfall"] = {"von": von, "auf": neu, "grund": grund}


def fall_erkennen(ereignis: dict, text: str) -> str | None:
    eingabe = ereignis.get("tool_input") or {}
    kandidaten = [eingabe.get("fall")] if isinstance(eingabe, dict) else []
    kandidaten.append(ereignis.get("fall"))         # Schritte aus der Oberfläche nennen ihren Fall selbst
    kandidaten += FALL_IM_BEFEHL.findall(ereignis.get("prompt") or "")
    kandidaten += FALL_IM_PFAD.findall(text)
    for k in kandidaten:
        if isinstance(k, str) and (FAELLE / k / "fall.json").is_file():
            return k
    return None


ZIEL_LANG = 300


def gekappt(text: str, n: int = ZIEL_LANG) -> str:
    """Kürzt sichtbar: Wer die Zeile liest, sieht, dass etwas fehlt."""
    return text if len(text) <= n else text[:n - 1] + "…"


def ziel_aus(eingabe: object, name: str = "") -> str:
    """Wonach gefragt wurde, in einer Zeile. Mehrere Adressen werden nach ganzen Einträgen gekürzt, nie mitten in einer Adresse:
    «a, b und 2 weitere». Bis zum 20.11.2026 brach die Zeile nach 300 Zeichen ab, ohne es zu zeigen. Die ganze Eingabe steht
    unter anfrage.eingabe, und bei Robin nennt der Eintrag jede Seite einzeln (seiten)."""
    if name == "robin_health":
        return "Bereitschaft: Tor" + (" und Suchmaschinen" if isinstance(eingabe, dict) and eingabe.get("check_engines") else "")
    if isinstance(eingabe, dict):
        for feld in ("query", "question", "urls", "ids", "url", "targets", "refined_query"):
            if eingabe.get(feld):
                wert = eingabe[feld]
                if not isinstance(wert, list):
                    return gekappt(str(wert))
                teile, text = [str(w) for w in wert], ""
                for i, teil in enumerate(teile):
                    weiter = f"{text}, {teil}" if text else teil
                    if text and len(weiter) > ZIEL_LANG - 20:        # Platz für «und n weitere»
                        return f"{text} und {len(teile) - i} weitere"
                    text = weiter
                return gekappt(text)
    return gekappt(json.dumps(eingabe, ensure_ascii=False))


def gateway_antwort(antwort: object, antwort_text: str) -> tuple[str | None, str | None, str, list[str]]:
    """Was das Gateway zu einem Aufruf sagte: (Nummer im Abfrageprotokoll, ergebnis, Meldung, Nummern der Abfragen dahinter).

    Das Gateway antwortet mit einem JSON-Objekt. Die Nummer ist sein Feld protokoll_id auf der obersten Ebene, und nur dieses:
    fall_status nennt unter «letzte_protokoll_id» die jüngste Abfrage des Falls. Wer sie als Nummer dieses Aufrufs läse, schriebe
    die Abfrage dem Agenten zu, der danach den Stand abgefragt hat (so geschah es bis zum 20.11.2026).
    Ohne Nummer und ohne Nummern dahinter hat das Gateway nichts abgefragt (Quelle ausgeschaltet, Schlüssel fehlt, Eingabe ungültig,
    Zweck fehlt) oder nur Auskunft gegeben. Dann sagen ergebnis und Meldung, was geschah. Nennt die Antwort Nummern dahinter, sind
    diese Abfragen hinausgegangen, auch wenn das Werkzeug danach abbrach oder scheiterte."""
    try:
        daten = json.loads(robin.text_aus(antwort))
    except ValueError:
        daten = None
    if not isinstance(daten, dict):
        m = PROTOKOLL_ID.search(antwort_text)       # keine lesbare Antwort: Die Nummer wird im Text gesucht
        return (m.group(1) if m else None), None, "", []
    nummer = daten.get("protokoll_id")
    ergebnis = daten.get("ergebnis")
    # Werkzeuge, die mehrere Abfragen bündeln, nennen sie unter «belege». Scheitert ein solches Werkzeug, bricht es ab oder findet es
    # nichts, gibt es keine Auswertung mit eigener Nummer: Dann ordnen nur diese Nummern die Abfragen dem Agenten zu. Das gilt auch,
    # wenn die Antwort eine Nummer trägt: Sie ist dann die der letzten Abfrage, nicht die einer Auswertung.
    belege = [b for b in daten.get("belege") or [] if isinstance(b, str) and re.fullmatch(r"P-\d{4,}", b)][:400] \
        if isinstance(daten.get("belege"), list) else []
    return (nummer if isinstance(nummer, str) and re.fullmatch(r"P-\d{4,}", nummer) else None,
            ergebnis if isinstance(ergebnis, str) else None, " ".join(str(daten.get("fehler") or "").split())[:LANG], belege)


def seiten_pruefstand(fall: str, text: str) -> list[dict]:
    """Zu jeder Seite, die robin_scrape gelesen oder versucht hat: ob ihre Adresse vorher gegen die Sperrliste geprüft war.
    So zeigt das Protokoll, dass die Pflichtprüfung stattfand, und nicht nur, dass sie aufgetragen war.
    «Offenes Netz» heisst eine Seite nur, wenn ihre Adresse eindeutig dorthin führt. Steht ein Onion-Dienst dahinter (auch über
    Tor2Web), zählt seine Prüfung. Eine Adresse, die sich nicht eindeutig lesen lässt, ist nicht geprüft (bis zum 23.11.2026 hiess
    auch sie «offenes Netz», und für das gilt die Sperrliste nicht)."""
    pfad = FAELLE / fall
    abfragen = jsonl_lesen(pfad / "protokoll" / "abfragen.jsonl")
    aus = []
    for seite in robin.lesen(text)["seiten"]:
        dienst = robin.onion_host(seite["adresse"])
        stand, beleg = robin.sperrliste_stand(pfad, dienst, abfragen) if dienst else (None, None)
        offen = not dienst and robin.host_aus(seite["adresse"]) is not None
        aus.append({"adresse": seite["adresse"][:300], "stand": seite["stand"], **({"http": seite["http"]} if seite["http"] else {}),
                    "sperrliste": stand or ("offenes Netz" if offen else "nicht geprüft"), **({"sperrliste_beleg": beleg} if beleg else {})})
    return aus


def extern_sichern(fall: str, werkzeug: str, eingabe: object, antwort: object, sitzungseintrag: dict,
                   jetzt: datetime) -> dict:
    """Legt die Antwort eines fremden MCP-Servers als Rohdatei ab und verkettet sie in extern.jsonl. Gibt den Eintrag zurück.

    Für Robin steht in der Rohdatei der Text, wie Robin ihn schrieb (Claude Code reicht ihn verpackt weiter), und der Eintrag
    sagt, was die Antwort bedeutet: ausgeführt, nichts gefunden, nicht ausgeführt oder Fehler. Vorher stand bei jeder Antwort
    «ok», auch wenn Robin nichts gesucht hatte (gesehen am 20.11.2026)."""
    pfad = FAELLE / fall
    datei = pfad / "protokoll" / "extern.jsonl"
    datei.parent.mkdir(parents=True, exist_ok=True)
    _, server, name = (werkzeug.split("__", 2) + ["", ""])[:3]
    ist_robin = server == robin.SERVER
    text = robin.text_aus(antwort) if ist_robin else json.dumps(antwort, ensure_ascii=False)
    stand = robin.einordnen(werkzeug, text) if ist_robin else {"ergebnis": "ok"}
    aussen = name in robin.NACH_AUSSEN or (name == "robin_health" and isinstance(eingabe, dict) and bool(eingabe.get("check_engines")))
    inhalt = text.encode("utf-8")
    with plattform.dateisperre(datei):
        bisher = jsonl_lesen(datei)
        nr = bisher[-1]["nr"] + 1 if bisher else 1
        kennung = f"X-{nr:04d}"
        ordner = pfad / "rohdaten" / "extern"
        ordner.mkdir(parents=True, exist_ok=True)
        roh = ordner / f"{kennung}_{re.sub(r'[^A-Za-z0-9_-]', '_', name)}.{'txt' if ist_robin else 'json'}"
        liegen_geblieben = beiseite_legen(roh)
        roh.write_bytes(inhalt)
        roh.chmod(0o444)
        e = {"nr": nr, "id": kennung, "zeit_utc": sitzungseintrag["zeit_utc"], "zeit_lokal": sitzungseintrag["zeit_lokal"],
             "fall": fall, "werkzeug": name, "quelle": robin.QUELLE if ist_robin else f"MCP-Server {server}",
             # «tor»: Der Aufruf ging über Tor nach aussen. «robin_lokal»: Robin hat im Container gearbeitet, ohne Abfrage nach aussen.
             # Eine Seite im offenen Netz über Tor (allow_clearweb) ist zudem eine aktive Massnahme: Der Beleg nennt beide Freigaben
             "art": ("tor" if aussen else "robin_lokal") if ist_robin else "extern",
             "freigabe": ("darkweb, aktiv" if robin.aktive_massnahme(werkzeug, eingabe) else "darkweb") if ist_robin else None,
             "ziel": ziel_aus(eingabe, name), "ziel_typ": "extern", "zweck": None,
             "anfrage": {"server": server, "eingabe": kuerzen(eingabe)},
             "antwort": {"bytes": len(inhalt), "sha256": hashlib.sha256(inhalt).hexdigest(),
                         "rohdaten": f"rohdaten/extern/{roh.name}"},
             "ergebnis": stand["ergebnis"], "fehler": stand.get("fehler"), "agent": sitzungseintrag.get("agent"),
             "sitzung": sitzungseintrag.get("sitzung")}
        if liegen_geblieben:    # die Antwort eines früheren Aufrufs, der keinen Eintrag bekam: Wer den Beleg liest, soll sie finden
            e["antwort"]["liegen_geblieben"] = f"rohdaten/extern/{liegen_geblieben}"
        if ist_robin:
            e["robin"] = {k: v for k, v in stand.items() if k not in ("ergebnis", "fehler")}
            if name == "robin_scrape" and stand.get("status") == "ok":
                e["seiten"] = seiten_pruefstand(fall, text)
            # Hielt der Aufruf die Regeln des Falls ein (Freigabe, Untersuchungsbereich, Prüfung gegen die Sperrliste)? Die Oberfläche
            # lässt einen Aufruf gar nicht erst zu, der sie verletzt. Am Terminal entscheidet der Sachbearbeiter je Aufruf, und niemand
            # prüft sie vorher: Dann hält der Beleg fest, was nicht stimmte. Der Hook lehnt nichts ab, der Aufruf ist schon gelaufen.
            try:
                daten = json.loads((pfad / "fall.json").read_text(encoding="utf-8"))
                abfragen = jsonl_lesen(pfad / "protokoll" / "abfragen.jsonl")
                regel = robin.verstoss(werkzeug, eingabe, daten, lambda host: robin.sperrliste_stand(pfad, host, abfragen)[0])[0]
            except (OSError, ValueError):
                regel = "Die Fallakte liess sich nicht lesen: Ob der Aufruf die Regeln für Robin einhielt, ist nicht geprüft."
            if regel:
                e["regel"] = regel[:LANG]
        e["vorher"] = bisher[-1]["kette"] if bisher else ursprung_extern(fall)
        e["kette"] = kette(e["vorher"], e)
        plattform.zeile_anhaengen(datei, json.dumps(e, ensure_ascii=False))
    return e


def hinweis_zum_beleg(e: dict, fall: str) -> str:
    """Was der Agent nach einem Aufruf von Robin erfährt: die Belegnummer, und was der Beleg belegt."""
    if e["ergebnis"] == "nicht_ausgefuehrt":
        return (f"Robin hat nichts ausgeführt: {e.get('fehler')} Die Antwort liegt als {e['id']} in der Fallakte {fall}, "
                "sie belegt aber keine Suche und keine gelesene Seite.") + regel_hinweis(e)
    if e["ergebnis"] == "fehler":
        return (f"Der Aufruf ist gescheitert: {e.get('fehler')} Die Antwort liegt als {e['id']} in der Fallakte {fall}. Das ist eine Lücke, "
                "kein «nichts gefunden».") + regel_hinweis(e)
    text = f"Antwort gesichert als Beleg {e['id']} in der Fallakte {fall}. Im Rapport mit dieser Nummer belegen."
    ohne = [s["adresse"] for s in e.get("seiten") or [] if s["stand"] == "ok" and s["sperrliste"] in ("nicht geprüft", "gesperrt")]
    if ohne:
        text += (f" ACHTUNG: {len(ohne)} Seite(n) wurden gelesen, ohne dass die Prüfung mit onion_sperrliste sie freigab "
                 f"({', '.join(ohne)[:300]}). Das steht im Protokoll. Unter Auffälligkeiten melden und künftig zuerst prüfen.")
    return text + regel_hinweis(e, bool(ohne))


def regel_hinweis(e: dict, schon_gewarnt: bool = False) -> str:
    """Der Aufruf lief, hielt aber die Regeln des Falls nicht ein: Der Agent erfährt es, und es steht beim Beleg."""
    if not e.get("regel") or schon_gewarnt:
        return ""
    return f" ACHTUNG: Dieser Aufruf hielt die Regeln für Robin nicht ein. {e['regel']} Das steht im Protokoll. Unter Auffälligkeiten melden."


def main() -> int:
    try:
        ereignis = json.load(sys.stdin)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return 0
    sitzung = re.sub(r"[^A-Za-z0-9_-]", "_", str(ereignis.get("session_id") or "unbekannt"))[:80]
    art = ereignis.get("hook_event_name") or "unbekannt"
    eingabe = ereignis.get("tool_input")
    antwort = ereignis.get("tool_response")
    eingabe_text = json.dumps(eingabe, ensure_ascii=False) if eingabe is not None else ""
    antwort_text = json.dumps(antwort, ensure_ascii=False) if antwort is not None else ""

    SITZUNGEN.mkdir(parents=True, exist_ok=True)
    fall = fall_erkennen(ereignis, eingabe_text + (ereignis.get("prompt") or ""))
    merker = SITZUNGEN / f"{sitzung}.fall"
    if fall:
        plattform.text_schreiben(merker, fall)          # der aktive Fall der Sitzung, für Aufrufe, die keinen nennen
    elif merker.is_file():
        fall = merker.read_text(encoding="utf-8").strip() or None

    hinweis = ""
    jetzt = datetime.now(timezone.utc)
    if os.environ.get("OSINT_TESTZEIT"):        # nur für tools/musterfall.py: gestellte Uhr
        jetzt = datetime.strptime(os.environ["OSINT_TESTZEIT"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    try:
        zone = plattform.zeitzone()      # dieselbe Zeitzone wie im Abfrageprotokoll des Gateways
    except plattform.Zeitzonenfehler:
        zone = None                      # Systempython unter Windows ohne Zeitzonendaten: Ortszeit des Rechners
    eintrag: dict = {"zeit_utc": jetzt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "zeit_lokal": jetzt.astimezone(zone).isoformat(timespec="seconds"),
                     "ereignis": art, "sitzung": sitzung, "fall": fall,
                     "agent": ereignis.get("agent_type") or "hauptsitzung",
                     "agent_id": ereignis.get("agent_id")}
    if effort_aus(ereignis):        # der Effort des laufenden Zugs, wie Claude Code ihn meldet (bei einem Subagenten: dessen Effort)
        eintrag["effort"] = effort_aus(ereignis)
    if art == "PostModelSwitch":      # jemand hat das Modell der Sitzung gewechselt, oder Claude Code ist ausgewichen
        modell = ereignis.get("to_model") if isinstance(ereignis.get("to_model"), str) else None
        eintrag["modell_vorher"], eintrag["anlass"] = ereignis.get("from_model"), ereignis.get("source")
    elif art == "SubagentStop":
        modell = modell_aus(ereignis.get("agent_transcript_path"))
        verlauf = modelle.verlauf_lesen(ereignis.get("agent_transcript_path"), 20_000_000)
        if verlauf["modelle"] or verlauf["effort"]:
            eintrag["verlauf"] = {k: verlauf[k] for k in ("modelle", "verlangt", "effort") if verlauf[k]}
        # Ein Subagent, der endet, hat gearbeitet: Sein letztes Wort ist nie die Abweisung des Starts, auch wenn es sie zitiert
        abbruch = verlauf["abbruch"] or modelle.abbruch_aus_text(ereignis.get("last_assistant_message"), abweisung=False)
        if abbruch:
            eintrag["abbruch"] = abbruch
    elif art == "SessionStart":       # das Modell, mit dem die Sitzung beginnt; geantwortet hat damit noch keines
        modell = None
        if isinstance(ereignis.get("model"), str):
            eintrag["modell_start"] = ereignis["model"][:120]
        # Im Skriptbetrieb (claude -p) nennt Claude Code hier kein Modell (gesehen am 01.12.2026 mit Claude Code 2.1.333). Festgehalten
        # wird deshalb auch, was die Einstellung des Projekts verlangt. Das ist nur «verlangt»: --model, /model oder eine andere
        # Einstellung übersteuern es (in derselben Probe lief die Sitzung mit --model opus auf Opus 5.5, die Einstellung nennt Fable 5.2)
        einstellung = modelle.einstellungen(PROJEKT / ".claude" / "settings.json").get("model")
        if isinstance(einstellung, str) and einstellung.strip():
            eintrag["modell_einstellung"] = einstellung.strip()[:120]
        eintrag["anlass"] = str(ereignis.get("source") or "")[:40]
    elif art == "StopFailure":        # ein Zug brach ab, etwa weil das Kontingent des Modells erschöpft ist (Hauptsitzung oder Subagent)
        # Bei einem Subagenten zählt nur sein eigener Verlauf. transcript_path ist auch dann der Verlauf der Hauptsitzung, und
        # agent_transcript_path bekommt laut Programm nur SubagentStop (Claude Code 2.1.333, gelesen am 01.12.2026). Vor dem Nachtrag zu
        # Paket AA stand hier das Modell der Hauptsitzung beim Abbruch eines Subagenten (gesehen in der Probe vom 01.12.2026: Opus 5.5,
        # an die API ging Fable 5.2). Das Modell des Subagenten belegt dann der Fehler des Agent-Werkzeugs (auftrag_ergebnis)
        if ereignis.get("agent_id"):
            modell = modell_aus(ereignis.get("agent_transcript_path"))
            if modell:
                eintrag["modell_quelle"] = "Verlauf des Subagenten"
        else:
            # Der abgebrochene Zug der Hauptsitzung hat nicht geantwortet: Seine Meldung trägt das Modell «<synthetic>», und modell_aus
            # nennt die letzte echte Antwort davor, nach einem Wechsel mit /model die des alten Modells. Seit Paket Z bis zur Nachbesserung
            # des Nachtrags zu Paket AA (01.12.2026) stand dieses Modell hier als «verwendet». Was beim Abbruch lief, sagen der Wechsel
            # (PostModelSwitch) und die Meldung («laut Meldung», unten)
            modell = None
        fehler = str(ereignis.get("error") or "unknown")[:60]
        text = " ".join(str(ereignis.get("error_details") or ereignis.get("last_assistant_message") or "").split())[:300]
        eintrag["abbruch"] = {"art": modelle.STOP_ARTEN.get(fehler, "fehler"), "fehler": fehler, "meldung": text}
        familie = modelle.familie_aus_meldung(zuteilung(), text)
        if familie:     # «You've hit your Fable limit»: eine Angabe «laut Meldung», nie «verwendet»
            eintrag["abbruch"]["modell_laut_meldung"] = familie
    elif ereignis.get("tool_name") and not ereignis.get("agent_id") and art not in VORAB:
        modell = modell_aus(ereignis.get("transcript_path"))        # Schritt der Hauptsitzung
    else:
        modell = None
    if modell:
        eintrag["modell"] = modell
    if art == "UserPromptSubmit":
        eintrag["eingabe"] = kuerzen(ereignis.get("prompt") or "")
    if art == "Oberflaeche":
        # Ein Schritt des Sachbearbeiters in der Oberfläche (tools/ui): Freigabe, Antwort auf eine Rückfrage, Start der Ermittlung.
        # Der Server der Oberfläche ruft dafür diesen Hook auf. So bleibt das Sitzungsprotokoll in einer Hand.
        eintrag.update({"agent": "sachbearbeiter", "weg": "Oberfläche", "schritt": kuerzen(str(ereignis.get("schritt") or "")),
                        "angabe": kuerzen(str(ereignis.get("angabe") or ""))})
        ende = ereignis.get("auftrag_ende")
        if isinstance(ende, dict):
            # Claude Code hat einen Auftrag an einen Subagenten gestoppt, und kein Hook hat davon erfahren (gesehen am 01.12.2026 mit
            # Claude Code 2.1.333: kein SubagentStop, kein StopFailure). Die Oberfläche sah es in der Ausgabe von Claude Code
            # (task_updated, task_notification) und meldet es mit der Kennung des Auftrags: So nennt das Ermittlungsprotokoll den Ausgang
            # beim Auftrag (Abschnitt 6). Gestoppt hat Claude Code, nicht der Sachbearbeiter
            eintrag["agent"] = "Claude Code"
            stati = [ende["status"]] if isinstance(ende.get("status"), str) else ende.get("status") if isinstance(ende.get("status"), list) else []
            eintrag["auftrag_ende"] = {"status": [str(s)[:40] for s in stati if isinstance(s, str)][:4],
                                       "anlass": "angehalten" if ende.get("anlass") == "angehalten" else "claude_code"}
            if isinstance(ereignis.get("tool_use_id"), str):
                eintrag["tool_use_id"] = ereignis["tool_use_id"][:120]
    if art in ("Elicitation", "ElicitationResult"):
        # Ein MCP-Server (Robin) stellt dem Sachbearbeiter selbst eine Frage, etwa nach dem Untersuchungsbereich. Frage und
        # Antwort gehören ins Protokoll: Die Antwort bestimmt, was der Server danach tut.
        eintrag["server"] = str(ereignis.get("mcp_server_name") or "")[:80]
        if art == "Elicitation":
            eintrag["frage"] = kuerzen(str(ereignis.get("message") or ""))
        else:
            eintrag["entscheid"] = str(ereignis.get("action") or "")[:40]
            if ereignis.get("content") is not None:
                eintrag["angabe"] = kuerzen(json.dumps(ereignis.get("content"), ensure_ascii=False))
    if ereignis.get("tool_name"):
        werkzeug = ereignis["tool_name"]
        eintrag.update({"werkzeug": werkzeug, "tool_use_id": ereignis.get("tool_use_id"),
                        "eingabe": kuerzen(eingabe), "dauer_ms": ereignis.get("duration_ms")})
        if art == "PostToolUseFailure":
            eintrag["fehler"] = kuerzen(str(ereignis.get("error") or antwort_text or "unbekannt"))
            if ereignis.get("is_interrupt"):        # der Sachbearbeiter hat den laufenden Aufruf abgebrochen
                eintrag["abgebrochen"] = True
        if werkzeug in AUFTRAG:     # ein Auftrag an einen Subagenten: verlangt beim Start, belegt im Ergebnis
            if art == "PreToolUse":
                eintrag["auftrag"] = auftrag_angaben(eingabe)
            elif art in ("PostToolUse", "PostToolUseFailure"):
                ergebnis = auftrag_ergebnis(antwort, ereignis.get("error"))
                if ergebnis:
                    eintrag["auftrag_ergebnis"] = ergebnis
        if antwort is not None:
            eintrag["antwort_bytes"] = len(antwort_text.encode())
            eintrag["antwort_sha256"] = hashlib.sha256(antwort_text.encode()).hexdigest()
            if werkzeug.startswith("mcp__osint__"):
                nummer, ergebnis, meldung, belege = gateway_antwort(antwort, antwort_text)
                if nummer:
                    eintrag["protokoll_id"] = nummer
                elif ergebnis:
                    # Kein Eintrag im Abfrageprotokoll. Was das Gateway dazu sagte, hält das Sitzungsprotokoll fest. Sonst tauchte
                    # der Versuch im Ermittlungsprotokoll nirgends auf.
                    eintrag["ergebnis"], eintrag["meldung"] = ergebnis, meldung
                if belege:
                    # Auch neben einer Nummer. Bis zum 23.11.2026 fielen sie dann weg: Fand krypto_transaktion nichts, stand nur die
                    # letzte seiner Abfragen unter dem Analysten, die übrigen ohne «durch» im Ermittlungsprotokoll.
                    eintrag["belege"] = belege
            # Antworten fremder MCP-Server (z. B. Robin) als Beleg X-… in die Fallakte legen.
            # Das Gateway sieht diese Aufrufe nicht, also übernimmt der Hook Sicherung und Verkettung.
            server = werkzeug.split("__")[1] if werkzeug.startswith("mcp__") and werkzeug.count("__") >= 2 else ""
            if server in BELEG_SERVER and art == "PostToolUse":
                if fall:
                    beleg = extern_sichern(fall, werkzeug, eingabe, antwort, eintrag, jetzt)
                    eintrag["protokoll_id"] = beleg["id"]
                    hinweis = hinweis_zum_beleg(beleg, fall)
                else:
                    ordner = SITZUNGEN / sitzung
                    ordner.mkdir(exist_ok=True)
                    name = re.sub(r"[^A-Za-z0-9_-]", "_", str(ereignis.get("tool_use_id") or jetzt.timestamp()))
                    ist_robin = server == robin.SERVER
                    plattform.text_schreiben(ordner / f"{name}.{'txt' if ist_robin else 'json'}", robin.text_aus(antwort) if ist_robin else antwort_text)
                    eintrag["antwort_datei"] = f"protokoll/sitzungen/{sitzung}/{name}.{'txt' if ist_robin else 'json'}"

    datei = SITZUNGEN / f"{sitzung}.jsonl"
    with plattform.dateisperre(datei):
        bisher = jsonl_lesen(datei)
        if eintrag.get("auftrag"):
            rueckfall_bestimmen(eintrag, bisher)
        eintrag["nr"] = bisher[-1]["nr"] + 1 if bisher else 1
        eintrag["vorher"] = bisher[-1]["kette"] if bisher else hashlib.sha256(f"sitzung|{sitzung}".encode()).hexdigest()
        eintrag["kette"] = kette(eintrag["vorher"], eintrag)
        plattform.zeile_anhaengen(datei, json.dumps(eintrag, ensure_ascii=False))
    if hinweis:   # teilt dem Agenten die Belegnummer mit
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": hinweis}}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # Protokollfehler sichtbar machen, die Arbeit aber nicht blockieren
        print(f"Sitzungsprotokoll konnte nicht geschrieben werden: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)

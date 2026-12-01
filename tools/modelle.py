#!/usr/bin/env python3
"""Modell und Effort je Aufgabe der Ermittlung: Zuteilung, Plan und Rückfall.

    python3 tools/modelle.py plan [--analysten M,M] [--aufgabe <Aufgabe>]
        Plan für alle Aufgaben, als JSON: welches Modell und welcher Effort, und was die Führung beim Start eines
        Subagenten mitgibt (agent_model, agent_effort, bei einem Wechsel wechsel_zeile). Ein Modell, das an diesem
        Arbeitsplatz nicht freigeschaltet ist oder sich im Aufruf nicht angeben lässt, wird übersprungen und mit Grund genannt.
        Mit --aufgabe nur der Eintrag dieser Aufgabe (etwa gegenpruefer), ohne Pipe und Filter: In Lauf 2 der Probe vom
        01.12.2026 holte die Führung ihn mit «plan … | python3 -c …», und der Teil «python3 -c …» brauchte eine
        Zustimmung, in der Oberfläche eine Rückfrage an den Sachbearbeiter.
    python3 tools/modelle.py naechstes <Aufgabe> --nach <Modell> [--versucht M,M] [--analysten M,M]
        Nach einem Abbruch (Nutzungslimit erreicht, Modell nicht verfügbar): das nächste Modell der Reihe, als JSON.
        Jede Stufe wird höchstens einmal versucht. Ohne weiteres Modell: "modell": null.
    python3 tools/modelle.py naechstes <Aufgabe> --nach <Modell> --sitzung <Modell der Sitzung> [--versucht M,M] [--analysten M,M]
        Nach der Abweisung «This model bills usage credits …» (Abbruchart «guthaben»): derselbe Auftrag einmal auf dem Modell der
        Sitzung, als JSON mit agent_model, agent_effort, grund und wechsel_zeile. Hat das Modell der Sitzung kein Kürzel oder ist
        es schon versucht: "modell": null und unter "ausweg", was der Sachbearbeiter tun kann.
    python3 tools/modelle.py zeigen
        Die Zuteilung in Worten, dazu der Effort der Führung in jedem Zug (effortLevel in .claude/settings.json).

Die Zuteilung steht an einer Stelle: .claude/modelle.json. Der Kopf der Skills und Agenten (model:, effort:) stimmt damit
überein, das prüft ein Selbsttest. Die Rückfallreihe ist Mythos 5.2, Fable 5.2, Opus 5.5, Sonnet 5.5.

Was Claude Code dazu kann (geprüft an Claude Code 2.1.332 am 30.11.2026, Fundstellen im README unter «Modelle und Effort»):
  - Das Agent-Werkzeug nimmt model (nur die Kürzel sonnet, opus, haiku, fable) und effort (low, medium, high, xhigh, max).
    Mythos 5.2 lässt sich dort nicht angeben, nur im Kopf der Agentendatei. Die Angabe im Aufruf geht dem Kopf vor. Ein
    Subagent, dessen Kopf ein anderes Modell nennt (gegenpruefer, rapportfuehrer), kann deshalb nie auf Mythos 5.2 wechseln.
  - Ein Nutzungslimit (HTTP 429) löst keinen Wechsel auf ein anderes Modell aus. Der Subagent endet mit der Meldung von
    Claude Code («You've hit your … limit … Switch to another model …»), ein Modell ohne Zugang mit «There's an issue with
    the selected model …». Deshalb startet die Führung den Auftrag neu.
  - Steht ein Modell nicht in availableModels, nimmt Claude Code ein anderes und zeigt das nur kurz am Bildschirm an
    («Model … is restricted by your organization's settings. Using … instead.»), ohne den Auftrag anzuhalten. Deshalb fragt
    die Führung vorher diesen Plan ab und verlangt nur freigeschaltete Modelle.
  - Rechnet das Modell eines Subagenten Nutzungsguthaben ab und ist es nicht das Modell der Sitzung, fragt Claude Code bei
    einem claude.ai-Konto nach. Ohne Fenster für die Rückfrage (etwa in der Oberfläche) weist es den Start ab: «This model
    bills usage credits, and claude.ai asks about them only for this chat's own model. …» (Fehlerart
    subagent_model_bills_credits_unasked). Deshalb startet die Führung den Auftrag einmal auf dem Modell der Sitzung neu.
  - Gesehen am 01.12.2026 mit dem echten Claude Code 2.1.333 (Skriptbetrieb): Endet ein Subagent an einem Fehler der
    Schnittstelle (etwa am Nutzungslimit), endet der Aufruf des Agent-Werkzeugs mit dem Fehler «Agent terminated early due
    to an API error: … (error type rate_limit, HTTP 429, request id …, model sent to the API: claude-fable-5-2)». Das Modell
    darin ist der Beleg, womit der Subagent bis zum Abbruch lief (gesendet_aus_fehler). Die Abweisung wegen
    Nutzungsguthaben kam in diesem Konto nicht: Claude Code startete den Subagenten auf Fable 5.2, die Sitzung lief auf Opus 5.5.
  - Gesehen am 01.12.2026 in Lauf 3 mit dem echten Claude Code 2.1.333: Der Effort im Kopf des Skills ermittlung (effort: high)
    gilt nur für den Zug, in dem /ermittlung aufgerufen wird. Jeder spätere Zug der Führung (geweckt von der Meldung eines
    Subagenten) lief mit dem Standard von Claude Code (medium). Deshalb setzt die Einstellung des Projekts (.claude/settings.json)
    effortLevel auf den Effort der Führung aus der Zuteilung; abweichungen prüft das (EFFORT_EINSTELLUNG).

Nur Standardbibliothek: Auch der Sitzungs-Hook und die Einrichtung (vor dem Anlegen der .venv) verwenden dieses Modul.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
from pathlib import Path

PROJEKT = Path(__file__).resolve().parents[1]
DATEI = PROJEKT / ".claude" / "modelle.json"
EFFORTS = ("low", "medium", "high", "xhigh", "max")
ANALYSTEN = ("infrastruktur-analyst", "malware-url-analyst", "darkweb-analyst", "socmint-analyst", "blockchain-analyst")
NICHT_FREI = "an diesem Arbeitsplatz nicht freigeschaltet (availableModels)"
# Das Agent-Werkzeug nimmt nur Kürzel (fable, opus, sonnet). Ein Modell ohne Kürzel (Mythos 5.2) gilt nur, wenn es im Kopf der
# Agentendatei steht. Verlangte der Plan es trotzdem, wiese Claude Code den Aufruf ab.
NICHT_ANGEBBAR = "im Aufruf nicht angebbar (das Agent-Werkzeug nimmt nur Kürzel, und der Kopf der Agentendatei nennt ein anderes Modell)"
GLEICHES_GRUNDMODELL = "gleiches Grundmodell wie die Analysten"

# Meldungen von Claude Code, wenn ein Kontingent erschöpft ist. Gesehen am 30.11.2026 (Claude Code 2.1.332) im Verlauf eines
# Subagenten: «You've hit your monthly spend limit · your Fable limit resets Dec 5, 1pm (UTC). Switch to another model to continue.»
# Weitere Wortlaute aus dem Programm: «You've hit your session limit», «You're out of usage credits», «… requires usage credits».
# Nur diese Wortlaute zählen, und nur in einer kurzen Antwort: Ein Bericht, der etwa das Kontingent einer Quelle erwähnt
# («rate limit» bei Shodan), ist kein Abbruch des Modells.
LIMIT_TEXT = re.compile(r"You've hit your [^.\n]{0,80}limit|You're out of usage credits|requires usage credits|Switch to another model")
# Meldungen von Claude Code, wenn das Konto ein Modell nicht nutzen darf oder es nicht gibt (Fehlerart model_not_found), aus dem
# Programm 2.1.332 gelesen am 30.11.2026: «There's an issue with the selected model (…). It may not exist or you may not have access
# to it.» und, bei Bedrock, Vertex oder Foundry, «The model … is not available on your … deployment.»
NICHT_VERFUEGBAR_TEXT = re.compile(r"There['’]s an issue with the selected model|The model [^\n]{1,120}? is not available on your [^.\n]{0,40}deployment")
# Claude Code weist den Start eines Subagenten ab, dessen Modell Nutzungsguthaben abrechnet und nicht das Modell der Sitzung ist,
# wenn es den Menschen nicht fragen kann. Aus dem Programm 2.1.333 gelesen am 01.12.2026 (Fehlerart subagent_model_bills_credits_unasked,
# Ort subagent_launch): «This model bills usage credits, and claude.ai asks about them only for this chat's own model. Start the agent
# on the chat's model instead, or ask the person to switch this chat to that model first.» Gezählt wird der erste Satz oder die
# Fehlerart, nicht das Wort «credits»: Ein Bericht, der Guthaben erwähnt, ist keine Abweisung.
GUTHABEN_TEXT = re.compile(r"This model bills usage credits\b.{0,80}?only for this chat['’]s own model|subagent_model_bills_credits_unasked", re.S)
GUTHABEN_GRUND = ("Das verlangte Modell rechnet Nutzungsguthaben ab und ist nicht das Modell der Sitzung. Dafür fragt Claude Code den Menschen; "
                  "ohne Fenster für diese Rückfrage (etwa in der Oberfläche) weist es den Start ab. Der Subagent hat nicht gearbeitet.")
KURZ = 600
# Der Fehler des Agent-Werkzeugs, wenn ein Subagent an einem Fehler der Schnittstelle endet. Gesehen am 01.12.2026 mit Claude Code
# 2.1.333: «Agent terminated early due to an API error: You've hit your Fable limit · resets Dec 5, 1pm (UTC). Switch to another model
# to continue. (error type rate_limit, HTTP 429, request id req_…, model sent to the API: claude-fable-5-2)». Laut Programm steht der
# letzte Teil nur da, wenn die Schnittstelle einen Status oder eine Kennung der Anfrage meldete. Gezählt wird das Modell nur in diesem
# Fehler, nie in einer Antwort: Ein Subagent, der den Satz zitiert, belegt kein Modell.
API_FEHLER_TEXT = re.compile(r"Agent terminated early due to an API error\b")
GESENDET_TEXT = re.compile(r"\bmodel sent to the API: (claude-[A-Za-z0-9._-]+(?:\[[^\]\s]{1,20}\])?)\)")
# Fehlerarten, die Claude Code im Ereignis StopFailure nennt (Hauptsitzung), auf die Arten dieses Arbeitsplatzes abgebildet
STOP_ARTEN = {"rate_limit": "nutzungslimit", "billing_error": "nutzungslimit", "overloaded": "ueberlastet",
              "model_not_found": "nicht_verfuegbar", "server_error": "fehler", "unknown": "fehler"}
ARTEN = {"nutzungslimit": "Nutzungslimit erreicht", "nicht_verfuegbar": "Modell nicht verfügbar",
         "guthaben": "Start abgewiesen wegen Nutzungsguthaben",
         "ueberlastet": "Modell überlastet", "fehler": "Fehler der Schnittstelle"}
# Läuft die Gegenprüfung nach einem Rückfall auf dem Grundmodell der Analysten, steht das so in der ersten Zeile ihres Auftrags und im
# Sitzungsprotokoll (der Hook sucht genau diesen Wortlaut)
NICHT_UNABHAENGIG = "die Gegenprüfung ist darauf nicht unabhängig (gleiches Grundmodell wie die Analysten)"
# Der Effort der Führung in jedem Zug. Der Kopf des Skills ermittlung (effort: high) gilt nur für den Zug, in dem /ermittlung
# aufgerufen wird; jeder spätere Zug (geweckt von der Meldung eines Subagenten) nimmt die Einstellung, ohne sie den Standard von
# Claude Code. Gesehen am 01.12.2026 in Lauf 3 (Claude Code 2.1.333, Hauptsitzung auf Opus 5.5): laut Sitzungsprotokoll PreToolUse
# der Hauptsitzung 15-mal high und 19-mal medium, Stop 1-mal high und 8-mal medium. Mit "effortLevel": "high" in .claude/settings.json
# hielt der Hook bei einem kurzen Aufruf der Hauptsitzung high fest, ohne diese Einstellung medium (Effort-Probe desselben Tages)
FUEHRUNG = "fuehrung"
EINSTELLUNG_DATEI = ".claude/settings.json"
EFFORT_EINSTELLUNG = "effortLevel"
# Die erste Zeile eines Auftrags bei einem Wechsel: «Modellwechsel: <alt> → <neu>. Grund: …» (wechsel_zeile, Skill ermittlung).
# Gelesen wird nur <alt>, das Modell, von dem gewechselt wurde (von_aus_wechsel)
WECHSEL_ZEILE = re.compile(r"^\s*Modellwechsel\s*:\s*(?P<von>[^\n→]+?)\s*(?:→|->)", re.I)


def laden(datei: Path | None = None) -> dict:
    return json.loads((datei or DATEI).read_text(encoding="utf-8"))


def name(z: dict, modell: str | None) -> str:
    """Der lesbare Name: «Mythos 5.2». Unbekannte Modelle bleiben, wie Claude Code sie nennt."""
    if not modell:
        return "?"
    return ((z.get("modelle") or {}).get(modell) or {}).get("name") or modell


def alias(z: dict, modell: str) -> str | None:
    """Das Kürzel, das das Agent-Werkzeug annimmt (fable, opus, sonnet). Mythos hat keines."""
    return ((z.get("modelle") or {}).get(modell) or {}).get("alias")


def aus_angabe(z: dict, angabe: object) -> str | None:
    """Die Modell-ID zu einer Angabe im Aufruf: ein Kürzel (fable) oder eine ID (claude-fable-5-2)."""
    if not isinstance(angabe, str) or not angabe.strip():
        return None
    angabe = angabe.strip()
    for modell, d in (z.get("modelle") or {}).items():
        if angabe in (modell, d.get("alias")):
            return modell
    return angabe


def kennung(z: dict, angabe: object) -> str | None:
    """Die Modell-ID zu einem Modell, wie die Führung es nennt: als Kennung (auch mit einem Zusatz wie «[1m]»), als Kürzel
    oder als Name («Fable 5.2», «Claude Fable 5.2»). Ein unbekanntes Modell bleibt, wie es genannt ist (ohne Zusatz).
    tools/modelle.py naechstes und plan lesen damit jede Angabe zu Modellen (--nach, --versucht, --analysten, --sitzung):
    Vor Paket AA galt «Fable 5.2» oder «claude-fable-5-2[1m]» als anderes Modell als claude-fable-5-2, und der Rückfall
    konnte das abgebrochene Modell ein zweites Mal verlangen oder eine Gegenprüfung auf Fable 5.2 «unabhängig» nennen."""
    if not isinstance(angabe, str) or not angabe.strip():
        return None
    roh = angabe.strip()
    ohne = re.sub(r"\[[^\]]*\]$", "", roh)
    wort = re.sub(r"^claude\s+", "", roh.lower())
    for modell, d in (z.get("modelle") or {}).items():
        if ohne in (modell, d.get("alias")) or wort == str(d.get("name") or "").lower():
            return modell
    return ohne


def kennungen(z: dict, angaben: object) -> list[str]:
    """kennung für eine Liste von Angaben. Leere Angaben fallen weg."""
    return [k for k in (kennung(z, m) for m in angaben or ()) if k]


def von_aus_wechsel(z: dict, zeile: object) -> str | None:
    """Das Modell, von dem die erste Zeile eines Auftrags wechselt: «Modellwechsel: A → B. Grund: …» ergibt die Kennung von A, in
    jeder Schreibweise (kennung). Nur ein Modell der Zuteilung zählt, sonst None. Der Sitzungs-Hook nimmt es als «von» eines
    Rückfalls, wenn das Protokoll keinen Abbruch eines vorigen Versuchs belegt: In Lauf 3 der Probe vom 01.12.2026 begann die zweite
    Gegenprüfung mit «Modellwechsel: Fable 5.2 → Sonnet 5.5. Grund: You've hit your Fable limit …», ihr voriger Versuch auf Sonnet 5.5
    war beendet, und der Hook nahm die Zuteilung (Opus 5.5) als «von»: «Rückfall von Opus 5.5 auf Sonnet 5.5», mit einem Grund, der
    zu Fable gehört."""
    if not isinstance(zeile, str):
        return None
    m = WECHSEL_ZEILE.match(zeile)
    if not m:
        return None
    von = kennung(z, m.group("von"))
    return von if von in (z.get("modelle") or {}) else None


def grundmodell(z: dict, modell: str | None) -> str:
    return ((z.get("modelle") or {}).get(modell or "") or {}).get("grundmodell") or str(modell)


def rang(z: dict, modell: str) -> int:
    """Platz in der Rückfallreihe, 0 ist das stärkste Modell. Unbekannte Modelle stehen hinten."""
    reihe = z.get("reihe") or []
    return reihe.index(modell) if modell in reihe else len(reihe)


def aufgabe_reihe(z: dict, aufgabe: str) -> list[str]:
    """Die Modelle, die eine Aufgabe der Reihe nach versucht: ab ihrem zugeteilten Modell abwärts, oder ihre eigene Reihe."""
    a = z["aufgaben"][aufgabe]
    if a.get("reihe"):
        return list(a["reihe"])
    reihe = list(z["reihe"])
    return reihe[reihe.index(a["modell"]):] if a["modell"] in reihe else [a["modell"]] + reihe


def effort_fuer(z: dict, aufgabe: str, modell: str) -> str:
    """Effort einer Aufgabe auf einem Modell: der zugeteilte, auf einem kleineren Modell der Rückfallreihe eine Stufe höher."""
    a = z["aufgaben"][aufgabe]
    effort = a["effort"]
    regel = z.get("effort_im_rueckfall") or {}
    if modell in (regel.get("modelle") or []) and rang(z, modell) > rang(z, a["modell"]):
        decke = EFFORTS.index(regel.get("hoechstens") or "xhigh")
        stufe = EFFORTS.index(effort)
        effort = EFFORTS[max(stufe, min(stufe + 1, decke))]
    return effort


# --------------------------------------------------------------------------- Freigeschaltete Modelle

def einstellungen(datei: Path) -> dict:
    try:
        daten = json.loads(datei.read_text(encoding="utf-8"))
        return daten if isinstance(daten, dict) else {}
    except (OSError, ValueError):
        return {}


def erlaubt(modell: str, liste: list) -> bool:
    """Ob availableModels das Modell zulässt. Ein Eintrag ist eine Modell-ID, ein Versionsanfang
    (claude-fable-5 lässt auch 5.2 zu) oder eine Familie (fable). Eine leere Liste schränkt nichts ein."""
    if not liste:
        return True
    return any(modell == e or modell.startswith((e + "-", e + "[", f"claude-{e}-")) for e in liste if isinstance(e, str))


def freigeschaltet(projekt: Path | None = None) -> list[str]:
    """Die Listen availableModels aus Projekt, lokalen Einstellungen und Benutzerkonto, zusammengefügt. Leer heisst: keine
    Einschränkung. Verwaltete Einstellungen einer Organisation gehen vor, die sieht dieses Werkzeug nicht."""
    projekt = projekt or PROJEKT
    konto = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "settings.json"
    quellen = (projekt / ".claude" / "settings.json", projekt / ".claude" / "settings.local.json", konto)
    return [m for q in quellen for m in (einstellungen(q).get("availableModels") or []) if isinstance(m, str)]


# --------------------------------------------------------------------------- Kopf der Skills und Agenten

def kopf(datei: Path) -> dict[str, str]:
    """model: und effort: aus dem Kopf einer Skill- oder Agentendatei."""
    try:
        text = datei.read_text(encoding="utf-8")
    except OSError:
        return {}
    teile = text.split("---")
    if len(teile) < 3:
        return {}
    aus = {}
    for feld in ("model", "effort"):
        m = re.search(rf"^{feld}:\s*(\S+)\s*$", teile[1], re.M)
        if m:
            aus[feld] = m.group(1)
    return aus


def kopf_agent(typ: str, projekt: Path | None = None) -> dict[str, str]:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", typ or ""):
        return {}
    return kopf((projekt or PROJEKT) / ".claude" / "agents" / f"{typ}.md")


def effort_einstellung(projekt: Path | None = None) -> str | None:
    """effortLevel aus der Einstellung des Projekts (.claude/settings.json), oder None."""
    wert = einstellungen((projekt or PROJEKT) / EINSTELLUNG_DATEI).get(EFFORT_EINSTELLUNG)
    return wert if isinstance(wert, str) and wert else None


def abweichungen(z: dict, projekt: Path | None = None) -> list[str]:
    """Wo der Kopf einer Datei nicht zur Zuteilung passt, und ob die Einstellung des Projekts den Effort der Führung setzt
    (EFFORT_EINSTELLUNG, für jeden Zug der Führung). Leer heisst: alles stimmt."""
    aus = []
    for aufgabe, a in z["aufgaben"].items():
        if a.get("art") not in ("agent", "skill"):
            continue
        k = kopf((projekt or PROJEKT) / ".claude" / a["datei"])
        for feld, soll in (("model", a["modell"]), ("effort", a["effort"])):
            if k.get(feld) != soll:
                aus.append(f"{a['datei']}: {feld} ist {k.get(feld) or 'nicht gesetzt'}, die Zuteilung sagt {soll} ({aufgabe})")
    fuehrung = z["aufgaben"].get(FUEHRUNG)
    if fuehrung:
        wert = effort_einstellung(projekt)
        if wert != fuehrung["effort"]:
            aus.append(f"{EINSTELLUNG_DATEI}: {EFFORT_EINSTELLUNG} ist {wert or 'nicht gesetzt'}, die Zuteilung sagt {fuehrung['effort']} "
                       f"({FUEHRUNG}; sonst gilt dieser Effort nur im ersten Zug der Führung)")
    return aus


# --------------------------------------------------------------------------- Plan und Rückfall

def versuchsreihe(z: dict, aufgabe: str, analysten: tuple | list = ()) -> list[str]:
    """Die Reihenfolge, in der eine Aufgabe ihre Modelle versucht. Für die Gegenprüfung zuerst die Modelle mit einem anderen
    Grundmodell als die Analysten (``analysten``: deren Modelle), danach die übrigen. Liefen die Analysten auf Mythos 5.2, heisst das
    Opus 5.5, Sonnet 5.5, Fable 5.2, Mythos 5.2: Sind die beiden unabhängigen Modelle erschöpft, prüft Fable 5.2 trotzdem, aber als
    «nicht unabhängig». Bis zum 30.11.2026 sperrte der Rückfall alles, was in der festen Reihe vor dem letzten Versuch stand: Nach
    Opus 5.5 und Sonnet 5.5 kam dann gar keines mehr."""
    reihe = aufgabe_reihe(z, aufgabe)
    if z["aufgaben"][aufgabe].get("unabhaengig_von") != "analysten":
        return reihe
    fremd = {grundmodell(z, m) for m in analysten if m}
    return [m for m in reihe if grundmodell(z, m) not in fremd] + [m for m in reihe if grundmodell(z, m) in fremd]


def waehlen(z: dict, aufgabe: str, liste: list, versucht: tuple | list | set = (), analysten: tuple | list = ()) -> dict:
    """Das Modell für den nächsten Start einer Aufgabe: das erste ihrer Versuchsreihe, das freigeschaltet und noch nicht versucht ist
    und das sich verlangen lässt. Für die Gegenprüfung zuerst eines mit einem anderen Grundmodell als die Analysten."""
    a = z["aufgaben"][aufgabe]
    if a.get("laeuft_in"):
        geerbt = waehlen(z, a["laeuft_in"], liste, versucht, analysten)
        return {**geerbt, "aufgabe": aufgabe, "titel": a["titel"], "wer": a["wer"], "art": a["art"], "laeuft_in": a["laeuft_in"],
                "agent_model": None, "agent_effort": None, "wechsel_zeile": None}
    agent = a.get("art") == "agent"
    uebersprungen: list[dict] = []
    wahl = None
    for m in versuchsreihe(z, aufgabe, analysten):
        if m in versucht:
            continue
        if not erlaubt(m, liste):
            uebersprungen.append({"modell": m, "grund": NICHT_FREI})
        elif agent and m != a["modell"] and not alias(z, m):
            uebersprungen.append({"modell": m, "grund": NICHT_ANGEBBAR})
        else:
            wahl = m
            break
    unabhaengig = None
    if a.get("unabhaengig_von") == "analysten":
        fremd = {grundmodell(z, m) for m in analysten if m}
        unabhaengig = wahl is not None and grundmodell(z, wahl) not in fremd
        if unabhaengig:     # was in der festen Reihe vor der Wahl stand, aber dasselbe Grundmodell hat wie die Analysten
            reihe = aufgabe_reihe(z, aufgabe)
            uebersprungen += [{"modell": m, "grund": GLEICHES_GRUNDMODELL} for m in reihe[:reihe.index(wahl)]
                              if m not in versucht and grundmodell(z, m) in fremd and erlaubt(m, liste)]
    effort = effort_fuer(z, aufgabe, wahl) if wahl else a["effort"]
    rueckfall = bool(wahl and wahl != a["modell"])
    zeile = None
    if agent and rueckfall and uebersprungen:
        # Die erste Zeile des Auftrags: So steht der Grund des Wechsels im Sitzungsprotokoll (der Hook liest sie)
        zeile = (f"Modellwechsel: {name(z, a['modell'])} → {name(z, wahl)}. Grund: "
                 + "; ".join(f"{name(z, u['modell'])}: {u['grund']}" for u in uebersprungen)
                 + (", die Gegenprüfung soll unabhängig bleiben" if any(u["grund"] == GLEICHES_GRUNDMODELL for u in uebersprungen) else ""))
    return {"aufgabe": aufgabe, "titel": a["titel"], "wer": a["wer"], "art": a["art"], "modell": wahl, "name": name(z, wahl) if wahl else None,
            "effort": effort, "zugeteilt": a["modell"], "zugeteilter_effort": a["effort"], "rueckfall": rueckfall,
            # Was die Führung beim Start mitgibt: model nur, wenn vom Kopf der Agentendatei abgewichen wird (der Kopf nennt das zugeteilte
            # Modell), und dann immer als Kürzel (ein Modell ohne Kürzel wird oben übersprungen), effort immer
            "agent_model": alias(z, wahl) if agent and rueckfall else None,
            "agent_effort": effort if agent and wahl else None,
            "wechsel_zeile": zeile,
            "uebersprungen": uebersprungen, **({"unabhaengig": unabhaengig} if unabhaengig is not None else {})}


def plan(z: dict, liste: list, analysten: list | None = None) -> list[dict]:
    """Der Plan für alle Aufgaben. Die Gegenprüfung richtet sich nach den Modellen der Analysten: den gegebenen (in jeder
    Schreibweise, siehe kennung) oder den geplanten."""
    analysten = kennungen(z, analysten)
    aus = [waehlen(z, a, liste) for a in z["aufgaben"] if not z["aufgaben"][a].get("unabhaengig_von")]
    geplant = [p["modell"] for p in aus if p["aufgabe"] in ANALYSTEN and p["modell"]]
    for a in z["aufgaben"]:
        if z["aufgaben"][a].get("unabhaengig_von"):
            aus.append(waehlen(z, a, liste, analysten=analysten if analysten else geplant))
    reihenfolge = list(z["aufgaben"])
    return sorted(aus, key=lambda p: reihenfolge.index(p["aufgabe"]))


def naechstes(z: dict, aufgabe: str, nach: str, liste: list, versucht: list | None = None, analysten: list | None = None,
              sitzung: str | None = None) -> dict:
    """Nach einem Abbruch auf ``nach``: das nächste Modell der Versuchsreihe. Was dort davor steht und was schon versucht ist, kommt
    nicht mehr in Frage: Jede Stufe wird höchstens einmal versucht. Die Zeile «Modellwechsel: …» schreibt die Führung hier selbst,
    mit der Meldung des Abbruchs als Grund. Mit ``sitzung`` (dem Modell der Sitzung) gilt der Rückfall nach einer Abweisung wegen
    Nutzungsguthaben: siehe auf_sitzung. Jede Angabe zu Modellen gilt in jeder Schreibweise (kennung): Sonst liesse «--nach
    "Fable 5.2"» oder «--versucht fable» das abgebrochene Modell ein zweites Mal zu."""
    nach = kennung(z, nach) or str(nach)
    versucht = kennungen(z, versucht)
    analysten = kennungen(z, analysten)
    if z["aufgaben"][aufgabe].get("unabhaengig_von") and not analysten:
        analysten = [p["modell"] for p in plan(z, liste) if p["aufgabe"] in ANALYSTEN and p["modell"]]
    if sitzung:
        return auf_sitzung(z, aufgabe, nach, sitzung, liste, versucht, analysten)
    reihe = versuchsreihe(z, aufgabe, tuple(analysten or ()))
    gesperrt = set(versucht or []) | {nach}
    if nach in reihe:
        gesperrt |= set(reihe[:reihe.index(nach)])
    return {**waehlen(z, aufgabe, liste, tuple(gesperrt), tuple(analysten or ())), "nach": nach, "wechsel_zeile": None}


def auf_sitzung(z: dict, aufgabe: str, nach: str, sitzung: str, liste: list, versucht: list | None = None,
                analysten: list | None = None) -> dict:
    """Nach der Abweisung «This model bills usage credits …» auf ``nach``: derselbe Auftrag einmal auf dem Modell der Sitzung.

    Claude Code lässt dann nur das Modell der Sitzung zu, und das Agent-Werkzeug nimmt es nur als Kürzel. Nennt schon der Kopf der
    Agentendatei das Modell der Sitzung, startet der Auftrag ohne model. Sonst gibt es keinen Ersatz: Ist das Modell der Sitzung das
    abgewiesene selbst (dann stimmt die Angabe dazu nicht), für diesen Auftrag schon versucht, nicht in der Zuteilung, ohne Kürzel
    (Mythos 5.2) oder an diesem Arbeitsplatz nicht freigeschaltet, ist "modell" null, und "ausweg" sagt, was der Sachbearbeiter tun
    kann. Effort nach den Regeln von effort_fuer. Für die Gegenprüfung: Hat das Modell der Sitzung das Grundmodell der Analysten, ist
    sie darauf nicht unabhängig ("unabhaengig": false), und Grund und erste Zeile sagen das. ``nach``, ``versucht`` und ``analysten``
    kommen als Kennungen (naechstes liest sie mit kennung)."""
    a = z["aufgaben"][aufgabe]
    agent = a.get("art") == "agent"
    sitzung = kennung(z, sitzung) or ""
    kuerzel = alias(z, sitzung)
    vom_kopf = sitzung == a["modell"]            # der Kopf der Agentendatei nennt das Modell der Sitzung schon
    falsche_angabe = sitzung == nach
    if falsche_angabe:
        # Auf dem Modell der Sitzung weist Claude Code keinen Start ab (die Abrechnungsfamilie muss verschieden sein, README «Was
        # Claude Code dazu kann»): Die Angabe zum Modell der Sitzung stimmt nicht. Ein Neustart darauf wäre derselbe Start
        hindernis = (f"Die Sitzung soll auf {name(z, sitzung)} laufen, doch Claude Code wies den Start darauf ab, und auf dem Modell der "
                     "Sitzung weist es keinen Start ab. Die Angabe zum Modell der Sitzung kann nicht stimmen")
    elif sitzung in set(versucht or []):
        hindernis = f"{name(z, sitzung)} ist für diesen Auftrag schon versucht"
    elif sitzung not in (z.get("modelle") or {}):
        hindernis = (f"{name(z, sitzung)} steht nicht in der Zuteilung (.claude/modelle.json), und ein Modell ausserhalb der Rückfallreihe "
                     "verlangt die Führung nicht")
    elif agent and not kuerzel and not vom_kopf:
        hindernis = f"{name(z, sitzung)} ist {NICHT_ANGEBBAR}"
    elif not erlaubt(sitzung, liste):
        hindernis = f"{name(z, sitzung)} ist {NICHT_FREI}"
    else:
        hindernis = None
    wahl = None if hindernis else sitzung
    effort = effort_fuer(z, aufgabe, wahl) if wahl else a["effort"]
    unabhaengig = None
    if a.get("unabhaengig_von") == "analysten":
        fremd = {grundmodell(z, m) for m in analysten or () if m}
        unabhaengig = wahl is not None and grundmodell(z, wahl) not in fremd
    grund = (f"Start auf {name(z, nach)} abgewiesen: Das Modell rechnet Nutzungsguthaben ab, und ohne Rückfrage lässt Claude Code nur "
             f"das Modell der Sitzung ({name(z, sitzung)}) zu")
    aus = {"aufgabe": aufgabe, "titel": a["titel"], "wer": a["wer"], "art": a["art"], "modell": wahl, "name": name(z, wahl) if wahl else None,
           "effort": effort, "zugeteilt": a["modell"], "zugeteilter_effort": a["effort"], "rueckfall": bool(wahl and wahl != a["modell"]),
           "agent_model": kuerzel if agent and wahl and not vom_kopf else None,
           "agent_effort": effort if agent and wahl else None,
           "uebersprungen": [], "nach": nach, "anlass": "guthaben", "sitzung": sitzung,
           **({"unabhaengig": unabhaengig} if unabhaengig is not None else {})}
    if wahl:
        aus["grund"] = grund + ". Neustart darauf" + (f"; {NICHT_UNABHAENGIG}" if unabhaengig is False else "") + "."
        aus["wechsel_zeile"] = f"Modellwechsel: {name(z, nach)} → {name(z, wahl)}. Grund: {aus['grund']}"
    else:
        aus["grund"] = f"{grund}. {hindernis}: kein Ersatz."
        aus["wechsel_zeile"] = None
        pruefen = "prüft mit /model, auf welchem Modell die Sitzung läuft, und stellt sie" if falsche_angabe else "stellt die Sitzung mit /model"
        aus["ausweg"] = (f"Der Sachbearbeiter {pruefen} auf {name(z, nach)} um; dann startet derselbe Auftrag einmal "
                         "neu, wie zuvor verlangt. Sonst kommt der Auftrag als Lücke in den Rapport, mit diesem Grund.")
    return aus


# --------------------------------------------------------------------------- Verlauf und Abbruch lesen

def abbruch_aus_text(text: object, abweisung: bool = True) -> dict | None:
    """Erkennt in der Antwort eines Subagenten die Meldung von Claude Code, dass sein Kontingent erschöpft ist («nutzungslimit») oder
    dass das Konto das Modell nicht nutzen darf («nicht_verfuegbar»), und im Fehler des Agent-Werkzeugs die Abweisung des Starts
    wegen Nutzungsguthaben («guthaben», mit dem Grund in Worten). Nur eine kurze Antwort zählt: Der Subagent hat dann nichts
    anderes mehr gesagt. Andere Abbrüche erkennt nur der Verlauf (verlauf_lesen).

    ``abweisung=False``: Der Text stammt von einem Subagenten, der gearbeitet hat (eine beendete Antwort mit Kennung, sein letztes
    Wort beim Ende). Die Abweisung kommt laut Programm nur als Fehler beim Start, bevor ein Subagent läuft: Zitiert er die Meldung
    (etwa als Auffälligkeit aus einem Forum), ist das keine Abweisung."""
    if not isinstance(text, str) or not text.strip() or len(text.strip()) > KURZ:
        return None
    if abweisung and GUTHABEN_TEXT.search(text):
        return {"art": "guthaben", "meldung": " ".join(text.split())[:300], "grund": GUTHABEN_GRUND}
    art = "nutzungslimit" if LIMIT_TEXT.search(text) else "nicht_verfuegbar" if NICHT_VERFUEGBAR_TEXT.search(text) else None
    return {"art": art, "meldung": " ".join(text.split())[:300]} if art else None


def gesendet_aus_fehler(text: object) -> str | None:
    """Das Modell, das laut dem Fehler des Agent-Werkzeugs an die API ging («… model sent to the API: claude-fable-5-2)»). Nur im Fehler
    «Agent terminated early due to an API error: …», sonst nichts. Das ist ein Beleg, womit der Subagent bis zum Abbruch lief."""
    if not isinstance(text, str) or not API_FEHLER_TEXT.search(text):
        return None
    m = GESENDET_TEXT.search(text)
    return m.group(1)[:120] if m else None


def familie_aus_meldung(z: dict, text: object) -> str | None:
    """Die Modellfamilie, die eine Meldung von Claude Code zum Nutzungslimit nennt: «You've hit your Fable limit · …» ergibt «Fable».
    Nur das erste Wort eines Namens der Zuteilung zählt (Mythos, Fable, Opus, Sonnet): «your session limit» oder «your monthly spend
    limit» nennen kein Modell. Das ist eine Angabe «laut Meldung», schwächer als «verwendet»: Sie nennt eine Familie, keine Kennung,
    und kein Modell hat geantwortet (die Meldung trägt das Modell «<synthetic>», gesehen am 01.12.2026 mit Claude Code 2.1.333)."""
    if not isinstance(text, str) or not LIMIT_TEXT.search(text):
        return None
    familien = {str(d.get("name") or "").split(" ")[0] for d in (z.get("modelle") or {}).values()} - {""}
    for m in re.finditer(r"\byour ([A-Z][A-Za-z]{1,30})(?: [0-9.]{1,6})? limit\b", text):
        if m.group(1) in familien:
            return m.group(1)
    return None


def _art_der_fehlerzeile(e: dict) -> str:
    fehler, api, status = str(e.get("error") or ""), str(e.get("apiError") or ""), e.get("apiErrorStatus")
    if fehler == "rate_limit" or api in ("usage_limit_reached", "rate_limit_error") or status == 429 or "billing" in fehler:
        return "nutzungslimit"
    if status in (403, 404) or fehler in ("model_not_found", "permission_denied") or "not_found" in api:
        return "nicht_verfuegbar"
    if status == 529 or "overloaded" in fehler or "overloaded" in api:
        return "ueberlastet"
    return "fehler"


def verlauf_lesen(pfad: object, grenze: int = 50_000_000) -> dict:
    """Was ein Verlauf von Claude Code (eine JSON-Zeile je Eintrag) über Modell und Effort sagt.

    modelle   die Modelle, die geantwortet haben (message.model), in der Reihenfolge ihres ersten Auftretens
    verlangt  die Modelle, die Claude Code verlangt hat (requestedModel)
    effort    der Effort je Zug, wie Claude Code ihn festhält (effort, perTurnEffort)
    abbruch   endete der Verlauf mit einer Fehlermeldung statt einer Antwort: deren Art und Wortlaut

    Gesehen am 30.11.2026 in Verläufen von Claude Code 2.1.332: requestedModel, effort und perTurnEffort stehen bei jeder Antwort,
    eine Fehlermeldung trägt isApiErrorMessage, error (etwa rate_limit), apiError (etwa usage_limit_reached) und das Modell
    «<synthetic>»."""
    aus = {"modelle": [], "verlangt": [], "effort": [], "abbruch": None}
    if not isinstance(pfad, str) or not pfad:
        return aus
    try:
        with open(os.path.expanduser(pfad), "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - grenze))
            zeilen = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return aus
    letzte = None
    for zeile in zeilen:
        if '"assistant"' not in zeile:
            continue
        try:
            e = json.loads(zeile)
        except ValueError:
            continue
        if not isinstance(e, dict) or e.get("type") != "assistant":
            continue
        letzte = e
        nachricht = e.get("message") if isinstance(e.get("message"), dict) else {}
        modell = nachricht.get("model")
        if isinstance(modell, str) and modell.startswith("claude-") and modell not in aus["modelle"]:
            aus["modelle"].append(modell)
        verlangt = e.get("requestedModel")
        if isinstance(verlangt, str) and verlangt.startswith("claude-") and verlangt not in aus["verlangt"]:
            aus["verlangt"].append(verlangt)
        if not e.get("isApiErrorMessage"):
            for feld in ("perTurnEffort", "effort"):
                wert = e.get(feld)
                if isinstance(wert, str) and wert in EFFORTS and wert not in aus["effort"]:
                    aus["effort"].append(wert)
    if letzte is not None and letzte.get("isApiErrorMessage"):
        nachricht = letzte.get("message") if isinstance(letzte.get("message"), dict) else {}
        text = " ".join(b.get("text", "") for b in nachricht.get("content") or [] if isinstance(b, dict) and isinstance(b.get("text"), str))
        aus["abbruch"] = {"art": _art_der_fehlerzeile(letzte), "meldung": " ".join(text.split())[:300],
                          "fehler": str(letzte.get("apiError") or letzte.get("error") or "")[:80]}
    return aus


# --------------------------------------------------------------------------- Befehlszeile

def _liste(text: str | None) -> list[str]:
    return [t.strip() for t in (text or "").split(",") if t.strip()]


def satz(z: dict, liste: list) -> str:
    """Die Zuteilung in einem Satz, für Einrichtung und Prüfung."""
    p = {x["aufgabe"]: x for x in plan(z, liste)}

    def wer(aufgabe: str) -> str:
        return f"{p[aufgabe]['name']} ({p[aufgabe]['effort']})" if p[aufgabe]["modell"] else "keinem freigeschalteten Modell"
    frei = [name(z, m) for m in z["reihe"] if erlaubt(m, liste)]
    return (f"Führung und Analysten arbeiten auf {wer('fuehrung')}, die Gegenprüfung auf {wer('gegenpruefer')}, Befunde und Rapport auf "
            f"{wer('rapportfuehrer')}. Ist ein Kontingent erschöpft, übernimmt das nächste Modell der Reihe "
            f"{', '.join(frei) if frei else '(keines freigeschaltet)'}.")


def zeigen(z: dict, liste: list, projekt: Path | None = None) -> str:
    zeilen = [f"Rückfallreihe: {' → '.join(name(z, m) for m in z['reihe'])}"]
    for p in plan(z, liste):
        a = z["aufgaben"][p["aufgabe"]]
        stand = (f"{p['name']}, Effort {p['effort']}" if p["modell"] else "kein Modell der Reihe freigeschaltet")
        if p["rueckfall"]:
            stand += f" (zugeteilt: {name(z, a['modell'])}, Effort {a['effort']}; " + \
                     "; ".join(f"{name(z, u['modell'])} {u['grund']}" for u in p["uebersprungen"]) + ")"
        if p.get("unabhaengig") is False:
            stand += " NICHT UNABHÄNGIG: gleiches Grundmodell wie die Analysten"
        zeilen.append(f"  {a['titel']:<22} {a['wer']:<34} {stand}")
    fuehrung = z["aufgaben"].get(FUEHRUNG)
    if fuehrung:
        # Der Kopf des Skills setzt den Effort nur für den ersten Zug der Führung, die Einstellung des Projekts für jeden weiteren
        wert = effort_einstellung(projekt)
        zeilen.append(f"Effort der Führung in jedem Zug: {EFFORT_EINSTELLUNG} {wert} in {EINSTELLUNG_DATEI}" if wert == fuehrung["effort"] else
                      f"ACHTUNG: {EFFORT_EINSTELLUNG} in {EINSTELLUNG_DATEI} ist {wert or 'nicht gesetzt'}, die Zuteilung sagt "
                      f"{fuehrung['effort']}. Nach dem ersten Zug arbeitet die Führung dann mit diesem Wert oder dem Standard von Claude Code.")
    return "\n".join(zeilen)


def _utf8() -> None:
    """Ausgabe in UTF-8, nach derselben Regel wie gateway/plattform.utf8() (dieses Modul bleibt bei der Standardbibliothek).
    Unter Windows schriebe Python in eine Pipe sonst mit der Kodierung des Systems (cp1252): Der Pfeil «→» im Plan liesse das
    Werkzeug abbrechen, und die Ermittlung bekäme keinen Plan (gesehen in der CI unter Windows am 30.11.2026)."""
    for strom in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            strom.reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str]) -> int:
    _utf8()
    p = argparse.ArgumentParser(prog="tools/modelle.py", description=__doc__.split("\n\n")[0])
    unter = p.add_subparsers(dest="befehl", required=True)
    pl = unter.add_parser("plan")
    pl.add_argument("--analysten", default="")
    pl.add_argument("--aufgabe", default="", help="nur der Eintrag dieser Aufgabe, etwa gegenpruefer")
    n = unter.add_parser("naechstes")
    n.add_argument("aufgabe")
    n.add_argument("--nach", required=True)
    n.add_argument("--versucht", default="")
    n.add_argument("--analysten", default="")
    n.add_argument("--sitzung", default="", help="Modell der Sitzung, nach der Abweisung «This model bills usage credits …»")
    unter.add_parser("zeigen")
    a = p.parse_args(argv)
    z = laden()
    liste = freigeschaltet()
    if a.befehl == "plan":
        eintraege = plan(z, liste, _liste(a.analysten) or None)
        if a.aufgabe.strip():
            if a.aufgabe.strip() not in z["aufgaben"]:
                print(f"FEHLER: Aufgabe {a.aufgabe.strip()} unbekannt. Bekannt: {', '.join(z['aufgaben'])}", file=sys.stderr)
                return 2
            print(json.dumps(next(p for p in eintraege if p["aufgabe"] == a.aufgabe.strip()), ensure_ascii=False, indent=1))
        else:
            print(json.dumps({"reihe": z["reihe"], "freigeschaltet": liste or "alle", "plan": eintraege}, ensure_ascii=False, indent=1))
    elif a.befehl == "naechstes":
        if a.aufgabe not in z["aufgaben"]:
            print(f"FEHLER: Aufgabe {a.aufgabe} unbekannt. Bekannt: {', '.join(z['aufgaben'])}", file=sys.stderr)
            return 2
        if a.sitzung.strip() and z["aufgaben"][a.aufgabe].get("art") != "agent":
            print(f"FEHLER: --sitzung gilt nur für Aufgaben, die als Subagent starten. {a.aufgabe} startet nicht über das Agent-Werkzeug.",
                  file=sys.stderr)
            return 2
        print(json.dumps(naechstes(z, a.aufgabe, a.nach, liste, _liste(a.versucht), _liste(a.analysten), a.sitzung.strip() or None),
                         ensure_ascii=False, indent=1))
    else:
        print(zeigen(z, liste))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

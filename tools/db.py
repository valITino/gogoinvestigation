#!/usr/bin/env python3
"""Fall-DB: Fälle für den Abgleich hinterlegen, suchen, Bezüge zeigen, im MISP-Format ausgeben.

    python3 tools/db.py stand                              was in der Fall-DB liegt
    python3 tools/db.py aufnehmen <Fall-ID>                einen Fall aufnehmen oder auf den Stand bringen
    python3 tools/db.py entfernen <Fall-ID>                einen Fall aus der Fall-DB nehmen (nur am Terminal, die Fallakte bleibt)
    python3 tools/db.py neu-aufbauen                       den Suchindex aus den JSON-Dateien neu aufbauen
    python3 tools/db.py suchen <Wert> [--typ TYP]          einen Wert in allen Fällen suchen
    python3 tools/db.py bezuege <Fall-ID>                  Bezüge eines Falls zu allen anderen Fällen
    python3 tools/db.py frist                              wann welcher Fall nach der Frist herauskommt
    python3 tools/db.py misp <Fall-ID> [--vorgang NUMMER [--ersetzen]] [--nach DATEI] [--tlp amber]
                                                           der Fall als MISP-Ereignis (JSON), mit «Case-<Vorgangsnummer>»

Die Fall-DB liegt in db/ im Projekt und bleibt auf diesem Rechner (nicht im Repository):
db/faelle/<Fall-ID>.json je Fall die technischen Indikatoren der Täterseite, db/index.sqlite der Suchindex daraus.
Werte mit einem Platzhalter ([PERSON_01] …) kommen nie hinein und werden nie verglichen.

Frist (Entscheid des Eigentümers vom 02.12.2026): Ein Fall bleibt höchstens 10 Jahre nach seiner letzten Aufnahme in der Fall-DB,
kürzer mit OSINT_FALL_DB_FRIST_JAHRE (ganze Jahre 1 bis 10). Danach nimmt ihn der nächste Zugriff heraus, auch bei ausgeschalteter
Fall-DB, und hält es in db/frist.jsonl fest. Die Fallakte unter faelle/ berührt das nicht.

Vorgangsnummer (Entscheid vom 02.12.2026): Das MISP-Ereignis trägt «Case-<Vorgangsnummer>» (12 Zeichen, Ziffern und A bis Z). Einmal
mit --vorgang mitgegeben, bleibt sie in der Fall-DB gemerkt (nur dort, nicht in der Fallakte). Eine andere ersetzt sie nur mit --ersetzen.

tools/rapport.py nimmt jeden Fall auf, sobald sein Rapport erzeugt ist. Das Gateway gleicht mit fall_bezuege und fall_suche ab,
mit Beleg im Protokoll der Fallakte. Dieses Werkzeug ist für den Sachbearbeiter: Agenten ist es in den Einstellungen verboten,
sie gleichen nur über das Gateway ab. Die Funktionen unten geben Daten zurück, ohne zu drucken: Die Ansicht «Fall-DB» der
bedienbaren Oberfläche verwendet sie (tools/ui/falldb_seite.py: stand, suchen, bezuege, uebersicht).

Ausgeschaltet (OSINT_FALL_DB=aus in .env): «stand» sagt «aus», aufnehmen, suchen, bezuege, neu-aufbauen und misp tun nichts und sagen
weshalb. Was unter db/ liegt, bleibt liegen und wird nicht gelesen, ausser dem Datum der Aufnahme für die Frist. «entfernen» geht weiter,
ebenso die Frist: Daten entfernen ist immer erlaubt.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway import plattform  # noqa: E402

if __name__ == "__main__":
    plattform.start()

from gateway import falldb  # noqa: E402
from gateway.falldb import Fehler  # noqa: E402

# ----- für Ansichten: Funktionen mit klaren Rückgabewerten, ohne Ausgabe

stand = falldb.stand                    # -> {"bereit", "faelle", "indikatoren", "zuletzt_aufgenommen", "volltext", …}
aufnehmen = falldb.aufnehmen            # (Fall-ID) -> {"fall", "indikatoren", "ausgelassen", "neu", "aufgenommen"}
neu_aufbauen = falldb.neu_aufbauen      # () -> {"faelle", "indikatoren", "unlesbar", "volltext"}
suchen = falldb.suchen                  # (Wert, Typ=None) -> {"eingabe", "typen", "treffer": [...], "zahlen", "volltext"}
bezuege = falldb.bezuege_fall           # (Fall-ID) -> {"fall", "verglichen", "ausgelassen", "fall_db", "zahlen", "bezuege": [...]}
misp = falldb.misp_ereignis             # (Fall-ID, tlp=…, vorgang=…) -> {"Event": {...}}
vorgang_merken = falldb.vorgang_merken  # (Fall-ID, Nummer, ersetzen=False) -> {"vorgang", "neu", "ersetzt"}
fristen = falldb.frist_anwenden         # () -> {"frist", "entfernt", "zugriffe_entfernt", "faelle": [{"fall", "aufgenommen", "faellig"}, …]}
liste = falldb.faelle                   # () -> [Fall-ID, …]
uebersicht = falldb.uebersicht          # () -> [{"fall", "titel" (Platzhalter verdeckt), "eroeffnet", "aufgenommen", "rapport", "indikatoren"}, …]


def entfernen(fall_id: str) -> bool:
    """Nimmt einen Fall aus der Fall-DB, ohne Rückfrage. Wer das auslöst, entscheidet der Aufrufer: cmd_entfernen verlangt das
    Terminal, tools/fall.py ruft es beim Löschen eines Falls."""
    return falldb.entfernen(fall_id)


# ----- am Terminal

def _zeile(b: dict) -> str:
    d, h = b["dort"], b["hier"]
    hier = f"{h['id']} {h['typ']} {h['wert']}".strip()
    return (f"  [{falldb.STAERKE_WORT.get(b['staerke'], b['staerke'])}] {hier}  ->  Fall {d['fall']} ({d['titel']}, aufgenommen {d['aufgenommen']})"
            f"{' Entwurf' if d.get('rapport') else ''}: {d['typ']} {d['wert']}, Bewertung dort {d['bewertung']}. {b['art']}")


def _datum(text: object) -> str:
    """«2036-12-02» aus einer Zeit in ISO 8601, sonst «–»."""
    return str(text or "")[:10] or "–"


def _frist_satz(f: dict) -> str:
    return (f"Frist: {f['jahre']} {'Jahr' if f['jahre'] == 1 else 'Jahre'} ab der letzten Aufnahme, danach nimmt die Fall-DB einen Fall von "
            "selbst heraus (samt MISP-Export und gemerkter Vorgangsnummer), ebenso ältere Zeilen des Zugriffsprotokolls.")


def cmd_stand(_: argparse.Namespace) -> int:
    s = falldb.stand()
    if s.get("aus"):        # ausgeschaltet: nichts unter db/ lesen ausser dem Datum der Aufnahme für die Frist, und keinen Fall nennen
        print(f"Fall-DB: aus. {s['grund']}\n  Was unter {falldb.ort()} liegt, bleibt liegen. Einen Fall herausnehmen geht weiter: "
              f"{plattform.PY} tools/db.py entfernen <Fall-ID>\n  {_frist_satz(s['frist'])} Das gilt auch ausgeschaltet."
              + (f"\n  {s['frist']['meldung']}" if s["frist"].get("meldung") else "")
              + (f"\n  {s['frist_fehler']}" if s.get("frist_fehler") else ""))
        return 0
    if not s.get("bereit"):
        print(f"Fall-DB nicht bereit: {s.get('grund')}")
        return 1
    print(f"Fall-DB ({falldb.ort()}): {s['faelle']} Fälle, {s['indikatoren']} Indikatoren, "
          f"zuletzt aufgenommen {s['zuletzt_aufgenommen'] or '–'}, Volltext {'mit FTS5' if s['volltext'] else 'ohne FTS5 (Rückfall)'}.")
    n = s["naechster"]
    print(f"  {_frist_satz(s['frist'])} Als Nächster fällig: "
          + (f"Fall {n['fall']} am {_datum(n['faellig'])} (aufgenommen {_datum(n['aufgenommen'])})." if n else "keiner (die Fall-DB ist leer).")
          + f" Alle Fristen: {plattform.PY} tools/db.py frist")
    if s["frist"].get("meldung"):
        print(f"  {s['frist']['meldung']}")
    for f in falldb.faelle():
        e = falldb.eintrag_lesen(f) or {}
        print(f"  {f:<24} {len(e.get('indikatoren') or []):>4} Indikatoren   aufgenommen {str(e.get('aufgenommen') or '')[:16]}   {e.get('titel') or ''}")
    if s.get("unlesbar"):
        print(f"  Nicht lesbar und deshalb nicht im Index: {', '.join(s['unlesbar'])}")
    return 0


def cmd_frist(_: argparse.Namespace) -> int:
    """Wann welcher Fall nach der Frist herauskommt, der nächste zuerst. Wendet die Frist dabei an. Ausgeschaltet nennt es keinen Fall."""
    if not falldb.eingeschaltet():
        r = falldb.frist_anwenden()
        print(f"Fall-DB: aus. {_frist_satz(r['frist'])} Das gilt auch ausgeschaltet: Jetzt herausgenommen: {len(r['entfernt'])} "
              f"{'Fall' if len(r['entfernt']) == 1 else 'Fälle'}, {r['zugriffe_entfernt']} Zeilen des Zugriffsprotokolls. Welche Fälle wann "
              "fällig werden, zeigt dieser Befehl bei eingeschalteter Fall-DB." + (f"\n  {r['frist']['meldung']}" if r["frist"]["meldung"] else ""))
        return 0
    r = falldb.frist_anwenden()
    print(_frist_satz(r["frist"]) + (f"\n  {r['frist']['meldung']}" if r["frist"]["meldung"] else ""))
    if r["entfernt"] or r["zugriffe_entfernt"]:
        print(f"Eben herausgenommen: {', '.join(r['entfernt']) or 'kein Fall'}; {r['zugriffe_entfernt']} Zeilen des Zugriffsprotokolls "
              f"(festgehalten in {falldb.fristprotokoll()}).")
    if not r["faelle"]:
        print("Die Fall-DB enthält keinen Fall.")
    for x in r["faelle"]:
        print(f"  {x['fall']:<24} aufgenommen {_datum(x['aufgenommen'])}   fällig am {_datum(x['faellig'])}"
              + ("   (Datum der Aufnahme nicht lesbar oder später als die Datei: es gilt die Änderungszeit der Datei)"
                 if x["herkunft"] != "aufgenommen" else ""))
    if r["zugriffe_aelteste"]:
        print(f"Zugriffsprotokoll: älteste Zeile vom {_datum(r['zugriffe_aelteste'])}. Zeilen gehen nach derselben Frist.")
    print("Die Fallakten unter faelle/ berührt die Frist nicht: Ihre Aufbewahrung ist eine eigene Frage (docs/FALL_DB.md, «Frist»).")
    return 0


def cmd_aufnehmen(a: argparse.Namespace) -> int:
    r = falldb.aufnehmen(a.fall)
    aus = ", ".join(f"{n} {falldb.AUSSCHLUSS_WORT.get(g, g)}" for g, n in r["ausgelassen"].items())
    print(f"Fall {r['fall']} {'aufgenommen' if r['neu'] else 'auf den Stand gebracht'}: {r['indikatoren']} Indikatoren"
          + (f". Ausgelassen: {aus}" if aus else "") + ".")
    return 0


def cmd_entfernen(a: argparse.Namespace) -> int:
    if not falldb.drin(a.fall):         # sieht nur nach, ob die Datei da ist: geht auch bei ausgeschalteter Fall-DB
        print(f"Fall {a.fall} steht nicht in der Fall-DB.")
        return 1
    if not plattform.terminal(sys.stdin, sys.stdout):
        raise Fehler("Einen Fall aus der Fall-DB nehmen entscheidet ein Mensch am Terminal. Ohne Terminal wird es nicht angenommen.")
    antwort = input(f"Fall {a.fall} wird aus der Fall-DB genommen. Andere Fälle finden seine Werte danach nicht mehr. Die Fallakte bleibt.\n"
                    f"Zur Bestätigung '{a.fall}' eingeben: ").strip()
    if antwort != a.fall:
        print("Nicht bestätigt. Es wurde nichts geändert.")
        return 2
    entfernen(a.fall)
    print(f"Fall {a.fall} ist nicht mehr in der Fall-DB.")
    return 0


def cmd_neu(_: argparse.Namespace) -> int:
    r = falldb.neu_aufbauen()
    print(f"Index neu aufgebaut: {r['faelle']} Fälle, {r['indikatoren']} Indikatoren, Volltext {'mit FTS5' if r['volltext'] else 'ohne FTS5 (Rückfall)'}."
          + (f" Nicht lesbar: {', '.join(r['unlesbar'])}" if r["unlesbar"] else ""))
    return 1 if r["unlesbar"] else 0


def cmd_suchen(a: argparse.Namespace) -> int:
    r = falldb.suchen(a.wert, a.typ)
    print(f"Gesucht: {r['eingabe']} (als {', '.join(r['typen']) or 'Volltext'}). {len(r['treffer'])} Treffer.")
    for b in r["treffer"]:
        if b["staerke"] == "volltext":
            d = b["dort"]
            print(f"  [enthält] Fall {d['fall']} ({d['titel']}): {d['typ']} {d['wert']}, Bewertung {d['bewertung']}" + (f", Rolle: {d['rolle']}" if d.get("rolle") else ""))
        else:
            print(_zeile(b))
    return 0


def cmd_bezuege(a: argparse.Namespace) -> int:
    r = falldb.bezuege_fall(a.fall)
    z = r["zahlen"]
    print(f"Fall {r['fall']}: {len(r['verglichen'])} Indikatoren verglichen mit {r['fall_db']['andere_faelle']} anderen Fällen. "
          f"Bezüge: {z['stark']} stark, {z['abgeleitet']} abgeleitet, {z['schwach']} schwach (Hinweis).")
    for b in r["bezuege"]:
        print(_zeile(b))
    print("Ein Bezug heisst: Der Wert kam auch im anderen Fall vor. Er sagt nicht, dass dieselbe Person dahintersteht. "
          "Für den Rapport gleicht das Gateway ab (fall_bezuege), mit Beleg.")
    return 0


def cmd_misp(a: argparse.Namespace) -> int:
    if a.ersetzen and not a.vorgang:
        raise Fehler("--ersetzen gilt nur zusammen mit --vorgang <Nummer>: Es ersetzt die gemerkte Vorgangsnummer durch diese.")
    # Zuerst das Ereignis (prüft Form, Konflikt und ob überhaupt eine Nummer da ist), dann merken: Scheitert der Export, bleibt alles, wie es war
    ereignis = falldb.misp_ereignis(a.fall, tlp=a.tlp or plattform.einstellung("OSINT_MISP_TLP", "amber"), vorgang=a.vorgang, ersetzen=a.ersetzen)
    gemerkt = falldb.vorgang_merken(a.fall, a.vorgang, ersetzen=a.ersetzen) if a.vorgang else None
    ziel = Path(a.nach).expanduser() if a.nach else falldb.misp_ablage(a.fall)
    ziel.parent.mkdir(parents=True, exist_ok=True)
    plattform.text_schreiben(ziel, json.dumps(ereignis, ensure_ascii=False, indent=2) + "\n")
    e = ereignis["Event"]
    case = next(x["value"] for x in e["Attribute"] if x["category"] == "Internal reference")
    print(f"MISP-Ereignis geschrieben: {ziel}\n  Vorgang {case}, Ereignis-UUID {e['uuid']}. {len(e['Attribute'])} Attribute (eines davon der Verweis "
          f"auf den Vorgang), davon {sum(1 for x in e['Attribute'] if x['to_ids'])} mit to_ids, Verteilung: nur eigene Organisation, {e['Tag'][0]['name']}.")
    if gemerkt and gemerkt["ersetzt"]:
        print(f"  Vorgangsnummer ersetzt (vorher {falldb.VORGANG_VORSATZ}{gemerkt['ersetzt']}). Ein Ereignis mit der alten Nummer, das schon in "
              "einer MISP-Instanz liegt, bleibt dort: Es hat eine andere UUID.")
    elif gemerkt and gemerkt["neu"]:
        print("  Vorgangsnummer in der Fall-DB gemerkt (nicht in der Fallakte): Spätere Exporte dieses Falls brauchen --vorgang nicht mehr.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Fall-DB: Fälle hinterlegen, suchen, Bezüge zeigen, MISP-Export.",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 1)[1])
    sub = p.add_subparsers(dest="befehl", required=True)
    sub.add_parser("stand", help="was in der Fall-DB liegt").set_defaults(func=cmd_stand)
    x = sub.add_parser("aufnehmen", help="einen Fall aufnehmen oder auf den Stand bringen")
    x.add_argument("fall")
    x.set_defaults(func=cmd_aufnehmen)
    x = sub.add_parser("entfernen", help="einen Fall aus der Fall-DB nehmen (nur am Terminal)")
    x.add_argument("fall")
    x.set_defaults(func=cmd_entfernen)
    sub.add_parser("neu-aufbauen", help="den Suchindex aus den JSON-Dateien neu aufbauen").set_defaults(func=cmd_neu)
    x = sub.add_parser("suchen", help="einen Wert in allen Fällen suchen")
    x.add_argument("wert")
    x.add_argument("--typ", choices=falldb.TYPEN)
    x.set_defaults(func=cmd_suchen)
    x = sub.add_parser("bezuege", help="Bezüge eines Falls zu allen anderen Fällen")
    x.add_argument("fall")
    x.set_defaults(func=cmd_bezuege)
    sub.add_parser("frist", help="wann welcher Fall nach der Frist herauskommt").set_defaults(func=cmd_frist)
    x = sub.add_parser("misp", help="den Fall als MISP-Ereignis ausgeben (JSON)")
    x.add_argument("fall")
    x.add_argument("--vorgang", metavar="NUMMER", help="interne Vorgangsnummer, 12 Zeichen (Ziffern und A bis Z): Das Ereignis trägt "
                                                        "«Case-<NUMMER>». Einmal angegeben, bleibt sie in der Fall-DB gemerkt")
    x.add_argument("--ersetzen", action="store_true", help="eine schon gemerkte, andere Vorgangsnummer durch --vorgang ersetzen")
    x.add_argument("--nach", metavar="DATEI", help="Zieldatei (Vorgabe: db/misp/<Fall-ID>.json)")
    x.add_argument("--tlp", choices=tuple(falldb.TLP), help="TLP-Stufe als Tag (Vorgabe: amber, oder OSINT_MISP_TLP)")
    x.set_defaults(func=cmd_misp)
    a = p.parse_args()
    try:
        return a.func(a)
    except falldb.Ausgeschaltet as e:       # aufnehmen, suchen, bezuege, neu-aufbauen, misp: nichts getan, mit dem Weg zum Einschalten
        print(f"NICHT AUSGEFÜHRT: {e}", file=sys.stderr)
        return 2
    except Fehler as e:
        print(f"FEHLER: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Die Grenzen je Schlüssel als Abschnitt für docs/QUELLEN.md.

Was ein Schlüssel kann und kostet, steht an einer Stelle: im Verzeichnis der Quellen (gateway/quellen.py, Feld ``grenzen``).
Von dort kommen der Satz «haushalt» in fall_status und dieser Abschnitt der Doku. Er steht in docs/QUELLEN.md zwischen den
Marken «kontingente:anfang» und «kontingente:ende». Ein Selbsttest prüft, dass er dort aktuell ist.

    python3 tools/quellen_doku.py               gibt den Abschnitt aus
    python3 tools/quellen_doku.py --schreiben   setzt ihn in docs/QUELLEN.md zwischen die Marken
"""
from __future__ import annotations

import sys
from pathlib import Path

PROJEKT = Path(__file__).resolve().parent.parent
if str(PROJEKT) not in sys.path:
    sys.path.insert(0, str(PROJEKT))

from gateway.quellen import QUELLEN  # noqa: E402

DOKU = PROJEKT / "docs" / "QUELLEN.md"
ANFANG, ENDE = "<!-- kontingente:anfang -->", "<!-- kontingente:ende -->"
ZEILEN = (("Rate", "rate"), ("Kontingent", "kontingent"), ("Kosten je Abfrage", "kosten"), ("Stand sehen", "stand"),
          ("HTTP 429 heisst", "bei_429"), ("Bedingungen des Anbieters", "bedingungen"), ("Beleg", "beleg"))


def _zelle(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def abschnitt() -> str:
    teile: list[str] = []
    for q in QUELLEN:
        if q.grenzen is None:
            continue
        kopf = f"### {q.name}" + (f" (`{q.env}`)" if q.env else " (ohne Schlüssel)")
        werkzeuge = ", ".join(f"`{w}`" for w in q.werkzeuge) or "über gebündelte Werkzeuge (`ip_einordnung`, `krypto_…`)"
        zeilen = [kopf, "", f"Werkzeuge: {werkzeuge}. Für die Ermittlung in einem Satz: {_zelle(q.grenzen.kurz)}", "", "| | |", "|---|---|"]
        zeilen += [f"| {name} | {_zelle(getattr(q.grenzen, feld))} |" for name, feld in ZEILEN]
        teile.append("\n".join(zeilen))
    return "\n\n".join(teile)


def in_doku(datei: Path = DOKU) -> str:
    """Was heute zwischen den Marken steht."""
    text = datei.read_text(encoding="utf-8")
    return text.split(ANFANG)[1].split(ENDE)[0].strip() if ANFANG in text and ENDE in text else ""


def schreiben() -> None:
    text = DOKU.read_text(encoding="utf-8")
    vor, rest = text.split(ANFANG)
    _, nach = rest.split(ENDE)
    DOKU.write_text(f"{vor}{ANFANG}\n{abschnitt()}\n{ENDE}{nach}", encoding="utf-8")


if __name__ == "__main__":
    if "--schreiben" in sys.argv:
        schreiben()
        print(f"Abschnitt in {DOKU.relative_to(PROJEKT)} gesetzt.")
    else:
        print(abschnitt())

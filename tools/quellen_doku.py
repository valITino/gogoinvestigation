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

from gateway.quellen import QUELLEN, abfrage_werkzeuge, kontingent_werkzeuge  # noqa: E402

DOKU = PROJEKT / "docs" / "QUELLEN.md"
ANFANG, ENDE = "<!-- kontingente:anfang -->", "<!-- kontingente:ende -->"
ZEILEN = (("Rate", "rate"), ("Kontingent", "kontingent"), ("Kosten je Abfrage", "kosten"), ("Stand sehen", "stand"),
          ("HTTP 429 heisst", "bei_429"), ("Bedingungen des Anbieters", "bedingungen"), ("Beleg", "beleg"))


def _zelle(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


# Die gebündelten Werkzeuge, die eine Quelle ohne eigenes Werkzeug fragen. Bis zum 29.11.2026 stand bei jeder dieser Quellen
# «(`ip_einordnung`, `krypto_…`)»: ip_einordnung fragt nie Chainabuse, die Werkzeuge krypto_… nie proxycheck.io
GEBUENDELT_IP = ("proxycheck.io", "ipapi.is", "RIPEstat")


def werkzeuge_satz(werkzeuge, name: str = "") -> str:
    """Womit eine Quelle gefragt wird. Hat sie kein eigenes Werkzeug zum Abfragen, fragt sie ein gebündeltes: Das steht auch dann
    da, wenn es für sie ein Werkzeug gibt, das nur den Stand des Kontingents liest (ipapi.is, Etherscan)."""
    if abfrage_werkzeuge(werkzeuge):
        return ", ".join(f"`{w}`" for w in werkzeuge)
    stand = ", ".join(f"`{w}`" for w in kontingent_werkzeuge(werkzeuge))
    womit = "über das gebündelte Werkzeug `ip_einordnung`" if name in GEBUENDELT_IP else "über die gebündelten Werkzeuge `krypto_…`"
    return womit + (f", den Stand des Kontingents liest {stand}" if stand else "")


def abschnitt() -> str:
    teile: list[str] = []
    for q in QUELLEN:
        if q.grenzen is None:
            continue
        kopf = f"### {q.name}" + (f" (`{q.env}`)" if q.env else " (ohne Schlüssel)")
        zeilen = [kopf, "", f"Werkzeuge: {werkzeuge_satz(q.werkzeuge, q.name)}. Für die Ermittlung in einem Satz: {_zelle(q.grenzen.kurz)}", "", "| | |", "|---|---|"]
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

#!/usr/bin/env python3
"""Erfundene Lagen für den Beziehungsgraf des Rapports: von 10 bis 80 Indikatoren, wenige und viele Verbindungen,
ein grosser Zusammenhang, mehrere getrennte Gruppen, viele Indikatoren ohne Verbindung, lange Werte und lange
Beschriftungen. Die Selbsttests prüfen den Graf an diesen Lagen. Wer am Graf arbeitet, kann sie als Seiten ansehen:

    python3 tools/graf_proben.py <Ordner>          schreibt je Lage eine HTML-Datei (in sich geschlossen, ohne Skripte)

Alle Werte sind erfunden: Adressen aus den Bereichen für Dokumentation (RFC 5737), Domains unter .example,
Prüfsummen und Adressen aus einem festen Zufallsgenerator. Gleicher Aufruf, gleiche Lagen.
"""
from __future__ import annotations

import hashlib
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import _html  # noqa: E402
from tools._html import esc, seite  # noqa: E402

WOERTER = ("kundenportal", "rechnung", "paketdienst", "anmeldung", "sicherheit", "konto", "zahlung", "support", "update",
           "verifizierung", "lieferung", "postfach")
GRUPPEN = ("MusterLocker", "BeispielKrypt", "ProbeSpider", "TestBlack", "ErfundenCrew")
ARTEN = ("zeigt auf", "liegt auf", "kontaktiert", "Absenderdomain", "leitet weiter an", "zahlt an", "Leak-Seite von",
         "Zahlungsadresse von", "lädt nach von", "Betreiber?")
ARTEN_LANG = ("verwendet dieselbe Infrastruktur wie", "teilt das TLS-Zertifikat (gleicher Fingerabdruck) mit",
              "wurde laut Rapport Ziff. 4 über diese Adresse angemeldet", "leitet nach dem Klick auf den Link weiter an",
              "liegt beim selben Hosting-Anbieter im selben Netz wie")
BEWERTUNGEN = ("boesartig", "verdaechtig", "unauffaellig", "unbekannt")
SICHERHEITEN = ("hoch", "mittel", "mittel", "tief")
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE32 = "abcdefghijklmnopqrstuvwxyz234567"


def _wert(typ: str, n: int, z: random.Random, lang: bool) -> str:
    wort = WOERTER[n % len(WOERTER)]
    if typ == "ip":
        return f"{('203.0.113', '198.51.100', '192.0.2')[n % 3]}.{(n * 7) % 250 + 3}"
    if typ == "domain":
        return f"{wort}-{n}-sicher-anmelden.example" if lang else f"{wort}-{n}.example"
    if typ == "url":
        return (f"https://{wort}-{n}.example/konto/anmelden/sitzung?ziel=rechnung-{n}&sprache=de&weiter=/kunden/start"
                if lang else f"https://{wort}-{n}.example/login")
    if typ == "hash":
        return hashlib.sha256(f"graf-probe-{n}".encode()).hexdigest()
    if typ == "wallet":
        return "1" + "".join(z.choice(BASE58) for _ in range(33))
    if typ == "email":
        return f"rechnung-{n}@versand-{n % 7}.example"
    if typ == "onion":
        return "".join(z.choice(BASE32) for _ in range(56)) + ".onion"
    if typ == "gruppe":
        return GRUPPEN[n % len(GRUPPEN)]
    if typ == "transaktion":
        return hashlib.sha256(f"graf-zahlung-{n}".encode()).hexdigest()
    return f"@muster_kanal_{n}"


def lage(n: int, gruppen: list[int], extra: int = 0, *, lang: bool = False, nabe: int = 0, seed: int = 1) -> tuple[list[dict], list[dict]]:
    """n Indikatoren. gruppen: Grössen der zusammenhängenden Gruppen (der Rest bleibt ohne Verbindung). Jede Gruppe ist ein
    Baum, dazu kommen `extra` weitere Verbindungen innerhalb der Gruppen. nabe: so viele Blätter hängen an einem Knoten."""
    z = random.Random(seed)
    typen = ("ip", "domain", "url", "hash", "wallet", "email", "onion", "gruppe", "transaktion", "konto", "domain", "ip")
    knoten = []
    for i in range(1, n + 1):
        typ = typen[z.randrange(len(typen))]
        knoten.append({"id": f"I-{i:02d}", "typ": typ, "wert": _wert(typ, i, z, lang), "bewertung": z.choice(BEWERTUNGEN)})
    arten = ARTEN_LANG + ARTEN if lang else ARTEN
    kanten: list[dict] = []
    paare: set[tuple[str, str]] = set()

    def verbinden(a: str, b: str, art: str | None = None) -> None:
        paare.add((min(a, b), max(a, b)))
        kanten.append({"von": a, "nach": b, "art": art or z.choice(arten), "sicherheit": z.choice(SICHERHEITEN),
                       "belege": [f"P-{len(kanten) + 1:04d}"]})

    start = 0
    innere = []          # je Gruppe die Mitglieder, die keine Blätter an der Nabe sind
    for g, groesse in enumerate(gruppen):
        mitglieder = [k["id"] for k in knoten[start:start + groesse]]
        start += groesse
        blaetter = nabe if g == 0 else 0
        for kid in mitglieder[1:1 + blaetter]:       # Blätter an der Nabe: dieselbe Beziehung, dieselbe Richtung
            verbinden(kid, mitglieder[0], "zeigt auf")
        frei = [mitglieder[0]]
        for kid in mitglieder[1 + blaetter:]:        # der Rest als Baum
            ziel = frei[z.randrange(len(frei))]
            if z.random() < 0.5:
                verbinden(kid, ziel)
            else:
                verbinden(ziel, kid)
            frei.append(kid)
        innere.append(frei)
    versuche = 0
    while extra > 0 and versuche < 10000:
        versuche += 1
        frei = z.choice(innere)
        if len(frei) < 3:
            continue
        a, b = z.sample(frei, 2)
        if (min(a, b), max(a, b)) in paare:
            continue
        verbinden(a, b)
        extra -= 1
    return knoten, kanten


def lagen() -> dict[str, tuple[list[dict], list[dict]]]:
    """Die Lagen der Selbsttests, mit Namen."""
    return {
        "10_wenig": lage(10, [10], 0, seed=10),
        "10_viel": lage(10, [10], 14, seed=11),
        "25_gruppen": lage(25, [12, 5, 3, 2], 2, seed=25),
        "25_viel_beschriftet": lage(25, [25], 30, lang=True, seed=26),
        "50_gruppen_ohne": lage(50, [16, 8, 6, 4, 3, 2, 2], 6, seed=50),
        "50_viel": lage(50, [50], 45, seed=51),
        "80_gross": lage(80, [80], 30, nabe=18, seed=80),
        "80_gemischt": lage(80, [26, 12, 9, 6, 4, 3, 2, 2], 12, seed=81),
        "lange_werte": lage(18, [18], 6, lang=True, seed=90),
        "nabe": lage(30, [30], 2, nabe=24, seed=91),
    }


def probeseite(name: str, knoten: list[dict], kanten: list[dict]) -> str:
    """Eine Seite wie Abschnitt 7 des Rapports: Graf, Legende, Liste ohne Verbindung, Tabelle «Verbindungen»."""
    inhalt = (f"<h1>Graf-Probe {esc(name)}</h1><p class='unter'>{len(knoten)} Indikatoren, {len(kanten)} Verbindungen. Erfundene Werte.</p>"
              "<h2>7 Zusammenhänge</h2>" + _html.graf(knoten, kanten) + _html.graf_tabelle(knoten, kanten))
    return seite(f"Graf-Probe {name}", inhalt)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    ziel = Path(argv[0])
    ziel.mkdir(parents=True, exist_ok=True)
    for name, (knoten, kanten) in lagen().items():
        (ziel / f"graf_{name}.html").write_text(probeseite(name, knoten, kanten), encoding="utf-8")
        print(f"graf_{name}.html: {len(knoten)} Indikatoren, {len(kanten)} Verbindungen")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

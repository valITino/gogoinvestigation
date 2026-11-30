"""Gemeinsame Bausteine für Abschlussrapport und Ermittlungsprotokoll: Seitengerüst, Stil und
Diagramme als eingebettetes SVG. Nur Standardbibliothek, keine Schriften oder Skripte von aussen.
Die erzeugten Dateien sind in sich geschlossen und lassen sich aus dem Browser als PDF drucken.
"""
from __future__ import annotations

import html
import math
import re

esc = html.escape


def csv_sicher(zeile: list) -> list:
    """Eine Zeile für eine CSV-Datei, die jemand in einer Tabellenkalkulation öffnet. Beginnt eine Zelle mit =, +, - oder @,
    hält das Programm sie für eine Formel und führt sie aus. Solche Werte kommen aus Fremdinhalten (ein Ziel, ein Kanalname).
    Ein vorangestelltes Hochkomma macht sie zu Text."""
    return [("'" + w) if isinstance(w, str) and w[:1] in ("=", "+", "-", "@", "\t", "\r") else w for w in zeile]

# Farbrollen. Hell und dunkel sind je eigens gewählt, im Druck gilt immer hell.
_HELL = """--flaeche:#fcfcfb;--seite:#f9f9f7;--tinte:#0b0b0b;--tinte-2:#52514e;--gedaempft:#898781;
--raster:#e1e0d9;--achse:#c3c2b7;--rand:rgba(11,11,11,.10);--serie:#2a78d6;--serie-hell:#cde2fb;
--gut:#0ca30c;--warnung:#fab219;--kritisch:#d03b3b;--neutral:#898781;--marke:#fff4cc;
--kat-1:#2a78d6;--kat-2:#eb6834;--kat-3:#1baf7a;"""
_DUNKEL = """--flaeche:#1a1a19;--seite:#0d0d0d;--tinte:#f0efec;--tinte-2:#c3c2b7;--gedaempft:#898781;
--raster:#2c2c2a;--achse:#383835;--rand:rgba(255,255,255,.10);--serie:#3987e5;--serie-hell:#0d366b;
--gut:#0ca30c;--warnung:#fab219;--kritisch:#d03b3b;--neutral:#898781;--marke:#3a3214;
--kat-1:#3987e5;--kat-2:#d95926;--kat-3:#199e70;"""

STIL = f"""
:root{{color-scheme:light dark;{_HELL}}}
@media (prefers-color-scheme:dark){{:root{{{_DUNKEL}}}}}
@media print{{:root{{{_HELL}}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--seite);color:var(--tinte);
  font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:980px;margin:0 auto;padding:32px 28px 64px;background:var(--flaeche);
  border-left:1px solid var(--rand);border-right:1px solid var(--rand);min-height:100vh}}
h1{{font-size:28px;line-height:1.2;margin:0 0 4px;font-weight:650}}
h2{{font-size:20px;margin:44px 0 12px;padding-top:14px;border-top:1px solid var(--raster);font-weight:650}}
h3{{font-size:16px;margin:24px 0 8px;font-weight:650}}
p{{margin:8px 0}} ul,ol{{margin:8px 0;padding-left:22px}} li{{margin:4px 0}}
a{{color:inherit;text-decoration:underline;text-decoration-color:var(--achse);text-underline-offset:2px}}
a:hover{{text-decoration-color:var(--tinte)}}
code,.mono{{font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}}
.unter{{color:var(--tinte-2);margin:0 0 18px}}
.klein{{font-size:13px;color:var(--tinte-2)}}
.banner{{background:var(--marke);border:1px solid var(--rand);border-radius:6px;padding:10px 14px;margin:0 0 20px;font-weight:600}}
.kopf{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:2px 24px;margin:16px 0 8px;
  padding:14px 16px;border:1px solid var(--rand);border-radius:8px;break-inside:avoid}}
.kopf div{{padding:3px 0}} .kopf b{{display:block;font-size:12px;font-weight:600;color:var(--tinte-2)}}
.kacheln{{display:grid;grid-template-columns:repeat(auto-fit,minmax(132px,1fr));gap:12px;margin:14px 0}}
.kachel{{border:1px solid var(--rand);border-radius:8px;padding:12px 14px}}
.kachel .wert{{font-size:28px;font-weight:650;line-height:1.15}}
.kachel .name{{font-size:13px;color:var(--tinte-2)}}
.kachel .zusatz{{font-size:12px;color:var(--gedaempft)}}
table{{border-collapse:collapse;width:100%;margin:10px 0;font-size:13.5px}}
th{{text-align:left;font-weight:600;color:var(--tinte-2);font-size:12px;border-bottom:1px solid var(--achse);padding:6px 10px 6px 0;vertical-align:bottom}}
td{{border-bottom:1px solid var(--raster);padding:7px 10px 7px 0;vertical-align:top}}
td.zahl,th.zahl{{text-align:right;font-variant-numeric:tabular-nums}}
.tabelle-breit{{overflow-x:auto}} .nw{{white-space:nowrap}} td.wert{{min-width:230px}}
table.eintraege{{table-layout:fixed}} .eintrag{{break-inside:avoid}}
.eintrag .haupt td{{border-bottom:0;padding-bottom:3px}} .eintrag .technik td{{padding-top:0;overflow-wrap:anywhere}}
.marke{{display:inline-block;border:1px solid var(--achse);border-radius:999px;padding:0 8px;font-size:12px;
  line-height:20px;white-space:nowrap;color:var(--tinte-2)}}
.punkt{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:-1px}}
.beleg{{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:nowrap}}
.karte{{border:1px solid var(--rand);border-radius:8px;padding:14px 16px;margin:12px 0;break-inside:avoid}}
.karte h3{{margin:0 0 6px}} .karte .zeile{{display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center;margin:8px 0 0}}
.einfach{{border-left:3px solid var(--serie);padding:2px 0 2px 12px;margin:10px 0;color:var(--tinte-2)}}
.einfach b{{color:var(--tinte)}}
.hypothese{{border-style:dashed}}
figure{{margin:16px 0;break-inside:avoid}} figcaption{{font-size:13px;color:var(--tinte-2);margin-top:6px}}
svg{{display:block;max-width:100%;height:auto}}
svg text{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;fill:var(--tinte)}}
svg .zweit{{fill:var(--tinte-2)}} svg .leise{{fill:var(--gedaempft)}}
.legende{{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:var(--tinte-2);margin:8px 0}}
.legende span{{white-space:nowrap}} .graf>.legende{{break-after:avoid}}
.graf-bilder{{display:flex;flex-wrap:wrap;gap:0 32px;align-items:flex-start}}
.graf-bild{{margin:10px 0}}
figcaption.graf-kopf{{margin:0 0 6px}} .graf-kopf b{{color:var(--tinte);font-weight:600}}
.graf-liste{{columns:2 300px;column-gap:28px;list-style:none;padding:0;margin:8px 0;font-size:13.5px}}
.graf-liste li{{break-inside:avoid;margin:0 0 6px}}
table.verbindungen td.zahl{{width:3em}}
.zeitachse{{list-style:none;padding:0;margin:14px 0}}
.zeitachse li{{display:grid;grid-template-columns:170px 18px 1fr;gap:0 10px;margin:0;position:relative}}
.zeitachse time{{font-variant-numeric:tabular-nums;color:var(--tinte-2);font-size:13px;padding-top:1px;text-align:right}}
.zeitachse .spur{{position:relative}}
.zeitachse .spur::before{{content:"";position:absolute;left:8px;top:0;bottom:0;width:1px;background:var(--achse)}}
.zeitachse li:first-child .spur::before{{top:8px}} .zeitachse li:last-child .spur::before{{bottom:calc(100% - 8px)}}
.zeitachse .spur::after{{content:"";position:absolute;left:3px;top:5px;width:10px;height:10px;border-radius:50%;
  background:var(--serie);box-shadow:0 0 0 2px var(--flaeche)}}
.zeitachse .text{{padding-bottom:16px}}
.fuss{{margin-top:48px;padding-top:14px;border-top:1px solid var(--raster);font-size:12.5px;color:var(--tinte-2)}}
@media print{{
  :root{{--flaeche:#fff;--seite:#fff}}
  *{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
  body{{background:#fff;font-size:13.5px}} main{{border:0;max-width:none;padding:0;min-height:0;background:#fff}}
  h2{{break-after:avoid;margin-top:28px}} h3{{break-after:avoid}} tr{{break-inside:avoid}}
  tr:first-child{{break-after:avoid}} thead{{display:table-header-group}}
  a{{text-decoration:none}} .nicht-drucken{{display:none}}}}
@page{{size:A4;margin:16mm 14mm}}
"""


def seite(titel: str, inhalt: str) -> str:
    return (f'<!DOCTYPE html>\n<html lang="de-CH"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(titel)}</title><style>{STIL}</style></head>\n<body><main>\n{inhalt}\n</main></body></html>\n')


def kuerzen(text: str, n: int) -> str:
    t = str(text)
    return t if len(t) <= n else t[: n - 1].rstrip() + "…"


def kachel(wert: object, name: str, zusatz: str = "") -> str:
    z = f'<div class="zusatz">{esc(zusatz)}</div>' if zusatz else ""
    return f'<div class="kachel"><div class="wert">{esc(str(wert))}</div><div class="name">{esc(name)}</div>{z}</div>'


# --------------------------------------------------------------------------- Balkendiagramm

def balken(zeilen: list[dict], *, maximum: float | None = None, beschriftung: str = "",
           breite: int = 760, namensspalte: int = 230) -> str:
    """Waagrechte Balken, ein Wert je Zeile, Wert an der Balkenspitze.

    zeilen: [{"name": str, "wert": float, "anzeige": str, "farbe": css (optional), "hinweis": str (optional)}]
    """
    if not zeilen:
        return ""
    hoehe_zeile, dicke, oben = 30, 14, 6
    wertspalte = 96
    lauf = breite - namensspalte - wertspalte
    hoechst = maximum or max(z["wert"] for z in zeilen) or 1
    hoehe = oben + hoehe_zeile * len(zeilen) + 6
    teile = [f'<svg viewBox="0 0 {breite} {hoehe}" role="img" aria-label="{esc(beschriftung)}">',
             f'<line x1="{namensspalte}" y1="{oben}" x2="{namensspalte}" y2="{hoehe - 6}" stroke="var(--achse)" stroke-width="1"/>']
    for i, z in enumerate(zeilen):
        y = oben + i * hoehe_zeile + (hoehe_zeile - dicke) / 2
        mitte = y + dicke / 2 + 4.5
        w = max(0.0, min(1.0, z["wert"] / hoechst)) * lauf
        farbe = z.get("farbe", "var(--serie)")
        titel = esc(f'{z["name"]}: {z["anzeige"]}' + (f' ({z["hinweis"]})' if z.get("hinweis") else ""))
        teile.append(f'<g><title>{titel}</title>')
        teile.append(f'<text x="{namensspalte - 10}" y="{mitte:.1f}" text-anchor="end" font-size="13">{esc(kuerzen(z["name"], 30))}</text>')
        if w >= 1:
            r = min(4, w)
            x0, x1 = namensspalte, namensspalte + w
            teile.append(f'<path d="M{x0},{y:.1f} H{x1 - r:.1f} Q{x1:.1f},{y:.1f} {x1:.1f},{y + r:.1f} V{y + dicke - r:.1f} '
                         f'Q{x1:.1f},{y + dicke:.1f} {x1 - r:.1f},{y + dicke:.1f} H{x0} Z" fill="{farbe}"/>')
        teile.append(f'<text x="{namensspalte + w + 8:.1f}" y="{mitte:.1f}" font-size="13" class="zweit">{esc(z["anzeige"])}</text>')
        teile.append("</g>")
    teile.append("</svg>")
    return "".join(teile)


# --------------------------------------------------------------------------- Beziehungsgraf
#
# Der Graf muss auf einer A4-Seite lesbar bleiben, auch bei 80 Indikatoren (Paket Y, 30.11.2026). Bis dahin ordnete ein
# Kräfteverfahren alle Knoten in einem Bild von 900 Pixeln Breite an: Ab etwa 20 Indikatoren lagen Knoten, Beschriftungen
# und Linien übereinander, und im Druck schrumpfte die Schrift auf 8.8 Pixel. Jetzt gilt:
# - Jede Gruppe zusammenhängender Indikatoren hat ein eigenes Bild mit Überschrift. Indikatoren ohne Verbindung stehen
#   als Liste darunter. Wird eine Gruppe höher als eine Seite, teilt sie sich (Teil 1, Teil 2 …); Anschlusskarten mit
#   gestricheltem Rahmen zeigen, in welchem Teil es weitergeht. Das Bild schrumpft nie.
# - Anordnung in Schichten um den zentralsten Indikator der Gruppe (Breitensuche ab dem Mittelpunkt). Jede Verbindung
#   führt so höchstens in die nächste Schicht. Ist eine Schicht breiter als die Seite, bricht sie in mehrere Zeilen um;
#   eine Verbindung, die eine Zeile überquert, bekommt dort einen eigenen Durchlass (Verfahren nach Sugiyama). Linien
#   laufen nur in den Bändern zwischen den Zeilen und in den Durchlässen, also nie über eine Karte. Eine Verbindung
#   innerhalb einer Zeile läuft als Bogen im Band darunter.
# - Reihenfolge in der Zeile nach dem Schwerpunkt der Nachbarn (weniger Kreuzungen), Lage über den Nachbarn, ohne
#   dass sich zwei Karten näher kommen als der Mindestabstand.
# - Viele Blätter mit derselben Verbindung zum selben Indikator kommen auf eine Sammelkarte.
# - Beschriftungen liegen im Band, nie auf einer Karte oder einer anderen Beschriftung, möglichst auch nicht über einer
#   fremden Linie. Passt eine nicht, steht die Nummer der Verbindung an der Kante; die Tabelle «Verbindungen» nennt
#   dieselbe Nummer mit Art, Sicherheit und Beleg.
# - Breite höchstens 680 Pixel: Auf A4 (182 mm zwischen den Rändern = 688 Pixel) wird nichts verkleinert, die kleinste
#   Schrift bleibt 11 Pixel. Keine Zufallszahlen und keine Winkelfunktionen in der Anordnung: gleiche Daten, gleiches Bild,
#   auf jedem System.

STATUS = {  # Bewertung -> (Bezeichnung, Farbe, Zeichen im Knoten, Zeichenfarbe)
    "boesartig": ("Bösartig", "var(--kritisch)", "!", "#ffffff"),
    "verdaechtig": ("Verdächtig", "var(--warnung)", "~", "#0b0b0b"),
    "unauffaellig": ("Unauffällig", "var(--gut)", "✓", "#ffffff"),
    "unbekannt": ("Unbekannt", "var(--neutral)", "?", "#ffffff"),
}
TYPEN = {  # Indikatortyp -> (Kurzbezeichnung, Form)
    "ip": ("IP", "kreis"), "domain": ("Domain", "quadrat"), "url": ("URL", "raute"),
    "hash": ("Datei", "sechseck"), "gruppe": ("Gruppe", "dreieck"), "onion": ("Onion", "fuenfeck"),
    "konto": ("Konto", "fuenfeck"), "email": ("E-Mail", "fuenfeck"), "wallet": ("Wallet", "sechseck"),
    "transaktion": ("Zahlung", "raute"), "sonstiges": ("Sonstiges", "fuenfeck"),
}


def _form(form: str, x: float, y: float, r: float, attribute: str) -> str:
    def vieleck(n: int, drehung: float, faktor: float = 1.0) -> str:
        punkte = " ".join(f"{x + r * faktor * math.cos(drehung + 2 * math.pi * i / n):.1f},"
                          f"{y + r * faktor * math.sin(drehung + 2 * math.pi * i / n):.1f}" for i in range(n))
        return f'<polygon points="{punkte}" {attribute}/>'
    if form == "kreis":
        return f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" {attribute}/>'
    if form == "quadrat":
        s = r * 0.9
        return f'<rect x="{x - s:.1f}" y="{y - s:.1f}" width="{2 * s:.1f}" height="{2 * s:.1f}" rx="3" {attribute}/>'
    if form == "raute":
        return vieleck(4, 0, 1.15)
    if form == "sechseck":
        return vieleck(6, 0, 1.08)
    if form == "dreieck":
        return vieleck(3, -math.pi / 2, 1.25)
    return vieleck(5, -math.pi / 2, 1.1)


GRAF_BREITE = 680       # Pixel. A4 hoch mit 14 mm Rand: 182 mm = 688 Pixel, das Bild wird im Druck also nicht verkleinert
GRAF_HOEHE = 840        # Pixel. Ein Bild mit Überschrift passt auf eine Seite (A4 mit 16 mm Rand: 265 mm = 1001 Pixel)
_RAND = 6               # Die kleinste Schrift im Bild ist 11 Pixel (Werte, Beschriftungen, Nummern), Kennungen haben 12
_KARTE_MAX = 155        # breiteste Karte: vier passen nebeneinander
_KARTE_H = 38
_BAND = 50              # Höhe des Bandes zwischen zwei Zeilen
_LUECKE = 16            # zwischen zwei Karten einer Zeile
_DURCHLASS = 8          # Breite, die eine Linie belegt, die eine Zeile überquert
_FREI = 10              # Abstand einer solchen Linie zur nächsten Karte
_SPUR = 8               # Abstand zweier solcher Linien
_BUENDEL_AB = 4         # so viele gleiche Blätter am selben Indikator ergeben eine Sammelkarte, so viele Indikatoren
                        # aus anderen Teilen mit denselben Nachbarn eine Anschlusskarte für alle
_GEMISCHT_AB = 9        # so viele Blätter mit verschiedenen Verbindungen am selben Indikator ergeben eine Sammelkarte
_SAMMEL_MAX = 60        # höchstens so viele Einträge auf einer Sammelkarte
_SAMMEL_ZEILEN = 30     # und höchstens so viele Zeilen: 26 + 30 x 18 = 566 Pixel, die Karte passt auf eine Seite
_ETIKETT_MAX = 176      # längste Beschriftung einer Kante in Pixeln, sonst steht die Nummer
_ART_MAX = 150          # längste Art einer Verbindung auf einer Sammelkarte, länger wird in der Mitte gekürzt
_TEIL_PLATZHALTER = "weiter in Teil 88"
_TEILE_PLATZHALTER = "weiter in Teil 88–88"

# Zeichenbreiten in 1/50 der Schriftgrösse: je Zeichen die breiteste von DejaVu Sans, Inter und FreeSans, gemessen am
# 30.11.2026 in Chromium. Segoe UI (Windows) und San Francisco (macOS) sind schmaler. Andere Zeichen zählen ein Geviert.
_ZEICHEN_NORMAL = {
    14: "ijlîï", 15: "'I", 16: " ,.·‘’", 17: ":;|", 19: "/\\f", 20: "()[]t‹›", 21: "!r", 23: "-", 24: '"', 25: "_`–",
    26: "*“”„", 27: "s", 28: "?z§", 29: "JLckç", 30: "Fvxy", 31: "aeo«°»àâäèéêëôö",
    32: "012356789Ebdghnpqu{}£¥ÈÉßñûü", 33: "$4PT", 34: "KSY€", 35: "ABVXZÀÄ", 36: "R", 37: "C", 38: "HNUÜ", 39: "&DG",
    40: "OQÖ", 41: "w", 42: "#+<=>^~±×÷↑↓", 45: "✓", 46: "M", 48: "←→", 49: "m", 50: "%W©®—…™", 51: "@",
}
_ZEICHEN_FETT = {
    17: "'", 18: " ijlîï", 19: ",.I|·‘’", 20: "/:;\\", 22: "f‹›", 23: "!()[]", 24: "-t", 25: "_`r–", 28: '"*', 30: "Jcsz§ç",
    31: "?°", 32: "L", 33: "vxy“”„", 34: "aek«»àâäèéêë", 35: "$0123456789EFTo£¥ÈÉôö€", 36: "bdghnpqu{}ßñûü",
    37: "CPSYZ", 39: "ABKRVXÀÄ", 41: "UÜ", 42: "#+<=>DGHN^~±×÷", 43: "OQÖ", 44: "&", 45: "✓", 46: "↑↓", 47: "w", 49: "←→",
    50: "M©®—™", 51: "%@…", 53: "m", 56: "W",
}
_ZB_N = {z: s for s, zeichen in _ZEICHEN_NORMAL.items() for z in zeichen}
_ZB_F = {z: s for s, zeichen in _ZEICHEN_FETT.items() for z in zeichen}


def _mittel(werte: list[float]) -> float:
    """Mittelwert, in jeder Python-Version auf das Bit gleich: math.fsum rundet exakt. sum() rechnet Gleitkommazahlen seit
    Python 3.12 anders als vorher (mit Ausgleich der Rundungsfehler), das Bild hinge sonst an der Version."""
    return math.fsum(werte) / len(werte)


def textbreite(text: object, groesse: float, fett: bool = False) -> float:
    """Breite eines Textes in Pixeln, sicher geschätzt (eher zu breit als zu schmal)."""
    tabelle, sonst = (_ZB_F, 54) if fett else (_ZB_N, 50)
    return sum(tabelle.get(z, sonst) for z in str(text)) * groesse / 50


def _passend(text: object, groesse: float, breite: float, fett: bool = False) -> str:
    """Kürzt in der Mitte, bis der Text in die Breite passt: Anfang und Ende einer Adresse bleiben lesbar."""
    t = str(text)
    if textbreite(t, groesse, fett) <= breite:
        return t

    def stueck(k: int) -> str:
        vorn = (k * 11 + 19) // 20          # gut die Hälfte vorn, der Rest vom Ende
        return t[:vorn] + "…" + (t[len(t) - (k - vorn):] if k > vorn else "")
    tief, hoch = 0, len(t) - 1
    while tief < hoch:
        mitte = (tief + hoch + 1) // 2
        if textbreite(stueck(mitte), groesse, fett) <= breite:
            tief = mitte
        else:
            hoch = mitte - 1
    return stueck(tief)


def _nat(text: object) -> tuple:
    """Natürliche Reihenfolge: I-2 vor I-10."""
    return tuple(int(t) if i % 2 else t for i, t in enumerate(re.split(r"(\d+)", str(text))))


def _nummern_text(nummern: list[int]) -> str:
    """3, 4 oder 14–31: Nummern der Verbindungen, Folgen ab drei zusammengefasst."""
    teile, i = [], 0
    while i < len(nummern):
        j = i
        while j + 1 < len(nummern) and nummern[j + 1] == nummern[j] + 1:
            j += 1
        teile.append(f"{nummern[i]}–{nummern[j]}" if j - i >= 2 else ", ".join(str(n) for n in nummern[i:j + 1]))
        i = j + 1
    return ", ".join(teile)


class _Karte:
    """Ein Kästchen im Bild: ein Indikator, eine Sammelkarte oder eine Anschlusskarte (ein Indikator aus einem anderen
    Teil, oder mehrere mit denselben Nachbarn)."""
    __slots__ = ("id", "art", "w", "h", "zeile1", "zeile2", "knoten", "mitglieder", "eintraege", "spalten", "spaltenbreite",
                 "quelle", "nummern", "arten", "nummernbreite", "textbreite", "titel", "unsicher")

    def __init__(self, id_: str, art: str, w: float, h: float, zeile1: str, zeile2: str = "", knoten: dict | None = None):
        self.id, self.art, self.w, self.h, self.zeile1, self.zeile2, self.knoten = id_, art, w, h, zeile1, zeile2, knoten
        self.mitglieder: list[dict] = []
        self.eintraege: list[str] = []
        self.spalten, self.spaltenbreite = 1, 0.0
        self.quelle: _Karte | None = None
        self.nummern: list[str] = []          # Sammelkarte: Nummer der Verbindung je Eintrag, wenn die Linie keine Art trägt
        self.arten: list[str] = []            # Sammelkarte mit verschiedenen Verbindungen: Art je Eintrag
        self.nummernbreite, self.textbreite = 0.0, 0.0
        self.titel = ""
        self.unsicher: list[bool] = []


def _ohne_schema(k: dict) -> str:
    wert = str(k.get("wert", ""))
    return re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", wert) if k.get("typ") == "url" else wert


def _wert_kurz(k: dict, breite: float) -> str:
    """Der Wert eines Indikators für eine Karte: bei einer URL ohne «https://», in der Mitte gekürzt. Der volle Wert steht
    im Tooltip des Bildes und in den Tabellen des Rapports."""
    wert = _ohne_schema(k)
    endung = re.search(r"\.[A-Za-z0-9-]{1,9}$", wert) if k.get("typ") in ("domain", "email", "onion") else None
    if endung and textbreite(wert, 11) > breite:
        # Bei Domain, E-Mail und Onion bleibt die Endung ganz (.ch, .example, .onion), gekürzt wird vor ihr
        stamm, ende = wert[:endung.start()], "…" + endung.group(0)
        n = len(stamm)
        while n > 0 and textbreite(stamm[:n] + ende, 11) > breite:
            n -= 1
        if n >= 4:
            return stamm[:n] + ende
    return _passend(wert, 11, breite)


def _hinten(text: str, breite: float) -> str:
    """So viel vom Ende eines Textes, wie in die Breite passt, mit «…» davor."""
    if textbreite(text, 11) <= breite:
        return text
    n = len(text)
    while n > 1 and textbreite("…" + text[len(text) - n:], 11) > breite:
        n -= 1
    return "…" + text[len(text) - n:]


def _kurzformen(knoten: list[dict], breite: float) -> dict[str, str]:
    """Die Kurzform des Wertes je Indikator. Ergeben verschiedene Werte dieselbe Kurzform (etwa
    rechnung@kundenportal-sicher.example und rechnung-portal.example beide «rechnun….example»), wird bei ihnen anders
    gekürzt, bis sie sich unterscheiden: in der Mitte, bis zum Ende des Wortes, in dem sie sich unterscheiden, ab kurz vor
    dieser Stelle, oder vom Ende her."""
    kurz = {str(k["id"]): _wert_kurz(k, breite) for k in knoten}
    voll = {str(k["id"]): _ohne_schema(k) for k in knoten}
    nach_kurz: dict[str, list[str]] = {}
    for i in sorted(kurz, key=_nat):
        nach_kurz.setdefault(kurz[i], []).append(i)
    for form, ids in nach_kurz.items():
        werte = {voll[i] for i in ids}
        if len(werte) < 2:
            continue
        gleich = 0          # Länge des gemeinsamen Anfangs
        while all(len(w) > gleich for w in werte) and len({w[gleich] for w in werte}) == 1:
            gleich += 1
        ab = max(0, gleich - 3)
        andere = {kurz[j] for j in kurz if j not in ids}

        def kopf_ende(w: str) -> str:
            """Der Anfang bis zum Ende des Wortes, in dem sich die Werte unterscheiden, dann so viel vom Ende, wie passt:
            umleitung-12…/weiter statt umleitung-…/weiter."""
            if textbreite(w, 11) <= breite:
                return w
            q = gleich
            while q < len(w) and w[q].isalnum():
                q += 1
            q = max(q, min(gleich + 1, len(w)))
            kopf = w[:q] if textbreite(w[:q] + "…", 11) <= breite - 24 else "…" + w[max(0, q - 8):q]
            ende = w[q:]
            n = len(ende)
            while n > 0 and textbreite(kopf + "…" + ende[len(ende) - n:], 11) > breite:
                n -= 1
            return kopf + "…" + ende[len(ende) - n:] if n else _passend(kopf, 11, breite)
        def sichtbar(w: str, form: str) -> bool:
            """Die Kurzform zeigt die Stelle, an der sich die Werte unterscheiden, mit zwei Zeichen davor: «rechnung…xample»
            und «rechnung-…xample» zählen nicht als verschieden, «…ung@kunden…» und «…ung-portal…» schon."""
            if gleich >= len(w):
                return True
            n = 1 if w[gleich].isalnum() else 2
            return w[max(0, gleich - 2):gleich + n] in form
        for weise in (lambda w: _passend(w, 11, breite), kopf_ende,
                      lambda w: ("…" if ab else "") + _passend(w[ab:], 11, breite - (textbreite("…", 11) if ab else 0)),
                      lambda w: _hinten(w, breite)):
            neu = {i: weise(voll[i]) for i in ids}
            if (len(set(neu.values())) == len(werte) and not (set(neu.values()) & andere)
                    and all(sichtbar(voll[i], neu[i]) for i in ids)):
                kurz.update(neu)
                break
    return kurz


def _karte_knoten(k: dict, wert: str | None = None) -> _Karte:
    kurz, _ = TYPEN.get(k.get("typ") or "sonstiges", TYPEN["sonstiges"])
    zeile1 = _passend(f'{k["id"]} · {kurz}', 12, _KARTE_MAX - 42, True)
    zeile2 = wert if wert is not None else _wert_kurz(k, _KARTE_MAX - 42)
    w = max(90.0, 33 + max(textbreite(zeile1, 12, True), textbreite(zeile2, 11)) + 9)
    return _Karte(str(k["id"]), "knoten", w, _KARTE_H, zeile1, zeile2, k)


_SAMMEL_PLATZ = 460 - 16           # schmaler als die Seite: Linien zu anderen Karten finden daneben Platz


def _sammel_masse(mitglieder: list[dict], kurz: dict[str, str], nummern: list[str], arten: list[str]) -> tuple[list[str], float, float, float, int]:
    """Einträge, Breite der Nummern, des Textes und einer Spalte, Zahl der Spalten einer Sammelkarte."""
    eintraege = [f'{m["id"]} · {kurz[str(m["id"])]}' for m in mitglieder]
    text = max(textbreite(e, 11) for e in eintraege)
    nr = max((max(16.0, textbreite(n, 11, True) + 9) for n in nummern), default=0.0)
    spaltenbreite = (nr + 4 if nummern else 0) + 18 + text + (12 + max(textbreite(a, 11) for a in arten) if arten else 0) + 2
    spalten = max(1, min(len(mitglieder), 3, int((_SAMMEL_PLATZ + 14) // (spaltenbreite + 14))))
    return eintraege, nr, text, spaltenbreite, spalten


def _karte_sammel(id_: str, mitglieder: list[dict], kurz: dict[str, str], nummern: list[str] | None = None,
                  arten: list[str] | None = None, mehrere: bool = False, unsicher: list[bool] | None = None) -> _Karte:
    """Sammelkarte: mehrere Indikatoren mit je einer Verbindung zum selben Indikator (mehrere: zu denselben Indikatoren).
    Trägt die Linie keine Art, steht an jedem Eintrag die Nummer seiner Verbindung; bei verschiedenen Verbindungen dazu ihre
    Art. unsicher: je Eintrag, ob seine Verbindung unsicher ist (die Nummer bekommt einen gestrichelten Rahmen)."""
    nummern, arten = nummern or [], arten or []
    eintraege, nr, text, spaltenbreite, spalten = _sammel_masse(mitglieder, kurz, nummern, arten)
    zeilen = -(-len(mitglieder) // spalten)
    kopf = f"{len(mitglieder)} Indikatoren, " + ("verschiedene Verbindungen" if arten else "gleiche Verbindungen" if mehrere else "gleiche Verbindung")
    w = max(16 + spalten * spaltenbreite + (spalten - 1) * 14, 16 + textbreite(kopf, 12, True))
    karte = _Karte(id_, "sammel", w, 26 + zeilen * 18, kopf)
    karte.mitglieder, karte.eintraege, karte.spalten, karte.spaltenbreite = mitglieder, eintraege, spalten, spaltenbreite
    karte.nummern, karte.arten, karte.nummernbreite, karte.textbreite = nummern, arten, nr, text
    karte.unsicher = unsicher or [False] * len(mitglieder)
    return karte


def _karte_anschluss(quelle: _Karte, teil: int | None) -> _Karte:
    sammel = quelle.art == "sammel"
    zeile1 = f"{len(quelle.mitglieder)} Indikatoren" if sammel else _passend(quelle.zeile1, 12, _KARTE_MAX - 42, True)
    zeile2 = f"weiter in Teil {teil}" if teil else _TEIL_PLATZHALTER
    w = max(90.0, 33 + max(textbreite(zeile1, 12, True), textbreite(_TEIL_PLATZHALTER, 11), textbreite(zeile2, 11)) + 9)
    karte = _Karte("anschluss:" + quelle.id, "anschluss", w, _KARTE_H, zeile1, zeile2, quelle.knoten)
    karte.quelle = quelle
    if sammel:          # Tooltip: die Kennungen der Sammelkarte
        karte.titel = f"→ {', '.join(m['id'] for m in quelle.mitglieder)} · {zeile2}"
    return karte


def _karte_anschluss_alle(id_: str, quellen: list[_Karte], teile: list[int] | None) -> _Karte:
    """Eine Anschlusskarte für mehrere Indikatoren aus anderen Teilen, die mit denselben Karten dieses Teils verbunden sind:
    «17 Indikatoren, weiter in Teil 2–4» statt 17 Karten."""
    ids = [m["id"] for q in quellen for m in (q.mitglieder if q.art == "sammel" else [q.knoten])]
    zeile1 = f"{len(ids)} Indikatoren"
    if teile:
        t = sorted(set(teile))
        zeile2 = f"weiter in Teil {_nummern_text(t)}"
        if textbreite(zeile2, 11) > textbreite(_TEILE_PLATZHALTER, 11):
            zeile2 = f"weiter in {len(t)} Teilen"
    else:
        zeile2 = _TEILE_PLATZHALTER
    w = max(90.0, 33 + max(textbreite(zeile1, 12, True), textbreite(_TEILE_PLATZHALTER, 11), textbreite(zeile2, 11)) + 9)
    karte = _Karte(id_, "anschluss", w, _KARTE_H, zeile1, zeile2)
    karte.titel = f"→ {', '.join(ids)} · {zeile2}"
    return karte


class _Verbindung:
    """Eine Linie im Bild zwischen zwei Karten. Sie trägt eine Beziehung oder mehrere (zwischen denselben Indikatoren,
    alle Beziehungen einer Sammelkarte oder einer Anschlusskarte für mehrere). nabe: bei einer Linie zu einer Sammelkarte
    oder Anschlusskarte für mehrere der Indikator am anderen Ende. ohne_marke: Die Linie trägt keine Beschriftung, weil die
    Nummern an den Einträgen der Sammelkarte stehen oder in den anderen Teilen."""
    __slots__ = ("a", "b", "nummern", "texte", "spitzen", "tief", "titel", "ids", "bogen", "kette", "nabe", "ohne_marke")

    def __init__(self, a: str, b: str, nummern: list[int], texte: list[str], spitzen: list[str], tief: bool, titel: str, ids: list[str],
                 nabe: str | None = None, ohne_marke: bool = False):
        self.a, self.b, self.nummern, self.texte, self.spitzen, self.tief, self.titel, self.ids = a, b, nummern, texte, spitzen, tief, titel, ids
        self.nabe, self.ohne_marke = nabe, ohne_marke
        self.bogen = False
        self.kette: list[_Glied] = []

    def kopie(self, alt: str | None = None, neu: str | None = None) -> "_Verbindung":
        def tausch(x: str) -> str:
            return neu if x == alt else x
        return _Verbindung(tausch(self.a), tausch(self.b), self.nummern, self.texte, [tausch(s) for s in self.spitzen],
                           self.tief, self.titel, self.ids, self.nabe, self.ohne_marke)

    def andere(self, x: str) -> str:
        return self.b if x == self.a else self.a


class _Glied:
    """Ein Platz in einer Zeile: eine Karte oder der Durchlass einer Linie."""
    __slots__ = ("karte", "w", "x", "zeile", "oben", "unten", "pos")

    def __init__(self, karte: _Karte | None, zeile: int):
        self.karte, self.zeile = karte, zeile
        self.w = karte.w if karte else _DURCHLASS
        self.x, self.pos = 0.0, 0.0
        self.oben: list[_Glied] = []
        self.unten: list[_Glied] = []


def _nachbarn(ids: list[str], verbindungen: list[_Verbindung]) -> dict[str, list[str]]:
    nb: dict[str, list[str]] = {i: [] for i in ids}
    for v in verbindungen:
        if v.a in nb and v.b in nb:
            nb[v.a].append(v.b)
            nb[v.b].append(v.a)
    for i in nb:
        nb[i].sort(key=_nat)
    return nb


def _bfs(start: str, nb: dict[str, list[str]], drin: set | None = None) -> tuple[dict[str, int], list[str]]:
    abstand, reihe, i = {start: 0}, [start], 0
    while i < len(reihe):
        v = reihe[i]
        i += 1
        for w in nb[v]:
            if w not in abstand and (drin is None or w in drin):
                abstand[w] = abstand[v] + 1
                reihe.append(w)
    return abstand, reihe


def _mitte(ids: list[str], nb: dict[str, list[str]], drin: set, ausser: set = frozenset()) -> str:
    """Der zentralste Indikator: kleinster grösster Abstand zu allen anderen, dann die meisten Verbindungen. Eine Sammelkarte
    zählt einen Schritt weiter weg: Oben steht lieber ein Indikator als eine Liste."""
    beste = None
    for c in sorted(ids, key=_nat):
        if c in ausser:
            continue
        abstand, _ = _bfs(c, nb, drin)
        sammel = c.startswith("sammel:")
        schluessel = (max(abstand.values()) + sammel, sammel, -sum(1 for w in nb[c] if w in drin), _nat(c))
        if beste is None or schluessel < beste[0]:
            beste = (schluessel, c)
    return beste[1] if beste else sorted(ids, key=_nat)[0]


def _gruppe(gruppe: list[str], info: dict, nb: dict, paare: dict, kanten: list[dict]) -> tuple[dict[str, _Karte], list[_Verbindung]]:
    """Karten und Linien einer Gruppe zusammenhängender Indikatoren, Blätter mit gleicher Verbindung gebündelt."""
    drin = set(gruppe)

    def paar(a: str, b: str) -> tuple[str, str]:
        return (a, b) if _nat(a) <= _nat(b) else (b, a)

    def art(nr: int) -> str:
        return str(kanten[nr - 1].get("art") or "").strip()

    def satz(nr: int) -> str:
        return f'{kanten[nr - 1]["von"]} {art(nr) or "verbunden mit"} {kanten[nr - 1]["nach"]}'
    # Blätter: Indikatoren mit genau einer Beziehung, zu einem Indikator, der weitere Nachbarn hat
    blaetter: dict[tuple, list[str]] = {}
    for v in gruppe:
        if len(nb[v]) != 1 or len(nb[nb[v][0]]) == 1:
            continue
        nabe = nb[v][0]
        nummern = paare[paar(v, nabe)]
        if len(nummern) == 1:
            k = kanten[nummern[0] - 1]
            blaetter.setdefault((nabe, str(k.get("von")) == v, art(nummern[0]), k.get("sicherheit") == "tief"), []).append(v)
    # Zuerst Blätter mit gleicher Verbindung (ab _BUENDEL_AB), dann die übrigen Blätter derselben Nabe in derselben Richtung
    # und Sicherheit mit verschiedenen Verbindungen (ab _GEMISCHT_AB). Eine Nabe mit 40 verschiedenen Verbindungen wird so
    # eine Karte mit 40 Einträgen statt 40 Linien, die das Bild über mehrere Seiten treiben.
    buendel: list[tuple[list[tuple], list[str], bool]] = []          # (Naben mit Richtung, Art, Sicherheit), Mitglieder, gemischt
    rest: dict[tuple, list[str]] = {}
    for (nabe, zur_nabe, text, tief), alle in blaetter.items():
        if len(alle) >= _BUENDEL_AB:
            buendel.append(([(nabe, zur_nabe, text, tief)], alle, False))
        else:
            rest.setdefault((nabe, zur_nabe), []).extend(alle)

    def unsicher(m: str, nabe: str) -> bool:
        return kanten[paare[paar(m, nabe)][0] - 1].get("sicherheit") == "tief"
    for (nabe, zur_nabe), alle in rest.items():
        # Sicherheit gemischt: Die Linie ist nur gestrichelt, wenn alle unsicher sind, sonst zeigt es die Nummer am Eintrag
        if len(alle) >= _GEMISCHT_AB:
            buendel.append(([(nabe, zur_nabe, None, all(unsicher(m, nabe) for m in alle))], sorted(alle, key=_nat), True))
    # Dann Indikatoren mit denselben Nachbarn und je derselben Verbindung zu jedem (etwa zwölf Domains, die drei Adressen
    # nutzen): eine Sammelkarte, von jedem Nachbarn eine Linie, statt zwölf Karten mit je drei Linien. Die grösste Gruppe
    # zuerst; ihre Nachbarn bleiben eigene Karten.
    gebunden = {m for _, alle, _ in buendel for m in alle}
    fest = {n[0] for naben, _, _ in buendel for n in naben}
    gleiche: dict[tuple, list[str]] = {}
    for v in gruppe:
        if len(nb[v]) < 2 or any(len(paare[paar(v, n)]) != 1 for n in nb[v]):
            continue
        zeichen = []
        for n in nb[v]:
            k = kanten[paare[paar(v, n)][0] - 1]
            zeichen.append((n, str(k.get("von")) == v, art(paare[paar(v, n)][0]), k.get("sicherheit") == "tief"))
        gleiche.setdefault(tuple(zeichen), []).append(v)
    for naben, alle in sorted(gleiche.items(), key=lambda e: (-len(e[1]), _nat(e[1][0]))):
        if len(alle) < _BUENDEL_AB or any(n[0] in gebunden for n in naben) or any(m in fest for m in alle):
            continue
        buendel.append((list(naben), alle, False))
        gebunden.update(alle)
        fest.update(n[0] for n in naben)
    kurz_karte = _kurzformen([info[v] for v in gruppe], _KARTE_MAX - 42)
    kurz_eintrag = _kurzformen([info[v] for v in gruppe], 130)
    gebuendelt: dict[str, str] = {}
    sammel = []
    je_nabe: dict[str, int] = {}
    for naben, alle, gemischt in buendel:
        mit_nummer = gemischt or any(not n[2] or textbreite(n[2], 11) > _ETIKETT_MAX for n in naben)
        nummern_von = {m: _nummern_text(sorted(paare[paar(m, n[0])][0] for n in naben)) for m in alle}
        arten_von = {m: _passend(art(paare[paar(m, naben[0][0])][0]) or "verbunden mit", 11, _ART_MAX) for m in alle} if gemischt else {}
        _, _, _, _, spalten = _sammel_masse([info[m] for m in alle], kurz_eintrag, list(nummern_von.values()) if mit_nummer else [],
                                            list(arten_von.values()))
        je_karte = min(_SAMMEL_MAX, _SAMMEL_ZEILEN * spalten)          # jede Karte passt auf eine Seite
        name = "+".join(n[0] for n in naben)
        for start in range(0, len(alle), je_karte):
            mitglieder = alle[start:start + je_karte]
            je_nabe[name] = je_nabe.get(name, 0) + 1
            sid = f"sammel:{name}:{je_nabe[name]}"
            for m in mitglieder:
                gebuendelt[m] = sid
            sammel.append((sid, naben, mitglieder, mit_nummer, [nummern_von[m] for m in mitglieder] if mit_nummer else [],
                           [arten_von[m] for m in mitglieder] if gemischt else [],
                           [all(unsicher(m, n[0]) for n in naben) for m in mitglieder] if mit_nummer else []))
    karten = {v: _karte_knoten(info[v], kurz_karte[v]) for v in gruppe if v not in gebuendelt}
    verbindungen = []
    for (a, b), nummern in paare.items():
        if a in drin and a not in gebuendelt and b not in gebuendelt:
            verbindungen.append(_Verbindung(a, b, nummern, [art(n) for n in nummern], sorted({str(kanten[n - 1]["nach"]) for n in nummern}, key=_nat),
                                            all(kanten[n - 1].get("sicherheit") == "tief" for n in nummern), "; ".join(satz(n) for n in nummern), [a, b]))
    for sid, naben, mitglieder, mit_nummer, nummern_text, arten, tief_je in sammel:
        karten[sid] = _karte_sammel(sid, [info[m] for m in mitglieder], kurz_eintrag, nummern_text, arten, len(naben) > 1, tief_je)
        namen = ", ".join(mitglieder)
        for nabe, zur_nabe, text, tief in naben:
            nummern = sorted(paare[paar(m, nabe)][0] for m in mitglieder)
            if arten:
                titel = "; ".join(satz(n) for n in nummern)
                texte = [art(n) for n in nummern]
            else:
                titel = f"{namen}: je {text or 'verbunden mit'} {nabe}" if zur_nabe else f"{nabe} {text or 'verbunden mit'}: {namen}"
                texte = [text]
            verbindungen.append(_Verbindung(nabe, sid, nummern, texte, [nabe] if zur_nabe else [sid], tief, titel, mitglieder + [nabe],
                                            nabe=nabe, ohne_marke=mit_nummer))
    verbindungen.sort(key=lambda v: v.nummern[0])
    return karten, verbindungen


def _baum_teilen(menge: list[str], nb: dict, gewicht: dict[str, float], grenze: float) -> list[list[str]]:
    """Teilt eine zusammenhängende Menge entlang eines Baums der Breitensuche in Stücke von höchstens `grenze` Gewicht.
    Abgetrennt werden zuerst die schwersten Äste. Äste, die am selben Indikator abgetrennt werden, kommen zusammen in
    möglichst wenige Stücke (der Indikator steht dort als Anschlusskarte über ihnen): Eine Nabe mit 40 Ästen ergibt so
    einige Teile mit je mehreren Ästen, nicht 40 Teile mit je einem."""
    drin = set(menge)
    _, erste = _bfs(sorted(menge, key=_nat)[0], nb, drin)
    if len(erste) < len(menge):          # nicht zusammenhängend (ein Teil aus Ästen derselben Nabe): je Zusammenhang
        uebrig = [w for w in menge if w not in set(erste)]
        return _baum_teilen(erste, nb, gewicht, grenze) + _baum_teilen(uebrig, nb, gewicht, grenze)
    wurzel = _mitte(menge, nb, drin)
    eltern, reihe, i = {wurzel: ""}, [wurzel], 0
    while i < len(reihe):
        v = reihe[i]
        i += 1
        for w in nb[v]:
            if w in drin and w not in eltern:
                eltern[w] = v
                reihe.append(w)
    kinder: dict[str, list[str]] = {v: [] for v in reihe}
    for v in reihe[1:]:
        kinder[eltern[v]].append(v)
    summe: dict[str, float] = {}
    ab: set[str] = set()
    for v in reversed(reihe):
        summe[v] = gewicht[v] + math.fsum(summe[c] for c in kinder[v] if c not in ab)
        while summe[v] > grenze:
            frei = [c for c in kinder[v] if c not in ab]
            if not frei:
                break
            c = min(frei, key=lambda c: (-summe[c], _nat(c)))
            ab.add(c)
            summe[v] -= summe[c]

    def ast(w: str) -> list[str]:
        s, j = [w], 0
        while j < len(s):
            s.extend(c for c in kinder[s[j]] if c not in ab)
            j += 1
        return s
    stuecke = [ast(wurzel)]
    for v in reihe:
        behaelter: list[list] = []          # [Gewicht, Äste]: die schwersten zuerst, jeder in den ersten, in den er passt
        for c in sorted((c for c in kinder[v] if c in ab), key=lambda c: (-summe[c], _nat(c))):
            for b in behaelter:
                if b[0] + summe[c] <= grenze:
                    b[0] += summe[c]
                    b[1].append(c)
                    break
            else:
                behaelter.append([summe[c], [c]])
        for _, aeste in behaelter:
            stuecke.append([w for c in sorted(aeste, key=_nat) for w in ast(c)])
    return stuecke


def _teilen(ids_in: list[str], karten: dict[str, _Karte], verbindungen: list[_Verbindung], einzeln: frozenset = frozenset(),
            zwingen: bool = False) -> list[list[str]]:
    """Die Teile einer Gruppe: so wenige wie möglich, jeder höchstens eine Seite hoch. zwingen: in Teile von höchstens der
    Hälfte der Karten (der Teil passte auf eine Seite, aber nicht mit Nummern, die neben fremden Linien stehen)."""
    ids = sorted(ids_in, key=_nat)
    nb = _nachbarn(ids, verbindungen)
    gewicht = {i: 1.0 + (len(karten[i].mitglieder) / 6 if karten[i].art == "sammel" else 0.0) for i in ids}
    geplant: dict[frozenset, dict] = {}
    hoechstens = (len(ids) + 1) // 2 if zwingen else len(ids)

    def plan(menge: list[str]) -> dict:
        schluessel = frozenset(menge)
        if schluessel not in geplant:
            geplant[schluessel] = _anordnen(menge, karten, verbindungen, None, einzeln)
        return geplant[schluessel]

    def passt(menge: list[str]) -> bool:
        return len(menge) <= hoechstens and plan(menge)["passt"]
    ganz = plan(ids)
    if (ganz["passt"] and not zwingen) or len(ids) == 1:
        return [ids]
    # Die grösste Grenze, bei der jedes Stück auf eine Seite passt
    grenze = math.fsum(gewicht.values()) * min(0.5 if zwingen else 1.0, GRAF_HOEHE / ganz["hoehe"] * 1.2)
    while True:
        stuecke = _baum_teilen(ids, nb, gewicht, grenze)
        if (len(stuecke) > 1 and all(passt(s) for s in stuecke)) or grenze <= 1.0:
            break
        grenze = max(1.0, grenze * 0.85)
    # Stücke zusammenlegen, solange das Bild auf eine Seite passt: die kleinsten zuerst. In Frage kommen Stücke, die
    # miteinander verbunden sind oder einen gemeinsamen Nachbarn haben (Äste derselben Nabe).
    alle_nb = _nachbarn(sorted({x for v in verbindungen for x in (v.a, v.b)}, key=_nat), verbindungen)
    while len(stuecke) > 1:
        teil_von = {kid: i for i, s in enumerate(stuecke) for kid in s}
        beruehrt: list[set[int]] = []
        for s in stuecke:
            menge = set(s)
            nachbarn = {w for kid in s for w in alle_nb.get(kid, [])}
            beruehrt.append({teil_von[w] for w in nachbarn if w in teil_von} |
                            {teil_von[x] for w in nachbarn if w not in menge for x in alle_nb.get(w, []) if x in teil_von})
        paare = sorted({(i, j) for i in range(len(stuecke)) for j in beruehrt[i] if i < j},
                       key=lambda p: (len(stuecke[p[0]]) + len(stuecke[p[1]]), p))
        for i, j in paare:
            if passt(stuecke[i] + stuecke[j]):
                stuecke[i] = stuecke[i] + stuecke[j]
                del stuecke[j]
                break
        else:
            break
    # Reihenfolge: ab dem Mittelpunkt der Gruppe (über alle Karten der Gruppe, auch wenn hier nur ein Teil davon geteilt wird),
    # bei einer Kette vom ersten Glied an
    reihe = _kette_folge(list(alle_nb), alle_nb, verbindungen) or _bfs(_mitte(ids, nb, set(ids)), alle_nb)[1]
    rang = {v: i for i, v in enumerate(reihe)}
    for v in ids:
        rang.setdefault(v, len(rang))
    return sorted((sorted(s, key=lambda v: rang[v]) for s in stuecke), key=lambda s: rang[s[0]])


def _abstand(a: _Glied, b: _Glied) -> float:
    """Kleinster Abstand der Mitten zweier Nachbarn in einer Zeile."""
    if a.karte and b.karte:
        return (a.w + b.w) / 2 + _LUECKE
    if a.karte or b.karte:
        return (a.karte or b.karte).w / 2 + _FREI
    return _SPUR


def _setzen(zeile: list[_Glied], richtung: str | None, breite: float, ordnen: bool = False) -> None:
    """Setzt die Glieder einer Zeile möglichst nahe an ihre Nachbarn in der Zeile darüber, darunter oder beiden, mit
    Mindestabstand (isotone Regression nach dem Verfahren «Pool Adjacent Violators»). ordnen: vorher nach der Lage der
    Nachbarn sortieren (Schwerpunktverfahren, weniger Kreuzungen)."""
    if richtung is None:
        ziel = []
    else:
        ziel = []
        for g in zeile:
            n = g.oben if richtung == "oben" else g.unten if richtung == "unten" else g.oben + g.unten
            ziel.append(_mittel([x.x for x in n]) if n else g.x)
        if ordnen:
            paare = sorted(zip(ziel, range(len(zeile))), key=lambda p: (p[0], p[1]))
            zeile[:] = [zeile[i] for _, i in paare]
            ziel = [z for z, _ in paare]
    versatz = [0.0]
    for i in range(1, len(zeile)):
        versatz.append(versatz[-1] + _abstand(zeile[i - 1], zeile[i]))
    if richtung is None:
        spanne = versatz[-1] + zeile[0].w / 2 + zeile[-1].w / 2
        ziel = [(breite - spanne) / 2 + zeile[0].w / 2 + o for o in versatz]
    bloecke: list[list[float]] = []
    for z, o in zip(ziel, versatz):
        bloecke.append([z - o, 1.0])
        while len(bloecke) > 1 and bloecke[-2][0] / bloecke[-2][1] > bloecke[-1][0] / bloecke[-1][1]:
            s, c = bloecke.pop()
            bloecke[-1][0] += s
            bloecke[-1][1] += c
    werte = [s / c for s, c in bloecke for _ in range(int(c))]
    unten, oben = zeile[0].w / 2, breite - zeile[-1].w / 2 - versatz[-1]
    for g, y, o in zip(zeile, werte, versatz):
        g.x = (max(unten, min(y, oben)) if unten <= oben else unten) + o


def _bogentiefe(stufe: int) -> float:
    return 20.0 + 14.0 * (stufe - 1)


def _aussen(drin: set, verbindungen: list[_Verbindung], einzeln: frozenset = frozenset()) -> tuple[dict, list[tuple[tuple, list[str]]], list[str]]:
    """Die Karten ausserhalb eines Teils, die mit ihm verbunden sind: je Karte ihre Linien, die Gruppen von mindestens
    _BUENDEL_AB Karten mit denselben Nachbarn im Teil (sie bekommen eine gemeinsame Anschlusskarte) und die übrigen.
    einzeln: Karten, die eine eigene Anschlusskarte bekommen müssen (siehe _einzeln)."""
    von: dict[str, list[_Verbindung]] = {}
    for v in verbindungen:
        ia, ib = v.a in drin, v.b in drin
        if ia != ib:
            von.setdefault(v.b if ia else v.a, []).append(v)
    nach_innen: dict[tuple, list[str]] = {}
    for aussen in sorted(von, key=_nat):
        innen = tuple(sorted({v.a if v.b == aussen else v.b for v in von[aussen]}, key=_nat))
        nach_innen.setdefault(innen, []).append(aussen)
    gruppen, einzelne = [], []
    for innen, glieder in nach_innen.items():
        zusammen = [a for a in glieder if a not in einzeln]
        if len(zusammen) >= _BUENDEL_AB:
            gruppen.append((innen, zusammen))
            einzelne.extend(a for a in glieder if a in einzeln)
        else:
            einzelne.extend(glieder)
    return von, gruppen, sorted(einzelne, key=_nat)


def _einzeln(teile: list[list[str]], verbindungen: list[_Verbindung]) -> dict[int, frozenset]:
    """Steht eine Verbindung in beiden Teilen, die sie verbindet, an einer Anschlusskarte für mehrere, trüge sie nirgends ihre
    Nummer. Dann bekommt sie im späteren der beiden Teile eine eigene Anschlusskarte."""
    teil_von = {kid: t for t, teil in enumerate(teile, 1) for kid in teil}
    gesammelt = {t: {a for _, glieder in _aussen(set(teil), verbindungen)[1] for a in glieder} for t, teil in enumerate(teile, 1)}
    einzeln: dict[int, set] = {}
    for v in verbindungen:
        ta, tb = teil_von.get(v.a), teil_von.get(v.b)
        if ta and tb and ta != tb and v.b in gesammelt[ta] and v.a in gesammelt[tb]:
            spaet, frueh_karte = (ta, v.b) if ta > tb else (tb, v.a)
            einzeln.setdefault(spaet, set()).add(frueh_karte)
    return {t: frozenset(s) for t, s in einzeln.items()}


def _kette_folge(ids: list[str], nb: dict[str, list[str]], vb: list[_Verbindung], mindestens: int = 6) -> list[str] | None:
    """Sind die Karten eine Kette (jede höchstens zwei Nachbarn, zwei Enden, kein Kreis), ihre Reihenfolge vom ersten Glied
    an: dem Ende, von dem die Verbindung ausgeht, sonst dem mit der kleineren Kennung. Sonst None."""
    if len(ids) < mindestens or any(len(nb[i]) > 2 for i in ids):
        return None
    enden = [i for i in ids if len(nb[i]) == 1]
    if len(enden) != 2:
        return None

    def quelle(e: str) -> bool:
        return any(e in (v.a, v.b) and e not in v.spitzen for v in vb)
    erstes = min(enden, key=lambda e: (not quelle(e), _nat(e.removeprefix("anschluss:"))))
    folge, vorher = [erstes], None
    while len(folge) <= len(ids):
        weiter = [w for w in nb[folge[-1]] if w != vorher]
        if not weiter:
            break
        vorher = folge[-1]
        folge.append(weiter[0])
    return folge if len(folge) == len(ids) and len(set(folge)) == len(ids) else None


def _schlange(folge: list[str], k: dict[str, _Karte], vb: list[_Verbindung], breite_frei: float) -> tuple[list, dict, list]:
    """Eine Kette in Zeilen wie eine Schlange: die erste Zeile von links nach rechts, die nächste zurück, alle Karten in festen
    Spalten. Nachbarn in einer Zeile verbindet ein Bogen darunter, der Übergang zur nächsten Zeile führt gerade hinunter."""
    spalte = max(k[c].w for c in folge)
    je_zeile = max(2, int((breite_frei + _LUECKE) // (spalte + _LUECKE)))
    zeilen: list[list[_Glied]] = []
    glied: dict[str, _Glied] = {}
    for r, start in enumerate(range(0, len(folge), je_zeile)):
        zeile = []
        for j, c in enumerate(folge[start:start + je_zeile]):
            g = _Glied(k[c], r)
            g.x = (j if r % 2 == 0 else je_zeile - 1 - j) * (spalte + _LUECKE) + spalte / 2
            glied[c] = g
            zeile.append(g)
        zeilen.append(sorted(zeile, key=lambda g: g.x))
    boegen = []
    for v in vb:
        ga, gb = glied[v.a], glied[v.b]
        if ga.zeile == gb.zeile:
            v.bogen, v.kette = True, [ga, gb]
            boegen.append(v)
        else:
            oben, unten = sorted((ga, gb), key=lambda g: g.zeile)
            v.kette = [oben, unten]
            oben.unten.append(unten)
            unten.oben.append(oben)
    return zeilen, glied, boegen


def _anordnen(teil: list[str], karten: dict[str, _Karte], verbindungen: list[_Verbindung], teil_von: dict | None,
              einzeln: frozenset = frozenset()) -> dict:
    """Ordnet die Karten eines Teils in Zeilen an. teil_von: Nummer des Teils je Karte (für Anschlusskarten), None beim Planen.
    Karten aus anderen Teilen stehen als Anschlusskarte im Bild; sind mindestens _BUENDEL_AB mit denselben Karten dieses
    Teils verbunden, stehen sie zusammen auf einer."""
    drin = set(teil)
    k: dict[str, _Karte] = {i: karten[i] for i in sorted(teil, key=_nat)}
    vb: list[_Verbindung] = [v.kopie() for v in verbindungen if v.a in drin and v.b in drin]
    von, gruppen, einzelne = _aussen(drin, verbindungen, einzeln)
    for aussen in einzelne:
        gid = "anschluss:" + aussen
        k[gid] = _karte_anschluss(karten[aussen], (teil_von or {}).get(aussen))
        vb.extend(v.kopie(aussen, gid) for v in von[aussen])
    for innen, glieder in gruppen:
        gid = "anschluss:" + "+".join(innen)
        k[gid] = _karte_anschluss_alle(gid, [karten[a] for a in glieder], [teil_von[a] for a in glieder] if teil_von else None)
        for c in innen:
            vs = sorted((v for a in glieder for v in von[a] if c in (v.a, v.b)), key=lambda v: v.nummern[0])
            spitzen = ([c] if any(c in v.spitzen for v in vs) else []) + ([gid] if any(s != c for v in vs for s in v.spitzen) else [])
            vb.append(_Verbindung(c, gid, sorted(n for v in vs for n in v.nummern), [t for v in vs for t in v.texte], spitzen,
                                  all(v.tief for v in vs), "; ".join(v.titel for v in vs),
                                  [c] + sorted({i for v in vs for i in v.ids if i != c}, key=_nat), nabe=c, ohne_marke=True))
    vb.sort(key=lambda v: v.nummern[0])
    ids = list(k)
    nb = _nachbarn(ids, vb)
    wurzel = _mitte(ids, nb, set(ids))
    abstand, reihe = _bfs(wurzel, nb)
    # Eine Nabe unten (mindestens drei Nachbarn oder nur Sammelkarten, alle in der Schicht darüber, etwa drei Adressen, die
    # dieselben zwölf Domains nutzen) kommt zwei Schichten höher, neben den Mittelpunkt: Ihre Linien führen dann wie dessen
    # nach unten, statt als Bündel an beiden Seiten durch alle Zeilen hinauf.
    for v in reihe:
        if (abstand[v] >= 2 and (len(nb[v]) >= 3 or all(k[w].art == "sammel" for w in nb[v]))
                and all(abstand[w] == abstand[v] - 1 for w in nb[v])):
            abstand[v] -= 2
    reihe.sort(key=lambda v: abstand[v])
    schichten: list[list[str]] = [[] for _ in range(max(abstand.values()) + 1)]
    for v in reihe:
        schichten[abstand[v]].append(v)
    while not schichten[-1]:
        schichten.pop()
    # Reihenfolge in den Schichten: Schwerpunkt der Nachbarn in der Schicht darüber, dann darunter
    pos: dict[str, float] = {}
    for s in schichten:
        for i, v in enumerate(s):
            pos[v] = (i + 0.5) / len(s)
    for _ in range(4):
        for richtung in (1, -1):
            for t in (range(1, len(schichten)) if richtung == 1 else range(len(schichten) - 2, -1, -1)):
                s = schichten[t]
                schluessel = {}
                for v in s:
                    werte = [pos[w] for w in nb[v] if abstand[w] == t - richtung]
                    schluessel[v] = _mittel(werte) if werte else pos[v]
                s.sort(key=lambda v: schluessel[v])
                for i, v in enumerate(s):
                    pos[v] = (i + 0.5) / len(s)
    # Zeilen: eine Schicht bricht um, wenn sie nicht in die Breite passt; überquerte Zeilen bekommen einen Durchlass
    breite_frei = GRAF_BREITE - 2 * _RAND
    zeilen: list[list[_Glied]] = []
    glied: dict[str, _Glied] = {}
    offen: list[tuple[_Verbindung, str]] = []
    boegen: list[_Verbindung] = []
    vb_von: dict[str, list[_Verbindung]] = {i: [] for i in ids}
    for v in vb:
        vb_von[v.a].append(v)
        vb_von[v.b].append(v)
    folge = _kette_folge(ids, nb, vb)
    for s in ([] if folge else schichten):
        rest = list(s)
        while rest:
            # Zuerst, wer offene Linien schliesst; wer viele neue öffnet, kommt später (spart Durchlässe)
            schliesst = {c: sum(1 for _, ziel in offen if ziel == c) for c in rest}
            oeffnet = {c: sum(1 for w in nb[c] if abstand[w] > abstand[c]) for c in rest}
            vorrang = sorted(rest, key=lambda c: (-schliesst[c], oeffnet[c]))
            n = len(vorrang)
            while n > 1:
                wahl = set(vorrang[:n])
                durch = sum(1 for _, ziel in offen if ziel not in wahl)
                # Durchlässe liegen in Bündeln: je Linie _SPUR, je Bündel zwischen zwei Karten 2 x _FREI statt _LUECKE, am
                # Rand der Zeile höchstens 12 Pixel mehr. Das ist eine obere Grenze, wie sich die Bündel auch verteilen.
                bedarf = math.fsum(k[c].w for c in vorrang[:n]) + (n - 1) * _LUECKE + (durch * _SPUR + 12 if durch else 0)
                if bedarf <= breite_frei:
                    break
                n -= 1
            wahl = set(vorrang[:n])
            gewaehlt, rest = [c for c in rest if c in wahl], [c for c in rest if c not in wahl]
            r = len(zeilen)
            for c in gewaehlt:
                glied[c] = _Glied(k[c], r)
            durchlaesse, weiter = [], []
            for v, ziel in offen:
                if ziel in wahl:
                    v.kette.append(glied[ziel])
                else:
                    d = _Glied(None, r)
                    v.kette.append(d)
                    durchlaesse.append(d)
                    weiter.append((v, ziel))
                v.kette[-2].unten.append(v.kette[-1])
                v.kette[-1].oben.append(v.kette[-2])
            offen = weiter
            for c in gewaehlt:
                for v in vb_von[c]:
                    andere = v.andere(c)
                    if andere in glied and glied[andere].zeile < r:
                        continue
                    if andere in wahl:
                        if not v.bogen:
                            v.bogen = True
                            v.kette = [glied[v.a], glied[v.b]]
                            boegen.append(v)
                    else:
                        v.kette = [glied[c]]
                        offen.append((v, andere))
            zeile = [glied[c] for c in gewaehlt] + durchlaesse
            for g in zeile:
                g.pos = _mittel([o.pos for o in g.oben]) if g.oben else pos[g.karte.id]
            zeile.sort(key=lambda g: g.pos)
            for i, g in enumerate(zeile):
                g.pos = (i + 0.5) / len(zeile)
            zeilen.append(zeile)
    if folge:
        zeilen, glied, boegen = _schlange(folge, k, vb, breite_frei)
    else:
        # Reihenfolge und Lage in der Zeile: abwechselnd nach den Nachbarn darüber und darunter
        for z in zeilen:
            _setzen(z, None, breite_frei)
        for _ in range(8):
            for z in zeilen[1:]:
                _setzen(z, "oben", breite_frei, True)
            for z in reversed(zeilen[:-1]):
                _setzen(z, "unten", breite_frei, True)
        for _ in range(2):
            for z in zeilen:
                _setzen(z, "beide", breite_frei)
    links = min(g.x - g.w / 2 for z in zeilen for g in z)
    rechts = max(g.x + g.w / 2 for z in zeilen for g in z)
    for z in zeilen:
        for g in z:
            g.x += _RAND - links
    # Bögen innerhalb einer Zeile: Stufen, damit sich überlappende Bögen nicht decken
    stufe: dict[int, int] = {}
    stufen_je_zeile = [0] * len(zeilen)
    belegt: dict[int, list[tuple[float, float, int]]] = {}
    for i, v in sorted(enumerate(boegen), key=lambda e: (abs(glied[e[1].a].x - glied[e[1].b].x), e[0])):
        r = glied[v.a].zeile
        l, rr = sorted((glied[v.a].x, glied[v.b].x))
        besetzt = {s for (a, b, s) in belegt.get(r, []) if a < rr + 30 and l < b + 30}
        s = 1
        while s in besetzt:
            s += 1
        stufe[id(v)] = s
        belegt.setdefault(r, []).append((l, rr, s))
        stufen_je_zeile[r] = max(stufen_je_zeile[r], s)
    hoehe_zeile = [max(g.karte.h for g in z if g.karte) for z in zeilen]
    band = [max(_BAND, 0.75 * _bogentiefe(s) + 17) if s else (_BAND if r < len(zeilen) - 1 else 0.0)
            for r, s in enumerate(stufen_je_zeile)]
    bild = {"karten": k, "verbindungen": vb, "zeilen": zeilen, "glied": glied, "hoehe_zeile": hoehe_zeile, "band": band,
            "stufe": stufe, "breite": rechts - links + 2 * _RAND, "ueberlauf": rechts - links > breite_frei + 0.01}
    _hoehen(bild)
    return bild


def _hoehen(bild: dict) -> None:
    """Oberkante jeder Zeile und Höhe des Bildes aus den Höhen der Zeilen und Bänder."""
    oben, y = [], float(_RAND)
    for h, b in zip(bild["hoehe_zeile"], bild["band"]):
        oben.append(y)
        y += h + b
    bild["oben"], bild["hoehe"] = oben, y + _RAND
    bild["passt"] = bild["hoehe"] <= GRAF_HOEHE and not bild["ueberlauf"]


def _punkt(seg: tuple, t: float) -> tuple[float, float]:
    (x0, y0), (x1, y1), (x2, y2), (x3, y3) = seg
    u = 1 - t
    return (u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3,
            u * u * u * y0 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3)


def _schneidet(p: tuple, q: tuple, kasten: tuple) -> bool:
    """Schneidet die Strecke p-q das Rechteck (x0, y0, x1, y1)? Verfahren nach Liang und Barsky."""
    x0, y0, x1, y1 = kasten
    dx, dy = q[0] - p[0], q[1] - p[1]
    t0, t1 = 0.0, 1.0
    for pp, qq in ((-dx, p[0] - x0), (dx, x1 - p[0]), (-dy, p[1] - y0), (dy, y1 - p[1])):
        if pp == 0:
            if qq < 0:
                return False
        else:
            t = qq / pp
            if pp < 0:
                t0 = max(t0, t)
            else:
                t1 = min(t1, t)
            if t0 > t1:
                return False
    return True


def _ueberlappt(a: tuple, b: tuple, rand: float = 0.0) -> bool:
    return a[0] < b[2] + rand and b[0] < a[2] + rand and a[1] < b[3] + rand and b[1] < a[3] + rand


def _zeichnen(bild: dict) -> tuple[str, dict]:
    """Zeichnet einen Teil als SVG. Gibt das SVG zurück und was darin vorkommt (für die Legende). Findet eine Nummer keinen
    freien Platz oder nur solche, an denen eine fremde Linie unter ihr verschwände, merkt sie ihr Band zum Erhöhen vor."""
    k, vb, glied, oben, hz, band = bild["karten"], bild["verbindungen"], bild["glied"], bild["oben"], bild["hoehe_zeile"], bild["band"]
    breite = bild["breite"]
    merkmale = {"status": set(), "formen": {}, "tief": False, "nummer": False, "anschluss": False, "sammel": False, "notfall": 0,
                "notfall_baender": set(), "enge_baender": {}, "stoerungen": 0}
    # Anschlussstellen: Linien verteilen sich über die Unter- und Oberkante einer Karte, sortiert nach der Gegenseite
    stellen: dict[tuple[str, str], list[tuple[float, int]]] = {}
    for i, v in enumerate(vb):
        if v.bogen:
            for eigen, fremd in ((v.a, v.b), (v.b, v.a)):
                stellen.setdefault((eigen, "unten"), []).append((glied[fremd].x, i))
        else:
            stellen.setdefault((v.kette[0].karte.id, "unten"), []).append((v.kette[1].x, i))
            stellen.setdefault((v.kette[-1].karte.id, "oben"), []).append((v.kette[-2].x, i))
    stelle: dict[tuple[str, str, int], float] = {}
    for (kid, seite_), liste in stellen.items():
        liste.sort()
        g = glied[kid]
        schritt = min(12.0, (g.w - 16) / max(len(liste) - 1, 1))
        for j, (_, i) in enumerate(liste):
            stelle[(kid, seite_, i)] = g.x + (j - (len(liste) - 1) / 2) * schritt
    # Wege
    wege: list[dict] = []
    for i, v in enumerate(vb):
        befehle: list[tuple] = []
        baender: list[tuple[int, tuple]] = []
        spitzen: list[tuple[float, float, int]] = []
        if v.bogen:
            ga, gb = glied[v.a], glied[v.b]
            r = ga.zeile
            yb = oben[r] + hz[r]
            xa, xb = stelle[(v.a, "unten", i)], stelle[(v.b, "unten", i)]
            ya, yb2 = oben[r] + ga.karte.h, oben[r] + gb.karte.h
            t = _bogentiefe(bild["stufe"][id(v)])
            seg = ((xa, yb), (xa, yb + t), (xb, yb + t), (xb, yb))
            befehle = [("M", xa, ya), ("L", xa, yb), ("C",) + seg[1] + seg[2] + seg[3], ("L", xb, yb2)]
            baender.append((r, seg))
            for kid, x, y in ((v.a, xa, ya), (v.b, xb, yb2)):
                if kid in v.spitzen:
                    spitzen.append((x, y, -1))
        else:
            g0 = v.kette[0]
            r = g0.zeile
            x, y = stelle[(g0.karte.id, "unten", i)], oben[r] + g0.karte.h
            befehle.append(("M", x, y))
            if g0.karte.id in v.spitzen:
                spitzen.append((x, y, -1))
            yb = oben[r] + hz[r]
            if yb > y:
                befehle.append(("L", x, yb))
            for g in v.kette[1:]:
                r = g.zeile
                xn = g.x if g.karte is None else stelle[(g.karte.id, "oben", i)]
                mitte = (yb + oben[r]) / 2
                seg = ((x, yb), (x, mitte), (xn, mitte), (xn, oben[r]))
                befehle.append(("C",) + seg[1] + seg[2] + seg[3])
                baender.append((r - 1, seg))
                x = xn
                if g.karte is None:
                    yb = oben[r] + hz[r]
                    befehle.append(("L", x, yb))
                elif g.karte.id in v.spitzen:
                    spitzen.append((x, oben[r], 1))
        wege.append({"befehle": befehle, "baender": baender, "spitzen": spitzen})
    # Linienzüge je Band für die Wahl der Beschriftungsstellen
    linien: dict[int, list[tuple[int, list[tuple[float, float]], tuple]]] = {}
    for i, w in enumerate(wege):
        for r, seg in w["baender"]:
            punkte = [_punkt(seg, j / 24) for j in range(25)]
            huelle = (min(p[0] for p in punkte), min(p[1] for p in punkte), max(p[0] for p in punkte), max(p[1] for p in punkte))
            linien.setdefault(r, []).append((i, punkte, huelle))
    kaesten = [(g.x - g.w / 2, oben[g.zeile], g.x + g.w / 2, oben[g.zeile] + g.karte.h) for z in bild["zeilen"] for g in z if g.karte]
    ausdehnung = (GRAF_BREITE - breite) / 2
    x_min, x_max = _RAND - ausdehnung, breite - _RAND + ausdehnung
    marken: list[dict] = []
    belegt: dict[int, list[tuple]] = {}

    def frei(kasten: tuple, r: int) -> bool:
        if kasten[0] < x_min or kasten[2] > x_max:
            return False
        return not any(_ueberlappt(kasten, b, 2) for b in belegt.get(r, [])) and not any(_ueberlappt(kasten, b, 2) for b in kaesten)

    def stoerung(kasten: tuple, r: int, eigen: int) -> int:
        aussen = (kasten[0] - 1, kasten[1] - 1, kasten[2] + 1, kasten[3] + 1)
        return sum(1 for j, punkte, huelle in linien.get(r, []) if j != eigen and _ueberlappt(huelle, aussen)
                   and any(_schneidet(punkte[n], punkte[n + 1], aussen) for n in range(len(punkte) - 1)))

    def kandidaten(i: int, ts: tuple) -> list[tuple[int, float, float]]:
        baender = wege[i]["baender"]
        mitte = (len(baender) - 1) / 2
        aus = []
        for _, (r, seg) in sorted(enumerate(baender), key=lambda e: (abs(e[0] - mitte), e[0])):
            for t in ts:
                x, y = _punkt(seg, t)
                aus.append((r, x, y))
        return aus

    def kaesten_bei(r: int, i: int, x: float, y: float, w: float, h: float, fein: bool = False) -> list[tuple]:
        """Kästen für eine Beschriftung bei (x, y) im Band r: auf der Linie, sonst oben, unten oder mitten im Band,
        solange der Kasten die eigene Linie noch berührt. fein: dazu alle 3 Pixel dazwischen (für Nummern)."""
        y_oben = oben[r] + hz[r] + 9
        y_unten = max(y_oben, oben[r] + hz[r] + band[r] - 9 - h)
        aus: list[tuple] = []
        hoehen = [min(max(y - h / 2, y_oben), y_unten), y_oben, y_unten, (y_oben + y_unten) / 2]
        if fein:
            hoehen += [y_oben + 3 * n for n in range(1, int((y_unten - y_oben) / 3) + 1)]
        for y0 in hoehen:
            kasten = (x - w / 2, y0, x + w / 2, y0 + h)
            if kasten not in aus and any(_schneidet(p[n], p[n + 1], kasten) for j, p, _ in linien.get(r, []) if j == i for n in range(len(p) - 1)):
                aus.append(kasten)
        return aus or [(x - w / 2, min(max(y - h / 2, y_oben), y_unten), x + w / 2, min(max(y - h / 2, y_oben), y_unten) + h)]
    for i in sorted(range(len(vb)), key=lambda i: vb[i].nummern[0]):
        v = vb[i]
        if v.ohne_marke:
            continue
        text = v.texte[0] if len(v.texte) == 1 and v.texte[0] and textbreite(v.texte[0], 11) <= _ETIKETT_MAX else ""
        wahl = None
        if text:
            w = textbreite(text, 11) + 8
            for r, x, y in kandidaten(i, (0.5, 0.36, 0.64, 0.22, 0.78)):
                for kasten in kaesten_bei(r, i, x, y, w, 16):
                    if frei(kasten, r) and stoerung(kasten, r, i) == 0:
                        wahl = (r, kasten, "text", text)
                        break
                if wahl:
                    break
        if wahl is None:
            nummer = _nummern_text(v.nummern)
            w = max(16.0, textbreite(nummer, 11, True) + 9)
            beste = None
            # Zuerst die üblichen Stellen, dann feiner: mehr Stellen entlang der Linie, alle 3 Pixel im Band
            for ts, fein in (((0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74, 0.18, 0.82, 0.1, 0.9), False),
                             (tuple(n / 40 for n in range(2, 39)), True)):
                for r, x, y in kandidaten(i, ts):
                    for kasten in kaesten_bei(r, i, x, y, w, 16, fein):
                        if not frei(kasten, r):
                            continue
                        s = stoerung(kasten, r, i)
                        if beste is None or s < beste[0]:
                            beste = (s, r, kasten)
                        if s == 0:
                            break
                    if beste and beste[0] == 0:
                        break
                if beste and beste[0] == 0:
                    break
            if beste is None:          # kein freier Platz: _bild_svg() macht das Band höher und zeichnet neu
                r, x, y = kandidaten(i, (0.5,))[0]
                merkmale["notfall"] += 1
                merkmale["notfall_baender"].add(r)
                beste = (0, r, kaesten_bei(r, i, x, y, w, 16)[0])
            elif beste[0] > 0:         # nur Plätze, an denen eine fremde Linie unter der Nummer verschwände: Band höher
                merkmale["stoerungen"] += 1
                merkmale["enge_baender"][beste[1]] = merkmale["enge_baender"].get(beste[1], 0) + 1
            wahl = (beste[1], beste[2], "nummer", nummer)
            merkmale["nummer"] = True
        belegt.setdefault(wahl[0], []).append(wahl[1])
        marken.append({"i": i, "kasten": wahl[1], "art": wahl[2], "text": wahl[3]})
    # Ausdehnung aus Karten und Beschriftungen, dann alles nach rechts schieben, bis der Rand stimmt
    links = min([b[0] for b in kaesten] + [m["kasten"][0] for m in marken])
    rechts = max([b[2] for b in kaesten] + [m["kasten"][2] for m in marken])
    dx = _RAND - links
    w_svg = math.ceil(rechts - links + 2 * _RAND)
    h_svg = math.ceil(bild["hoehe"])

    def f(x: float) -> str:
        return f"{x + dx:.1f}"

    def g_(y: float) -> str:
        return f"{y:.1f}"
    teile = [f'<svg width="{w_svg}" height="{h_svg}" viewBox="0 0 {w_svg} {h_svg}" role="img" '
             f'aria-label="Beziehungsgraf der Indikatoren">']
    for i, v in enumerate(vb):
        w = wege[i]
        d = "".join(c[0] + " ".join(f"{f(c[j])},{g_(c[j + 1])}" for j in range(1, len(c), 2)) for c in w["befehle"])
        strich = ' stroke-dasharray="5 4"' if v.tief else ""
        merkmale["tief"] = merkmale["tief"] or v.tief
        spitzen = "".join(f'<path class="spitze" d="M{f(x)},{g_(y)}L{f(x - 4)},{g_(y - 7 * s)}L{f(x + 4)},{g_(y - 7 * s)}Z" fill="var(--gedaempft)"/>'
                          for x, y, s in w["spitzen"])
        teile.append(f'<g class="kante" data-ids="{esc(" ".join(v.ids))}"{_nabe_attr(v)}><title>{esc(v.titel)}</title>'
                     f'<path d="{d}" fill="none" stroke="var(--gedaempft)" stroke-width="1.4"{strich}/>{spitzen}</g>')
    for z in bild["zeilen"]:
        for gl in z:
            if gl.karte:
                teile.append(_karte_svg(gl.karte, gl.x - gl.w / 2 + dx, oben[gl.zeile], merkmale))
    for m in marken:
        v = vb[m["i"]]
        x0, y0, x1, y1 = m["kasten"]
        titel = f'Nr. {_nummern_text(v.nummern)}: {v.titel}'
        if m["art"] == "text":
            teile.append(f'<g class="marke" data-ids="{esc(" ".join(v.ids))}"{_nabe_attr(v)}><title>{esc(titel)}</title>'
                         f'<rect class="etikett" x="{f(x0)}" y="{g_(y0)}" width="{x1 - x0:.1f}" height="{y1 - y0:.1f}" rx="3" fill="var(--flaeche)"/>'
                         f'<text x="{f((x0 + x1) / 2)}" y="{g_(y0 + 12)}" text-anchor="middle" font-size="11" class="zweit">{esc(m["text"])}</text></g>')
        else:
            teile.append(f'<g class="marke nummer" data-ids="{esc(" ".join(v.ids))}"{_nabe_attr(v)}><title>{esc(titel)}</title>'
                         f'<rect class="etikett" x="{f(x0)}" y="{g_(y0)}" width="{x1 - x0:.1f}" height="{y1 - y0:.1f}" rx="8" fill="var(--flaeche)" '
                         f'stroke="var(--gedaempft)" stroke-width="1"/>'
                         f'<text x="{f((x0 + x1) / 2)}" y="{g_(y0 + 12)}" text-anchor="middle" font-size="11" font-weight="600" class="zweit">{esc(m["text"])}</text></g>')
    teile.append("</svg>")
    return "".join(teile), merkmale


def _nabe_attr(v: _Verbindung) -> str:
    """Linie zu einer Sammelkarte oder Anschlusskarte für mehrere: Die Oberfläche blendet sie erst aus, wenn der Indikator am
    anderen Ende oder alle Einträge ausgeblendet sind (tools/ui/app.js, grafEinrichten)."""
    return f' data-nabe="{esc(v.nabe)}"' if v.nabe else ""


def _bild_svg(bild: dict) -> tuple[str, dict]:
    """Zeichnet einen Teil. Findet eine Nummer keinen freien Platz, wird ihr Band höher und das Bild neu gezeichnet. Ebenso,
    wenn an jedem freien Platz eine fremde Linie unter ihr verschwände, aber höchstens fünfmal je Band und nur, solange das
    Bild auf eine Seite passt (sonst merkmale["seite_voll"])."""
    erhoeht: dict[int, int] = {}
    bestes, umsonst = None, 0
    for _ in range(12):
        svg, merkmale = _zeichnen(bild)
        if not merkmale["notfall"]:
            if bestes is None or merkmale["stoerungen"] < bestes[1]["stoerungen"]:
                bestes, umsonst = (svg, merkmale, list(bild["band"])), 0
            else:
                umsonst += 1
                if umsonst >= 3:          # dreimal höher gemacht, keine Nummer mehr frei: zurück zum besten Bild
                    svg, merkmale = bestes[0], bestes[1]
                    bild["band"][:] = bestes[2]
                    _hoehen(bild)
                    break
        notfall = merkmale["notfall_baender"]
        enge: set[int] = set()
        platz = GRAF_HOEHE - bild["hoehe"] - 18 * len(notfall)
        # Die Bänder mit den meisten Nummern auf fremden Linien zuerst, solange das Bild auf eine Seite passt
        for r, _n in sorted(merkmale["enge_baender"].items(), key=lambda e: (-e[1], e[0])):
            if r not in notfall and erhoeht.get(r, 0) < 5:
                if platz >= 18:
                    enge.add(r)
                    platz -= 18
                else:
                    merkmale["seite_voll"] = True          # _plan() teilt den Teil dann weiter
        if not notfall and not enge:
            if bestes and bestes[1]["stoerungen"] < merkmale["stoerungen"]:
                svg, merkmale = bestes[0], bestes[1]
                bild["band"][:] = bestes[2]
                _hoehen(bild)
            break
        for r in sorted(notfall | enge):
            bild["band"][r] += 18
            erhoeht[r] = erhoeht.get(r, 0) + 1
        _hoehen(bild)
    return svg, merkmale


def _symbol(knoten: dict | None, cx: float, cy: float, r: float, merkmale: dict) -> str:
    if knoten is None:          # Anschluss an eine Sammelkarte
        return (f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r}" fill="var(--neutral)" stroke="var(--flaeche)" stroke-width="1.5"/>'
                f'<text x="{cx:.1f}" y="{cy + 4:.1f}" text-anchor="middle" font-size="11" font-weight="700" style="fill:#ffffff">+</text>')
    bewertung = knoten.get("bewertung") or "unbekannt"
    _, farbe, zeichen, zeichenfarbe = STATUS.get(bewertung, STATUS["unbekannt"])
    kurz, form = TYPEN.get(knoten.get("typ") or "sonstiges", TYPEN["sonstiges"])
    merkmale["status"].add(bewertung if bewertung in STATUS else "unbekannt")
    merkmale["formen"].setdefault(form, set()).add(kurz)
    return (_form(form, cx, cy, r, f'fill="{farbe}" stroke="var(--flaeche)" stroke-width="1.5"') +
            f'<text x="{cx:.1f}" y="{cy + 4:.1f}" text-anchor="middle" font-size="11" font-weight="700" style="fill:{zeichenfarbe}">{zeichen}</text>')


def _titel_knoten(k: dict) -> str:
    kurz, _ = TYPEN.get(k.get("typ") or "sonstiges", TYPEN["sonstiges"])
    name = STATUS.get(k.get("bewertung") or "unbekannt", STATUS["unbekannt"])[0]
    return f'{k["id"]} · {kurz} · {k.get("wert", "")} · {name}'


def _karte_svg(karte: _Karte, x0: float, y0: float, merkmale: dict) -> str:
    strich = ' stroke-dasharray="4 3"' if karte.art == "anschluss" else ""
    rahmen = (f'<rect class="karte" x="{x0:.1f}" y="{y0:.1f}" width="{karte.w:.1f}" height="{karte.h:.1f}" rx="6" fill="var(--flaeche)" '
              f'stroke="var(--achse)" stroke-width="1"{strich}/>')
    if karte.art == "sammel":
        merkmale["sammel"] = True
        zeilen = -(-len(karte.mitglieder) // karte.spalten)
        teile = [f'<g class="sammel"><title>{esc(karte.zeile1)}</title>{rahmen}'
                 f'<text x="{x0 + 8:.1f}" y="{y0 + 17:.1f}" font-size="12" font-weight="600">{esc(karte.zeile1)}</text>']
        for n, (m, text) in enumerate(zip(karte.mitglieder, karte.eintraege)):
            ex = x0 + 8 + (n // zeilen) * (karte.spaltenbreite + 14)
            cy = y0 + 31 + (n % zeilen) * 18
            nummer = ""
            if karte.nummern:          # Nummer der Verbindung wie an einer Linie, Art und Beleg in der Tabelle «Verbindungen»
                merkmale["nummer"] = True
                nw = karte.nummernbreite
                strich = ""
                if karte.unsicher[n]:
                    merkmale["nummer_tief"] = True
                    strich = ' stroke-dasharray="3 2"'
                nummer = (f'<rect class="nr" x="{ex:.1f}" y="{cy - 7:.1f}" width="{nw:.1f}" height="14" rx="7" fill="none" '
                          f'stroke="var(--gedaempft)" stroke-width="1"{strich}/><text class="nr zweit" x="{ex + nw / 2:.1f}" y="{cy + 4:.1f}" '
                          f'text-anchor="middle" font-size="11" font-weight="600">{esc(karte.nummern[n])}</text>')
                ex += nw + 4
            art = (f'<text x="{ex + 18 + karte.textbreite + 12:.1f}" y="{cy + 4:.1f}" font-size="11" class="zweit">{esc(karte.arten[n])}</text>'
                   if karte.arten else "")
            teile.append(f'<g class="knoten"><title>{esc(_titel_knoten(m))}</title>{nummer}{_symbol(m, ex + 7, cy, 7, merkmale)}'
                         f'<text x="{ex + 18:.1f}" y="{cy + 4:.1f}" font-size="11">{esc(text)}</text>{art}</g>')
        return "".join(teile) + "</g>"
    if karte.art == "anschluss":
        merkmale["anschluss"] = True
        q = karte.quelle
        titel = karte.titel or f"→ {_titel_knoten(q.knoten) if q.knoten else q.zeile1} · {karte.zeile2}"
        klasse = "anschluss"
    else:
        titel, klasse = _titel_knoten(karte.knoten), "knoten"
    return (f'<g class="{klasse}"><title>{esc(titel)}</title>{rahmen}{_symbol(karte.knoten, x0 + 17, y0 + 19, 9, merkmale)}'
            f'<text x="{x0 + 33:.1f}" y="{y0 + 16:.1f}" font-size="12" font-weight="600">{esc(karte.zeile1)}</text>'
            + (f'<text x="{x0 + 33:.1f}" y="{y0 + 30:.1f}" font-size="11" class="zweit">{esc(karte.zeile2)}</text>' if karte.zeile2 else "")
            + "</g>")


def _grundlagen(knoten: list[dict], kanten: list[dict]) -> tuple[dict, dict, dict, list[dict], list[list[str]]]:
    """Indikatoren nach Kennung, Nachbarn, Beziehungen je Paar (Nummern ab 1), die Beziehungen mit Kennungen als Text und
    die Gruppen zusammenhängender Indikatoren, die grösste zuerst. Schleifen und Beziehungen zu Unbekannten zeigt das Bild
    nicht, die Tabelle «Verbindungen» schon."""
    info: dict[str, dict] = {}
    for k in knoten:
        if k.get("id") is not None and str(k["id"]) not in info:
            info[str(k["id"])] = {**k, "id": str(k["id"])}
    paare: dict[tuple[str, str], list[int]] = {}
    for nr, k in enumerate(kanten, 1):
        a, b = k.get("von"), k.get("nach")
        if a is None or b is None or str(a) not in info or str(b) not in info or str(a) == str(b):
            continue
        a, b = str(a), str(b)
        paare.setdefault((a, b) if _nat(a) <= _nat(b) else (b, a), []).append(nr)
    kanten_s = [{**k, "von": str(k.get("von")), "nach": str(k.get("nach"))} for k in kanten]
    nb: dict[str, list[str]] = {i: [] for i in info}
    for a, b in paare:
        nb[a].append(b)
        nb[b].append(a)
    for i in nb:
        nb[i].sort(key=_nat)
    gesehen: set[str] = set()
    gruppen = []
    for i in info:
        if i in gesehen or not nb[i]:
            continue
        _, reihe = _bfs(i, nb)
        gesehen.update(reihe)
        gruppen.append(sorted(reihe, key=_nat))
    gruppen.sort(key=lambda g: (-len(g), _nat(g[0])))
    return info, nb, paare, kanten_s, gruppen


def _plan(knoten: list[dict], kanten: list[dict]) -> dict:
    """Gruppen, Teile und Anordnung aller Bilder, dazu die Indikatoren ohne Verbindung."""
    info, nb, paare, kanten_s, gruppen = _grundlagen(knoten, kanten)
    bilder = []
    for nr, gruppe in enumerate(gruppen, 1):
        karten, verbindungen = _gruppe(gruppe, info, nb, paare, kanten_s)
        teile = _teilen(list(karten), karten, verbindungen)
        # Prüfung am fertigen Bild: Passt ein Teil doch nicht auf eine Seite (etwa weil eine Anschlusskarte für mehrere
        # einzeln stehen muss) oder steht eine Nummer auf einer fremden Linie, weil das Bild nicht höher werden kann, wird er
        # weiter geteilt. Die Teilung gilt nur, wenn sie besser ist: weniger Bilder über einer Seite, sonst weniger Nummern auf
        # fremden Linien.
        vorher = None
        for runde in range(5):
            teil_von = {kid: t for t, teil in enumerate(teile, 1) for kid in teil}
            einzeln = _einzeln(teile, verbindungen)
            gezeichnet = []
            for t, teil in enumerate(teile, 1):
                bild = _anordnen(teil, karten, verbindungen, teil_von, einzeln.get(t, frozenset()))
                gezeichnet.append((bild, *_bild_svg(bild)))
            zu_hoch = [t for t, (bild, _, _) in enumerate(gezeichnet) if bild["hoehe"] > GRAF_HOEHE or not bild["passt"]]
            guete = (len(zu_hoch), sum(m["stoerungen"] for _, _, m in gezeichnet))
            if vorher and vorher[0] <= guete:
                _, teile, gezeichnet = vorher
                break
            vorher = (guete, teile, gezeichnet)
            weiter = [t for t, (bild, _, m) in enumerate(gezeichnet) if len(teile[t]) > 1 and (t in zu_hoch or m["stoerungen"])]
            if not weiter or runde == 4:
                break
            neu = []
            for t, teil in enumerate(teile):
                neu.extend(_teilen(teil, karten, verbindungen, einzeln.get(t + 1, frozenset()), zwingen=True) if t in weiter else [teil])
            if len(neu) == len(teile):
                break
            teile = neu
        for t, (bild, svg, m) in enumerate(gezeichnet, 1):
            bilder.append({"gruppe": nr, "teil": t, "teile": len(teile), "bild": bild, "svg": svg, "merkmale": m})
    return {"bilder": bilder, "ohne": [info[i] for i in info if not nb[i]], "gruppen": gruppen}


def _anzahl(n: int, einzahl: str, mehrzahl: str) -> str:
    return f"{n} {einzahl if n == 1 else mehrzahl}"


def graf(knoten: list[dict], kanten: list[dict]) -> str:
    """Beziehungsgraf als HTML: je Gruppe (und wenn nötig je Teil) ein Bild, die Legende, darunter die Indikatoren ohne
    Verbindung. knoten: [{"id","typ","wert","bewertung"}], kanten: [{"von","nach","art","sicherheit"}]. Die Nummer einer
    Verbindung ist ihre Stelle in `kanten` (ab 1), wie in der Tabelle von graf_tabelle()."""
    if not knoten:
        return ""
    plan = _plan(knoten, kanten)
    merkmale = {"status": set(), "formen": {}, "tief": False, "nummer": False, "anschluss": False, "sammel": False}
    teile = ['<div class="graf">']
    if plan["bilder"]:
        figuren = []
        mehrere = len(plan["bilder"]) > 1
        for b in plan["bilder"]:
            svg, m = b["svg"], b["merkmale"]
            for schluessel in ("tief", "nummer", "anschluss", "sammel", "nummer_tief"):
                merkmale[schluessel] = merkmale.get(schluessel) or m.get(schluessel, False)
            merkmale["status"] |= m["status"]
            for form, namen in m["formen"].items():
                merkmale["formen"].setdefault(form, set()).update(namen)
            kopf = ""
            if mehrere:
                vb = b["bild"]["verbindungen"]
                karten = b["bild"]["karten"].values()
                n = sum(len(c.mitglieder) if c.art == "sammel" else 1 for c in karten if c.art != "anschluss")
                innen = sum(len(v.nummern) for v in vb if not (v.a.startswith("anschluss:") or v.b.startswith("anschluss:")))
                aussen = sum(len(v.nummern) for v in vb) - innen
                nummern = _nummern_text(sorted(nr for v in vb for nr in v.nummern))
                kopf = (f'<figcaption class="graf-kopf"><b>Gruppe {b["gruppe"]}' + (f', Teil {b["teil"]} von {b["teile"]}' if b["teile"] > 1 else "")
                        + f'</b>: {_anzahl(n, "Indikator", "Indikatoren")}, {_anzahl(innen, "Verbindung", "Verbindungen")}'
                        + (f', {_anzahl(aussen, "Verbindung", "Verbindungen")} in andere Teile' if aussen else "")
                        + (f' (Nr. {esc(nummern)})' if textbreite(nummern, 13) <= 320 else "") + "</figcaption>")
            figuren.append((kopf, svg))
        # Die Legende steht bei einem Bild in seiner figure (im Druck nie auf einer anderen Seite als das Bild), bei mehreren
        # Bildern vor dem ersten. Ein einzelnes Bild steht ohne den Flex-Behälter: Chromium hält die Überschrift davor nur bei
        # gewöhnlichen Blöcken auf derselben Seite (break-after:avoid).
        if mehrere:
            teile.append(_legende(merkmale) + '<div class="graf-bilder">')
        for kopf, svg in figuren:
            teile.append(f'<figure class="graf-bild">{kopf}{svg}{"" if mehrere else _legende(merkmale)}</figure>')
        if mehrere:
            teile.append("</div>")
    if plan["ohne"]:
        teile.append(f'<h3>Ohne Verbindung</h3><p class="klein">{_anzahl(len(plan["ohne"]), "Indikator hat", "Indikatoren haben")} '
                     "keine festgestellte Verbindung zu einem anderen. Sie stehen deshalb nicht im Bild.</p><ul class=\"graf-liste\">")
        for k in plan["ohne"]:
            name, farbe, zeichen, _ = STATUS.get(k.get("bewertung") or "unbekannt", STATUS["unbekannt"])
            kurz, _ = TYPEN.get(k.get("typ") or "sonstiges", TYPEN["sonstiges"])
            teile.append(f'<li><span class="punkt" style="background:{farbe}" title="{esc(name)}"></span>{esc(zeichen)} <b>{esc(k["id"])}</b> · '
                         f'{esc(kurz)} · {esc(name)}<br><span class="mono">{esc(k.get("wert", ""))}</span></li>')
        teile.append("</ul>")
    teile.append("</div>")
    return "".join(teile)


def _legende(merkmale: dict) -> str:
    teile = ['<div class="legende">']
    for schluessel in ("boesartig", "verdaechtig", "unauffaellig", "unbekannt"):
        if schluessel in merkmale["status"]:
            name, farbe, zeichen, _ = STATUS[schluessel]
            teile.append(f'<span><span class="punkt" style="background:{farbe}"></span>{esc(zeichen)} {esc(name)}</span>')
    klein = 'viewBox="0 0 {w} 16" width="{w}" height="16" style="display:inline-block;vertical-align:-3px"'
    for form in ("kreis", "quadrat", "raute", "sechseck", "fuenfeck", "dreieck"):
        if form in merkmale["formen"]:
            symbol = _form(form, 8, 8, 6, 'fill="none" stroke="var(--tinte-2)" stroke-width="1.5"')
            teile.append(f'<span><svg {klein.format(w=16)}>{symbol}</svg> {esc(" / ".join(sorted(merkmale["formen"][form])))}</span>')
    teile.append(f'<span><svg {klein.format(w=28)}><path d="M2,8H20" stroke="var(--gedaempft)" stroke-width="1.4"/>'
                 '<path d="M27,8L20,4L20,12Z" fill="var(--gedaempft)"/></svg> Richtung der Verbindung (von → nach)</span>')
    if merkmale["tief"]:
        teile.append(f'<span><svg {klein.format(w=28)}><path d="M2,8H26" stroke="var(--gedaempft)" stroke-width="1.4" stroke-dasharray="5 4"/></svg> '
                     "unsichere Verbindung (Sicherheit tief)</span>")
    if merkmale["nummer"]:
        teile.append(f'<span><svg {klein.format(w=20)}><rect x="1" y="1" width="18" height="14" rx="7" fill="none" stroke="var(--gedaempft)"/></svg> '
                     "Nummer der Verbindung: Art und Beleg in der Tabelle «Verbindungen»</span>")
    if merkmale.get("nummer_tief"):
        teile.append(f'<span><svg {klein.format(w=20)}><rect x="1" y="1" width="18" height="14" rx="7" fill="none" stroke="var(--gedaempft)" '
                     'stroke-dasharray="3 2"/></svg> Nummer einer unsicheren Verbindung (auf einer Sammelkarte)</span>')
    if merkmale["anschluss"]:
        teile.append(f'<span><svg {klein.format(w=24)}><rect x="1" y="2" width="22" height="12" rx="3" fill="none" stroke="var(--achse)" stroke-dasharray="4 3"/></svg> '
                     "Indikator (oder mehrere) aus einem anderen Teil derselben Gruppe</span>")
    if merkmale["sammel"]:
        teile.append("<span>Sammelkarte: mehrere Indikatoren, die auf dieselbe Weise am selben Indikator hängen (oder an "
                     "denselben); verschiedene Verbindungen stehen mit Nummer und Art am Eintrag</span>")
    teile.append("</div>")
    return "".join(teile)


def graf_tabelle(knoten: list[dict], kanten: list[dict], beleg=None, sicherheit: dict | None = None) -> str:
    """Tabelle «Verbindungen»: jede Beziehung mit ihrer Nummer aus dem Graf, auch die, die das Bild nicht zeigen kann.
    beleg(kante) gibt den Inhalt der Spalte Beleg als HTML."""
    if not kanten:
        return ""
    werte = {str(k.get("id")): k.get("wert", "") for k in knoten}

    def zelle(i: object) -> str:
        i = str(i)
        wert = f" <span class='mono'>{esc(kuerzen(werte[i], 34))}</span>" if i in werte else ""
        return f"<a class='beleg' href='#{esc(i)}'>{esc(i)}</a>{wert}"

    def beleg_text(r: dict) -> str:
        return esc(" ".join(r.get("belege") or []) or r.get("quelle") or "ohne Beleg (Hypothese)")
    beleg = beleg or beleg_text
    h = ["<h3>Verbindungen</h3><div class='tabelle-breit'><table class='verbindungen'><tr><th class='zahl'>Nr.</th><th>Von</th>"
         "<th>Art der Verbindung</th><th>Nach</th><th>Sicherheit</th><th>Beleg</th></tr>"]
    for nr, r in enumerate(kanten, 1):
        stufe = sicherheit.get(r.get("sicherheit"), "?") if sicherheit else (r.get("sicherheit") or "?")
        h.append(f"<tr><td class='zahl'>{nr}</td><td>{zelle(r.get('von'))}</td><td>{esc(str(r.get('art') or ''))}</td>"
                 f"<td>{zelle(r.get('nach'))}</td><td class='nw'>{esc(str(stufe))}</td><td>{beleg(r)}</td></tr>")
    h.append("</table></div>")
    return "".join(h)


# --------------------------------------------------------------------------- Geldfluss

# Wie eine Station oder ein Ende im Geldfluss gezeichnet wird: Klasse -> (Bezeichnung, Farbe).
# Drei Farbtöne plus Grau. Mehr trägt ein Bild nicht, in dem jede Farbe neben jeder stehen kann.
FLUSS_KLASSEN = {
    "start": ("Start", "var(--tinte)"),
    "station": ("Durchgangsstation", "var(--neutral)"),
    "ansatz": ("Bei einem Dienst: Ansatzpunkt", "var(--kat-1)"),
    "liegt": ("Liegt unbewegt", "var(--kat-3)"),
    "ende": ("Spur endet (Mischdienst, Programm, unklar)", "var(--kat-2)"),
    "offen": ("Nicht weiterverfolgt, Gebühren", "var(--achse)"),
}
_FLUSS_ART = {"start": "start", "station": "station", "einzahlung": "ansatz", "dienst": "ansatz", "sammel": "ansatz",
              "liegt": "liegt", "mischer": "ende", "vertrag": "ende", "unklar": "ende", "grenze": "offen", "gebuehr": "offen"}
_FLUSS_WORT = {"start": "Start", "station": "Durchgang", "einzahlung": "Einzahlungsadresse", "dienst": "Dienst",
               "sammel": "Sammeladresse", "liegt": "liegt unbewegt", "mischer": "Mischdienst", "vertrag": "Programm",
               "unklar": "Verbleib unklar", "grenze": "nicht weiterverfolgt", "gebuehr": "Gebühren"}


def zahl_ch(wert: object, stellen: int | None = None) -> str:
    """Zahl in Schweizer Schreibweise: Hochkomma als Tausendertrenner, Punkt vor den Nachkommastellen."""
    text = str(wert)
    try:
        if stellen is not None:
            text = f"{float(text):.{stellen}f}"
        ganz, _, nach = text.partition(".")
        vz = "-" if ganz.startswith("-") else ""
        return vz + f"{int(ganz.lstrip('-') or 0):,}".replace(",", "'") + (f".{nach}" if nach else "")
    except ValueError:
        return text


def kurz_adresse(adresse: str, vorn: int = 6, hinten: int = 4) -> str:
    a = str(adresse)
    return a if len(a) <= vorn + hinten + 1 else f"{a[:vorn]}…{a[-hinten:]}"


def verteilung(d: dict, breite: int = 760) -> str:
    """Ein Balken für den ganzen Startbetrag, geteilt nach dem Verbleib. Darunter die Legende mit Anteil und Betrag."""
    teile: dict[str, float] = {}
    betraege: dict[str, float] = {}
    for e in d.get("verteilung") or []:
        klasse = _FLUSS_ART.get(e.get("art"), "offen")
        teile[klasse] = teile.get(klasse, 0.0) + float(e.get("anteil") or 0)
        try:
            betraege[klasse] = betraege.get(klasse, 0.0) + float(e.get("betrag") or 0)
        except ValueError:
            pass
    reihenfolge = [k for k in ("ansatz", "liegt", "ende", "offen") if teile.get(k, 0) > 0]
    if not reihenfolge:
        return ""
    gesamt = sum(teile[k] for k in reihenfolge) or 1
    hoehe, y, luecke = 22, 4, 2
    lauf = breite - luecke * (len(reihenfolge) - 1)
    einheit = (d.get("wert") or {}).get("symbol") or ""
    svg = [f'<svg viewBox="0 0 {breite} {hoehe + 8}" role="img" aria-label="Verbleib des Startbetrags">']
    x = 0.0
    for k in reihenfolge:
        w = max(2.0, teile[k] / gesamt * lauf)
        name, farbe = FLUSS_KLASSEN[k]
        svg.append(f'<g><title>{esc(name)}: {teile[k]:.1f} %</title><rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="{hoehe}" rx="3" fill="{farbe}"/></g>')
        x += w + luecke
    svg.append("</svg>")
    legende = ['<div class="legende">']
    for k in reihenfolge:
        name, farbe = FLUSS_KLASSEN[k]
        legende.append(f'<span><span class="punkt" style="background:{farbe}"></span>{esc(name)}: <b>{teile[k]:.1f} %</b> '
                       f'({esc(zahl_ch(f"{betraege.get(k, 0):.8f}".rstrip("0").rstrip(".")))} {esc(einheit)})</span>')
    legende.append("</div>")
    return "".join(svg) + "".join(legende)


def geldfluss(d: dict, hoechstens: int = 26) -> str:
    """Flussbild von links nach rechts: Spalten sind die Stationen ab Start, die Breite der Bänder entspricht
    dem Betrag. d: Einzelheiten aus der Auswertung von krypto_geldfluss (stationen, fluesse, wert)."""
    alle = d.get("stationen") or []
    if not alle:
        return ""
    gezeigt = sorted(alle, key=lambda s: (s["art"] != "start", -float(s.get("anteil") or 0)))[:hoechstens]
    sichtbar = {s["nr"] for s in gezeigt}
    spalten: dict[int, list[dict]] = {}
    for s in sorted(gezeigt, key=lambda s: (s["tiefe"], -float(s.get("anteil") or 0))):
        spalten.setdefault(s["tiefe"], []).append(s)
    tiefen = sorted(spalten)
    n = len(tiefen)
    eng = n > 5
    spaltenbreite = 150 if eng else (900 - 24) / max(n, 1) if n >= 4 else 250
    breite = max(900, int(24 + spaltenbreite * n))
    balken_b, kopf, mass = 12, 26, 2.4                      # mass: Pixel je Prozent des Startbetrags
    zeilen_h = 46
    pos: dict[int, dict] = {}
    hoehe = 0.0
    for i, t in enumerate(tiefen):
        y = float(kopf)
        for s in spalten[t]:
            h = max(4.0, float(s.get("anteil") or 0) * mass)
            pos[s["nr"]] = {"x": 12 + i * spaltenbreite, "y": y, "h": h, "aus": 0.0, "ein": 0.0, "s": s}
            y += max(h, zeilen_h) + 12
        hoehe = max(hoehe, y)
    einheit = (d.get("wert") or {}).get("symbol") or ""
    svg = [f'<svg viewBox="0 0 {breite} {hoehe + 6:.0f}" role="img" aria-label="Geldfluss vom Start zu den Enden">']
    for i, t in enumerate(tiefen):
        text = "Start" if t == 0 else f"{t}. Station"
        svg.append(f'<text x="{12 + i * spaltenbreite:.0f}" y="14" font-size="11.5" class="leise">{text}</text>')
    kanten = sorted((f for f in d.get("fluesse") or [] if f["von"] in sichtbar and f["nach"] in sichtbar),
                    key=lambda f: (pos[f["von"]]["y"], pos[f["nach"]]["y"]))
    for f in kanten:
        a, b = pos[f["von"]], pos[f["nach"]]
        dicke = max(1.5, float(f.get("anteil") or 0) * mass)
        dicke_a, dicke_b = min(dicke, a["h"] - a["aus"]) or dicke, min(dicke, b["h"] - b["ein"]) or dicke
        x1, x2 = a["x"] + balken_b, b["x"]
        y1, y2 = a["y"] + a["aus"], b["y"] + b["ein"]
        a["aus"] += dicke_a
        b["ein"] += dicke_b
        if x2 <= x1:        # Rückfluss an eine frühere Station: als dünne Linie über dem Bild
            svg.append(f'<path d="M{x1},{y1:.1f} C{x1 + 40},{y1 - 30:.1f} {x2 - 40},{y2 - 30:.1f} {x2},{y2:.1f}" fill="none" '
                       f'stroke="var(--gedaempft)" stroke-width="1.5" stroke-dasharray="4 3"/>')
            continue
        m = (x1 + x2) / 2
        titel = f'Station {f["von"]} → {f["nach"]}: {zahl_ch(f["betrag"])} {einheit} ({f.get("anteil")} %)' + (f', Transaktion {f["tx"][0]}' if f.get("tx") else "")
        svg.append(f'<g><title>{esc(titel)}</title><path d="M{x1},{y1:.1f} C{m:.1f},{y1:.1f} {m:.1f},{y2:.1f} {x2},{y2:.1f} '
                   f'L{x2},{y2 + dicke_b:.1f} C{m:.1f},{y2 + dicke_b:.1f} {m:.1f},{y1 + dicke_a:.1f} {x1},{y1 + dicke_a:.1f} Z" '
                   f'fill="var(--tinte)" fill-opacity="0.13"/></g>')
    textbreite = spaltenbreite - balken_b - 22
    for nr, p_ in pos.items():
        s = p_["s"]
        klasse = _FLUSS_ART.get(s["art"], "station")
        name, farbe = FLUSS_KLASSEN[klasse]
        zeile1 = f'{s["nr"]} · {kurz_adresse(s["adresse"], 5 if eng else 6)}'
        zeile2 = kuerzen(s.get("name") or _FLUSS_WORT.get(s["art"], s["art"]), max(10, int(textbreite / 6.1)))
        zeile3 = f'{zahl_ch(s["betrag"])} {einheit}' if len(str(s["betrag"])) <= 14 else f'{s.get("anteil")} %'
        marke_ = " ⚑" if s.get("auffaellig") else ""
        titel = (f'Station {s["nr"]}: {s["adresse"]} · {_FLUSS_WORT.get(s["art"], s["art"])}'
                 + (f' · {s["name"]}' if s.get("name") else "") + f' · {zahl_ch(s["betrag"])} {einheit} ({s.get("anteil")} %)'
                 + (" · " + ", ".join(s["etiketten"]) if s.get("etiketten") else ""))
        tx = p_["x"] + balken_b + 7
        hof = 'stroke="var(--flaeche)" stroke-width="3.5" paint-order="stroke" stroke-linejoin="round"'      # Schrift bleibt über den Bändern lesbar
        svg.append(f'<g><title>{esc(titel)}</title>'
                   f'<rect x="{p_["x"]:.1f}" y="{p_["y"]:.1f}" width="{balken_b}" height="{p_["h"]:.1f}" rx="2" fill="{farbe}"/>'
                   f'<text x="{tx:.1f}" y="{p_["y"] + 11:.1f}" font-size="12" font-weight="600" {hof}>{esc(zeile1)}{marke_}</text>'
                   f'<text x="{tx:.1f}" y="{p_["y"] + 25:.1f}" font-size="11.5" class="zweit" {hof}>{esc(zeile2)}</text>'
                   f'<text x="{tx:.1f}" y="{p_["y"] + 39:.1f}" font-size="11.5" class="zweit" {hof}>{esc(zeile3)}</text></g>')
    svg.append("</svg>")
    klassen = [k for k in FLUSS_KLASSEN if any(_FLUSS_ART.get(s["art"], "station") == k for s in gezeigt)]
    legende = ['<div class="legende">'] + [f'<span><span class="punkt" style="background:{FLUSS_KLASSEN[k][1]}"></span>{esc(FLUSS_KLASSEN[k][0])}</span>'
                                           for k in klassen]
    if any(s.get("auffaellig") for s in gezeigt):
        legende.append("<span>⚑ auffällig laut Etikett (Sanktion, Lösegeld, gesperrt, gemeldet)</span>")
    if len(alle) > len(gezeigt):
        legende.append(f"<span>{len(alle) - len(gezeigt)} kleinere Stationen stehen nur in der Tabelle</span>")
    legende.append("</div>")
    return "".join(svg) + "".join(legende)

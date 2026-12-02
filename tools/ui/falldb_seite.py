"""Die Ansicht «Fall-DB» der bedienbaren Oberfläche (#/falldb): Stand, die Fälle darin, die Suche nach einem Wert und die Bezüge eines
Falls zu allen anderen. Sie liest nur. Aufnehmen, Herausnehmen, Neuaufbau und MISP-Export bleiben am Terminal (tools/db.py).

Schutz:
  - Nur die bedienbare Oberfläche zeigt sie, und nur dem Browserfenster mit dem Geheimnis des Starts (POST /api/falldb, server.py). Im
    Modus «nur lesen» gibt es sie nicht: Ein Agent darf die Oberfläche nur so starten, und die Fall-DB befragt er nur über das Gateway,
    mit Beleg in der Fallakte (.claude/settings.json verbietet ihm db/ und tools/db.py). Diese Ansicht darf das nicht umgehen.
  - Was aus der Fall-DB kommt, ist Fremdinhalt: Werte, Titel und Rollen anderer Fälle stehen maskiert als Text da (esc), nie als HTML und
    nie als Verweis. Ein Platzhalter im Titel eines Falls steht als «[Platzhalter]» da (falldb.verdeckt).
  - Jede Suche und jeder Abruf von Bezügen kommt als Zeile ins Zugriffsprotokoll db/zugriffe.jsonl (falldb.zugriff_festhalten), auch eine
    abgelehnte. Ein Geheimnis steht nie darin: Werte von Schlüsseln und das Geheimnis der Oberfläche ersetzt diese Datei vorher.
  - Die Tabellen bieten kein CSV an (data-ohne-csv): Was die Fall-DB verlässt, verlässt sie am Terminal (tools/db.py misp).
  - Ist die Fall-DB ausgeschaltet (OSINT_FALL_DB=aus), liest die Ansicht unter db/ nur, was die Frist braucht (das Datum der Aufnahme am Anfang
    jeder Datei, seit dem 02.12.2026), und sagt, wie man sie einschaltet.
"""
from __future__ import annotations

import contextlib
from urllib.parse import quote

from gateway import falldb, plattform
from gateway.akte import PROJEKT
from tools import db as dbwerkzeug
from tools._html import STATUS
from tools.ui import daten, fehlerbuch
from tools.ui.formulare import am_terminal, ohne_csv
from tools.ui.seiten import esc, tabelle

TITEL = "Fall-DB"
NUR_BEDIENBAR = "Die Fall-DB zeigt nur die bedienbare Oberfläche."
NUR_LESEN_GRUND = ("Im Modus «nur lesen» gibt es sie nicht: Die Ermittlung gleicht über das Gateway mit anderen Fällen ab, mit Beleg in der "
                   "Fallakte (fall_bezuege, fall_suche).")
OHNE_GEHEIMNIS = ("Dieses Fenster kann nur lesen. Die Fall-DB zeigt die Oberfläche in dem Browserfenster, das sie beim Start geöffnet hat: "
                  "Sie enthält Werte aus allen Fällen dieses Arbeitsplatzes.")
LISTE_GRENZE = 500          # so viele Fälle zeigt die Liste, die zuletzt aufgenommenen. Die übrigen findet die Suche
WERT_LAENGE = 2000          # längere Eingaben sucht die Seite nicht
TYP_NAME = {"ip": "IP-Adresse", "domain": "Domain", "url": "URL", "hash": "Hash (Datei)", "email": "E-Mail-Adresse", "onion": "Onion-Adresse",
            "wallet": "Wallet", "transaktion": "Transaktion", "gruppe": "Gruppe", "konto": "Konto"}
STAERKE_ERKLAERT = ("«stark»: derselbe Wert. «abgeleitet»: Die Adresse einer Webseite liegt auf der Domain oder IP-Adresse des anderen Falls, "
                    "oder umgekehrt. «Hinweis (schwach)»: nur dasselbe Netz, derselbe Netzbetreiber (AS) oder derselbe Kontoname ohne bekannte "
                    "Plattform. Das teilen sich oft viele Unbeteiligte, es ist keine Feststellung. Ein Bezug sagt nie, dass dieselbe Person "
                    "dahintersteht. Für den Rapport gleicht das Gateway ab (fall_bezuege, fall_suche), mit Beleg in der Fallakte: Was diese Seite "
                    "zeigt, steht in keiner Fallakte.")
KOPF = ("<h1>Fall-DB</h1><p class='unter'>Das Gedächtnis dieses Arbeitsplatzes: die technischen Indikatoren der Täterseite aus den Fällen, deren "
        "Rapport erstellt ist. Hier lässt sich nachsehen, ob ein Wert schon in einem anderen Fall vorkam. Die Seite liest nur.</p>")


# --------------------------------------------------------------------------- Bausteine

def _datum(wert: object, mit_zeit: bool = False) -> str:
    """«30.11.2026» oder «30.11.2026 14:03» in der Zone des Arbeitsplatzes. Was sich nicht lesen lässt, steht, wie es ist."""
    if not wert:
        return "–"
    lokal, original = daten.ds.zeit(wert)
    return lokal[:16 if mit_zeit else 10] if original else lokal


def _marke(klasse: str, text: str) -> str:
    return f'<span class="marke {klasse}">{esc(text)}</span>'


def _bewertung(wert: object) -> str:
    name, _farbe, zeichen, _ = STATUS.get(str(wert), STATUS["unbekannt"])
    return _marke(f"z-{wert if wert in STATUS else 'unbekannt'}", f"{zeichen} {name}")


def _typ_wert(typ: object, wert: object, kennung: object = "") -> str:
    """Typ und Wert in einer Zelle: die Kennung (I-03) bricht nicht um, der Wert steht in Festbreite. Lange Werte kürzt das Skript in der
    Mitte, der ganze steht im Schild."""
    vorn = f'<span class="kennung">{esc(kennung)}</span> ' if kennung else ""
    return f'{vorn}{esc(TYP_NAME.get(str(typ), str(typ or "")))}<div><span class="mono">{esc(wert)}</span></div>'


def _anderer_fall(d: dict) -> str:
    """Der andere Fall eines Bezugs: Fall-ID, Titel (Platzhalter verdeckt, schon in falldb), Datum der Aufnahme, Entwurf. Die Zelle ist mindestens
    so breit, dass der Titel nicht Wort für Wort umbricht: Bei 700 px rollt die Tabelle dann für sich seitlich, die erste Spalte bleibt stehen."""
    titel = falldb.verdeckt(d.get("titel") or "")
    return (f'<div class="falldb-zelle"><span class="fallid">{esc(d.get("fall") or "")}</span>'
            + (f'<div class="klein">{esc(titel)}</div>' if titel else "")
            + f'<div class="klein">aufgenommen am {esc(_datum(d.get("aufgenommen")))}{", Rapport als Entwurf" if d.get("rapport") else ""}</div></div>')


def _staerke(b: dict) -> str:
    wort = "enthält den Suchtext" if b.get("staerke") == "volltext" else falldb.STAERKE_WORT.get(b.get("staerke"), str(b.get("staerke") or ""))
    rolle = falldb.verdeckt((b.get("dort") or {}).get("rolle") or "")
    return (_marke("art", wort) + (f'<div class="klein">{esc(b.get("art"))}</div>' if b.get("staerke") != "volltext" and b.get("art") else "")
            + (f'<div class="klein">Rolle dort: {esc(rolle)}</div>' if rolle else ""))


def _dort(b: dict) -> str:
    d = b.get("dort") or {}
    return (f'<div class="falldb-zelle">{_typ_wert(d.get("typ"), d.get("wert"))}'
            f'<div class="klein">Bewertung dort: {_bewertung(d.get("bewertung"))}</div></div>')


def _fall_weg(fall_id: str) -> str:
    return "#/falldb/bezuege/" + quote(str(fall_id), safe="")


def _zusammen(befehl: str) -> str:
    return f'<code class="zusammen">{esc(befehl)}</code>'


def _geheimnisse_weg(text: str, geheimnis: str) -> str:
    """Ein gesuchter Wert, wie er ins Zugriffsprotokoll kommt: Werte von Schlüsseln (aus der Schlüsseldatei und der Umgebung, wie im
    Fehlerprotokoll) und das Geheimnis dieser Oberfläche stehen dort nur mit ihrem Namen."""
    for wert, name in [(geheimnis, "Geheimnis der Oberfläche"), *fehlerbuch.schluesselwerte()]:
        if wert and wert in text:
            text = text.replace(wert, f"‹{name}›")
    return text


def _relativ(pfad) -> str:
    try:
        return pfad.resolve().relative_to(PROJEKT.resolve()).as_posix()
    except ValueError:
        return str(pfad)


# --------------------------------------------------------------------------- Teile der Seite

def lesen_hinweis() -> str:
    """Die Seite für ein Fenster ohne Geheimnis in der bedienbaren Oberfläche (GET /api/falldb): nur, wo sie zu sehen ist."""
    return KOPF + f'<p class="banner auskunft">{esc(OHNE_GEHEIMNIS)}</p>'


WANN = ("Eine Ermittlung nutzt den Schalter ab ihrem nächsten Start oder Fortsetzen: Das Gateway liest ihn beim Start, wie die Schalter der "
        "Quellen. Rapport, Terminal und diese Seite lesen ihn bei jedem Aufruf.")


def _einschalten_html(s: dict) -> str:
    """Wie man die Fall-DB einschaltet. Steht der Schalter in der Umgebung des Terminals, aus dem die Oberfläche gestartet wurde, gilt er vor
    .env: Dann hilft ein Eintrag in .env nichts, und die Seite sagt das, wie die Seite «Quellen» bei einem Schlüssel aus der Umgebung."""
    an, aus = _zusammen(falldb.EINSTELLUNG + "=an"), _zusammen(falldb.EINSTELLUNG + "=aus")
    if s.get("herkunft") == "Umgebung":
        return ("<h2>Einschalten</h2><p>Der Schalter steht in der Umgebung des Terminals, aus dem diese Oberfläche gestartet wurde, und gilt "
                f'dort vor der Schlüsseldatei <span class="mono pfad">.env</span>: Ein Eintrag in .env ändert nichts. Die Variable '
                f"{_zusammen(falldb.EINSTELLUNG)} im Terminal entfernen oder {an} setzen, dann die Oberfläche aus diesem Terminal neu starten. "
                f"{esc(WANN)}</p>")
    return ("<h2>Einschalten</h2><p>In der Schlüsseldatei <span class=\"mono pfad\">.env</span> im Projektordner die Zeile "
            f"{aus} entfernen oder {an} setzen, dann diese Seite neu laden. {esc(WANN)}</p>")


def aus_html() -> str:
    """Die Seite bei ausgeschalteter Fall-DB: der Zustand, was das heisst, wie man sie einschaltet. Gelesen wird unter db/ nur, was die Frist
    braucht (seite() wendet sie vorher an): das Datum der Aufnahme am Anfang jeder Datei."""
    s = falldb.schalter()
    wie = f"{falldb.EINSTELLUNG}={s['wert']}"
    py = plattform.PY
    f = falldb.frist()
    jahre = f["jahre"]
    return ("<h2>Stand</h2><dl class='felder'><dt>Schalter</dt><dd>" + _marke("z-leer", "⏻ ausgeschaltet") + f' <span class="mono">{esc(wie)}</span>'
            + (' <span class="klein">(ein Wert, der weder an noch aus heisst, gilt als aus)</span>' if s["unbekannt"] else "")
            + (' <span class="klein">(aus der Umgebung des Terminals)</span>' if s.get("herkunft") == "Umgebung" else "") + "</dd></dl>"
            '<p class="banner auskunft">Die Fall-DB ist an diesem Arbeitsplatz ausgeschaltet. Solange sie aus ist, nimmt der Rapport keinen Fall auf, '
            'die Ermittlung gleicht nicht mit anderen Fällen ab, und diese Seite liest unter <span class="mono pfad">db/</span> nur, was die Frist '
            'braucht (unten). Was dort schon '
            "liegt, bleibt liegen. Im "
            "Abschnitt «Bezüge zu anderen Fällen» des Rapports steht dann «Fall-DB ausgeschaltet».</p>"
            f"<p class='klein'>Die Frist gilt auch ausgeschaltet: Ein Fall bleibt höchstens {jahre} {'Jahr' if jahre == 1 else 'Jahre'} nach seiner letzten "
            "Aufnahme, danach nimmt die Fall-DB ihn heraus. Dafür liest sie nur das Datum der Aufnahme jedes Falls.</p>"
            # Eine ungültige oder zu lange Einstellung meldet die Seite auch ausgeschaltet, wie eingeschaltet (frist_html). Bis zur Nachbesserung
            # vom 02.12.2026 fehlte die Meldung hier (Befund der Gegenprüfung)
            + (f'<p class="banner">{esc(f["meldung"])}</p>' if f["meldung"] else "")
            + _einschalten_html(s)
            + am_terminal("<p class='klein'>Auch ausgeschaltet geht am Terminal: "
                          f"{_zusammen(py + ' tools/db.py stand')} (sagt «aus») und {_zusammen(py + ' tools/db.py entfernen <Fall-ID>')}: einen "
                          "Fall herausnehmen. Daten entfernen ist immer erlaubt.</p>"))


def stand_html(s: dict) -> str:
    """Der Stand: Zahl der Fälle und Indikatoren, zuletzt aufgenommen, Zustand des Index, unlesbare Dateien."""
    if not s.get("bereit"):
        return f'<h2>Stand</h2><p class="banner fehler">Die Fall-DB ist nicht bereit: {esc(s.get("grund") or "unbekannter Grund")}</p>'
    zuletzt = s.get("zuletzt_aufgenommen")
    index = _marke("z-gut", "✓ bereit")
    kacheln = [
        (str(s.get("faelle", 0)), "Fälle", "mit erzeugtem Rapport aufgenommen"),
        (str(s.get("indikatoren", 0)), "Indikatoren", "technische, der Täterseite"),
        (esc(_datum(zuletzt)) if zuletzt else "–", "zuletzt aufgenommen", esc(_datum(zuletzt, True)[11:]) if zuletzt else "noch kein Fall"),
        (index, "Index", "Volltext mit FTS5" if s.get("volltext") else "ohne FTS5: Rückfall, findet dasselbe"),
    ]
    html_ = ('<h2>Stand</h2><div class="kacheln falldb-stand">'
             + "".join(f'<div class="kachel"><div class="wert">{wert}</div><div class="name">{esc(name)}</div><div class="zusatz">{zusatz}</div></div>'
                       for wert, name, zusatz in kacheln) + "</div>")
    if s.get("unlesbar"):
        html_ += (f'<p class="banner">{_marke("z-leer", "– nicht lesbar")} und deshalb nicht im Index: '
                  + ", ".join(f'<span class="fallid">{esc(f)}</span>' for f in s["unlesbar"])
                  + f". Neu aufnehmen bringt sie in Ordnung, am Terminal: {_zusammen(plattform.PY + ' tools/db.py aufnehmen <Fall-ID>')}.</p>")
    return html_ + frist_html(s)


def frist_html(s: dict) -> str:
    """Die Frist (Entscheid des Eigentümers vom 02.12.2026): wie lange ein Fall bleibt, welcher als nächster herauskommt, und ob die
    Einstellung ungültig ist (dann gilt die längste Frist). Die Vorgangsnummer eines Falls steht hier nie: Sie bleibt unter db/."""
    f = s.get("frist") or {}
    if not f:
        return ""
    jahre = f.get("jahre")
    n = s.get("naechster")
    return (f'<p class="klein falldb-frist">Frist: Ein Fall bleibt höchstens {esc(jahre)} {"Jahr" if jahre == 1 else "Jahre"} nach seiner letzten '
            "Aufnahme in der Fall-DB. Danach nimmt sie ihn von selbst heraus, samt MISP-Export, und ebenso ältere Zeilen des Zugriffsprotokolls. "
            + (f'Als Nächster fällig: <span class="fallid">{esc(n["fall"])}</span> am {esc(_datum(n["faellig"]))}.' if n else "Zurzeit ist kein Fall fällig.")
            + "</p>" + (f'<p class="banner">{esc(f["meldung"])}</p>' if f.get("meldung") else ""))


def _ueberschrift(text: str, mit_ergebnis: bool) -> str:
    """Die Überschrift eines Formulars. Gedruckt wird das Formular nie (bedienung.css): Ohne Ergebnis darunter stünde die Überschrift
    im Druck allein da, deshalb druckt sie dann auch nicht. Bis zum 01.12.2026 stand sie dort ohne Inhalt (Befund der Gegenprüfung)."""
    return f'<h2>{esc(text)}</h2>' if mit_ergebnis else f'<h2 class="nicht-drucken">{esc(text)}</h2>'


def suche_form(wert: str = "", typ: str = "", mit_ergebnis: bool = False) -> str:
    """Das Formular «Wert suchen». Es ändert nichts: Das Skript setzt die Adresse #/falldb/suche/<Wert>[/<Typ>], die Seite holt das Ergebnis."""
    optionen = [("", "automatisch erkennen")] + [(t, TYP_NAME.get(t, t)) for t in falldb.TYPEN]
    return (_ueberschrift("Wert suchen", mit_ergebnis) + '<form class="falldb-form" role="search" data-falldb="suche">'
            '<div class="feld breit"><label for="falldb-wert">Wert: IP-Adresse, Domain, URL, Hash, Wallet, Konto …</label>'
            f'<input id="falldb-wert" name="wert" type="search" value="{esc(wert)}" maxlength="{WERT_LAENGE}" required autocomplete="off" spellcheck="false"></div>'
            '<div class="feld"><label for="falldb-typ">Typ <span class="klein">(freiwillig)</span></label><select id="falldb-typ" name="typ">'
            + "".join(f'<option value="{esc(w)}"{" selected" if w == typ else ""}>{esc(t)}</option>' for w, t in optionen)
            + '</select></div><div class="knoepfe"><button type="submit">Suchen</button></div></form>'
            '<p class="klein nicht-drucken">Der Typ ergibt sich meist aus der Schreibweise. Ein Platzhalter aus der Pseudonymisierung ([PERSON_01], [ORG_01] …) wird nie gesucht: Er steht in jedem Fall für '
            "etwas anderes. Ab drei Zeichen findet die Suche auch Werte, die den Suchtext enthalten.</p>")


def bezuege_form(fall: str = "", mit_ergebnis: bool = False) -> str:
    return (_ueberschrift("Bezüge eines Falls", mit_ergebnis) + '<form class="falldb-form" data-falldb="bezuege">'
            '<div class="feld"><label for="falldb-fall">Fall-ID</label>'
            f'<input id="falldb-fall" name="fall" type="text" value="{esc(fall)}" maxlength="64" required autocomplete="off" spellcheck="false"></div>'
            '<div class="knoepfe"><button type="submit">Bezüge zeigen</button></div></form>'
            '<p class="klein nicht-drucken">Vergleicht die Indikatoren des Falls, wie seine Fallakte jetzt ist, mit allen anderen Fällen der Fall-DB. '
            "Gibt es die Fallakte nicht mehr, gilt sein Eintrag in der Fall-DB.</p>")


def _bezug_tabelle(liste: list[dict], name: str, mit_hier: bool) -> str:
    kopf = ["Stärke und Art des Bezugs"] + (["In diesem Fall"] if mit_hier else []) + ["Anderer Fall", "Dort"]
    zeilen = []
    for b in liste:
        h = b.get("hier") or {}
        zeile = [_staerke(b)] + ([_typ_wert(h.get("typ"), h.get("wert"), h.get("id"))] if mit_hier else []) + [_anderer_fall(b.get("dort") or {}), _dort(b)]
        zeilen.append(zeile)
    return ohne_csv(tabelle(kopf, zeilen, name))


def suche_ergebnis(wert: str, typ: str, geheimnis: str) -> str:
    """Sucht und hält den Zugriff fest. Ein Platzhalter, eine interne Adresse oder ein unbekannter Typ wird nicht gesucht: Die Seite sagt
    es, und das Zugriffsprotokoll hält die Absage fest (den Platzhalter nur als «[Platzhalter]», den Grund nur als Kennwort: Die Meldung auf
    der Seite wiederholt die Eingabe, das Protokoll nie)."""
    text = " ".join(str(wert or "").split())
    if not text:
        return '<p class="banner auskunft">Bitte einen Wert eingeben.</p>'
    if len(text) > WERT_LAENGE:
        falldb.zugriff_festhalten("suche", wert=_geheimnisse_weg(text, geheimnis), typ=typ or None, ergebnis="abgelehnt", grund="zu lang")
        return f'<p class="banner">Nicht gesucht: Der Wert ist länger als {WERT_LAENGE} Zeichen.</p>'
    try:
        r = dbwerkzeug.suchen(text, typ or None)
    except falldb.Ausgeschaltet:
        raise
    except falldb.Fehler as e:
        falldb.zugriff_festhalten("suche", wert=_geheimnisse_weg(text, geheimnis), typ=typ or None, ergebnis="abgelehnt",
                                  grund=e.grund or "anderer Grund")
        return f'<p class="banner" data-falldb-absage>Nicht gesucht: {esc(e)}</p>'
    treffer = r["treffer"]
    falldb.zugriff_festhalten("suche", wert=_geheimnisse_weg(text, geheimnis), typ=typ or None, treffer=len(treffer))
    z = r["zahlen"]
    als = ", ".join(TYP_NAME.get(t, t) for t in r["typen"]) or "Volltext"
    kopf = (f'<p data-falldb-ergebnis>Gesucht: <span class="mono">{esc(r["eingabe"])}</span> als {esc(als)}. '
            + (f"{len(treffer)} Treffer: {z['stark']} stark, {z['abgeleitet']} abgeleitet, "
               f"{z['schwach']} {'Hinweis' if z['schwach'] == 1 else 'Hinweise'} (schwach), {r['volltext']} mit dem Suchtext im Wert.</p>"
               if treffer else "Kein Treffer in einem anderen Fall.</p>"))
    if not treffer:
        return kopf.replace("<p data-falldb-ergebnis>", '<p class="leer" data-falldb-ergebnis>', 1)
    return kopf + _bezug_tabelle(treffer, "Treffer in der Fall-DB", False) + f'<p class="klein">{esc(STAERKE_ERKLAERT)}</p>'


def bezuege_ergebnis(fall: str, geheimnis: str = "") -> str:
    """Die Bezüge eines Falls zu allen anderen (tools/db.py bezuege), mit Eintrag im Zugriffsprotokoll. Eine Eingabe, die einen Schlüssel
    enthält, ist danach keine gültige Fall-ID mehr und steht so im Protokoll. Der Grund einer Absage steht dort nur als Kennwort."""
    fall = str(fall or "").strip()
    if not fall:
        return '<p class="banner auskunft">Bitte eine Fall-ID eingeben.</p>'
    try:
        r = dbwerkzeug.bezuege(fall)
    except falldb.Ausgeschaltet:
        raise
    except falldb.Fehler as e:
        falldb.zugriff_festhalten("bezuege", fall=_geheimnisse_weg(fall, geheimnis), ergebnis="abgelehnt", grund=e.grund or "anderer Grund")
        return f'<p class="banner" data-falldb-absage>Keine Bezüge abgerufen: {esc(e)}</p>'
    liste = r["bezuege"]
    falldb.zugriff_festhalten("bezuege", fall=r["fall"], treffer=len(liste))
    z, andere = r["zahlen"], r["fall_db"].get("andere_faelle") or 0
    weg = ", ".join(f"{n} {falldb.AUSSCHLUSS_WORT.get(g, g)}" for g, n in (r.get("ausgelassen") or {}).items() if n)
    kopf = (f'<p data-falldb-ergebnis>Fall <span class="fallid">{esc(r["fall"])}</span>: {len(r["verglichen"])} Indikatoren verglichen mit '
            f"{andere} {'anderen Fall' if andere == 1 else 'anderen Fällen'}. "
            + (f"{len(liste)} {'Bezug' if len(liste) == 1 else 'Bezüge'}: {z['stark']} stark, {z['abgeleitet']} abgeleitet, "
               f"{z['schwach']} {'Hinweis' if z['schwach'] == 1 else 'Hinweise'} (schwach)." if liste else "Keine Bezüge.")
            + (f' <span class="klein">Nicht verglichen: {esc(weg)}.</span>' if weg else "") + "</p>")
    if not liste:
        return kopf.replace("<p data-falldb-ergebnis>", '<p class="leer" data-falldb-ergebnis>', 1)
    return kopf + _bezug_tabelle(liste, f"Bezüge von {r['fall']}", True) + f'<p class="klein">{esc(STAERKE_ERKLAERT)}</p>'


def liste_html(s: dict) -> str:
    """Die Fälle in der Fall-DB, die zuletzt aufgenommenen zuerst. Die Fall-ID jeder Zeile ist ein Verweis auf die Bezüge ihres Falls."""
    if not s.get("bereit"):
        return ""
    faelle = dbwerkzeug.uebersicht()
    if not faelle:
        return ('<h2>Fälle in der Fall-DB</h2><p class="leer">Die Fall-DB enthält noch keinen Fall. Ein Fall kommt hinein, sobald sein Rapport '
                "erzeugt ist.</p>")
    zeilen = [[f'<a class="fallid" href="{esc(_fall_weg(f["fall"]))}" aria-label="Bezüge von Fall {esc(f["fall"])} zeigen">{esc(f["fall"])}</a>',
               esc(f["titel"]), esc(_datum(f["aufgenommen"], True)),
               _marke("z-warnung", "! Entwurf") if f["rapport"] == "entwurf" else _marke("z-gut", "✓ geprüft"), str(f["indikatoren"])]
              for f in faelle[:LISTE_GRENZE]]
    mehr = (f'<p class="klein">Gezeigt sind die {LISTE_GRENZE} zuletzt aufgenommenen von {len(faelle)} Fällen. Die übrigen findet die Suche nach '
            "einem ihrer Werte oder die Fall-ID oben.</p>" if len(faelle) > LISTE_GRENZE else "")
    return ('<h2>Fälle in der Fall-DB</h2><p class="klein">Ein Klick auf die Fall-ID zeigt die Bezüge dieses Falls zu allen anderen. Platzhalter '
            "in Titeln stehen als «[Platzhalter]» da: Ausserhalb ihres Falls stehen sie für nichts.</p>"
            + ohne_csv(tabelle(["Fall-ID", "Titel", "Aufgenommen", "Rapport", "Indikatoren"], zeilen, "Fälle in der Fall-DB")) + mehr)


def terminal_html() -> str:
    py = plattform.PY
    befehle = ((f"{py} tools/db.py stand", "was in der Fall-DB liegt"),
               (f"{py} tools/db.py aufnehmen <Fall-ID>", "einen Fall aufnehmen oder auf den Stand bringen"),
               (f"{py} tools/db.py entfernen <Fall-ID>", "einen Fall herausnehmen, mit Bestätigung (die Fallakte bleibt)"),
               (f"{py} tools/db.py neu-aufbauen", "den Suchindex aus den JSON-Dateien neu aufbauen"),
               (f"{py} tools/db.py frist", "wann welcher Fall nach der Frist herauskommt"),
               (f"{py} tools/db.py misp <Fall-ID> --vorgang <Nummer>", "den Fall als Ereignis im MISP-Format ausgeben, mit «Case-<Vorgangsnummer>». "
                                                                      "Die Nummer bleibt in der Fall-DB gemerkt, diese Seite zeigt sie nie"))
    return am_terminal("<p class='klein'>Aufnehmen, Herausnehmen, Neuaufbau und der Export im MISP-Format gehen nur am Terminal. Die Seite liest nur.</p>"
                       "<ul class='klein befehle'>" + "".join(f"<li>{_zusammen(b)}: {esc(w)}</li>" for b, w in befehle) + "</ul>")


def zugriffe_html() -> str:
    """Wo das Zugriffsprotokoll liegt und wie viele Zeilen es hat. Den Inhalt zeigt die Seite nicht."""
    n = falldb.zugriffe_zahl()
    return ('<details class="mehr falldb-zugriffe"><summary>Zugriffsprotokoll</summary><p class="klein">Jede Suche und jeder Abruf von Bezügen '
            "auf dieser Seite steht mit Zeit, Art, Typ, gesuchtem Wert oder Fall-ID und Zahl der Treffer im Zugriffsprotokoll "
            f'<span class="mono pfad">{esc(_relativ(falldb.zugriffsprotokoll()))}</span>, auch eine Absage. Ein Platzhalter steht dort nur als '
            "«[Platzhalter]», ein Schlüssel nur mit seinem Namen. "
            f"Bisher {n} {'Eintrag' if n == 1 else 'Einträge'}. Es gehört zur Fall-DB: «Alles löschen» und «Vollständig deinstallieren» sichern "
            "und löschen es mit ihr.</p></details>")


# --------------------------------------------------------------------------- Die Seite

def seite(angaben: dict, geheimnis: str = "") -> dict:
    """Die ganze Seite für das Fenster mit dem Geheimnis (POST /api/falldb). `angaben`: {"art": "suche", "wert", "typ"} oder
    {"art": "bezuege", "fall"} oder leer. Gibt {"titel", "html"} zurück."""
    if not falldb.eingeschaltet():
        with contextlib.suppress(falldb.Fehler, OSError):     # die Frist gilt auch ausgeschaltet: Sie liest nur das Datum der Aufnahme
            falldb.frist_anwenden()
        return {"titel": TITEL, "html": KOPF + aus_html()}
    art = str(angaben.get("art") or "")
    wert, typ = str(angaben.get("wert") or ""), str(angaben.get("typ") or "")
    fall = str(angaben.get("fall") or "")
    s = dbwerkzeug.stand()
    try:
        ergebnis_suche = suche_ergebnis(wert, typ, geheimnis) if art == "suche" else ""
        ergebnis_bezuege = bezuege_ergebnis(fall, geheimnis) if art == "bezuege" else ""
    except falldb.Ausgeschaltet:        # zwischen zwei Aufrufen ausgeschaltet
        return {"titel": TITEL, "html": KOPF + aus_html()}
    titel = (f"Suche · {TITEL}" if art == "suche" else f"Bezüge · {fall.strip()} · {TITEL}" if art == "bezuege" and fall.strip() else TITEL)
    return {"titel": titel,
            "html": (KOPF + stand_html(s) + suche_form(wert if art == "suche" else "", typ if art == "suche" else "", bool(ergebnis_suche))
                     + ergebnis_suche + bezuege_form(fall if art == "bezuege" else "", bool(ergebnis_bezuege)) + ergebnis_bezuege + liste_html(s)
                     + terminal_html() + zugriffe_html())}

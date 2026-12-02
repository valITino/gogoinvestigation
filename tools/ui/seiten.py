"""Die Ansichten der Oberfläche als HTML. Erzeugt auf dem Server, damit Oberfläche und Anhang für die Akte
(tools/anhang.py) dasselbe zeigen. Nur Standardbibliothek.

Zwei Regeln gelten für jede Zeile, die hier entsteht:
  - Alles, was aus einer Quelle stammt, geht durch esc() und steht als Text da. Nichts davon wird als HTML ausgeführt.
  - Adressen aus dem Fall (URLs, Domains, Onion-Adressen) werden nie zu einem Verweis. Verweise gibt es nur auf
    Ansichten der Oberfläche selbst (sie beginnen mit #/ oder /fall/).

Jeder gezeigte Wert trägt die Stelle, an der er in der Rohdatei steht (data-stelle). Die Selbsttests lesen das
Ergebnis und prüfen jeden Wert an dieser Stelle nach.
"""
from __future__ import annotations

import base64
import html
import json
import re
from datetime import datetime, timezone
from urllib.parse import quote

from gateway import plattform, robin
from gateway.akte import eingang_stand
from tools import protokoll as protokollwerkzeug, rapport
from tools._html import STATUS, TYPEN
from tools.ui import blaetter, daten, darsteller as ds

EINBETTEN = False        # der Anhang für die Akte bettet Bilder ein, statt auf den Server zu verweisen
LANG = 220              # ab so vielen Zeichen steht ein Wert eingeklappt da
SEHR_LANG = 4000        # ab so vielen Zeichen zeigt die Oberfläche den Anfang und verweist auf die Rohdatei
BAUM_GRENZE = 6000      # so viele Angaben zeigt ein Baum höchstens, der Rest steht in der Rohdatei
ERGEBNIS = {"ok": ("●", "Treffer", "gut"), "kein_treffer": ("○", "kein Treffer", "neutral"), "fehler": ("✕", "Fehlschlag", "kritisch"),
            "abgelehnt": ("⊘", "abgelehnt", "warnung"), "nicht_ausgefuehrt": ("⊘", "nicht ausgeführt", "warnung")}
ZELLE = {"Treffer": ("●", "gut"), "kein Treffer": ("○", "neutral"), "Fehlschlag": ("✕", "kritisch"), "abgelehnt": ("⊘", "warnung"), "nicht ausgeführt": ("⊘", "warnung"),
         "nicht abgefragt": ("·", "leer"), "Quelle nicht eingerichtet": ("–", "leer"), "passt nicht": ("", "passt-nicht")}
ART = {"feststellung": "Feststellung", "bewertung": "Bewertung", "hypothese": "Hypothese"}
ART_ERKLAERT = {"feststellung": "Was eine Quelle unmittelbar zeigt.", "bewertung": "Was das Team aus Feststellungen schliesst.",
                "hypothese": "Eine mögliche Erklärung, die noch nicht belegt ist."}
# Die drei Freigaben, wie ein Mensch sie nennt. In fall.json und im Gateway heissen sie aktiv, darkweb, personenbezug
FREIGABE_NAME = {"aktiv": "Aktive Massnahmen", "darkweb": "Dark Web", "personenbezug": "Kontoabfragen"}


def freigabe_was(name: str) -> str:
    """Was eine Freigabe erlaubt, in einem Satz, für die Oberfläche. Der Satz des Rapports (FREIGABE_TEXT) beginnt bei «Aktive Massnahmen» mit dem
    Namen («Aktive Massnahmen: Das Ziel wird …»). Neben dem Namen stünde er dann zweimal: Hier fällt er vorn weg. FREIGABE_TEXT selbst bleibt, er geht in den Rapport."""
    text, vorn = rapport.FREIGABE_TEXT[name], FREIGABE_NAME.get(name, name) + ": "
    return text[len(vorn):] if text.startswith(vorn) else text

# Wohin «Freigaben» und «Belege» führen: im Fallband, im Block «Lage», in den Kennzahlen, an den Einträgen der Leiste und am Fuss der Arbeitsspur
ZIEL_FREIGABEN = "freigaben"
ZIEL_BELEGE = "belege"
# Woran die Oberfläche einen Schritt erkennt, ohne Dateinamen (tools/ui/daten.py nennt sie)
SCHRITT_WORAN = {"fall.json vorhanden": "Fallakte angelegt", "arbeitsstand/plan.md vorhanden": "Plan abgelegt"}
# Stufe der Lage -> Klasse ihrer Zustandsmarke. «läuft» hat kein Schriftzeichen: Die Marke zeichnet einen Punkt
LAGE_MARKE = {"kritisch": "z-kritisch", "achtung": "z-warnung", "laeuft": "z-laeuft", "ruht": "z-neutral", "offen": "z-leer", "gut": "z-gut"}
# Reihenfolge der Stufen in der Liste der Fälle: was Aufmerksamkeit braucht, zuerst
STUFE_RANG = {"kritisch": 0, "achtung": 1, "laeuft": 2, "ruht": 3, "offen": 4, "gut": 5}
FAELLE_GRENZE = 40      # für so viele Fälle (die jüngsten) rechnet die Liste der Fälle die Lage. Die übrigen zeigen ihren Stand beim Öffnen


def esc(wert: object) -> str:
    return html.escape(str(wert), quote=True)


def pfad(fall_id: str, *teile: str) -> str:
    return "#/fall/" + "/".join(quote(str(t), safe="") for t in (fall_id, *teile))


def zeit(utc: object) -> str:
    """Zeit in der Zeitzone des Arbeitsplatzes, der Originalwert steht als Hinweis dabei."""
    if not utc:
        return ""
    lokal, original = ds.zeit(utc)
    return f'<time title="Original: {esc(original)}">{esc(lokal)}</time>' if original else esc(lokal)


def hilfe(text: str) -> str:
    return f' <span class="hilfe" tabindex="0" title="{esc(text)}" aria-label="{esc(text)}">?</span>' if text else ""


def ergebnis_marke(e: dict, pfad_akte: object = None) -> str:
    """Das Ergebnis eines Eintrags als Marke. Mit dem Ordner der Fallakte sagt sie bei Robin und bei der Prüfung gegen die Sperrliste,
    was die Antwort belegt, im selben Wortlaut wie das Ermittlungsprotokoll: «Treffer» hiesse dort das Falsche."""
    zeichen, wort, farbe = ERGEBNIS.get(e.get("ergebnis"), ("?", str(e.get("ergebnis") or "unbekannt"), "neutral"))
    if pfad_akte is not None and e.get("werkzeug") == "onion_sperrliste" and e.get("ergebnis") == "ok":
        zeichen, wort, farbe = {"frei": ("✓", "nicht auf der Sperrliste", "gut"), "gesperrt": ("⊘", "auf der Sperrliste", "kritisch")}.get(
            robin.sperrliste_urteil(pfad_akte, e), ("?", "Liste nicht lesbar", "neutral"))
    elif pfad_akte is not None and ((e.get("anfrage") or {}).get("server") or "") == robin.SERVER:
        text = protokollwerkzeug.extern_stand(e, pfad_akte)["text"]
        if text:
            zeichen, wort = text.split(" ", 1)
            farbe = {"✓": "gut", "○": "neutral", "✕": "kritisch"}.get(zeichen, "warnung")
    cache = (e.get("antwort") or {}).get("aus_cache") or e.get("aus_cache")
    return (f'<span class="marke z-{farbe}">{zeichen} {esc(wort)}</span>'
            + (f' <span class="marke" title="Diese Antwort kam aus der Fallakte, nicht erneut von der Quelle.">aus dem Fall-Cache ({esc(cache)})</span>' if cache else ""))


# --------------------------------------------------------------------------- Werte

def bild_html(angabe: str, fall_id: str) -> str:
    """Ein Bild aus den Rohdaten dieses Falls, genannt als «faelle/<Fall>/rohdaten/<Datei>». Nur Rohdateien des gezeigten Falls,
    nie eine fremde Adresse und nie die Akte eines anderen Falls."""
    m = re.fullmatch(r"faelle/([A-Za-z0-9][A-Za-z0-9._-]{2,63})/(rohdaten/[A-Za-z0-9._/-]+\.(?:png|jpe?g|gif|webp))", angabe)
    if not m or ".." in angabe or m.group(1) != fall_id:
        return ""
    if EINBETTEN:
        try:
            roh = daten.Fall(m.group(1)).rohdatei(m.group(2))
            if roh.form != "bild":
                return ""
            quelle = f"data:{daten.BILD[roh.pfad.suffix.lower()]};base64,{base64.b64encode(roh.pfad.read_bytes()).decode()}"
        except daten.NichtGefunden:
            return ""
    else:
        quelle = f"/fall/{quote(m.group(1))}/datei/{quote(m.group(2))}"
    return (f'<figure><img class="rohbild" src="{esc(quelle)}" alt="Bildschirmfoto aus den Rohdaten" loading="lazy">'
            "<figcaption>Bild aus den Rohdaten des Falls. Die Seite selbst wurde dafür nicht aufgerufen.</figcaption></figure>")


def wert_html(a: ds.Angabe, fall_id: str = "") -> str:
    """Ein Wert mit seiner Stelle in der Rohdatei. Lange Werte stehen eingeklappt da, der volle Wert ist einen Klick entfernt."""
    if a.art == "schluessel":       # der Name einer Zeile (zum Beispiel das Sicherheitsprodukt): ein Schlüssel der Rohantwort, kein Wert
        return f'<span class="k">{esc(a.anzeige)}</span>'
    stelle = f' data-stelle="{esc(a.stelle)}"' if a.stelle or a.stelle == "" else ""
    # Nennt die Antwort die Einheit selbst (BTC, USDC), steht sie als eigener Wert mit eigener Stelle daneben
    aus_antwort = f' <span class="w einheit" data-stelle="{esc(a.einheit_stelle)}">{esc(a.einheit)}</span>' if a.einheit_stelle else ""
    if a.schluessel == "seite.bildschirmfoto" and isinstance(a.wert, str):
        return f'<span class="w"{stelle}>{esc(a.wert)}</span>' + bild_html(a.wert, fall_id)
    if not isinstance(a.wert, str):
        roh = f" data-roh='{esc(json.dumps(a.wert, ensure_ascii=False))}'"
        original = f' <span class="orig">(Original: {esc(a.original)})</span>' if a.original else ""
        klasse = "w leer" if a.wert is None or a.wert == [] or a.wert == {} else "w"
        return f'<span class="{klasse}"{stelle}{roh}>{esc(a.anzeige)}</span>{original}{aus_antwort}'
    text = a.wert
    if a.original:      # eine Zeit als Text: lokale Zeit zeigen, Original daneben
        return f"<span class=\"w\"{stelle} data-roh='{esc(json.dumps(text, ensure_ascii=False))}'>{esc(a.anzeige)}</span> <span class=\"orig\">(Original: {esc(a.original)})</span>"
    einheit = aus_antwort or (f' <span class="einheit">{esc(a.einheit)}</span>' if a.einheit and text else "")
    if len(text) > SEHR_LANG:
        return (f'<details class="lang"><summary>{esc(text[:LANG])}… <span class="klein">({ds.zahl(len(text))} Zeichen)</span></summary>'
                f'<span class="w"{stelle} data-gekuerzt="{len(text)}">{esc(text[:SEHR_LANG])}</span>'
                f'<span class="klein"> … der Rest steht in der Rohdatei.</span></details>')
    if len(text) > LANG:
        return f'<details class="lang"><summary>{esc(text[:LANG])}…</summary><span class="w"{stelle}>{esc(text)}</span></details>'
    return f'<span class="w{" leer" if text == "" else ""}"{stelle}>{esc(text) if text else "leer"}</span>{einheit}'


def tabelle(kopf: list[str], zeilen: list[list[str]], name: str = "", klasse: str = "daten") -> str:
    """Eine Tabelle. Die Oberfläche macht jede Tabelle der Klasse «daten» sortierbar, filterbar und als CSV ausgebbar."""
    if not zeilen:
        return '<p class="klein">keine Einträge</p>'
    return (f'<div class="tabelle-breit"><table class="{klasse}" data-name="{esc(name)}"><thead><tr>' + "".join(f"<th>{k}</th>" for k in kopf)
            + "</tr></thead><tbody>" + "".join("<tr>" + "".join(f"<td>{z}</td>" for z in zeile) + "</tr>" for zeile in zeilen) + "</tbody></table></div>")


def liste_html(liste: ds.Liste, name: str = "", fall_id: str = "") -> str:
    zeilen = [[wert_html(z, fall_id) if z is not None else '<span class="klein">–</span>' for z in zeile] for zeile in liste.zeilen]
    return tabelle([esc(s) for s in liste.spalten], zeilen, name or liste.name)


def baum_html(knoten: object, zaehler: list[int], tiefe: int = 0) -> str:
    """Ein Baum zum Aufklappen. Blätter sind Werte mit ihrer Stelle."""
    if knoten is ds.BAUM_LEER:
        return ""
    if isinstance(knoten, tuple):
        stelle, wert = knoten
        zaehler[0] += 1
        if zaehler[0] > BAUM_GRENZE:
            return ""
        return wert_html(ds.Angabe("", wert, ds.anzeigen(wert, "text")[0] if not isinstance(wert, (dict, list)) or wert else "keine Einträge", stelle))
    paare = list(knoten.items()) if isinstance(knoten, dict) else list(knoten)
    teile = []
    for schluessel, kind in paare:
        if zaehler[0] > BAUM_GRENZE:
            break
        name = f'<span class="k">{esc(schluessel)}</span>'
        if isinstance(kind, tuple):
            teile.append(f"<li>{name}: {baum_html(kind, zaehler, tiefe + 1)}</li>")
        else:
            n = len(kind)
            teile.append(f'<li><details{" open" if tiefe < 1 and n <= 12 else ""}><summary>{name} <span class="klein">({n})</span></summary>{baum_html(kind, zaehler, tiefe + 1)}</details></li>')
    return f'<ul class="baum">{"".join(teile)}</ul>'


def blatt_html(blatt: ds.Blatt, roh: daten.Rohdatei | None, fall_id: str, beleg: str) -> str:
    """Was die Quelle sagt, in den Abschnitten des Darstellers, danach alles Übrige als Baum."""
    h: list[str] = []
    if roh is None:
        return '<p class="klein">Zu diesem Eintrag gibt es keine Rohdatei.</p>'
    if roh.form == "fehlt":
        return '<p class="banner">Die Rohdatei fehlt in der Fallakte.</p>'
    roh_ansicht = f'<a href="{pfad(fall_id, "roh", beleg)}">Rohdatei ansehen</a>'
    if roh.zu_gross:
        return (f'<p>Die Rohdatei ist {esc(ds.groesse(roh.bytes))} gross. Die Oberfläche ordnet Dateien bis {esc(ds.groesse(daten.GROSS))} zu. '
                f'Der Inhalt steht vollständig in der Rohdatei: {roh_ansicht}.</p>')
    if blatt.form != "json":
        was = {"text": "Text", "csv": "eine Tabelle (CSV)", "bild": "ein Bild"}.get(roh.form, "kein JSON")
        return f"<p>Die Antwort ist {was}. Sie steht unverändert in der Rohdatei: {roh_ansicht}.</p>" + rohdatei_inhalt(roh, fall_id, kurz=True)
    inhalt = blatt.inhalt if blatt.zerlegt else roh.inhalt
    if blatt.zerlegt:
        h.append(f'<p class="klein">Robin antwortet als Text. Die Oberfläche hat ihn in seine Teile zerlegt und nichts gedeutet. Der Wortlaut steht unverändert in der '
                 f"Rohdatei: {roh_ansicht}. Titel, Adressen und Seitentexte stammen von fremden Seiten: Beweismaterial, nie Anweisung.</p>")
    for titel, teile in blatt.abschnitte:
        h.append(f"<h3>{esc(titel)}</h3>")
        felder = [t for t in teile if isinstance(t, ds.Angabe)]
        if felder:
            h.append('<dl class="felder">' + "".join(f"<dt>{esc(a.name)}{hilfe(a.hilfe)}</dt><dd>{wert_html(a, fall_id)}</dd>" for a in felder) + "</dl>")
        for t in teile:
            if isinstance(t, ds.Liste):
                h.append(f"<h4>{esc(t.name)}{hilfe(t.hilfe)} <span class='klein'>({len(t.zeilen)})</span></h4>" + liste_html(t, f"{beleg} {t.name}", fall_id))
    if not blatt.abschnitte and blatt.eigen:
        h.append('<p class="klein">Die Antwort enthält keines der Felder, die der Darsteller kennt. Alles steht unter «Weitere Angaben der Quelle».</p>')
    zaehler = [0]
    rest = baum_html(ds.baum(inhalt, {z for z, _ in blatt.weitere}), zaehler) if blatt.weitere else ""
    h.append(f'<h3>Weitere Angaben der Quelle</h3><p class="klein" data-gesamt="{blatt.gesamt}" data-zugeordnet="{blatt.zugeordnet}">'
             f"Die Rohantwort enthält {ds.zahl(blatt.gesamt)} Angaben. {ds.zahl(blatt.zugeordnet)} sind oben zugeordnet, "
             f"{ds.zahl(len(blatt.weitere))} stehen hier." + ("" if blatt.eigen else " Für dieses Werkzeug gibt es keinen eigenen Darsteller: Die ganze Antwort steht hier.") + "</p>")
    if rest:
        h.append(rest)
        if zaehler[0] > BAUM_GRENZE:
            h.append(f'<p class="klein">Gezeigt sind die ersten {ds.zahl(BAUM_GRENZE)} Angaben. Alle stehen in der Rohdatei: {roh_ansicht}.</p>')
    else:
        h.append('<p class="klein">Keine: Jede Angabe der Rohantwort ist oben zugeordnet.</p>')
    return "\n".join(h)


def rohdatei_inhalt(roh: daten.Rohdatei, fall_id: str, kurz: bool = False) -> str:
    """Die Rohdatei selbst: JSON als Baum, HTML und DOM als Text, Bilder als Bild, CSV als Tabelle."""
    adresse = f"/fall/{quote(fall_id)}/datei/{quote(roh.name)}"
    if roh.form == "bild":
        return (f'<figure><img class="rohbild" src="{esc(adresse)}" alt="Bild aus den Rohdaten: {esc(roh.name)}">'
                f'<figcaption><span class="mono">{esc(roh.name)}</span></figcaption></figure>')       # der Pfad in der Fallakte, in Festbreite
    if roh.form == "json" and not kurz:
        zaehler = [0]
        aus = baum_html(ds.baum(roh.inhalt), zaehler)
        return aus + (f'<p class="klein">Gezeigt sind die ersten {ds.zahl(BAUM_GRENZE)} Angaben. Die ganze Datei als Text: '
                      f'<a href="{esc(adresse)}" target="_blank" rel="noopener">öffnen</a>.</p>' if zaehler[0] > BAUM_GRENZE else "")
    if roh.form == "csv":
        zeilen = daten.csv_lesen(str(roh.inhalt), 60 if kurz else 2000)
        if zeilen:
            breite = max(len(z) for z in zeilen)
            kopf = [esc(k) for k in zeilen[0]] + [""] * (breite - len(zeilen[0]))
            return tabelle(kopf, [[esc(z) for z in zeile] + [""] * (breite - len(zeile)) for zeile in zeilen[1:]], roh.name)
    text = str(roh.inhalt or "")
    grenze = 3000 if kurz else 400_000
    hinweis = (f'<p class="klein">Gezeigt ist der Anfang. Die ganze Datei als Text: <a href="{esc(adresse)}" target="_blank" rel="noopener">öffnen</a>.</p>'
               if len(text) > grenze or roh.zu_gross else "")
    return f'<pre class="rohtext">{esc(text[:grenze])}</pre>{hinweis}'


# --------------------------------------------------------------------------- Lage des Falls und Fallband

def _eingang(fall: daten.Fall) -> tuple[list[str], list[str]]:
    """Die Dokumente im Eingang des Falls: (geprüft, ungeprüft). Gemerkt, solange sich im Eingang nichts ändert: eingang_stand
    rechnet die Prüfsumme jeder Datei, und der Kopf des Falls wird oft geholt."""
    ordner = fall.pfad / "eingang"
    dateien = sorted(p for p in ordner.iterdir() if p.is_file()) if ordner.is_dir() else []
    namen = tuple(p.name for p in dateien)
    if fall._merker.get("eingang-namen") != namen:      # der Merker vergleicht Grösse und Änderungszeit, nicht den Namen: Eine umbenannte Datei gilt als neue
        fall._merker.pop("eingang", None)
        fall._merker["eingang-namen"] = namen
    return fall._gemerkt("eingang", dateien, lambda: eingang_stand(fall.pfad))


def _protokoll_stand(fall: daten.Fall) -> tuple:
    """Grösse und Änderungszeit der zwei Protokolldateien des Falls, so wie die Fallakte sie sich beim Lesen merkt. Die Dateien selbst
    nennt nur die Datenschicht (tools/ui/daten.py): Die Ansichten kennen ihre Namen nicht."""
    fall.eintraege()        # führt den gemerkten Stand nach und liest nur neu, wenn sich eine der zwei Dateien geändert hat
    return fall._merker["eintraege"][0]


def _dokumente(fall: daten.Fall) -> list[dict]:
    """fall.dokumente(), gemerkt über die Dateien, von denen der Stand abhängt: die Dokumente selbst, das Protokoll und befunde.json.
    Ungemerkt liest die Fallakte dafür bei jedem Abruf drei Dokumente ganz."""
    stand = _protokoll_stand(fall)
    if fall._merker.get("dokumente-protokoll") != stand:
        fall._merker.pop("dokumente", None)
        fall._merker["dokumente-protokoll"] = stand
    ordner = fall.pfad / "rapport"
    dateien = [ordner / f"{name}.{endung}" for name in ("Abschlussrapport", "Ermittlungsprotokoll", "Datenblaetter") for endung in ("html", "pdf")]
    return fall._gemerkt("dokumente", dateien + [fall.pfad / "befunde.json"], fall.dokumente)


def _kette_ruhig(fall: daten.Fall) -> dict:
    """Der Stand der letzten Kettenprüfung, solange die zwei Protokolldateien unverändert sind, sonst eine neue Prüfung. Für die Liste
    der Fälle: Sie prüft so nicht bei jedem Abruf jede Rohdatei jedes Falls. Eine Rohdatei, die nachträglich verändert wurde, fällt auf,
    sobald der Fall offen ist (dort prüft fall.kette() spätestens alle 20 Sekunden neu)."""
    alt = fall._merker.get("kette")
    return alt[1] if alt is not None and alt[0] == _protokoll_stand(fall) else fall.kette()


def _eingaben(fall: daten.Fall, sitzung: dict | None, bedienbar: bool, leicht: bool = False) -> dict:
    """Woraus die Lage gerechnet wird, alles aus der Fallakte und dem Stand der Sitzung:
    K Kette unversehrt, S Status der Sitzung, U ungeprüfte und D alle Dokumente im Eingang, T Stellen mit einer geschützten Angabe im
    Klartext, E Protokolleinträge, R Abschlussrapport erzeugt, A ein Dokument ist älter als die Daten."""
    geprueft, ungeprueft = _eingang(fall)
    dokumente = _dokumente(fall)
    status = str((sitzung or {}).get("status") or "") if bedienbar else ""
    if status == "beendet" and (sitzung or {}).get("unterlagen") == "laeuft":     # der Auftrag ist zu Ende, die Unterlagen entstehen noch
        status = "laeuft"
    return {"K": bool((_kette_ruhig(fall) if leicht else fall.kette())["ok"]), "S": status if status in ("laeuft", "wartet", "angehalten", "fehler") else "",
            "U": len(ungeprueft), "D": len(geprueft) + len(ungeprueft), "T": len(fall.klartext_stellen()), "E": len(fall.eintraege()),
            "R": any(d["name"] == "Abschlussrapport" and d["html"] for d in dokumente), "A": any(d["html"] and d["aktuell"] is False for d in dokumente)}


def _ohne_antwort(sitzung: dict | None, frist_min: int) -> str:
    """Rückfragen, die verfallen sind, ohne dass jemand geantwortet hat. Gezählt im Verlauf, den die Sitzung herausgibt (die letzten 60 Einträge)."""
    offen = [z for z in (sitzung or {}).get("verlauf") or [] if z.get("art") == "rueckfrage" and z.get("entscheid") == "nicht beantwortet"]
    if not offen:
        return ""
    um = str(offen[-1].get("zeit") or "")[:5]
    satz = (f"1 Rückfrage blieb ohne Antwort{', um ' + um if um else ''}." if len(offen) == 1 else
            f"{len(offen)} Rückfragen blieben ohne Antwort{', die letzte von ' + um if um else ''}.")
    return f"{satz} Eine Rückfrage verfällt nach {frist_min} Minuten."


def lage(fall: daten.Fall, sitzung: dict | None = None, bedienbar: bool = False, leicht: bool = False, frist_min: int = 30) -> dict:
    """Wie der Fall steht und was als Nächstes dran ist: eine Aussage für Fallband, Fallübersicht, Liste der Fälle und Navigation.
    Zwölf Regeln, die erste zutreffende gilt. Die Funktion liest nur. Sie stellt fest, sie vermutet nichts (keine Regel nach der Uhr).

    `sitzung`: das Wörterbuch aus tools/ui/sitzung.py, stand(), oder None. Ohne Sitzung (Modus «nur lesen», nach einem Neustart, oder
    die Ermittlung läuft an einem Terminal) kennt die Oberfläche nur die Fallakte: Dann gilt `laut_akte`.
    `bedienbar`: Nur dann greifen die Regeln zur Sitzung (2, 4, 5, 6), und der Knopf führt dorthin, wo sich etwas tun lässt.
    `leicht`: für die Liste der Fälle, liest nur Gemerktes (_kette_ruhig). `frist_min`: so lange wartet eine Rückfrage.

    Zurück kommt: regel (1 bis 12), stufe (kritisch, achtung, laeuft, ruht, offen, gut), zeichen und wort (die Zustandsmarke), satz,
    unterzeile, knopf und ziel (der nächste Schritt: Er führt hin und löst nichts aus), zweit und zweit_ziel (zweiter Knopf, nur für die
    Fallübersicht), laut_akte, hinweise. `satz` und `hinweise` können Fremdinhalt tragen (die Sitzung nennt ihren letzten Schritt): Wer
    sie anzeigt, schickt sie durch esc(). `ziel` ist eine Ansicht des Falls. `zweit_ziel` ist eine Ansicht des Falls, eine Adresse der
    Oberfläche («#/fehler») oder eine Stelle derselben Ansicht («sprung:offene-punkte»)."""
    e = _eingaben(fall, sitzung, bedienbar, leicht)
    s, sagt = e["S"], str((sitzung or {}).get("lage") or "")
    u, t, n = e["U"], e["T"], e["E"]
    # heutiger Wortlaut des Kopfs. Die Oberfläche nennt die Zahl, nicht die Namen: Ein Dateiname kann eine Person nennen
    ungeprueft = ("Im Eingang liegt 1 Dokument, das nicht durch die PII-Prüfung gegangen ist (von Hand kopiert oder nachträglich verändert)." if u == 1 else
                  f"Im Eingang liegen {u} Dokumente, die nicht durch die PII-Prüfung gegangen sind (von Hand kopiert oder nachträglich verändert).")
    regeln = (      # Nr., Bedingung, Zeichen, Wort, Stufe, Satz, Unterzeile, Knopf, Ziel, zweiter Knopf, sein Ziel
        (1, not e["K"], "✕", "Kette gebrochen", "kritisch", "Die Protokollkette ist nicht unversehrt.", "", "Belege ansehen", ZIEL_BELEGE, "Offene Punkte", "sprung:offene-punkte"),
        (2, s == "wartet", "!", "wartet auf dich", "achtung", sagt or "Die Ermittlung wartet auf dich.", "", "Rückfrage beantworten", "ermittlung", "", ""),
        (3, u > 0, "!", "Akten ungeprüft", "achtung", ungeprueft, "", "Ansehen und bereinigen" if bedienbar else "Akten ansehen", "akten", "", ""),
        (4, s == "fehler", "✕", "abgebrochen", "kritisch", sagt or "Die Ermittlung ist abgebrochen.", "", "Zur Ermittlung", "ermittlung", "Fehlerprotokoll", "#/fehler"),
        (5, s == "laeuft", "", "läuft", "laeuft", sagt or "Die Ermittlung läuft.", "", "Zusehen", "ermittlung", "", ""),
        (6, s == "angehalten", "‖", "angehalten", "ruht", sagt or "Die Ermittlung ist angehalten.", "", "Zur Ermittlung", "ermittlung", "", ""),
        (7, t > 0, "!", "Angaben im Klartext", "achtung", f"Die Ermittlung meldet {t} {'Stelle' if t == 1 else 'Stellen'} mit einer geschützten Angabe im Klartext.", "",
         "Zu den Akten" if bedienbar else "Akten ansehen", "akten", "", ""),
        (8, e["D"] == 0 and n == 0, "○", "ohne Akten", "offen", "Im Fall liegt noch kein Dokument.", "", "Akten aufnehmen" if bedienbar else "Akten ansehen", "akten", "", ""),
        (9, n == 0, "○", "nicht begonnen", "offen", "Die Akten liegen bereit. Ermittelt wurde noch nicht." + ("" if bedienbar else " Ermittelt wird in der bedienbaren Oberfläche."),
         "Dort startest du sie. Freigaben und Pflichtquellen sind freiwillig." if bedienbar else "", "Zur Ermittlung" if bedienbar else "", "ermittlung" if bedienbar else "",
         "Freigaben", ZIEL_FREIGABEN),
        (10, not e["R"], "○", "nicht abgeschlossen", "offen",
         f"Die Ermittlung ist nicht abgeschlossen: {n} {'Eintrag' if n == 1 else 'Einträge'} im Protokoll, noch kein Abschlussrapport.", "",
         "Zur Ermittlung" if bedienbar else "Belege ansehen", "ermittlung" if bedienbar else ZIEL_BELEGE, "Belege ansehen" if bedienbar else "", ZIEL_BELEGE if bedienbar else ""),
        (11, e["A"], "!", "Unterlagen veraltet", "achtung", "Die Unterlagen sind älter als die Daten.", "Dort erzeugst du sie neu." if bedienbar else "",
         "Zu den Ergebnissen" if bedienbar else "Ergebnisse ansehen", "ergebnisse", "Rapport lesen", "rapport"),
        (12, True, "✓", "abgeschlossen", "gut", "Die Ermittlung ist abgeschlossen. Der Rapport liegt vor.", "", "Rapport lesen", "rapport", "Ergebnisse holen", "ergebnisse"))
    treffer = [r for r in regeln if r[1]]
    nr, _, zeichen, wort, stufe, satz, unterzeile, knopf, ziel, zweit, zweit_ziel = treffer[0]
    # Was ebenfalls gilt und Aufmerksamkeit braucht, aber nicht die erste Regel war, steht als Hinweis da
    hinweise = [r[5] for r in treffer[1:] if r[4] in ("kritisch", "achtung")]
    verfallen = _ohne_antwort(sitzung, frist_min) if bedienbar else ""
    return {"regel": nr, "stufe": stufe, "zeichen": zeichen, "wort": wort, "satz": satz, "unterzeile": unterzeile, "knopf": knopf, "ziel": ziel,
            "zweit": zweit, "zweit_ziel": zweit_ziel, "laut_akte": sitzung is None, "hinweise": hinweise + ([verfallen] if verfallen else [])}


_lage = lage        # kopf() und uebersicht() nehmen die Lage unter demselben Namen als Argument entgegen


def _schritte(fall: daten.Fall) -> list[dict]:
    """Die sechs Schritte für Fallband und Fallübersicht: Name, Klasse, Wort, woran die Oberfläche ihn erkennt (ohne Dateinamen) und ob er
    der nächste ist. Der nächste ist der erste offene Schritt nach dem letzten erledigten, nicht der letzte erledigte."""
    schritte = fall.schritte()
    letzter = max((i for i, s in enumerate(schritte) if s["erledigt"]), default=-1)
    return [{"name": s["name"], "erledigt": s["erledigt"], "naechster": i == letzter + 1,
             "klasse": "erledigt" if s["erledigt"] else "uebersprungen" if s["uebersprungen"] else "offen",
             "wort": "erledigt" if s["erledigt"] else "nicht abgelegt" if s["uebersprungen"] else "offen",
             "woran": SCHRITT_WORAN.get(s["woran"], s["woran"])} for i, s in enumerate(schritte)]


def _zuletzt(fall: daten.Fall) -> str:
    """Die Zeit des spätesten Protokolleintrags (UTC), leer ohne Eintrag. Abfragen und Einträge weiterer Werkzeuge stehen in zwei Dateien:
    Der letzte Eintrag der Liste ist deshalb nicht immer der späteste."""
    return max((str(x.get("zeit_utc") or "") for x in fall.eintraege()), default="")


def nav_stand(fall: daten.Fall, sitzung: dict | None = None, bedienbar: bool = False) -> dict:
    """Was die Navigation an den Einträgen des Falls zeigt, immer als Zeichen und Wort und nur, wenn es etwas zu sagen gibt:
    akten («✕ 2 ungeprüft» oder leer), freigaben («0/3»: erteilt von allen), ermittlung (Zeichen, Wort und Stufe, nur mit einer Sitzung, die
    arbeitet, wartet, ruht oder abgebrochen ist), ergebnisse («! veraltet» oder leer), belege (Zahl der Protokolleinträge). Dazu unter
    `ziele`, wohin «Freigaben» und «Belege» führen (ZIEL_FREIGABEN, ZIEL_BELEGE)."""
    e = _eingaben(fall, sitzung, bedienbar)
    freigaben = fall.freigaben()
    ermittlung = {"wartet": ("!", "wartet auf dich", "achtung"), "fehler": ("✕", "abgebrochen", "kritisch"), "laeuft": ("", "läuft", "laeuft"),
                  "angehalten": ("‖", "angehalten", "ruht")}.get(e["S"])
    return {"akten": f"✕ {e['U']} ungeprüft" if e["U"] else "", "freigaben": f"{sum(1 for f in freigaben if f['erteilt'])}/{len(freigaben)}",
            "ermittlung": dict(zip(("zeichen", "wort", "stufe"), ermittlung)) if ermittlung else None, "ergebnisse": "! veraltet" if e["A"] else "",
            "belege": e["E"], "ziele": {"freigaben": ZIEL_FREIGABEN, "belege": ZIEL_BELEGE}}


def kopf(fall: daten.Fall, lage: dict | None = None) -> str:
    """Das Fallband: eine Zeile mit der Zustandsmarke, den Freigaben in Kurzform und dem Stand der Schritte, daneben der Satz zur Lage und
    der eine Knopf zum nächsten Schritt. Aufgeklappt stehen Fall-ID und Titel, die sechs Schritte, die drei Freigaben und der Stand der
    Protokollkette. Ohne `lage` rechnet die Funktion sie selbst, laut Akte."""
    d = fall.daten
    stand = lage if lage is not None else _lage(fall)
    muster = '<span class="marke art muster">MUSTER: erfundener Fall</span> ' if d.get("muster") else ""
    marke = f'<span class="marke {LAGE_MARKE.get(stand["stufe"], "z-neutral")}">{esc((stand["zeichen"] + " " + stand["wort"]).strip())}</span>'
    freigaben = fall.freigaben()
    # Kurzform: die erteilten Freigaben beim Namen, mit «durch wen». Dark Web ohne Untersuchungsbereich sucht nicht: Das steht eigens da
    ohne_bereich = any(f["erteilt"] and f["name"] == "darkweb" and not f.get("bereich") for f in freigaben)
    erteilt = [f'{FREIGABE_NAME[f["name"]]} (durch {f["durch"]})' if f["durch"] else FREIGABE_NAME[f["name"]]
               for f in freigaben if f["erteilt"] and not (f["name"] == "darkweb" and not f.get("bereich"))]
    kurz = ((f'<span class="freigaben-kurz">Freigaben: {esc(", ".join(erteilt))}</span>' if erteilt else
             "" if ohne_bereich else '<span class="freigaben-kurz">Freigaben: keine erteilt</span>')
            + (' <span class="freigaben-kurz z-warnung">! Dark Web: Bereich fehlt</span>' if ohne_bereich else ""))
    schritte = _schritte(fall)
    punkte = []
    for i, s in enumerate(schritte):
        merkmal = ' class="' + s["klasse"] + (' naechster" aria-current="step"' if s["naechster"] else '"')       # der nächste Schritt ist hervorgehoben
        punkte.append(f'<li{merkmal}><span class="nr">{i + 1}</span> {esc(s["name"])} '
                      f'<span class="klein">{s["wort"]} · <span class="woran">{esc(s["woran"])}</span></span></li>')
    zeilen = []
    for f in freigaben:
        if f["erteilt"]:
            bereich = ""
            if f["name"] == "darkweb":
                bereich = (f' · Untersuchungsbereich: {esc(robin.BEREICHE[f["bereich"]][0])}' if f.get("bereich") else " · kein Untersuchungsbereich gewählt")
            zusatz = (f'durch {esc(f["durch"] or "–")}' + (f' am {esc(rapport.zeit_zeigen(f["am"]))}' if f["am"] else "")
                      + f' · Grundlage: {esc(f["vermerk"] or "–")}{bereich}')
        else:
            zusatz = esc(freigabe_was(f["name"]))
        zeilen.append(f'<li><span class="marke z-{"gut" if f["erteilt"] else "leer"}">{"✓ erteilt" if f["erteilt"] else "○ nicht erteilt"}</span> '
                      f'{esc(FREIGABE_NAME[f["name"]])} <span class="klein">{zusatz}</span></li>')
    kette, eintraege = fall.kette(), fall.eintraege()
    zuletzt = _zuletzt(fall)
    kette_zeile = ("Protokollkette: " + ("✓ unversehrt" if kette["ok"] else "✕ gebrochen: " + esc((kette.get("fehler") or ["ohne Meldung"])[0]))
                   + f' · {len(eintraege)} {"Eintrag" if len(eintraege) == 1 else "Einträge"}' + (f' · letzter Eintrag <span class="zuletzt">{zeit(zuletzt)}</span>' if zuletzt else ""))
    laut_akte = ('<p class="klein">Stand laut Fallakte. Ob gerade ermittelt wird, sieht nur die Oberfläche, die die Ermittlung gestartet hat.</p>'
                 if stand["laut_akte"] else "")
    # Klassen woran, zuletzt, lage-hinweis: Daran gleicht das Skript den Block «Lage» einer offenen Fallübersicht mit dem Band ab (app.js, lageAbgleichen)
    hinweise = "".join(f'<p class="klein lage-hinweis">{esc(h)}</p>' for h in stand["hinweise"])
    knopf = (f'<a class="knopf haupt" data-naechster="{esc(stand["ziel"])}" href="{pfad(fall.id, stand["ziel"])}">{esc(stand["knopf"])}</a>'
             if stand["knopf"] and stand["ziel"] else "")
    # data-fall und data-titel: Im Druck stehen Fall-ID und Titel vor der Zeile (Stilregel), auch wenn das Feld zugeklappt ist.
    # Der Satz steht im Feld nochmals ganz: Das Band kürzt ihn, wenn er nicht in die Zeile passt, und zeigt ihn in schmalen Fenstern nicht.
    # Gekürzt steht er ganz im Schild beim Zeiger (data-schild, wie Pfad und Titel). Bis zum 30.11.2026 brach er bei 1360 px ohne Schild ab
    return (f'<div class="fallzeile" data-fall="{esc(fall.id)}" data-titel="{esc(d.get("titel") or "")}">{muster}<details class="fallstand"><summary>{marke}'
            + (' <span class="klein">laut Akte</span>' if stand["laut_akte"] else "")
            + f' {kurz} <span class="schritt-kurz">{sum(1 for s in schritte if s["erledigt"])} von {len(schritte)} Schritten</span></summary>'
            f'<div class="fallstand-feld"><p><span class="fallid">{esc(fall.id)}</span> <span class="falltitel">{esc(d.get("titel") or "")}</span></p>'
            f'<p class="feld-satz">{esc(stand["satz"])}</p>'
            f'<ol class="schritte" aria-label="Stand der Ermittlung">{"".join(punkte)}</ol>'
            f'<ul class="freigaben" aria-label="Freigaben">{"".join(zeilen)}</ul>'
            f'<p><a href="{pfad(fall.id, ZIEL_FREIGABEN)}">Freigaben ansehen</a></p>'
            f'<p class="klein">{kette_zeile}</p>{laut_akte}{hinweise}</div></details>'
            f'<p class="lage-satz" role="status" data-schild="{esc(stand["satz"])}">{esc(stand["satz"])}</p>{knopf}</div>')


# --------------------------------------------------------------------------- Ansichten

def einstieg(faelle: list[dict]) -> str:
    """Wie es in der Oberfläche weitergeht, in drei Schritten. Sie standen früher am Schluss der Einrichtung im Terminal. Solange
    es ausser dem Musterfall keinen Fall gibt, ist der Kasten aufgeklappt. Danach bleibt er als eine Zeile stehen."""
    punkte = "".join(f"<li>{esc(schritt)}</li>" for schritt in plattform.IN_DER_OBERFLAECHE)
    muster = next((f for f in faelle if f["muster"]), None)
    probe = f'<p class="klein">Zum Ausprobieren: der <a href="{pfad(muster["id"])}">Musterfall</a>. Er ist erfunden.</p>' if muster else ""
    offen = "" if any(not f["muster"] for f in faelle) else " open"
    return f'<details class="einstieg"{offen}><summary>So geht es</summary><ol>{punkte}</ol>{probe}</details>'


def _zeitpunkt(text: object) -> float:
    """Eine Zeit aus Protokoll oder Fallakte als Zahl, zum Sortieren. Was sich nicht lesen lässt, gilt als 0 (zuletzt)."""
    try:
        d = datetime.fromisoformat(str(text or "").replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def _datum(wert: object) -> str:
    """Nur das Datum einer Zeit, in der Zeitzone des Arbeitsplatzes. Lässt sie sich nicht lesen, steht sie, wie sie ist."""
    lokal, original = ds.zeit(wert)
    return lokal[:10] if original else str(wert or "")


def faelle_stand(bedienbar: bool = False, fall_holen=None, sitzung_holen=None, frist_min: int = 30) -> dict[str, dict]:
    """Je Fall, was die Liste der Fälle von ihm zeigt: `lage` (leicht gerechnet, nur aus Gemerktem, siehe lage()), `zuletzt` (Zeit des
    spätesten Protokolleintrags), `verfallen` (bedienbar: der Satz zu Rückfragen, die ohne Antwort verfallen sind), `status` der Sitzung,
    `lesbar` (die Fallakte liess sich lesen) und `gerechnet` (die Lage ist gerechnet: für die FAELLE_GRENZE jüngsten Fälle).
    `fall_holen`: Fall-ID -> daten.Fall (der Server reicht die Fälle, die er sich merkt). `sitzung_holen`: Fall-ID -> Stand der Sitzung oder None.
    Ohne beides gilt der Stand laut Akte. Eine Fallakte, die sich nicht lesen lässt, bricht die Liste nicht: Sie steht als nicht lesbar da."""
    aus: dict[str, dict] = {}
    for nr, f in enumerate(daten.faelle()):        # die neuesten zuerst
        sitzung = sitzung_holen(f["id"]) if sitzung_holen else None
        eintrag = {"lage": None, "zuletzt": "", "verfallen": "", "status": str((sitzung or {}).get("status") or "") if bedienbar else "",
                   "lesbar": True, "gerechnet": nr < FAELLE_GRENZE}
        if eintrag["gerechnet"]:
            try:
                fall = (fall_holen or daten.Fall)(f["id"])
                if not isinstance(fall.daten, dict):        # fall.json muss sich lesen lassen, auch wenn die Lage sie nicht braucht
                    raise ValueError("fall.json ist kein Objekt")
                eintrag.update(lage=lage(fall, sitzung, bedienbar, leicht=True, frist_min=frist_min), zuletzt=_zuletzt(fall),
                               verfallen=_ohne_antwort(sitzung, frist_min) if bedienbar else "")
            except Exception:       # fall.json, Protokoll oder Eingang lassen sich nicht lesen: Das steht in der Zeile, die Seite bleibt
                eintrag.update(lesbar=False)
        aus[f["id"]] = eintrag
    return aus


def stand_text(eintrag: dict) -> str:
    """Der Stand eines Falls in der Liste als Text: Zeichen und Wort der Lage, «– Fallakte nicht lesbar» oder leer (Stand beim Öffnen)."""
    if not eintrag["lesbar"]:
        return "– Fallakte nicht lesbar"
    lage_ = eintrag["lage"]
    return (lage_["zeichen"] + " " + lage_["wort"]).strip() if lage_ else ""


def quellen_zahlen() -> dict:
    """Die Quellen in Zahlen, gezählt wie auf der Seite «Quellen» (QUELLE_STAND): bereit, Schlüssel fehlt (mit den Namen), ausgeschaltet."""
    quellen = daten.quellen()
    merkmal = [(q["name"], QUELLE_STAND[q["stand"]][0]) for q in quellen]
    return {"alle": len(quellen), "bereit": sum(1 for _, m in merkmal if m == "bereit"), "fehlt": [n for n, m in merkmal if m == "fehlt"],
            "aus": sum(1 for _, m in merkmal if m == "aus")}


def quellen_kurz() -> dict:
    """Die Zahl am Eintrag «Quellen» der Leiste: bereit von allen. Sie kommt mit der Liste der Fälle, mit dem Fallband jedes Falls und mit der
    Seite «Quellen»: So steht sie auch in einem Fenster, das direkt in einem Fall öffnet, und nach einem neuen Schlüssel stimmt sie wieder."""
    q = quellen_zahlen()
    return {"bereit": q["bereit"], "alle": q["alle"]}


def faelle_seite(bedienbar: bool = False, lagen: dict | None = None, hinweise: list | None = None) -> str:
    """Die Startseite: zuoberst, was Aufmerksamkeit braucht («Braucht dich»), dann alle Fälle mit ihrem Stand und dem nächsten Schritt,
    dann die Quellen in einer Zeile. `lagen`: je Fall, was faelle_stand() liefert (der Server reicht es mit Sitzung und Modus). Ohne `lagen`
    rechnet die Seite selbst, laut Akte. `hinweise`: weitere Zeilen für «Braucht dich», die keinem Fall gehören (bedienbar: Claude Code fehlt)."""
    faelle = daten.faelle()
    stand = lagen if lagen is not None else faelle_stand(bedienbar)
    leer = {"lage": None, "zuletzt": "", "verfallen": "", "status": "", "lesbar": True, "gerechnet": False}
    je = {f["id"]: stand.get(f["id"], leer) for f in faelle}

    def bewegung(f: dict) -> float:
        return _zeitpunkt(je[f["id"]]["zuletzt"] or f["eroeffnet"])

    def rang(f: dict) -> tuple:
        lage_ = je[f["id"]]["lage"]
        return (STUFE_RANG.get(lage_["stufe"], 9) if lage_ else 10 if je[f["id"]]["gerechnet"] else 11, -bewegung(f))

    # «Braucht dich»: je Fall mit einer Lage der Stufe «kritisch» oder «achtung» eine Zeile, nach Regel und letzter Bewegung. Der Knopf
    # der ersten Zeile ist gefüllt. Dazu verfallene Rückfragen und, was die Seite gereicht bekommt
    dringend = sorted((f for f in faelle if je[f["id"]]["lage"] and je[f["id"]]["lage"]["stufe"] in ("kritisch", "achtung")),
                      key=lambda f: (je[f["id"]]["lage"]["regel"], -bewegung(f)))
    zeilen_bd = []
    for f in dringend:
        lage_ = je[f["id"]]["lage"]
        knopf = (f'<a class="knopf{"" if zeilen_bd else " haupt"}" href="{pfad(f["id"], lage_["ziel"])}">{esc(lage_["knopf"])}</a>'
                 if lage_["knopf"] and lage_["ziel"] else "")
        zeilen_bd.append(f'<li class="s-{lage_["stufe"]}"><span class="marke {LAGE_MARKE[lage_["stufe"]]}">{esc(stand_text(je[f["id"]]))}</span>'
                         f'<a class="fallid" href="{pfad(f["id"])}">{esc(f["id"])}</a><span class="bd-satz">{esc(lage_["satz"])}</span>{knopf}</li>')
    for f in faelle:
        if je[f["id"]]["verfallen"]:
            zeilen_bd.append(f'<li class="s-achtung"><span class="marke z-warnung">! Hinweis</span><a class="fallid" href="{pfad(f["id"])}">{esc(f["id"])}</a>'
                             f'<span class="bd-satz">{esc(je[f["id"]]["verfallen"])}</span></li>')
    for satz in hinweise or []:
        zeilen_bd.append(f'<li class="s-achtung"><span class="marke z-warnung">! Hinweis</span><span class="bd-satz">{esc(satz)}</span></li>')
    # Wie bei den offenen Punkten der Fallübersicht: fünf Zeilen, der Rest eingeklappt. Sonst schiebt eine lange Liste die Fälle aus dem Bild
    braucht = (f'<h2>Braucht dich ({len(zeilen_bd)})</h2><ul class="braucht-dich">{"".join(zeilen_bd[:5])}</ul>'
               + (f'<details class="punkte-mehr"><summary>alle {len(zeilen_bd)} zeigen</summary><ul class="braucht-dich">{"".join(zeilen_bd[5:])}</ul></details>'
                  if len(zeilen_bd) > 5 else "") if zeilen_bd else
               '<h2>Braucht dich</h2><p class="nichts"><span class="z-gut">✓</span> Nichts wartet auf dich.</p>')

    # Seitenkopf: Zahl der Fälle, bedienbar dazu, wie viele Ermittlungen laufen. «Neuer Fall» ist gefüllt, solange nichts auf dich wartet
    laufend = sum(1 for f in faelle if je[f["id"]]["status"] in ("laeuft", "wartet"))
    kennzeile = (f"{len(faelle)} {'Fall' if len(faelle) == 1 else 'Fälle'}"
                 + (f" · {laufend} {'Ermittlung läuft' if laufend == 1 else 'Ermittlungen laufen'}" if bedienbar and laufend else ""))
    neu = (f'<a class="knopf{"" if zeilen_bd else " haupt"}" href="#/neu"><span class="sym" data-sym="plus" aria-hidden="true"></span>Neuer Fall</a>'
           if bedienbar else "")
    kopf_ = f'<div class="seitenkopf"><div><h1>Fälle</h1><p class="kennzeile">{esc(kennzeile)}</p></div>{neu}</div>'

    # Fälle: Stand und nächster Schritt je Fall. Die ganze Zeile führt zur Fallübersicht (das Skript macht sie anklickbar)
    zeilen = []
    for f in sorted(faelle, key=rang):
        e = je[f["id"]]
        lage_ = e["lage"]
        if not e["lesbar"]:
            stand_, weiter = f'<span class="marke z-leer">{esc(stand_text(e))}</span>', "–"
        elif lage_:
            stand_ = f'<span class="marke {LAGE_MARKE[lage_["stufe"]]}">{esc(stand_text(e))}</span>'
            weiter = f'<a href="{pfad(f["id"], lage_["ziel"])}">{esc(lage_["knopf"])}</a>' if lage_["knopf"] and lage_["ziel"] else "–"
        else:
            stand_, weiter = '<span class="klein">Stand: beim Öffnen</span>', "–"
        unter = " · ".join(x for x in (("eröffnet " + _datum(f["eroeffnet"])) if f["eroeffnet"] else "", f["sachbearbeiter"], f["klassifizierung"]) if x)
        zeilen.append([f'<a href="{pfad(f["id"])}">{esc(f["id"])}</a>' + (' <span class="marke art muster">Muster</span>' if f["muster"] else ""),
                       esc(f["titel"]) + (f'<div class="klein">{esc(unter)}</div>' if unter else ""), stand_, weiter,
                       zeit(e["zuletzt"]) if e["zuletzt"] else '<span class="klein">eröffnet</span>' if e["lesbar"] and e["gerechnet"] else "–"])
    if zeilen:
        liste = f"<h2>Fälle ({len(zeilen)})</h2>" + tabelle(["Fall", "Titel", "Stand", "Als Nächstes", "Letzte Bewegung"], zeilen, "Fälle")
    elif bedienbar:
        liste = '<div class="leer"><p>Noch kein Fall angelegt. <a href="#/neu">Neuer Fall</a></p></div>'
    else:
        liste = ('<div class="leer"><p>Noch kein Fall angelegt.</p><details class="mehr"><summary>Am Terminal</summary><p>Ein Fall entsteht in der bedienbaren '
                 'Oberfläche unter «Neuer Fall» oder mit <code>python3 tools/fall.py neu &lt;Fall-ID&gt; --titel "…" --rapport &lt;Dokument&gt;</code>.</p></details></div>')

    # Quellen in einer Zeile: wie viele bereit sind, welchen der Schlüssel fehlt
    q = quellen_zahlen()
    fehlt = q["fehlt"]
    quellen_ = (f'<h2>Quellen</h2><p class="quellen-zeile"><b>{q["bereit"]} von {q["alle"]} bereit</b> · {len(fehlt)} ohne Schlüssel · {q["aus"]} ausgeschaltet</p>'
                + (f'<p class="klein">Schlüssel fehlt: {esc(", ".join(fehlt[:3]))}{f" und {len(fehlt) - 3} weitere" if len(fehlt) > 3 else ""}</p>' if fehlt else "")
                + f'<p><a href="#/quellen">{"Quellen verwalten" if bedienbar else "Quellen ansehen"}</a></p>')

    # «So geht es» (nur bedienbar): offen direkt unter dem Seitenkopf, solange es nur den Musterfall gibt, sonst zugeklappt am Fuss
    kasten = einstieg(faelle) if bedienbar else ""
    oben, unten = (kasten, "") if not any(not f["muster"] for f in faelle) else ("", kasten)     # dieselbe Regel wie in einstieg()
    return kopf_ + oben + braucht + liste + quellen_ + unten


QUELLE_STAND = {      # Stand einer Quelle -> (Merkmal für den Filter, Farbe, Marke)
    "ausgeschaltet": ("aus", "leer", "⏻ ausgeschaltet"), "eingerichtet": ("bereit", "gut", "✓ bereit"), "kein Schlüssel nötig": ("bereit", "gut", "✓ bereit"),
    "läuft ohne Schlüssel, gedrosselt": ("bereit", "warnung", "✓ bereit, gedrosselt"), "nicht eingerichtet": ("fehlt", "leer", "○ Schlüssel fehlt")}


# Pfade und Befehle im Fliesstext (Bauplan 5.3: Festbreite für Pfade). Ein Pfad beginnt mit /, ~/, ./, ../ oder einem Laufwerk wie C:\ und reicht bis vor
# das nächste Leerzeichen, ohne Satzzeichen am Ende. Davor steht kein Buchstabe, keine Ziffer, kein /, \, < und kein Doppelpunkt: «und/oder», «1/2»,
# «</b>» und eine Adresse wie https://… sind keine Pfade. Ein Befehl ist «python3 tools/<Datei>», mit höchstens einem Wort dahinter
_PFAD_ODER_BEFEHL = re.compile(r"(?P<befehl>\bpython3? tools/[\w./-]*\w(?: (?:--)?[a-z][\w-]*)?)"
                               r"|(?P<pfad>(?<![\w/:\\<])(?:~/|\.{1,2}/|/|[A-Za-z]:\\)[^\s'\"<>()]*[^\s'\"<>().,:;])")


def pfade_fest(text: str) -> str:
    """`text` als HTML, jeder Pfad darin in Festbreite (<span class="mono pfad">), ein Befehl als <code class="zusammen"> (bricht nicht um). Nur
    Darstellung: Der Wortlaut bleibt Zeichen für Zeichen, alles andere ist maskierter Text. Ein Pfad mit Leerzeichen steht nur bis zum ersten in
    Festbreite. Bis zum 01.12.2026 standen die Pfade der Sicherung, der Ablage und des Projektordners auf «Arbeitsplatz» und der Befehl zu den
    Massenlisten auf «Quellen» in der Schrift des Textes"""
    aus, stelle = [], 0
    for m in _PFAD_ODER_BEFEHL.finditer(text):
        teil = (f'<code class="zusammen">{esc(m.group())}</code>' if m.group("befehl") else f'<span class="mono pfad">{esc(m.group())}</span>')
        aus.append(esc(text[stelle:m.start()]) + teil)
        stelle = m.end()
    return "".join(aus) + esc(text[stelle:])


def quelle_kennung(name: str) -> str:
    """Ein Stück einer id aus dem Namen einer Quelle («Bitcoin (mempool.space)» wird «bitcoin--mempool-space-»)."""
    return "".join(z if z.isalnum() else "-" for z in name.lower())


def quellen_seite(knoepfe=None, verwalten=None, hinweis: str = "") -> str:
    """Die Quellen dieses Arbeitsplatzes: je Quelle eine Zeile mit Stand, Zweck und Einzelheiten, darüber Zahlen und ein Filter.
    Von Schlüsseln steht hier nur der Name der Variablen und ob einer eingetragen ist, nie ein Wert. Beides steht unter «Einzelheiten und
    Schlüssel» (Bauplan 8.2): Die Zeile selbst nennt Name, Stand und, bedienbar, die Knöpfe. Bis zum 01.12.2026 stand der Name der Variablen
    in jeder Zeile. Was ein Knopf der Zeile zurückmeldet, steht unter der Zeile (data-ergebnis, wie «PDF erzeugen» auf «Ergebnisse»).
    `knoepfe`, `verwalten`: was die bedienbare Oberfläche je Quelle dazusetzt (tools/ui/formulare.py). Ohne sie liest die Seite nur."""
    quellen = daten.quellen()
    merkmal = {q["name"]: QUELLE_STAND[q["stand"]][0] for q in quellen}
    zahl = {m: sum(1 for v in merkmal.values() if v == m) for m in ("bereit", "fehlt", "aus")}
    kacheln = "".join(f'<div class="kachel"><div class="wert">{wert}</div><div class="name">{esc(name)}</div><div class="zusatz">{esc(zusatz)}</div></div>' for wert, name, zusatz in (
        (f"{zahl['bereit']} <span class='klein'>von {len(quellen)}</span>", "Quellen bereit", f"{sum(1 for q in quellen if not q['schluessel'])} brauchen keinen Schlüssel"),
        (str(zahl["fehlt"]), "nicht eingerichtet", "der Schlüssel fehlt, jede Quelle ist für sich freiwillig"), (str(zahl["aus"]), "ausgeschaltet", "das Gateway fragt sie nicht")))
    eintraege = []
    if knoepfe:
        from tools.ui import formulare      # erst hier: formulare.py lädt seiten.py
    for q in quellen:
        _m, farbe, marke = QUELLE_STAND[q["stand"]]
        schluessel = (f'<span class="mono">{esc(q["schluessel"])}</span> '
                      + ("aus der Umgebung des Terminals" if q["aus_umgebung"] else "eingetragen" if q["gesetzt"] else "nicht eingetragen")
                      if q["schluessel"] else "kein Schlüssel nötig")
        # Ohne eigenes Werkzeug zum Abfragen fragt ein gebündeltes die Quelle. Das steht auch da, wenn es für sie ein Werkzeug gibt,
        # das nur den Stand des Kontingents liest (ipapi.is, Etherscan): Sonst sähe es aus, als wäre das ihr einziges Werkzeug
        from gateway.quellen import abfrage_werkzeuge
        angaben = [("Schlüssel", schluessel),
                   ("Werkzeuge", f'<span class="mono">{esc(", ".join(q["werkzeuge"]))}</span>' if abfrage_werkzeuge(q["werkzeuge"]) else
                    "über ein gebündeltes Werkzeug (ip_einordnung oder die Blockchain-Werkzeuge)"
                    + (f', den Stand des Kontingents liest <span class="mono">{esc(", ".join(q["werkzeuge"]))}</span>' if q["werkzeuge"] else ""))]
        if q["freigabe"]:
            angaben.append(("Freigabe nötig", esc(", ".join(f"{w}: Freigabe {f}" for w, f in q["freigabe"].items()))))
        if q["hinweis"]:
            angaben.append(("Hinweis", pfade_fest(q["hinweis"])))
        if q["woher"]:
            angaben.append(("Schlüssel bekommen", f'<span class="mono">{esc(q["woher"])}</span>'))
        if q["ohne_schalter"]:
            angaben.append(("Kein Schalter", esc("Diese Quelle lässt sich nicht ausschalten. " + q["ohne_schalter"])))
        eintraege.append(
            f'<li class="quelle s-{merkmal[q["name"]]}" data-stand="{merkmal[q["name"]]}" data-name="{esc(q["name"])}" '
            f'data-suche="{esc(" ".join([q["name"], q["schluessel"], *q["werkzeuge"]]).lower())}">'
            f'<div class="quelle-kopf"><h3>{esc(q["name"])}</h3><span class="marke z-{farbe}">{marke}</span>'
            + (f'<div class="quelle-knoepfe">{knoepfe(q)}</div>' + formulare.ergebnis_feld("ergebnis-quelle-" + quelle_kennung(q["name"])) if knoepfe else "") + "</div>"
            f'<p class="quelle-zweck">{esc(q["zweck"])}</p>'
            f'<details class="quelle-mehr"><summary>{"Einzelheiten und Schlüssel" if q["schluessel"] else "Einzelheiten"}</summary>'
            '<dl class="felder">' + "".join(f"<dt>{esc(name)}</dt><dd>{wert}</dd>" for name, wert in angaben) + "</dl>"
            + (verwalten(q) if verwalten else "") + "</details></li>")
    return ("<h1>Quellen</h1><p class='unter'>Was das Gateway befragen kann und ob die Quelle an diesem Arbeitsplatz eingerichtet ist. "
            "Von Schlüsseln zeigt die Oberfläche nur, ob einer gesetzt ist, nie den Wert.</p>" + hinweis
            + f'<div data-quellen><div class="kacheln quellen-zahlen">{kacheln}</div>'
            '<div class="listenfilter" role="group" aria-label="Quellen filtern">'
            '<input type="search" data-quellen-suche placeholder="Quelle oder Werkzeug suchen" aria-label="Quelle oder Werkzeug suchen">'
            + "".join(f'<button type="button" aria-pressed="{"true" if not wert else "false"}" data-quellen-filter="{wert}">{esc(text)}</button>'
                      for wert, text in (("", "alle"), ("bereit", "bereit"), ("fehlt", "Schlüssel fehlt"), ("aus", "ausgeschaltet")))
            + '<span class="klein" data-quellen-zahl></span></div>'
            f'<ul class="quellenliste" aria-label="Quellen">{"".join(eintraege)}</ul>'
            '<p class="liste-leer" data-quellen-nichts hidden>Keine Quelle passt zu diesem Filter.</p></div>')


PFLICHT_MARKE = {"erfuellt": ("✓ erfüllt", "gut"), "offen": ("○ offen", "kritisch"), "fehlgeschlagen": ("✕ Fehlschlag", "warnung"),
                 "entfaellt": ("– entfällt", "leer"), "wartet": ("… noch nicht fällig", "leer"), "unbekannt": ("? unbekannt", "kritisch")}


def pflichtquellen_kurz(fall: daten.Fall) -> str:
    """Der Stand der Pflichtquellen in einer Zeile. Leer ohne Vorgabe."""
    s = fall.pflichtquellen()
    if not s:
        return ""
    z = s["zahlen"]
    if not z["faellig"]:
        return "noch nichts fällig"
    return (f"{z['erfuellt']} von {z['faellig']} erfüllt" + (f", {z['fehlgeschlagen']} fehlgeschlagen" if z["fehlgeschlagen"] else "")
            + (f", {z['offen']} offen" if z["offen"] else ""))


def pflichtquellen_html(fall: daten.Fall, kopf: str = "<h2>Pflichtquellen</h2>", knapp: bool = False) -> str:
    """Die Pflichtquellen eines Falls und was das Protokoll dazu zeigt: je Quelle, ob sie für jeden passenden Indikator gefragt
    wurde. Leer ohne Vorgabe. Steht in der Fallübersicht und in der Ansicht «Ermittlung» (dort unter der Auswahl, mit eigenem Kopf).
    `knapp` (Fallübersicht): über der Tabelle nur der Stand, die Erklärung steht hinter dem Hilfezeichen."""
    s = fall.pflichtquellen()
    if not s:
        return ""
    z = s["zahlen"]
    wer_text = ((f" am {rapport.zeit_zeigen(s['am'])}" if s["am"] else "") + (f" durch {s['durch']}" if s["durch"] else "")
                + (f", über die {s['weg']}" if s["weg"] else ""))
    wer = esc(wer_text)
    zeilen = []
    for r in s["zeilen"]:
        wort, farbe = PFLICHT_MARKE.get(r["stand"], (r["stand"], "neutral"))
        if r["einmal"]:
            faellig = "einmal im Fall" if r["faellig"] else "–"
        else:
            faellig = f"{len(r['erfuellt'])} von {len(r['faellig'])} Indikator{'en' if len(r['faellig']) != 1 else ''}" if r["faellig"] else "–"
        einzel = []
        for wort_, ids in (("offen", r["offen"]), ("Fehlschlag", r["fehlgeschlagen"])):
            if ids and not r["einmal"]:
                einzel.append(f"{wort_}: " + " ".join(f'<a href="{pfad(fall.id, "indikator", i)}">{esc(i)}</a>' for i in ids))
        if r["grund"]:
            einzel.append(esc(r["grund"]))
        belege = list(dict.fromkeys(b for i in r["faellig"] for b in r["belege"].get(i, [])[:1]))
        zeilen.append([esc(r["quelle"]), f'<span class="marke z-{farbe}">{esc(wort)}</span>', esc(faellig), " · ".join(einzel) or "–",
                       (" ".join(f'<a href="{pfad(fall.id, "beleg", b)}">{esc(b)}</a>' for b in belege[:8])
                        + (f" und {len(belege) - 8} weitere" if len(belege) > 8 else "")) if belege else "–"])
    stand = (f"{z['erfuellt']} von {z['faellig']} fälligen Abfragen erfüllt" + (f", {z['fehlgeschlagen']} fehlgeschlagen" if z["fehlgeschlagen"] else "")
             + (f", {z['offen']} offen" if z["offen"] else "")) if z["faellig"] else "noch nichts fällig"
    if knapp:
        return (f"{kopf}<p class='klein'>Stand laut Protokoll: <b>{esc(stand)}</b>."
                + hilfe(f"Vorgegeben{wer_text}. Jede dieser Quellen muss für jeden Indikator aus den Akten gefragt werden, zu dem sie passt. "
                        "Suchquellen und Quellen für Gruppen und Konten mindestens einmal." + ("" if s["bekannt"] else " Die Indikatoren des Falls stehen noch nicht fest."))
                + "</p>" + tabelle(["Quelle", "Stand", "Fällig", "Einzelheiten", "Belege"], zeilen, "Pflichtquellen", klasse="schlicht"))
    return (f"{kopf}<p class='klein'>Vorgegeben{wer}. Jede dieser Quellen muss für jeden Indikator aus den Akten gefragt werden, zu dem sie passt. "
            f"Suchquellen und Quellen für Gruppen und Konten mindestens einmal. Stand laut Protokoll: <b>{esc(stand)}</b>."
            + ("" if s["bekannt"] else " Die Indikatoren des Falls stehen noch nicht fest.") + "</p>"
            + tabelle(["Quelle", "Stand", "Fällig", "Einzelheiten", "Belege"], zeilen, "Pflichtquellen", klasse="schlicht"))


def _ziel_verweis(fall_id: str, text: str, ziel: str, klasse: str = "knopf") -> str:
    """Ein Knopf, der hinführt: zu einer Ansicht des Falls, zu einer Adresse der Oberfläche («#/fehler») oder an eine Stelle derselben Ansicht
    («sprung:offene-punkte»: ein Knopf ohne Adresse, das Skript rollt hin und lässt den Hash, wie er ist)."""
    if ziel.startswith("sprung:"):
        return f'<button type="button" data-sprung="{esc(ziel[7:])}">{esc(text)}</button>'
    return f'<a class="{klasse}" href="{esc(ziel) if ziel.startswith("#/") else pfad(fall_id, ziel)}">{esc(text)}</a>'


def lage_block(fall: daten.Fall, stand: dict) -> str:
    """Der Block «Lage» der Fallübersicht: dieselbe Aussage wie das Fallband, ausgeschrieben. Das Zeichen gross, daneben Zeichen und Wort, der
    Satz, die Unterzeile, rechts der Knopf zum nächsten Schritt (gefüllt) und der zweite Knopf. Darunter leise, worauf der Stand beruht und was
    sonst Aufmerksamkeit braucht, und der Fortschritt in sechs Feldern. Der Fortschritt ist eine Anzeige: Nichts daran ist anklickbar."""
    marke = LAGE_MARKE.get(stand["stufe"], "z-neutral")
    knoepfe = ((f'<a class="knopf haupt" data-naechster="{esc(stand["ziel"])}" href="{pfad(fall.id, stand["ziel"])}">{esc(stand["knopf"])}</a>'
                if stand["knopf"] and stand["ziel"] else "")
               + (_ziel_verweis(fall.id, stand["zweit"], stand["zweit_ziel"]) if stand["zweit"] and stand["zweit_ziel"] else ""))
    zuletzt = _zuletzt(fall)
    leise = ([f'Stand laut Fallakte. Ob gerade ermittelt wird, sieht nur die Oberfläche, die die Ermittlung gestartet hat.'
              + (f' Letzter Eintrag im Protokoll: <span class="zuletzt">{zeit(zuletzt)}</span>.' if zuletzt else " Im Protokoll steht noch kein Eintrag.")]
             if stand["laut_akte"] else [])
    felder = []
    for i, s in enumerate(_schritte(fall)):
        merkmal = ' class="' + s["klasse"] + ('" aria-current="step"' if s["naechster"] else '"')
        felder.append(f'<li{merkmal}><span class="nr">{i + 1}</span><span class="name">{esc(s["name"])}</span>'
                      f'<span class="wort">{"✓ " if s["erledigt"] else ""}{s["wort"]}</span><span class="klein woran">{esc(s["woran"])}</span></li>')
    # Der Satz ist hier eine Statusmeldung wie im Band: Dort ist er in der Fallübersicht verborgen (nichts doppelt), und das Skript führt ihn hier
    # nach, solange die Lage dieselbe bleibt (app.js, lageAbgleichen). Die Klassen woran, zuletzt, lage-hinweis dienen diesem Abgleich
    return (f'<section class="lage s-{esc(stand["stufe"])}" aria-label="Lage"><div class="lage-kopf">'
            f'<span class="lage-zeichen {marke}" aria-hidden="true">{esc(stand["zeichen"])}</span>'
            f'<div class="lage-text"><p class="lage-wort"><span class="marke {marke}">{esc((stand["zeichen"] + " " + stand["wort"]).strip())}</span>'
            + (' <span class="klein">laut Akte</span>' if stand["laut_akte"] else "") + "</p>"
            f'<p class="lage-aussage" role="status">{esc(stand["satz"])}</p>' + (f'<p class="lage-unter">{esc(stand["unterzeile"])}</p>' if stand["unterzeile"] else "") + "</div>"
            + (f'<div class="lage-knoepfe">{knoepfe}</div>' if knoepfe else "") + "</div>"
            + "".join(f'<p class="klein">{t}</p>' for t in leise) + "".join(f'<p class="klein lage-hinweis">{esc(h)}</p>' for h in stand["hinweise"])
            + f'<ol class="fortschritt" aria-label="Fortschritt">{"".join(felder)}</ol></section>')


def uebersicht(fall: daten.Fall, lage: dict | None = None, bedienbar: bool = False) -> str:
    """Die Fallübersicht: der Auftrag, die Lage mit dem nächsten Schritt und dem Fortschritt, die Kennzahlen, die offenen Punkte in drei
    Gruppen, die Pflichtquellen (nur mit Vorgabe) und die Abdeckung Indikator × Quelle. Ohne `lage` rechnet die Funktion sie selbst, laut Akte.
    `bedienbar`: Am Fuss stehen dann die Wege zu den weiteren Schritten unter «Bedienen»."""
    stand = lage if lage is not None else _lage(fall, None, bedienbar)
    k = fall.kennzahlen()
    r, p = k["rapport"], k["protokoll"]
    auftrag = str(fall.daten.get("auftrag") or "Kein Auftrag in der Fallakte vermerkt.")
    if len(auftrag) > LANG:        # ein langer Auftrag: der Anfang, der Rest eingeklappt
        schnitt = auftrag.rfind(" ", 0, LANG) if " " in auftrag[:LANG] else LANG
        h = [f'<h1>Fallübersicht</h1><p class="unter">{esc(auftrag[:schnitt])} …</p>'
             f'<details class="mehr auftrag"><summary>mehr</summary><p class="unter">… {esc(auftrag[schnitt:].strip())}</p></details>']
    else:
        h = [f'<h1>Fallübersicht</h1><p class="unter">{esc(auftrag)}</p>']
    h.append(lage_block(fall, stand))
    # Kennzahlen: vier Kacheln, jede führt hin. Erst der Wert, dann der Name, dann der Zusatz, im HTML wie in der Anzeige
    kacheln = [(r["indikatoren"], "Indikatoren", f"{r['bewertung']['boesartig']} bösartig, {r['bewertung']['verdaechtig']} verdächtig", "indikatoren"),
               (len(r["abfragen"]), "Abfragen", rapport.abfragen_zusatz(r), ZIEL_BELEGE),
               (len(r["quellen"]), "Quellen genutzt", f"{len(r['auswertungen'])} Auswertungen daraus" if r["auswertungen"] else "", "sprung:abdeckung"),
               (r["befunde"], "Befunde", f"{r['gegengeprueft']} gegengeprüft", "rapport")]
    def kachel(w: object, n: str, z: str, ziel: str) -> str:
        teile = f'<span class="wert">{esc(w)}</span><span class="name">{esc(n)}</span><span class="zusatz">{esc(z)}</span>'
        if ziel.startswith("sprung:"):      # rollt zur Abdeckung derselben Ansicht: ein Knopf, keine Adresse
            return f'<button type="button" class="kachel" data-sprung="{esc(ziel[7:])}">{teile}</button>'
        return f'<a class="kachel" href="{pfad(fall.id, ziel)}">{teile}</a>'
    h.append('<div class="kacheln">' + "".join(kachel(*k_) for k_ in kacheln) + "</div>")
    cache, aktiv = p["cache"], p["aktiv"]
    h.append(f'<p class="klein">{cache} {"Antwort" if cache == 1 else "Antworten"} aus dem Fall-Cache · {aktiv} {"aktive Massnahme" if aktiv == 1 else "aktive Massnahmen"}'
             + hilfe("Dieselben Zahlen wie im Abschlussrapport (Abschnitt 3) und im Ermittlungsprotokoll: Sie kommen aus denselben Funktionen. "
                     "Aus dem Fall-Cache: Die Antwort kam aus der Fallakte, die Quelle wurde nicht erneut gefragt. Aktive Massnahme: Das Ziel wurde kontaktiert.") + "</p>")
    if r["nicht_ausgefuehrt"]:
        h.append(f'<p class="klein">{esc(rapport.ohne_ausfuehrung_satz(r))}</p>')
    # Offene Punkte in drei Gruppen, je die ersten fünf, der Rest eingeklappt
    gruppen = offene_punkte_gruppen(fall)
    alle = sum(len(punkte) for _, _, punkte in gruppen)
    teile = [f'<section class="offene" data-sprungziel="offene-punkte"><h2>Offene Punkte ({alle})</h2>']
    for _, titel, punkte in gruppen:
        if not punkte:
            continue
        teile.append(f'<h3>{esc(titel)} <span class="klein">({len(punkte)})</span></h3><ul class="punkte">' + "".join(f"<li>{o}</li>" for o in punkte[:5]) + "</ul>"
                     + (f'<details class="punkte-mehr"><summary>alle {len(punkte)} zeigen</summary><ul class="punkte">'
                        + "".join(f"<li>{o}</li>" for o in punkte[5:]) + "</ul></details>" if len(punkte) > 5 else ""))
    if not alle:
        teile.append('<p class="nichts"><span class="z-gut">✓</span> Keine offenen Punkte.</p>')
    h.append("".join(teile) + "</section>")
    h.append(kernaussagen_block(fall))
    pflicht = pflichtquellen_html(fall, knapp=True)
    if pflicht:
        h.append(pflicht)
    a = fall.abdeckung()
    h.append('<section class="breit abdeckung-block" data-sprungziel="abdeckung"><h2>Abdeckung: Indikator × Quelle</h2>')
    if a["zeilen"]:
        kopf_ = ["Indikator", "Typ"] + [f'<span class="hoch">{esc(s)}</span>' for s in a["spalten"]]
        zeilen = []
        for z in a["zeilen"]:
            i = z["indikator"]
            zeile = [f'<a href="{pfad(fall.id, "indikator", i.get("id", ""))}">{esc(i.get("id", ""))}</a> <span class="mono">{esc(rapport.kuerzen(i.get("wert", ""), 34))}</span>',
                     esc(TYPEN.get(i.get("typ"), ("?",))[0])]
            for spalte, c in zip(a["spalten"], z["zellen"]):
                zeichen, farbe = ZELLE.get(c["zustand"], ("?", "neutral"))
                titel = f"{spalte}: {c['zustand']}" + (f", {c['anzahl']} Abfrage(n)" if c.get("anzahl") else "")
                inhalt = f'<span class="zelle z-{farbe}" title="{esc(titel)}" aria-label="{esc(titel)}">{zeichen}<span class="nur-text">{esc(c["zustand"])}</span></span>'
                zeile.append(f'<a href="{pfad(fall.id, "beleg", c["beleg"])}">{inhalt}</a>' if c.get("beleg") else inhalt)
            zeilen.append(zeile)
        h.append(tabelle(kopf_, zeilen, "Abdeckung", klasse="daten abdeckung"))
        h.append('<p class="legende">' + "".join(f'<span><span class="zelle z-{f}">{z or "&nbsp;"}</span> {esc(n)}</span>' for n, (z, f) in ZELLE.items())
                 + "</p><p class='klein'>Ein Klick auf eine Zelle führt zum Beleg. «Passt nicht» heisst: Die Quelle sagt zu diesem Typ von Indikator nichts.</p>")
    else:
        h.append('<p class="klein">Noch keine Indikatoren.</p>')
    h.append("</section>")
    if bedienbar:       # was sonst noch geht, steht unter «Bedienen»: leise, am Fuss
        h.append('<p class="klein weitere-schritte">Weitere Schritte: ' + " · ".join(
            f'<a href="{pfad(fall.id, ziel)}">{text}</a>' for text, ziel in (("Abklärung von Hand erfassen", "bedienen"), ("Unterlagen einzeln erzeugen", "bedienen"),
                                                                            ("Zurückführen", "zurueck"), ("Fall löschen", "bedienen"))) + "</p>")
    return "\n".join(h)


def kernaussagen_block(fall: daten.Fall) -> str:
    """Die Kernaussagen aus befunde.json in der Fallübersicht (Bauplan 4.4 und 8.2): je Aussage ihr Text, die Sicherheit als Art-Marke im Wortlaut
    des Rapports («Sicherheit ●●○ mittel», wie die Karte eines Befunds) und die Verweise auf die Befunde, die sie tragen, an ihre Stelle im Rapport.
    Nennt eine Aussage Belege, stehen sie als Verweise dabei, wie im Rapport. Ohne Befunde oder ohne Kernaussagen steht ein Leerzustand da, der sagt,
    weshalb. Der Text kommt aus befunde.json und geht durch esc()."""
    b = fall.befunde()
    if b is None:
        leer = "Noch keine Kernaussagen: Es gibt noch keine Befunde. Beides schreibt der Rapportführer am Ende der Ermittlung."
    elif b.get("_fehler"):
        leer = "Die Befunde lassen sich nicht lesen. Der Grund steht unter «Offene Punkte»."
    elif not b.get("kernaussagen"):
        leer = "Die Befunde nennen keine Kernaussage."
    else:
        leer = ""
    if leer:
        return f'<section class="kernaussagen"><h2>Kernaussagen</h2><p class="leer">{esc(leer)}</p></section>'
    titel = {f.get("id"): f.get("titel") or "" for f in b.get("befunde") or []}
    zeilen = []
    for k in b["kernaussagen"]:
        verweise = [f'<a class="beleg" href="{pfad(fall.id, "rapport", x)}"' + (f' data-schild="{esc(x)} · {esc(titel[x])}"' if titel.get(x) else "") + f">{esc(x)}</a>"
                    for x in k.get("befunde") or []]
        verweise += [f'<a class="beleg" href="{pfad(fall.id, "beleg", x)}">{esc(x)}</a>' for x in k.get("belege") or []]
        zeilen.append(f'<li><p class="ka-text">{esc(k.get("text", ""))}</p><p class="ka-zeile">'
                      f'<span class="marke art">Sicherheit {esc(rapport.SICHERHEIT.get(k.get("sicherheit"), "?"))}</span>'
                      + (f' <span class="ka-verweise">{" ".join(verweise)}</span>' if verweise else "") + "</p></li>")
    return (f'<section class="kernaussagen"><h2>Kernaussagen ({len(zeilen)})</h2><ul class="kernaussagen-liste">{"".join(zeilen)}</ul>'
            f'<p class="klein">Wie im Abschlussrapport unter «1 Das Wichtigste in Kürze». Ein Verweis führt zum Befund im Rapport.</p></section>')


# Die drei Gruppen der offenen Punkte, in der Reihenfolge der Fallübersicht
PUNKTE_GRUPPEN = (("maengel", "Mängel"), ("fehlgeschlagen", "Fehlgeschlagen, abgelehnt, nicht ausgeführt"), ("hinweise", "Hinweise"))


def offene_punkte(fall: daten.Fall) -> list[str]:
    """Die offenen Punkte als HTML-Zeilen, in fester Reihenfolge: Kette, Befunde und Prüfregeln, Fehlgeschlagenes, ältere Dokumente."""
    return [h for _, h in _punkte(fall)]


def offene_punkte_gruppen(fall: daten.Fall) -> list[tuple[str, str, list[str]]]:
    """Dieselben offenen Punkte, nach PUNKTE_GRUPPEN geordnet: je (Gruppe, Titel, Zeilen). Innerhalb einer Gruppe bleibt die Reihenfolge."""
    punkte = _punkte(fall)
    return [(name, titel, [h for g, h in punkte if g == name]) for name, titel in PUNKTE_GRUPPEN]


def _punkte(fall: daten.Fall) -> list[tuple[str, str]]:
    """Je offener Punkt (Gruppe, HTML). Gruppen: «maengel» (Kette, fehlende oder fehlerhafte Befunde, Mängel der Prüfregeln), «fehlgeschlagen»
    (Fehlschläge, Ablehnungen, nicht Ausgeführtes, mit Beleg), «hinweise» (Hinweise der Prüfregeln, Befunde ohne Gegenprüfung, ältere Dokumente)."""
    punkte: list[tuple[str, str]] = []
    kette = fall.kette()
    if not kette["ok"]:
        punkte.append(("maengel", f'<b>Die Protokollkette ist nicht unversehrt.</b> {esc(kette["fehler"][0])}'))
    b = fall.befunde()
    if b is None:
        punkte.append(("maengel", "befunde.json fehlt noch. Die Befunde schreibt der Rapportführer."))
    elif b.get("_fehler"):
        punkte.append(("maengel", esc(b["_fehler"])))
    else:
        maengel, hinweise = rapport.pruefen(b, {e["id"]: e for e in fall.eintraege()}, True, fall.pfad)
        punkte += [("maengel", f"Mangel in befunde.json: {esc(m)}") for m in maengel] + [("hinweise", f"Hinweis zu befunde.json: {esc(x)}") for x in hinweise]
        ohne = [f.get("id", "?") for f in b.get("befunde") or [] if not f.get("gegenpruefung")]
        if ohne:
            punkte.append(("hinweise", f"{len(ohne)} Befund(e) ohne Gegenprüfung: {esc(', '.join(ohne))}"))
    for e in fall.eintraege():
        if e.get("ergebnis") in ("fehler", "abgelehnt", "nicht_ausgefuehrt"):
            # Eine Abfrage, die nicht hinausging, weil die Quelle nach einer Abweisung ausgesetzt war, heisst wie im Ermittlungsprotokoll
            wie = "nicht gefragt (ausgesetzt)" if e.get("ergebnis") == "nicht_ausgefuehrt" and e.get("ausgesetzt") else \
                {"abgelehnt": "abgelehnt", "nicht_ausgefuehrt": "nicht ausgeführt"}.get(e.get("ergebnis"), "fehlgeschlagen")
            punkte.append(("fehlgeschlagen", f'<a href="{pfad(fall.id, "beleg", e["id"])}">{esc(e["id"])}</a> {esc(e.get("quelle") or "")}: '
                           f'{wie} ({esc(e.get("fehler") or "ohne Meldung")})'))
    for d in fall.dokumente():
        if d["html"] and d["aktuell"] is False:
            punkte.append(("hinweise", f'{esc(d["titel"])}: {esc(d["vermerk"])}'))
    return punkte


def spaltenfilter(spalte: str, inhalt: str, nur_filter: bool = False) -> str:
    """Eine Tabelle mit einem Filter nach einer ihrer Spalten (Bauplan 8.2): Das Skript zählt die Werte dieser Spalte und setzt darüber je Wert einen
    Knopf mit der Zahl («! Bösartig 6»), dazu «alle». `spalte` ist der Kopf der Spalte im Wortlaut. `nur_filter`: Über der Tabelle steht nur dieser
    Filter, keine Tabellenleiste mit Filterfeld (die Suche hat ihr eigenes Feld). Ohne Skript steht die Tabelle, wie sie ist.
    Die Hülle trägt «breit»: Lesetext ist in der Mitte höchstens 1120 px breit, Tabellen und ihre Leisten nicht (Stilregel zu #mitte>…). Ohne «breit»
    war die Hülle mit der Tabelle darin auf 1120 px begrenzt, und Indikatoren und Treffer nutzten die Breite der Mitte nicht mehr (beim Bau am
    01.12.2026 bei 1920 px 1120 statt 1624 px, Werte wurden ohne Not in der Mitte gekürzt)."""
    return f'<div class="spaltenfilter-bereich breit" data-spaltenfilter="{esc(spalte)}"{" data-nur-spaltenfilter" if nur_filter else ""}>{inhalt}</div>'


def indikatoren_seite(fall: daten.Fall) -> str:
    """Die Indikatoren des Falls: je Zeile Nummer, Bewertung des Teams, Typ, Wert, Rolle, Herkunft und die Zahl der Protokolleinträge, die zu ihm
    gehören. Die Bewertung steht vorn (Bauplan 8.2): Danach filtert die Liste, mit der Zahl je Bewertung.
    Im Kopf «Protokolleinträge» steht ein weiches Trennzeichen (&shy;): Auf Papier darf er dort mit Trennstrich umbrechen («Protokoll-» / «einträge»),
    seine Zellen sind Zahlen, und allein der Kopf machte die Spalte bis 126 px breit (DejaVu Sans). Am Bildschirm gilt es nicht (app.css,
    hyphens:none), und die CSV-Datei nennt den Kopf ohne das Zeichen (app.js, tabelleEinrichten). Wer den Kopf markiert und kopiert, bekommt es
    mit, ebenso steht es im Namen für die Bedienungshilfen (docs/OBERFLAECHE.md, README «Stand der Prüfung»)."""
    zeilen = []
    for i in fall.indikatoren():
        name, _, zeichen, _ = STATUS.get(i.get("bewertung"), STATUS["unbekannt"])
        zeilen.append([f'<a href="{pfad(fall.id, "indikator", i.get("id", ""))}">{esc(i.get("id", ""))}</a>',
                       f'<span class="marke z-{esc(i.get("bewertung") or "unbekannt")}">{esc(zeichen)} {esc(name)}</span>', esc(TYPEN.get(i.get("typ"), ("?",))[0]),
                       f'<span class="mono">{esc(i.get("wert", ""))}</span>', esc(i.get("rolle") or ""), esc(i.get("herkunft") or ""), str(len(fall.zu_indikator(i)))])
    return ("<h1>Indikatoren</h1><p class='unter'>Jede Zeile führt zum Datenblatt: alles, was irgendeine Quelle zu diesem Indikator geliefert hat. "
            "Die Werte stehen als Text da und sind nie anklickbar. Die Bewertung ist die des Teams.</p>"
            + (spaltenfilter("Bewertung", tabelle(["Nr.", "Bewertung", "Typ", "Wert", "Rolle", "Herkunft", "Protokoll&shy;einträge"], zeilen, "Indikatoren"))
               if zeilen else '<p class="klein">Noch keine Indikatoren.</p>'))


def befund_karte(f: dict, fall_id: str) -> str:
    art = f.get("art") or "?"
    belege = " ".join(f'<a class="beleg" href="{pfad(fall_id, "beleg", b)}">{esc(b)}</a>' for b in f.get("belege") or []) or "–"
    return (f'<div class="karte art-{esc(art)}"><h4>{esc(f.get("id", ""))} · {esc(f.get("titel", ""))}</h4>'
            f'<div class="zeile"><span class="marke art" title="{esc(ART_ERKLAERT.get(art, ""))}">{esc(ART.get(art, art))}</span>'
            f'<span class="marke">Sicherheit {esc(rapport.SICHERHEIT.get(f.get("sicherheit"), "?"))}</span></div>'
            f'<p>{esc(f.get("text") or "")}</p><p class="klein">Belege: {belege} · <a href="{pfad(fall_id, "rapport", f.get("id", ""))}">im Rapport</a></p></div>')


def zeit_zusammen(text: str) -> str:
    """Nur für die Oberfläche: Der Wert der Quelle neben einer Zeit («(Original: 2026-09-30T06:18:00Z)») bricht nie an seinen Bindestrichen oder
    Doppelpunkten (Stilregel zu .zusammen). Umbrechen darf er nach «Original:» und zwischen Datum und Uhrzeit (vor dem «T», dort ohne Zeichen, mit
    <wbr>). Bis zum 01.12.2026 stand er in den schmalen Spalten «Datum» und «Zeit» der Tabellen «Berichte» und «Scans» eines Datenblatts über drei
    Zeilen («(Original:» / «2026-09-» / «30T06:18:00Z)»). Ganz zusammengehalten machte er dafür Tabellen breiter: Beim Bau rollten so vier Tabellen von
    Belegen bei 1440 px für sich seitlich. Das Markup von wert_html bleibt, wie es ist: Es geht in die Datenblätter der Akte. Der Text bleibt Zeichen für
    Zeichen derselbe."""
    def teile(m: re.Match) -> str:
        wert = m.group(1)
        d = re.fullmatch(r"(\d{4}-\d{2}-\d{2})([T ])(.+)", wert)
        if d:
            datum, trenner, rest = d.groups()
            inhalt = (f'<span class="zusammen">{datum}</span>' + (" " if trenner == " " else "<wbr>")
                      + f'<span class="zusammen">{"" if trenner == " " else "T"}{rest})</span>')
        else:
            inhalt = f'<span class="zusammen">{wert})</span>'
        return f'<span class="orig">(Original: {inhalt}</span>'
    return re.sub(r'<span class="orig">\(Original: ([^<]*)\)</span>', teile, text)


def blatt_kern(fall: daten.Fall, d: dict) -> str:
    """Der Kopf eines Datenblatts in der Oberfläche (Bauplan 8.2): der Wert gross, die Nummer klein davor, darunter Typ, Rolle und Herkunft. Danach,
    ohne Überschrift, der Kern: die Bewertung des Teams, was befragt wurde (Quellen und Belege, je Ergebnis die Zahl, aus d["befragt"]) und die
    Befunde, die den Indikator nennen, als kurze Verweise an ihre Stelle im Rapport. Die Sprungmarken zu den Abschnitten setzt das Skript darunter
    (app.js, blattEinrichten).
    «Befragt» zählt dieselben Einträge wie der Satz «Gefragt wurden: …» unter einem leeren Abschnitt derselben Seite: alle ausser den Auswertungen.
    Eine Auswertung hat das Gateway aus mehreren Abfragen errechnet, gefragt wurde dafür keine Quelle. Sie steht für sich darunter («dazu 1 Auswertung
    des Gateways»), so ergibt die Summe die Zeilen der Tabelle «Befragte Quellen». Bis zum 01.12.2026 zählte der Kern sie als Quelle und Treffer mit:
    Bei I-01 im Musterfall stand «6 Quellen · 12 Belege», der Satz darunter nannte 11 Einträge aus 5 Quellen."""
    i, kennung = d["indikator"], str(d["indikator"].get("id") or "")
    name, _, zeichen, _ = STATUS.get(i.get("bewertung"), STATUS["unbekannt"])
    kopf_ = (f'<div class="seitenkopf blatt-kopf"><div><h1 id="{esc(kennung)}" class="blatt-titel"><span class="blatt-nr">{esc(kennung)}</span> '
             f'<span class="mono blatt-wert">{esc(i.get("wert", ""))}</span></h1>'
             f'<p class="kennzeile">{esc(TYPEN.get(i.get("typ"), ("Sonstiges",))[0])} · {esc(i.get("rolle") or "ohne Rolle")} · Herkunft: {esc(i.get("herkunft") or "–")}</p></div></div>')
    befragt = [b for b in d["befragt"] if b["art"] != "auswertung"]
    auswertungen = len(d["befragt"]) - len(befragt)
    quellen = len({str(b["quelle"] or "") for b in befragt if b["quelle"]})
    zahlen: dict[str, int] = {}
    for b in befragt:
        zahlen[str(b["ergebnis"])] = zahlen.get(str(b["ergebnis"]), 0) + 1
    # je Ergebnis Zeichen, Zahl und Wort, in der Reihenfolge von ERGEBNIS. Ein Ergebnis, das die Oberfläche nicht kennt, steht mit «?» und seinem Namen
    teile = []
    for wert in [*ERGEBNIS, *sorted(set(zahlen) - set(ERGEBNIS))]:
        if zahlen.get(wert):
            z, wort, farbe = ERGEBNIS.get(wert, ("?", wert, "neutral"))
            teile.append(f'<span class="kern-ergebnis"><span class="z-{farbe}" aria-hidden="true">{z}</span> {zahlen[wert]} {esc(wort)}</span>')
    if befragt:
        befragt_html = (f'<span class="kern-zahl">{quellen} {"Quelle" if quellen == 1 else "Quellen"} · {len(befragt)} {"Beleg" if len(befragt) == 1 else "Belege"}</span>'
                        f'<span class="kern-zeile">{" · ".join(teile)}</span>')
    else:
        befragt_html = '<span class="kern-zahl">keine Quelle</span>'
    if auswertungen:
        befragt_html += (f'<span class="kern-zeile">dazu {auswertungen} {"Auswertung" if auswertungen == 1 else "Auswertungen"} des Gateways'
                         + hilfe("Vom Gateway aus mehreren Abfragen errechnet. Gefragt wurde dafür keine Quelle. Sie steht in der Tabelle «Befragte Quellen» mit.")
                         + "</span>")
    befunde = [f'<a class="beleg" href="{pfad(fall.id, "rapport", f.get("id", ""))}" data-schild="{esc(f.get("id", ""))} · {esc(f.get("titel", ""))}">{esc(f.get("id", ""))}</a>'
               for f in d["befunde"]]
    felder = [("Bewertung des Teams" + hilfe(ART_ERKLAERT["bewertung"]),
               f'<span class="marke z-{esc(i.get("bewertung") or "unbekannt")}">{esc(zeichen)} {esc(name)}</span>'),
              ("Befragt", befragt_html),
              ("Befunde", '<span class="kern-zeile">' + " ".join(befunde) + "</span>" if befunde else '<span class="kern-zahl">keiner nennt ihn</span>')]
    return (kopf_ + '<div class="blatt-kern"><dl class="kern">' + "".join(f"<div><dt>{n}</dt><dd>{w}</dd></div>" for n, w in felder) + "</dl>"
            '<p class="klein">Alles darunter sind Angaben der Quellen. Die Oberfläche deutet sie nicht.</p></div>')


def datenblatt(fall: daten.Fall, kennung: str, fuer_akte: bool = False) -> str:
    """Das Datenblatt eines Indikators. `fuer_akte`: ohne Verweise in die Oberfläche, für den Anhang. Sein Kopf bleibt, wie er bis zum 01.12.2026 war
    (der Anhang des Musterfalls wird in der CI verglichen). Die Oberfläche zeigt den Kopf nach Bauplan 8.2 (blatt_kern). Abschnitte, ihre Reihenfolge
    und ihr Wortlaut, «keine Angabe.» und «Gefragt wurden: …» sind in beiden dieselben."""
    d = fall.datenblatt(kennung)
    i = d["indikator"]
    name, _, zeichen, _ = STATUS.get(i.get("bewertung"), STATUS["unbekannt"])

    def beleg_verweis(b: str) -> str:
        return f'<span class="beleg">{esc(b)}</span>' if fuer_akte else f'<a class="beleg" href="{pfad(fall.id, "beleg", b)}">{esc(b)}</a>'

    h = [f'<h1 id="{esc(kennung)}">{esc(kennung)} · <span class="mono">{esc(i.get("wert", ""))}</span></h1>',
         f'<p class="unter">{esc(TYPEN.get(i.get("typ"), ("Sonstiges",))[0])} · {esc(i.get("rolle") or "ohne Rolle")} · Herkunft: {esc(i.get("herkunft") or "–")}</p>',
         f'<p><span class="marke art" title="{esc(ART_ERKLAERT["bewertung"])}">Bewertung des Teams</span> <span class="marke z-{esc(i.get("bewertung") or "unbekannt")}">{esc(zeichen)} {esc(name)}</span> '
         '<span class="klein">Alles darunter sind Angaben der Quellen. Die Oberfläche deutet sie nicht.</span></p>'] if fuer_akte else [blatt_kern(fall, d)]
    gefragt = ", ".join(f"{esc(b['quelle'])} ({esc(daten.ZUSTAND.get(b['ergebnis'], b['ergebnis']))}, {esc(b['beleg'])})" for b in d["befragt"] if b["art"] != "auswertung")

    def leer(kopf_: str, satz: str) -> None:
        """Ein Abschnitt ohne Angabe. In der Oberfläche stehen Titel und Satz in einer Zeile (Stilregel zu .abschnitt-leer, Bauplan 8.2), Wortlaut und
        Reihenfolge bleiben. In der Akte stehen sie wie bisher untereinander"""
        h.extend([kopf_, satz] if fuer_akte else [f'<div class="abschnitt-leer">{kopf_}\n{satz}</div>'])
    for titel, felder in d["abschnitte"]:
        einzel = [f for f in felder if any(isinstance(w.angabe, ds.Angabe) for w in f.werte)]
        listen = [(f, w) for f in felder for w in f.werte if isinstance(w.angabe, ds.Liste)]
        if not einzel and not listen:
            leer(f"<h2>{esc(titel)}</h2>", f'<p class="keine">keine Angabe. <span class="klein">Gefragt wurden: {gefragt or "keine Quelle"}.</span></p>')
            continue
        h.append(f"<h2>{esc(titel)}</h2>")
        if einzel:
            zeilen = []
            for f in einzel:
                werte = [w for w in f.werte if isinstance(w.angabe, ds.Angabe)]
                for nr, w in enumerate(werte):
                    marke = ' <span class="marke z-warnung" title="Die Quellen nennen für dieses Feld Verschiedenes.">Widerspruch</span>' if f.widerspruch and nr == 0 else ""
                    zeilen.append([(esc(f.name) + hilfe(w.angabe.hilfe) + marke) if nr == 0 else '<span class="klein">〃</span>',
                                   f'<span data-beleg="{esc(w.beleg)}">{wert_html(w.angabe, fall.id)}</span>', esc(w.quelle),
                                   beleg_verweis(w.beleg), zeit(w.zeit), f'<span class="mono klein">{esc(w.angabe.stelle)}</span>'])
            h.append(tabelle(["Feld", "Wert", "Quelle", "Beleg", "Abfragezeit", "Stelle in der Rohdatei"], zeilen, f"{kennung} {titel}", klasse="daten felder-tab"))
        for f, w in listen:
            h.append(f"<h3>{esc(f.name)}{hilfe(w.angabe.hilfe)} <span class='klein'>{esc(w.quelle)} · {beleg_verweis(w.beleg)} · {zeit(w.zeit)} · {len(w.angabe.zeilen)} Zeilen</span></h3>"
                     + f'<div data-beleg="{esc(w.beleg)}">' + liste_html(w.angabe, f"{kennung} {f.name} {w.quelle}", fall.id) + "</div>")
    zeiten = {e["id"]: e.get("zeit_utc") for e in fall.eintraege()}

    def aus_cache(b: dict) -> str:
        if not b["aus_cache"]:
            return ""
        return f' <span class="marke z-neutral" title="Die Quelle wurde nicht erneut gefragt.">aus dem Fall-Cache</span> <span class="klein">ursprünglich {beleg_verweis(b["aus_cache"])} vom {zeit(zeiten.get(b["aus_cache"]))}</span>'
    if d["befragt"]:
        h.append("<h2>Befragte Quellen</h2>")
        h.append(tabelle(["Beleg", "Quelle", "Werkzeug", "Ziel", "Ergebnis", "Abfragezeit"],
                         [[beleg_verweis(b["beleg"]), esc(b["quelle"] or ""), f'<span class="mono">{esc(b["werkzeug"] or "")}</span>', f'<span class="mono">{esc(b["ziel"] or "")}</span>',
                           ergebnis_marke(b) + aus_cache(b) + (f' <span class="klein">{esc(b["fehler"])}</span>' if b["fehler"] else ""), zeit(b["zeit"])] for b in d["befragt"]],
                         f"{kennung} Befragte Quellen"))
    else:
        leer("<h2>Befragte Quellen</h2>", '<p class="keine">Zu diesem Indikator wurde keine Quelle befragt.</p>')
    if d["befunde"]:
        h.append("<h2>Befunde, die den Indikator nennen</h2>")
        h.append("".join(befund_karte(f, fall.id) if not fuer_akte else
                         f'<div class="karte art-{esc(f.get("art") or "")}"><h4>{esc(f.get("id", ""))} · {esc(f.get("titel", ""))}</h4><div class="zeile"><span class="marke art">{esc(ART.get(f.get("art"), "?"))}</span>'
                         f'<span class="marke">Sicherheit {esc(rapport.SICHERHEIT.get(f.get("sicherheit"), "?"))}</span></div><p>{esc(f.get("text") or "")}</p>'
                         f'<p class="klein">Belege: {esc(" ".join(f.get("belege") or []) or "–")}</p></div>' for f in d["befunde"]))
    else:
        leer("<h2>Befunde, die den Indikator nennen</h2>", '<p class="keine">Kein Befund nennt diesen Indikator.</p>')
    if d["beziehungen"]:
        werte = {x.get("id"): x.get("wert") for x in fall.indikatoren()}
        h.append("<h2>Beziehungen laut Team</h2>" + tabelle(
            ["Von", "Beziehung", "Nach", "Sicherheit", "Belege"],
            [[f'{esc(r["von"])} <span class="mono">{esc(rapport.kuerzen(werte.get(r["von"], ""), 40))}</span>', esc(r.get("art", "")),
              f'{esc(r["nach"])} <span class="mono">{esc(rapport.kuerzen(werte.get(r["nach"], ""), 40))}</span>', esc(rapport.SICHERHEIT.get(r.get("sicherheit"), "?")),
              " ".join(beleg_verweis(b) for b in r.get("belege") or []) or "ohne Beleg (Hypothese)"] for r in d["beziehungen"]], f"{kennung} Beziehungen"))
    return "\n".join(h) if fuer_akte else zeit_zusammen("\n".join(h))


# So viele Zeichen in Festbreite (13 px) fasst das Ziel im Kopf eines Eintrags über zwei Spalten des Rasters bei jeder Breite: zwei Spalten zu
# mindestens 180 px und 24 px Abstand, 384 px. Ein längeres Ziel (Prüfsumme, Transaktion: 64 Zeichen) bekommt drei Spalten (Stilregel zu .kopf-breit.lang)
ZIEL_ZWEI_SPALTEN = 48


def eintrag_kopf(fall: daten.Fall, e: dict, wer: str = "", ergebnis: bool = True) -> str:
    """Der Kopf eines Protokolleintrags: Quelle, Werkzeug, Ziel, Zeit, Ergebnis, Art, wer gefragt hat, der Zweck, Hinweise, eingeklappt der Eintrag im
    Wortlaut. `ergebnis=False` lässt das Ergebnis weg, wo es schon darüber steht (Kennzeile des Belegs). Das Ziel bekommt mehr als eine Spalte des
    Rasters (Stilregel zu .kopf-breit): Eine Domain oder Adresse bricht sonst schon nach gut 20 Zeichen um. Ein langes Ziel (eine Prüfsumme, eine
    Transaktion) bekommt drei, sobald das Raster drei hat: In zwei passen knapp 50 Zeichen."""
    antwort, anfrage = e.get("antwort") or {}, e.get("anfrage") or {}
    breit = ' class="kopf-breit lang"' if len(str(e.get("ziel") or "")) > ZIEL_ZWEI_SPALTEN else ' class="kopf-breit"'
    art = {"aktiv": "aktiv: Das Ziel wurde aufgerufen", "auswertung": "Auswertung: vom Gateway aus mehreren Abfragen errechnet", "lokal": "lokale Liste: keine Anfrage nach aussen",
           "tor": "über Tor (Robin)", "robin_lokal": "Robin, im Container: keine Abfrage nach aussen", "von_hand": "von Hand erfasst",
           "extern": "weiteres Werkzeug"}.get(e.get("art"), "passiv: Das Ziel wurde nicht kontaktiert")
    felder = [("Quelle", esc(e.get("quelle") or ""), ""), ("Werkzeug", f'<span class="mono">{esc(e.get("werkzeug") or "")}</span>', ""),
              ("Ziel", f'<span class="mono">{esc(e.get("ziel") or "")}</span>', breit), ("Abfragezeit", zeit(e.get("zeit_utc")), "")]
    felder += [("Ergebnis", ergebnis_marke(e, fall.pfad), "")] if ergebnis else []
    felder += [("Art", esc(art), ""), ("Durch", esc(wer or e.get("agent") or "–"), "")]
    h = ['<div class="kopf">' + "".join(f"<div{k}><b>{n}</b>{w}</div>" for n, w, k in felder) + "</div>", f"<p><b>Zweck:</b> {esc(e.get('zweck') or '–')}</p>"]
    if antwort.get("aus_cache"):
        ursprung = next((x for x in fall.eintraege() if x.get("id") == antwort["aus_cache"]), {})
        h.append(f'<p class="banner">Diese Antwort kam aus dem Fall-Cache. Ursprüngliche Abfrage: <a href="{pfad(fall.id, "beleg", antwort["aus_cache"])}">{esc(antwort["aus_cache"])}</a> '
                 f"vom {zeit(ursprung.get('zeit_utc'))}. Die Quelle wurde beim zweiten Mal nicht erneut gefragt.</p>")
    if e.get("fehler"):
        h.append(f'<p class="banner">Meldung: {esc(e["fehler"])}</p>')
    if ((anfrage.get("server") or "") == robin.SERVER) and e.get("art") != "von_hand":
        # Robin: was die Antwort belegt, und zu jeder Seite, ob ihre Adresse vorher gegen die Sperrliste geprüft war
        stand = protokollwerkzeug.extern_stand(e, fall.pfad)
        if stand["meldung"] and stand["meldung"] != e.get("fehler"):
            h.append(f'<p class="klein">{"Meldung" if stand["ergebnis"] in ("fehler", "nicht_ausgefuehrt") else "Hinweis"}: {esc(stand["meldung"])}</p>')
        if stand["angaben"]:
            h.append(f'<p class="klein">{esc(" · ".join(stand["angaben"]))}</p>')
        if e.get("regel"):      # am Terminal zugelassen, obwohl der Aufruf die Regeln des Falls nicht einhielt
            h.append(f'<p class="banner">Nicht nach den Regeln für Robin: {esc(e["regel"])}</p>')
        if e.get("seiten"):
            wort = {"ok": "gelesen", "blocked": "von der Seite abgewiesen", "error": "nicht lesbar", "refused_not_onion": "abgelehnt, keine Onion-Adresse"}
            h.append(tabelle(["Seite", "Stand", "Sperrliste"],
                             [[f'<span class="mono">{esc(s.get("adresse") or "")}</span>', esc(wort.get(s.get("stand"), str(s.get("stand") or "?")) + (f" (HTTP {s['http']})" if s.get("http") else "")),
                               esc(s.get("sperrliste") or "?") + (f' (<a class="beleg" href="{pfad(fall.id, "beleg", s["sperrliste_beleg"])}">{esc(s["sperrliste_beleg"])}</a>)' if s.get("sperrliste_beleg") else "")]
                              for s in e["seiten"]], f"{e.get('id')} Seiten", klasse="schlicht"))
    if e.get("grundlage"):
        h.append("<p><b>Beruht auf:</b> " + " ".join(f'<a class="beleg" href="{pfad(fall.id, "beleg", p)}">{esc(p)}</a>' for p in e["grundlage"][:200])
                 + (f" und {len(e['grundlage']) - 200} weiteren" if len(e["grundlage"]) > 200 else "") + (f" <span class='klein'>Tatsachen aus: {esc(', '.join(e.get('quellen') or []))}</span>" if e.get("quellen") else "") + "</p>")
    teil = next((x["id"] for x in fall.eintraege() if e.get("id") in (x.get("grundlage") or [])), None)
    if teil:
        h.append(f'<p class="klein">Teil der Auswertung <a class="beleg" href="{pfad(fall.id, "beleg", teil)}">{esc(teil)}</a>.</p>')
    technik = [("Anfrage", f'<span class="mono">{esc(anfrage.get("methode") or "")} {esc(anfrage.get("url") or "")}</span>' if anfrage else "keine Anfrage nach aussen"),
               ("HTTP-Status", esc(antwort.get("status") if antwort.get("status") is not None else "–")), ("Grösse", esc(ds.groesse(antwort.get("bytes"))) if antwort.get("bytes") is not None else "–"),
               ("Dauer", f'{esc(antwort.get("dauer_ms"))} ms' if antwort.get("dauer_ms") is not None else "–"), ("Über Proxy", "ja" if anfrage.get("proxy") else "nein"),
               ("Freigabe", esc(e.get("freigabe") or "keine nötig")), ("Zeit laut Protokoll (UTC)", f'<span class="mono">{esc(e.get("zeit_utc") or "")}</span>'),
               ("Kettenwert", f'<span class="mono">{esc(e.get("kette") or "")}</span>'), ("Kettenwert des Vorgängers", f'<span class="mono">{esc(e.get("vorher") or "")}</span>')]
    h.append('<details class="technik"><summary>Protokolleintrag</summary><dl class="felder">' + "".join(f"<dt>{n}</dt><dd>{w}</dd>" for n, w in technik) + "</dl></details>")
    return "\n".join(h)


def roh_vermerk(fall: daten.Fall, e: dict, roh: daten.Rohdatei | None, marke: bool = True) -> str:
    """Rohdatei, Grösse, Prüfsumme laut Protokoll und die Prüfung. `marke=False`: die Prüfung nur in Worten, wo ihre Marke schon zuoberst steht
    (Kennzeile des Belegs)."""
    antwort = e.get("antwort") or {}
    if roh is None:
        return ""
    passt, text = fall.passt_zur_kette(e)
    zeichen = (f'<span class="marke z-{"gut" if passt else "kritisch"}">{"✓ passt zur Kette" if passt else "✕ passt nicht zur Kette"}</span> ' if marke else "")
    return (f'<dl class="felder"><dt>Rohdatei</dt><dd><span class="mono">{esc(roh.name)}</span></dd><dt>Grösse</dt><dd>{esc(ds.groesse(roh.bytes))}</dd>'
            f'<dt>SHA-256 laut Protokoll</dt><dd><span class="mono">{esc(antwort.get("sha256") or "")}</span></dd><dt>Prüfung</dt><dd>{zeichen}{esc(text)}</dd></dl>')


def kette_marke(fall: daten.Fall, e: dict) -> str:
    """Passt die Rohdatei eines Eintrags noch zur Protokollkette? Als Zustandsmarke: «✓ passt zur Kette», «✕ passt nicht zur Kette» oder,
    ohne Rohdatei, «○ keine Rohdatei»."""
    passt, _text = fall.passt_zur_kette(e)
    if passt is None:
        return '<span class="marke z-leer">○ keine Rohdatei</span>'
    return f'<span class="marke z-{"gut" if passt else "kritisch"}">{"✓ passt zur Kette" if passt else "✕ passt nicht zur Kette"}</span>'


def beleg_bezug(fall: daten.Fall, beleg: str) -> str:
    """Wohin ein Beleg gehört: die Indikatoren, zu denen der Eintrag zählt (wie im Datenblatt, fall.zu_indikator), und die Befunde, die ihn als
    Beleg anführen. Je eine Zeile mit Verweisen. Fehlt beides, steht nichts da."""
    indikatoren = [i.get("id", "") for i in fall.indikatoren() if i.get("id") and any(x.get("id") == beleg for x in fall.zu_indikator(i))]
    b = fall.befunde() or {}
    befunde = [f.get("id", "") for f in (b.get("befunde") or []) if f.get("id") and beleg in (f.get("belege") or [])]
    zeilen = []
    if indikatoren:
        zeilen.append('<p class="klein beleg-bezug">Gehört zu: ' + ", ".join(f'<a href="{pfad(fall.id, "indikator", i)}">{esc(i)}</a>' for i in indikatoren) + "</p>")
    if befunde:
        zeilen.append('<p class="klein beleg-bezug">Angeführt in: ' + ", ".join(f'<a href="{pfad(fall.id, "rapport", f)}">{esc(f)}</a>' for f in befunde) + "</p>")
    return "".join(zeilen)


def beleg_seite(fall: daten.Fall, beleg: str) -> str:
    """Ein Beleg: zuoberst das Ergebnis und ob die Rohdatei zur Kette passt, rechts der Weg zum vorigen und nächsten Eintrag, darunter, zu welchem
    Indikator der Eintrag gehört und welcher Befund ihn anführt. Dann der Protokolleintrag, was die Quelle sagt, und die Rohdatei. Ergebnis und
    Prüfung stehen als Marke nur zuoberst: Im Kopf des Eintrags fehlt das Ergebnis, bei der Rohdatei steht die Prüfung in Worten."""
    e, roh, blatt = fall.blatt(beleg)
    wer = fall.akteure().get(beleg, "")
    nachbarn = [x["id"] for x in fall.eintraege()]
    nr = nachbarn.index(beleg)
    blaettern = " ".join(f'<a href="{pfad(fall.id, "beleg", nachbarn[i])}">{t}</a>' for i, t in ((nr - 1, "← " + nachbarn[nr - 1] if nr else ""), (nr + 1, (nachbarn[nr + 1] + " →") if nr + 1 < len(nachbarn) else "")) if t and 0 <= i < len(nachbarn))
    return (f'<div class="seitenkopf"><div><h1>{esc(beleg)} · {esc(blatt.titel)}</h1><p class="kennzeile">{ergebnis_marke(e, fall.pfad)} {kette_marke(fall, e)}</p></div>'
            f'<p class="blaettern nicht-drucken">{blaettern}</p></div>{beleg_bezug(fall, beleg)}{eintrag_kopf(fall, e, wer, ergebnis=False)}'
            f"<h2>Was die Quelle sagt</h2><p class='klein'>Feststellungen der Quelle, geordnet vom Darsteller. Jeder Wert stammt aus der Rohdatei. "
            f"Wer mit der Maus auf einem Wert bleibt, sieht die Stelle.</p>{zeit_zusammen(blatt_html(blatt, roh, fall.id, beleg))}"
            f"<h2>Rohdatei</h2>{roh_vermerk(fall, e, roh, marke=False) or '<p class=klein>keine</p>'}"
            + (f'<p><a href="{pfad(fall.id, "roh", beleg)}">Rohdatei ansehen</a></p>' if roh is not None and roh.form != "fehlt" else ""))


def roh_seite(fall: daten.Fall, beleg: str) -> str:
    """Eine Rohdatei (Bauplan 8.2): im Seitenkopf, ob sie zur Protokollkette passt, als Zustandsmarke, daneben Quelle, Ziel und Form, rechts der Weg
    zum Beleg. Dann sofort der Inhalt. Der Kopf des Eintrags (Rohdatei, Grösse, Prüfsumme, die Prüfung in Worten, der Protokolleintrag) steht
    zugeklappt darüber. Gedruckt steht er offen da (app.js klappt vor dem Druck jedes Feld auf)."""
    e = fall.eintrag(beleg)
    roh = fall.roh_zu(e)
    if roh is None:
        return f'<h1>{esc(beleg)}</h1><p>Zu diesem Eintrag gibt es keine Rohdatei.</p>'
    form = {"json": "JSON, als Baum", "text": "Text", "csv": "CSV, als Tabelle", "bild": "Bild", "fehlt": "fehlt"}[roh.form]
    return (f'<div class="seitenkopf"><div><h1>Rohdatei zu {esc(beleg)}</h1><p class="kennzeile roh-kennzeile">{kette_marke(fall, e)} '
            f'<span>{esc(e.get("quelle") or "")} · <span class="mono">{esc(e.get("ziel") or "")}</span> · {form}</span></p></div>'
            f'<p class="blaettern nicht-drucken"><a href="{pfad(fall.id, "beleg", beleg)}">zum Beleg</a></p></div>'
            f'<details class="rohkopf"><summary>Eintrag im Protokoll und Prüfsumme</summary>{roh_vermerk(fall, e, roh, marke=False)}{eintrag_kopf(fall, e)}</details>'
            '<h2>Inhalt</h2>'
            + ('<p class="banner">Die Rohdatei fehlt in der Fallakte.</p>' if roh.form == "fehlt" else rohdatei_inhalt(roh, fall.id)))


def belege_reiter(fall_id: str, hier: str) -> str:
    """Die zwei Reiter über «Belege» und «Rohdaten»: alle Einträge des Protokolls, oder nur die mit Rohdatei. Der gewählte trägt aria-current."""
    reiter = []
    for ziel, text in (("belege", "Alle Einträge"), ("rohdaten", "Rohdaten")):
        hier_ = ' aria-current="page"' if ziel == hier else ""
        reiter.append(f'<a href="{pfad(fall_id, ziel)}"{hier_}>{text}</a>')
    return f'<nav class="reiter nicht-drucken" aria-label="Belege">{"".join(reiter)}</nav>'


# Bis zu so vielen Zeichen passt eine Meldung in «Belege» auch in eine schmale Spalte auf eine Zeile. Was länger ist, kann am Bildschirm am Ende gekürzt
# sein (Stilregel zu .meldung) und trägt deshalb das Schild mit dem ganzen Text, erreichbar auch mit der Tastatur
MELDUNG_ZEICHEN = 24


def belege_seite(fall: daten.Fall, bedienbar: bool = False) -> str:
    """Alle Einträge des Protokolls an einem Ort, die neuesten zuerst. Auch was keine Rohdatei hat: Fehlschlag, «kein Treffer», abgelehnt,
    nicht ausgeführt. Darüber, wie viele es sind und ob die Kette unversehrt ist. Bedienbar am Fuss der Weg, eine Abklärung von Hand zu erfassen."""
    eintraege = fall.eintraege()
    kette = fall.kette()
    n = len(eintraege)
    stand = ('<span class="z-gut">✓ Kette unversehrt</span>' if kette["ok"] else
             f'<span class="z-kritisch">✕ Kette gebrochen: {esc((kette.get("fehler") or ["ohne Meldung"])[0])}</span>')
    h = ["<h1>Belege</h1>", f'<p class="kennzeile">{n} {"Eintrag" if n == 1 else "Einträge"} · {stand}</p>', belege_reiter(fall.id, "belege")]
    zeilen = []

    def meldung(text: str) -> str:
        # Am Bildschirm steht die Meldung auf einer Zeile, am Ende gekürzt (Stilregel zu .meldung): Eine Zeile der Liste bleibt eine Zeile. Eine lange
        # zeigt das Schild ganz, beim Zeiger und beim Fokus. Ganz steht sie auch im Beleg und im Druck
        lang = f' data-schild="{esc(text)}" tabindex="0"' if len(text) > MELDUNG_ZEICHEN else ""
        return f'<span class="klein meldung"{lang}>{esc(text)}</span>'
    # die neuesten zuerst: nach der Zeit laut Protokoll. Abfragen und Einträge weiterer Werkzeuge stehen in zwei Dateien, die Reihenfolge der Liste allein genügt nicht
    for _nr, e in sorted(enumerate(eintraege), key=lambda x: (str(x[1].get("zeit_utc") or ""), x[0]), reverse=True):
        art = daten.SPUR_ART.get(e.get("art"), "passiv")
        zeilen.append([f'<a href="{pfad(fall.id, "beleg", e.get("id", ""))}">{esc(e.get("id", ""))}</a>', zeit(e.get("zeit_utc")), ergebnis_marke(e, fall.pfad),
                       f'<span class="marke art">{esc(art)}</span>', esc(e.get("quelle") or ""), f'<span class="mono">{esc(rapport.kuerzen(e.get("ziel") or "", 60))}</span>',
                       meldung(e["fehler"]) if e.get("fehler") else ""])
    h.append(tabelle(["Beleg", "Zeit", "Ergebnis", "Art", "Quelle", "Ziel", "Meldung"], zeilen, "Belege") if zeilen else
             '<p class="leer">Im Protokoll steht noch kein Eintrag.</p>')
    if bedienbar:
        h.append(f'<p class="klein weitere-schritte">Eine Quelle ohne Schnittstelle von Hand abgeklärt? <a href="{pfad(fall.id, "bedienen")}">Abklärung von Hand erfassen</a>: '
                 "Der Eintrag geht in die Kette und steht hier als «von Hand».</p>")
    return "\n".join(h)


def groesse_zeilen(n: object) -> str:
    """Eine Grösse für eine schmale Spalte: Sie bricht nur vor der Klammer um, «1272 Bytes» / «(1.2 kB)», nie zwischen Zahl und Einheit
    (Stilregel zu .zusammen). Der Text bleibt derselbe wie der von darsteller.groesse."""
    zahl, _, klammer = ds.groesse(n).partition(" (")
    return f'<span class="zusammen">{esc(zahl)}</span>' + (f' <span class="zusammen">({esc(klammer)}</span>' if klammer else "")


def rohdaten_seite(fall: daten.Fall) -> str:
    zeilen = []
    for e in fall.eintraege():
        antwort = e.get("antwort") or {}
        if not antwort.get("rohdaten") or antwort.get("aus_cache"):
            continue
        zeilen.append([f'<a href="{pfad(fall.id, "roh", e["id"])}">{esc(e["id"])}</a>', esc(e.get("quelle") or ""), f'<span class="mono">{esc(e.get("werkzeug") or "")}</span>',
                       f'<span class="mono">{esc(rapport.kuerzen(e.get("ziel") or "", 60))}</span>', f'<span class="mono">{esc(antwort["rohdaten"].split("/")[-1])}</span>',
                       f'<span data-roh="{esc(antwort.get("bytes") or 0)}">{groesse_zeilen(antwort.get("bytes") or 0)}</span>', zeit(e.get("zeit_utc"))])
    kette = fall.kette()
    return (f"<h1>Rohdaten</h1><p class='unter'>Die unveränderten Antworten der Quellen, je Abfrage eine Datei. "
            f"{'✓ Alle Prüfsummen stimmen mit dem Protokoll überein.' if kette['ok'] else '✕ Die Prüfung hat Abweichungen ergeben, siehe Arbeitsspur.'}</p>"
            + belege_reiter(fall.id, "rohdaten")
            + (tabelle(["Beleg", "Quelle", "Werkzeug", "Ziel", "Datei", "Grösse", "Abfragezeit"], zeilen, "Rohdaten") if zeilen else '<p class="klein">Noch keine Rohdaten.</p>'))


# Eine Kennung mitten im Text: Fall-ID (MUSTER-2025-017), Befund, Beleg, Indikator (B-14, P-0093, I-01). Grossbuchstaben und Ziffern, mit Bindestrichen
# verbunden, mindestens eine Ziffer, höchstens 40 Zeichen. Nicht als Teil eines längeren Worts, einer Adresse oder eines Dateinamens («x.AB-1.ch»,
# «/AB-1», «AB-1.txt»). Eine Fall-ID in Kleinbuchstaben erkennt das nicht: Sie bricht weiter um, wie jeder andere Text
KENNUNG_IM_TEXT = re.compile(r"(?<![\w./-])[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+(?![\w-]|\.\w)", re.ASCII)


def kennungen_zusammen(text: str) -> str:
    """Text für HTML (esc), darin jede Kennung als <span class="kennung">: Am Bildschirm bricht sie in einer Tabelle nie um (Stilregel zu td .kennung,
    Bauplan 5.3), der Text bleibt Zeichen für Zeichen derselbe. Bis zum 01.12.2026 brach in den Treffern der Suche die Fall-ID im Titel eines Befunds an
    ihrem Bindestrich um («… im Fall MUSTER-2025-» / «017 vor»), im Musterfall bei 700 bis 1920 px."""
    teile, ab = [], 0
    for m in KENNUNG_IM_TEXT.finditer(text):
        if len(m.group(0)) > 40 or not any(z.isdigit() for z in m.group(0)):
            continue
        teile += [esc(text[ab:m.start()]), f'<span class="kennung">{esc(m.group(0))}</span>']
        ab = m.end()
    return "".join(teile) + esc(text[ab:])


def suche_seite(fall: daten.Fall, frage: str) -> str:
    kopf_ = (f'<h1>Suche</h1><form class="suchform" role="search"><label for="suchfeld">Suche im ganzen Fall: Indikatoren, Befunde, Protokoll und Rohdaten</label>'
             f'<input id="suchfeld" name="q" type="search" value="{esc(frage)}" autocomplete="off"> <button type="submit">Suchen</button></form>')
    if len(frage.strip()) < 2:
        return kopf_ + '<p class="klein">Mindestens zwei Zeichen eingeben.</p>'
    treffer = fall.suche(frage)
    # Kennungen in «Treffer» und «Auszug» brechen nicht um (kennungen_zusammen)
    zeilen = [[esc(t["wo"]), f'<a href="{pfad(fall.id, *t["ziel"].split("/"))}">{kennungen_zusammen(t["titel"])}</a>', kennungen_zusammen(t["auszug"])] for t in treffer]
    # Über den Treffern nur der Filter nach «Wo», mit der Zahl je Ort (Bauplan 8.2). Ein zweites Filterfeld über der Tabelle gibt es nicht: Das Feld oben sucht
    return kopf_ + f"<p>{len(treffer)} Treffer für «{esc(frage)}».</p>" + (spaltenfilter("Wo", tabelle(["Wo", "Treffer", "Auszug"], zeilen, "Suche"), nur_filter=True)
                                                                         if zeilen else "")


def dokumente_seite(fall: daten.Fall) -> str:
    h = ["<h1>Dokumente</h1><p class='unter'>Der erzeugte Abschlussrapport und das Ermittlungsprotokoll bleiben die Dokumente für die Akte. "
         "Die Oberfläche zeigt sie und sagt, ob sie dem Stand der Daten entsprechen.</p>"]
    zeilen = []
    for d in fall.dokumente():
        stand = '<span class="marke z-leer">noch nicht erzeugt</span>' if not d["html"] else \
            f'<span class="marke z-{"gut" if d["aktuell"] else "warnung"}">{"✓" if d["aktuell"] else "?" if d["aktuell"] is None else "!"} {esc(d["vermerk"])}</span>'
        ansehen = f'<a href="{pfad(fall.id, "dokument", d["name"])}">ansehen</a>' if d["html"] else "–"
        pdf = (f'<a href="/fall/{quote(fall.id)}/dokument/{d["name"]}.pdf" download>PDF holen</a>' if d["pdf"] else
               f'<span class="klein">noch kein PDF. Erzeugen: <code>python3 tools/{"anhang" if d["name"] == "Datenblaetter" else "pdf"}.py {esc(fall.id)}</code></span>')
        zeilen.append([esc(d["titel"]), stand, ansehen, pdf])
    h.append(tabelle(["Dokument", "Stand", "HTML", "PDF"], zeilen, "Dokumente", klasse="schlicht"))
    csvs = [n for n in ("indikatoren.csv", "Ermittlungsprotokoll.csv") if (fall.pfad / "rapport" / n).is_file()]
    if csvs:
        h.append("<p>Maschinenlesbar: " + ", ".join(f'<a href="/fall/{quote(fall.id)}/dokument/{n}" download>{n}</a>' for n in csvs) + "</p>")
    return "\n".join(h)


def dokument_seite(fall: daten.Fall, name: str) -> str:
    """Ein gespeichertes Dokument der Akte im Rahmen. Der Titel ist der des Dokuments («Datenblätter (Anhang)»), nicht der Dateiname: Bis zum
    01.12.2026 stand hier «Datenblaetter». Rechts im Seitenkopf, was sich mit dem Dokument tun lässt"""
    fall.dokument(f"{name}.html")
    fid = quote(fall.id)
    titel = next((d["titel"] for d in fall.dokumente() if d["name"] == name), name)
    pdf = _holen(f"/fall/{fid}/dokument/{name}.pdf", "PDF holen") if (fall.pfad / "rapport" / f"{name}.pdf").is_file() else ""
    # Den Weg zurück nennt die Zeile «← zurück zu …» über dem Titel (app.js, rueckwegZeigen): Hier steht nur, was sich mit dem Dokument tun lässt
    return (f'<div class="seitenkopf"><div><h1>{esc(titel)}</h1><p class="kennzeile nicht-drucken">Das gespeicherte Dokument der Akte, unverändert.</p></div>'
            f'<div class="knopfzeile nicht-drucken">{pdf}{_holen(f"/fall/{fid}/dokument/{name}.html?holen=1", "HTML holen")}</div></div>'
            f'<iframe class="dokument" title="{esc(titel)}" src="/fall/{fid}/dokument/{esc(name)}.html" sandbox="allow-same-origin"></iframe>')


ARCHIVE = (("unterlagen,sitzung", "Unterlagen und Sitzungsprotokoll", "Rapport, Ermittlungsprotokoll und Datenblätter (HTML und PDF), Indikatorliste, Befunde. "
            "Dazu das Sitzungsprotokoll: jeder Auftrag, jeder Werkzeugaufruf, jede Rückfrage mit Antwort, und der Verlauf aus dem Chat."),
           ("unterlagen", "Nur die Unterlagen", "Rapport, Ermittlungsprotokoll und Datenblätter (HTML und PDF), Indikatorliste, Befunde."),
           ("unterlagen,sitzung,akte", "Die ganze Fallakte", "Alles oben, dazu fall.json, die Dokumente des Eingangs, die Protokollkette, der Arbeitsstand und "
            "alle Rohdaten: die unveränderten Antworten der Quellen."))
# Ein Knopf, der eine Datei holt: das Symbol «holen» vor dem Wort (Bauplan 5.7, 6.1). Das Skript zeichnet es (symboleEinrichten)
HOLEN = '<span class="sym" data-sym="holen" aria-hidden="true"></span>'
# Was im Modus «nur lesen» statt «PDF erzeugen» steht: Das Schild sagt, wo es sich erzeugen lässt
KEIN_PDF = "Erzeugen lässt es sich in der bedienbaren Oberfläche."


def _holen(ziel: str, text: str) -> str:
    """Ein Knopf zweiten Rangs, der eine Datei holt. Das Ziel ist immer eine Adresse des eigenen Servers (/fall/…)."""
    return f'<a class="knopf" href="{esc(ziel)}" download>{HOLEN}{esc(text)}</a>'


def kein_pdf(schild: str) -> str:
    """Wo das PDF fehlt und sich hier nicht erzeugen lässt: «○ noch kein PDF» als Zustand «noch nicht», das Schild sagt wo. Mit der Tastatur erreichbar,
    damit das Schild auch ohne Zeiger erscheint"""
    return f'<span class="marke z-leer kein-pdf" tabindex="0" data-schild="{esc(schild)}">○ noch kein PDF</span>'


def unterlage_marke(d: dict) -> str:
    """Der Stand einer Unterlage als Zustandsmarke mit Zeichen und Wort. Der Grund (welche Daten neuer sind) steht klein daneben, nicht in der
    Marke: Eine Marke bricht nicht um, und ein langer Grund liefe in schmalen Fenstern über den Rand."""
    if not d["html"]:
        return '<span class="marke z-leer">○ noch nicht erzeugt</span>'
    wort, _, grund = d["vermerk"].partition(": ")
    zeichen, farbe = ("✓", "gut") if d["aktuell"] else ("?", "neutral") if d["aktuell"] is None else ("!", "warnung")
    return f'<span class="marke z-{farbe}">{zeichen} {esc(wort)}</span>' + (f' <span class="klein unterlage-grund">{esc(grund)}</span>' if grund else "")


def unterlagen_stand(dokumente: list[dict], bedienbar: bool = False) -> str:
    """Der eine Satz zum Stand der Unterlagen, mit Zustandsmarke: «Alle Unterlagen entsprechen dem Stand der Daten.», «Älter als die Daten: …»,
    «Noch keine Unterlagen erzeugt.» Fehlt nur ein Teil oder lässt sich der Stand nicht feststellen, sagt der Satz auch das."""
    fehlen = [d["titel"] for d in dokumente if not d["html"]]
    veraltet = [d["titel"] for d in dokumente if d["html"] and d["aktuell"] is False]
    unklar = [d["titel"] for d in dokumente if d["html"] and d["aktuell"] is None]
    if len(fehlen) == len(dokumente):
        marke, satz = ("z-leer", "○ keine"), "Noch keine Unterlagen erzeugt. Sie entstehen am Ende der Ermittlung" + (
            ", oder hier mit «Alle Unterlagen neu erzeugen»." if bedienbar else ".")
    elif not (fehlen or veraltet or unklar):
        marke, satz = ("z-gut", "✓ aktuell"), "Alle Unterlagen entsprechen dem Stand der Daten."
    else:
        marke = ("z-warnung", "! veraltet") if veraltet else ("z-leer", "○ unvollständig") if fehlen else ("z-neutral", "? nicht feststellbar")
        satz = " ".join([f"Älter als die Daten: {', '.join(veraltet)}."] * bool(veraltet) + [f"Stand nicht feststellbar: {', '.join(unklar)}."] * bool(unklar)
                        + [f"Noch nicht erzeugt: {', '.join(fehlen)}."] * bool(fehlen))
        if bedienbar:
            satz += " Mit «Alle Unterlagen neu erzeugen» entsteht der aktuelle Stand."
    return f'<p class="kennzeile stand-satz"><span class="marke {marke[0]}">{esc(marke[1])}</span> {esc(satz)}</p>'


def _unterlage(name: str, stand: str, knoepfe: list[str], ergebnis: str = "") -> str:
    """Eine Zeile der Unterlagen: links Name und Stand, rechts die Knöpfe. `ergebnis`: das Feld für die Rückmeldung eines Knopfs der Zeile
    («PDF erzeugen»). Es steht nach den Knöpfen und bekommt, sobald es etwas zeigt, eine eigene Zeile darunter (app.css)"""
    return (f'<li><div class="unterlage-name"><b>{esc(name)}</b> {stand}</div>'
            f'<div class="unterlage-knoepfe">{"".join(knoepfe)}</div>{ergebnis}</li>')


def _feld(name: str, wert: str, hilfe: str = "") -> str:
    """Eine Zeile einer Feldliste: der Name, der Wert, darunter leise der Satz, der ihn erklärt (wie die Hilfe unter einem Formularfeld).
    Doppelpunkt und Punkt stehen für Vorleseprogramme und beim Kopieren da (.nur-text): Linear gelesen bleibt jede Zeile der Satz von bisher,
    «Name: Wert. Erklärung». `wert` und `hilfe` sind schon maskiertes HTML."""
    return (f'<dt>{esc(name)}<span class="nur-text">: </span></dt><dd><span class="feld-wert">{wert}</span>'
            + (f'<span class="nur-text">. </span><span class="feld-hilfe">{hilfe}</span>' if hilfe else "") + "</dd>")


def ergebnisse_seite(fall: daten.Fall, bedienbar: bool = False) -> str:
    """Alles, was die Ermittlung hinterlassen hat, an einem Ort (Bauplan 8.2): zuerst ein Satz zum Stand, dann je Unterlage ihr Stand und die Knöpfe
    «Ansehen», «PDF holen», «HTML holen», dann die Archive und das Protokoll der Sitzung. Gefüllt ist höchstens ein Knopf: «Alle Unterlagen neu
    erzeugen», wenn Unterlagen fehlen, älter sind als die Daten oder ihr Stand sich nicht feststellen lässt (bedienbar; das Letzte seit dem
    Entscheid des Eigentümers vom 02.12.2026). Fehlt nur das PDF, lässt es sich bedienbar in der Zeile erzeugen."""
    from tools.ui import formulare
    fid = quote(fall.id)
    dokumente = fall.dokumente()
    erzeugen = ""
    if bedienbar:
        erzeugen = formulare.formular("dokumente", "", "Alle Unterlagen neu erzeugen", verborgen={"fall": fall.id, "was": "alles"}, danach="neu-laden", klasse="klein-form")
        # Eine Unterlage fehlt, ist veraltet oder ihr Stand lässt sich nicht feststellen («? nicht feststellbar»): Erzeugen ist der nächste
        # Schritt, der eine gefüllte Knopf. Bei «nicht feststellbar» seit dem 02.12.2026 (Entscheid des Eigentümers), vorher nicht gefüllt
        if any(not d["html"] or d["aktuell"] is not True for d in dokumente):
            erzeugen = erzeugen.replace('<button type="submit">', '<button type="submit" class="haupt">', 1)
    h = [f'<div class="seitenkopf"><div><h1>Ergebnisse</h1>{unterlagen_stand(dokumente, bedienbar)}</div>{erzeugen}</div>']
    zeilen = []
    for d in dokumente:
        knoepfe, rueckmeldung = [], ""
        if d["html"]:
            knoepfe.append(f'<a class="knopf" href="{pfad(fall.id, "dokument", d["name"])}">Ansehen</a>')
            if d["pdf"]:
                knoepfe.append(_holen(f"/fall/{fid}/dokument/{d['name']}.pdf", "PDF holen"))
            elif bedienbar:     # das bestehende Formular «Dokumente» mit was=pdf: Es erzeugt die PDF aus den gespeicherten Dokumenten
                # Seine Rückmeldung («Läuft … seit 0:42», ein Fehler) steht unter der Zeile, nicht im Formular: Bis zum 01.12.2026 stand sie dort,
                # zwischen «Ansehen» und «HTML holen», und schob «PDF erzeugen» über die Zeile
                kennung = f"ergebnis-pdf-{d['name']}"
                knoepfe.append(formulare.formular("dokumente", "", "PDF erzeugen", verborgen={"fall": fall.id, "was": "pdf"}, danach="neu-laden",
                                                  klasse="klein-form", ergebnis=kennung))
                rueckmeldung = formulare.ergebnis_feld(kennung)
            else:
                knoepfe.append(kein_pdf(KEIN_PDF))
            knoepfe.append(_holen(f"/fall/{fid}/dokument/{d['name']}.html?holen=1", "HTML holen"))
        zeilen.append(_unterlage(d["titel"], unterlage_marke(d), knoepfe, rueckmeldung))
    for name, titel, ansicht in (("indikatoren.csv", "Indikatorliste", "indikatoren"), ("Ermittlungsprotokoll.csv", "Ermittlungsprotokoll als Tabelle", "")):
        da = (fall.pfad / "rapport" / name).is_file()
        zeilen.append(_unterlage(titel, '<span class="marke z-gut">✓ vorhanden</span>' if da else '<span class="marke z-leer">○ noch nicht erzeugt</span>',
                                 ([f'<a class="knopf" href="{pfad(fall.id, ansicht)}">Ansehen</a>'] if da and ansicht else [])       # die Liste lässt sich ansehen
                                 + ([_holen(f"/fall/{fid}/dokument/{name}", "CSV holen")] if da else [])))
    befunde = (fall.pfad / "befunde.json").is_file()
    zeilen.append(_unterlage("Befunde, strukturiert", '<span class="marke z-gut">✓ vorhanden</span>' if befunde else '<span class="marke z-leer">○ noch nicht geschrieben</span>',
                             [f'<a class="knopf" href="{pfad(fall.id, "rapport")}">Im Rapport</a>', _holen(f"/fall/{fid}/befunde.json", "JSON holen")] if befunde else []))
    h.append('<h2>Unterlagen</h2><ul class="unterlagen">' + "".join(zeilen) + "</ul>")
    if bedienbar:
        h.append("<p class='klein'>«Alle Unterlagen neu erzeugen» erzeugt Abschlussrapport, Ermittlungsprotokoll, PDF und Datenblätter aus dem Stand der Daten. "
                 "«PDF erzeugen» erzeugt die PDF zu Abschlussrapport und Ermittlungsprotokoll und die Datenblätter neu, mit PDF.</p>")
    h.append("<h2>Alles mitnehmen</h2><ul class='archive'>" + "".join(
        f'<li><a class="knopf" href="/fall/{fid}/paket.zip?teile={teile}" download>{HOLEN}{esc(titel)} (ZIP)</a><span class="klein">{esc(text)}</span></li>'
        for teile, titel, text in ARCHIVE) + "</ul>"
        "<p class='klein'>Jedes Archiv enthält die Datei INHALT.txt: jede Datei mit Grösse und Prüfsumme, dazu der Stand der Protokollkette. "
        "Die Unterlagen sind pseudonymisiert. Den Rapport mit echten Angaben gibt es unter «Bedienen», «Zurückführen»: Er bleibt ausserhalb des Projektordners.</p>")
    if bedienbar:       # die zwei Wege weiter: einzeln erzeugen, und der Rapport mit echten Angaben
        h.append(f'<p class="klein weitere-schritte"><a href="{pfad(fall.id, "bedienen")}">Einzeln erzeugen und Kette prüfen</a> · '
                 f'<a href="{pfad(fall.id, "zurueck")}">Rapport zurückführen (lokal, Klartext)</a></p>')
    zeilen_s, meldungen = protokollwerkzeug.sitzungen_laden(fall.id)
    eigene = [z for z in zeilen_s if z.get("fall") == fall.id]
    sitzungen = sorted({str(z.get("sitzung") or "") for z in eigene})
    kette = fall.kette()
    verlaeufe = len(list((fall.pfad / "arbeitsstand").glob("verlauf-oberflaeche-*.txt"))) if (fall.pfad / "arbeitsstand").is_dir() else 0
    alle_versuche = protokollwerkzeug.nicht_ausgefuehrt(eigene)
    # Was am offenen Ende einer Sitzung ohne Abschluss ist, läuft vielleicht noch. Bis zum 23.11.2026 zählte es hier mit: Solange ein Analyst
    # arbeitete, stand sein Auftrag unter «nicht ausgeführt»
    offene = sum(1 for v in alle_versuche if v["am_ende"])
    versuche = len(alle_versuche) - offene
    k = fall.kennzahlen()["protokoll"]
    mit_beleg = len(k["ohne_ausfuehrung"])
    # Mit Beleg sind zweierlei: Abfragen des Gateways, die nicht hinausgingen, weil die Quelle nach einer Abweisung ausgesetzt war
    # (Ermittlungsprotokoll, Abschnitt 2), und Aufrufe von Robin, die nichts ausführten (Abschnitt 3). Bis zum 30.11.2026 hiess hier
    # jeder solche Eintrag «Robin hat geantwortet»
    ausgesetzt = len(k.get("ausgesetzt") or [])
    robin = mit_beleg - ausgesetzt
    nie = versuche + mit_beleg                                              # dieselbe Zahl wie die Kachel «nicht ausgeführt» im Ermittlungsprotokoll
    davon = ([f"{ausgesetzt} mit Beleg vom Gateway (nicht gefragt, weil die Quelle nach einer Abweisung ausgesetzt war: Ermittlungsprotokoll, "
              "Abschnitt 2)"] if ausgesetzt else []) + \
            ([f"{robin} mit Beleg von Robin (geantwortet, aber nichts gesucht und nichts gelesen: Abschnitt 3)"] if robin else []) + \
            [f"{versuche} ohne Nummer (vom Gateway zurückgewiesen, von einer Berechtigung verboten oder in der Rückfrage abgelehnt: Abschnitt 4)"]
    # Vier Zahlen als Feldliste, die Sätze als Hilfe darunter (Bauplan 8.2). Linear gelesen steht jede Zeile wie bis zum 01.12.2026 da
    felder = [_feld("Sitzungsprotokoll", f"<b>{len(eigene)}</b> Einträge aus {len(sitzungen)} Sitzung{'en' if len(sitzungen) != 1 else ''}",
                    "Der Protokoll-Hook schreibt es mit: Aufträge, Werkzeugaufrufe (auch was verlangt, aber nicht ausgeführt wurde), Analysten, "
                    "Schritte über die Oberfläche, Rückfragen mit Antwort."),
              _feld("Verlangt, aber nicht ausgeführt", f"<b>{nie}</b> {'Aufruf' if nie == 1 else 'Aufrufe'}",
                    f"Davon {esc(', '.join(davon[:-1]) + ' und ' if len(davon) > 1 else '')}{esc(davon[-1])}. Sie zählen nicht als Abfrage.")]
    if offene:
        felder.append(_feld("Ohne Abschluss", f"<b>{offene}</b> {'Aufruf' if offene == 1 else 'Aufrufe'}",
                            "Verlangt, aber weder beendet noch sicher abgelehnt: Ein solcher Aufruf läuft noch, wartet auf eine Antwort oder wurde abgelehnt. "
                            "Er zählt nicht als «nicht ausgeführt» (Ermittlungsprotokoll, Abschnitt 4, Marke «ohne Abschluss»)."))
    if eigene:      # welche Sprachmodelle mit welchem Effort gearbeitet haben und jeder Wechsel (Ermittlungsprotokoll, Abschnitt 6)
        modelle, _, einzelheiten = protokollwerkzeug.modelle_kurz(protokollwerkzeug.modelle_auswerten(eigene), protokollwerkzeug.zuteilung_laden()).partition(". Einzelheiten")
        felder.append(_feld("Sprachmodelle", esc(modelle), esc("Einzelheiten" + einzelheiten) if einzelheiten else ""))
    felder.append(_feld("Verlauf aus dem Chat", f"<b>{verlaeufe}</b> Datei{'en' if verlaeufe != 1 else ''} im Arbeitsstand des Falls", "Eine Lesehilfe, kein Beleg."))
    felder.append(_feld("Protokollkette der Abfragen", f"<span class='z-{'gut' if kette['ok'] else 'kritisch'}'>{'✓ unversehrt' if kette['ok'] else '✕ gebrochen'}</span>, "
                        f"<b>{len(fall.eintraege())}</b> Einträge", "Lesbar aufbereitet im Ermittlungsprotokoll."))
    h.append('<h2>Protokoll der Sitzung</h2><dl class="felder sitzung-felder">' + "".join(felder) + "</dl>"
             + "".join(f'<p class="banner fehler">{esc(m)}</p>' for m in meldungen))
    return "\n".join(h)


def rapport_seite(fall: daten.Fall) -> str:
    """Der interaktive Rapport: derselbe Inhalt, dieselbe Reihenfolge und derselbe Wortlaut wie der Abschlussrapport,
    weil er aus demselben Generator kommt. Die Oberfläche ergänzt Filter, Aufklappen und Verweise in die Belege."""
    r = fall.rapport_html()
    if r.get("fehlt"):
        return f"<h1>Rapport</h1><p>{esc(r['fehlt'])}</p>"
    b = fall.befunde() or {}
    wer = fall.akteure()
    text = r["html"]
    text = re.sub(r'href="Ermittlungsprotokoll\.html#([PX]-\d+)"', lambda m: f'href="{pfad(fall.id, "beleg", m.group(1))}"', text)
    text = text.replace("href='Ermittlungsprotokoll.html'", f'href="{pfad(fall.id, "dokument", "Ermittlungsprotokoll")}"')
    text = re.sub(r"""href=(['"])#(B-\d+)\1""", lambda m: f'href="{pfad(fall.id, "rapport", m.group(2))}"', text)
    text = re.sub(r"""href=(['"])#(I-\d+)\1""", lambda m: f'href="{pfad(fall.id, "indikator", m.group(2))}"', text)
    for f in b.get("befunde") or []:
        analysten = sorted({wer[p] for p in f.get("belege") or [] if p in wer})
        merkmale = (f' data-sicherheit="{esc(f.get("sicherheit") or "")}" data-art="{esc(f.get("art") or "")}" data-indikatoren="{esc(" ".join(f.get("indikatoren") or []))}"'
                    f' data-analysten="{esc(" ".join(analysten))}" data-belege="{esc(" ".join(f.get("belege") or []))}"')
        text = text.replace(f" id='{esc(f.get('id', ''))}'>", f" id='{esc(f.get('id', ''))}'{merkmale}>", 1)
    fluss = json.dumps([g.get("beleg") for g in b.get("geldfluesse") or []])
    zeitachse = json.dumps([{"zeit": z.get("zeit"), "text": z.get("ereignis"), "belege": z.get("belege") or []} for z in b.get("zeitachse") or []], ensure_ascii=False)
    return (rapport_kopf(fall) + '<div class="rapport-rahmen">'
            f'<div class="rapport" data-fall="{esc(fall.id)}" data-fluesse="{esc(fluss)}" data-zeitachse="{esc(zeitachse)}">{text}</div></div>')


def rapport_kopf(fall: daten.Fall) -> str:
    """Der Seitenkopf über dem Rapport (Bauplan 8.2): links, ob der gespeicherte Abschlussrapport der Akte zum Stand der Daten passt, als Zustandsmarke
    mit Zeichen und Wort, rechts «Gespeichertes Dokument ansehen» und «PDF holen». Der Rapport selbst folgt Wort für Wort, mit seinem eigenen Titel.
    In der Hülle (.rapport-rahmen) setzt das Skript «Auf dieser Seite» neben den Text"""
    stand = next((d for d in fall.dokumente() if d["name"] == "Abschlussrapport"), {})
    if not stand.get("html"):
        return ('<div class="seitenkopf rapport-leiste nicht-drucken"><p class="rapport-stand">'
                '<span class="marke z-leer">○ Der Abschlussrapport für die Akte ist noch nicht erzeugt.</span></p></div>')
    fid = quote(fall.id)
    wort, _, grund = stand["vermerk"].partition(": ")
    zeichen, farbe = ("✓", "gut") if stand["aktuell"] else ("?", "neutral") if stand["aktuell"] is None else ("!", "warnung")
    pdf = (_holen(f"/fall/{fid}/dokument/Abschlussrapport.pdf", "PDF holen") if stand["pdf"] else
           kein_pdf("Erzeugen lässt es sich unter «Ergebnisse», in der bedienbaren Oberfläche."))
    return (f'<div class="seitenkopf rapport-leiste nicht-drucken"><p class="rapport-stand"><span class="marke z-{farbe}">{zeichen} Abschlussrapport der Akte: {esc(wort)}</span>'
            + (f' <span class="klein">{esc(grund)}</span>' if grund else "") + "</p>"
            f'<div class="knopfzeile"><a class="knopf" href="{pfad(fall.id, "dokument", "Abschlussrapport")}">Gespeichertes Dokument ansehen</a>{pdf}</div></div>')


def spur_daten(fall: daten.Fall, ab: int) -> dict:
    """Die Arbeitsspur ab einer Stelle. Jede erteilte Freigabe trägt dazu ihren Namen für die Anzeige («Dark Web» statt darkweb)."""
    spur = fall.spur(ab)
    return {**spur, "freigaben": [{**f, "anzeige": FREIGABE_NAME.get(f["name"], f["name"])} for f in spur["freigaben"]]}


def begriffe() -> str:
    return tabelle(["Begriff", "In einfachen Worten"], [[esc(k), esc(v)] for k, v in sorted(blaetter.BEGRIFFE.items())], "Begriffe", klasse="schlicht")


# Die Zeichen der Zustände, eine Tabelle für die ganze Oberfläche (Bauplan 5.6): Zeichen, Bedeutung, die Wörter, die es trägt, und wie es aussieht
# (Klasse der Marke und ein Beispiel). Dieselbe Tabelle steht in docs/OBERFLAECHE.md unter «Begriffe und Zeichen». «·» steht als Zelle der
# Abdeckung da, «läuft» hat kein Schriftzeichen: Die Marke zeichnet einen Punkt
ZEICHEN = (
    ("✓", "in Ordnung, erfüllt", "bereit, erteilt, erfüllt, erledigt, abgeschlossen, unversehrt, passt zur Kette, entspricht dem Stand, "
                                  "nicht auf der Sperrliste, Unauffällig", (("z-gut", "✓ erfüllt"),)),
    ("●", "Treffer. Im Rapport als «●●○» die Sicherheit (fest, aus dem Generator)", "Treffer", (("z-gut", "● Treffer"),)),
    ("○", "nichts da. Als Ergebnis: kein Treffer (gefüllt, grau). Als «noch nicht»: gestrichelter Umriss",
     "kein Treffer; nicht erteilt, offen, Schlüssel fehlt, nicht begonnen, ohne Akten, nicht abgeschlossen", (("z-neutral", "○ kein Treffer"), ("z-leer", "○ nicht erteilt"))),
    ("✕", "Fehlschlag, Mangel", "Fehlschlag, Personendaten, nicht geprüft, Kette gebrochen, abgebrochen", (("z-kritisch", "✕ Fehlschlag"),)),
    ("⊘", "nicht ausgeführt", "abgelehnt, nicht ausgeführt, auf der Sperrliste (rot)", (("z-warnung", "⊘ abgelehnt"), ("z-kritisch", "⊘ auf der Sperrliste"))),
    ("!", "braucht dich, Achtung", "wartet auf dich, Hinweis, Risiko übernommen, übersteuert, veraltet. Fest aus dem Generator: Bösartig (rot)",
     (("z-warnung", "! wartet auf dich"), ("z-boesartig", "! Bösartig"))),
    ("~", "Verdächtig (fest, aus dem Generator)", "Verdächtig", (("z-verdaechtig", "~ Verdächtig"),)),
    ("?", "nicht feststellbar", "Unbekannt, Stand nicht feststellbar", (("z-unbekannt", "? Unbekannt"),)),
    ("–", "geht nicht", "nicht lesbar, Quelle nicht eingerichtet", (("z-leer", "– nicht lesbar"),)),
    ("·", "nicht abgefragt", "nicht abgefragt (Zelle der Abdeckung)", (("zelle", "·"),)),
    ("⏻", "ausgeschaltet", "ausgeschaltet", (("z-leer", "⏻ ausgeschaltet"),)),
    ("‖", "steht still, lässt sich fortsetzen", "angehalten", (("z-neutral", "‖ angehalten"),)),
    ("", "läuft. Kein Schriftzeichen: ein gezeichneter Punkt, der pulsiert (bei reduzierter Bewegung steht er still)", "läuft", (("z-laeuft", "läuft"),)),
)


def zeichen_tabelle() -> str:
    """Die Tabelle der Zeichen (ZEICHEN): je Zeile das Zeichen, so wie es in der Oberfläche aussieht, Bedeutung und Wörter dazu."""
    def beispiel(klasse: str, text: str) -> str:
        if klasse == "zelle":
            return f'<span class="zelle z-leer" aria-hidden="true">{esc(text)}</span> <span class="klein">nicht abgefragt</span>'
        return f'<span class="marke {klasse}">{esc(text)}</span>'
    zeilen = [[f'<span class="zeichen-gross">{esc(z)}</span>' if z else '<span class="klein">(Punkt)</span>', esc(bedeutung), esc(woerter),
               " ".join(beispiel(k, t) for k, t in formen)] for z, bedeutung, woerter, formen in ZEICHEN]
    return tabelle(["Zeichen", "Bedeutung", "Wörter dazu", "So sieht es aus"], zeilen, "Zeichen", klasse="schlicht")


def begriffe_seite() -> str:
    """Die Ansicht «Begriffe und Zeichen» (#/begriffe, Bauplan 2.3 und 10.2 Nr. 6): die Begriffe der Oberfläche in einfachen Worten und die
    Tabelle der Zeichen. Von jeder Ansicht aus über die Kopfzeile erreichbar. Die Begriffe stehen weiter auch auf «Quellen»."""
    return ("<h1>Begriffe und Zeichen</h1><p class='unter'>Was die Wörter und Zeichen der Oberfläche bedeuten. Ein Zustand steht immer als Zeichen "
            "und Wort da, nie als Farbe allein.</p>"
            "<h2>Begriffe</h2>" + begriffe() + "<h2>Zeichen</h2>" + zeichen_tabelle())

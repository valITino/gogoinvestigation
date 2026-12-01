/* Die Oberfläche im Browser. Eine Datei, keine Bibliothek, nichts von aussen.
   Der Server liefert jede Ansicht als fertiges HTML. Dieses Skript holt sie, setzt sie ein und macht sie bedienbar.
   Es baut die Schale: links die Leiste (Arbeitsplatz, Fall, Verwaltung), oben die Kopfzeile mit Pfad, Suche und den Knöpfen
   zum Fach, darunter das Fallband (vom Server), rechts das Fach mit Arbeitsspur und Chat. Dazu feste Adressen, sortierbare
   Tabellen mit Filter und CSV, Filter und Bilder im Rapport, und die Bedienung: Akten hochladen und ordnen, Chat mit der
   Ermittlung, Rückfragen.
   Was aus Quellen stammt, hat der Server als Text maskiert. Dieses Skript setzt eigene Texte nur über textContent. */
"use strict";

const $ = (s, w = document) => w.querySelector(s);
const $$ = (s, w = document) => Array.from(w.querySelectorAll(s));
const el = (name, attribute = {}, ...kinder) => {
  const e = document.createElement(name);
  for (const [k, v] of Object.entries(attribute)) {
    if (k === "text") e.textContent = v; else if (k === "klasse") e.className = v; else e.setAttribute(k, v);
  }
  for (const kind of kinder) e.append(kind);
  return e;
};
const zustand = { fall: null, ansicht: "", adresse: "", lauf: 0, spurStand: 0, spurFall: null, spurFilter: new Set(), spurTimer: null, indikatoren: [],
  bedienung: false, geheimnis: "", auswahl: {}, warteschlange: null, hochgeladen: null, titel: "OSINT-Arbeitsplatz",
  chat: { fall: null, feld: null, v: 0, timer: null, knoten: new Map(), merkmal: "", feldStand: "", tafelStand: "", pflichtStand: null },
  rueckfrage: "", rueckfrageKennung: "", rueckfrageTimer: null,      // das HTML des Rückfrage-Fensters und die Kennung der Rückfrage darin
  fehler: { zahl: 0, gesehen: 0, lauf: "", gemeldet: 0 },      // Fehlerprotokoll: Fehler in diesem Lauf, wie viele davon schon gesehen sind, was dieses Fenster selbst gemeldet hat
  quellen: { filter: "", suche: "", offen: new Set() },        // Seite «Quellen»: Filter, Suche und was aufgeklappt ist, bleiben über ein Speichern hinweg
  // Quellen, deren Schlüssel in diesem Fenster eingetragen und noch nicht mit Erfolg getestet wurde (Bauplan 8.2: «bis in diesem Fenster ein Test gelang»).
  // Nur Namen von Quellen, nie ein Schlüssel. Sie stehen auch im Speicher dieses Fensters (sessionStorage «quellen-ungetestet», ungetestetMerken), damit
  // die Marke ein Neuladen (F5) übersteht. Bis zum 01.12.2026 war sie danach weg, obwohl nichts getestet war
  ungetestet: ungetestetLesen(),
  kopf: { html: "", lage: null, nav: null, titel: "", timer: null },      // was …/kopf zuletzt geliefert hat: Fallband, Lage, Angaben für die Leiste
  ort: { fall: null },        // der Fall, den Leiste und Pfad zeigen: der offene, oder der, zu dem ein Dokument auf dem Bildschirm «Pseudonymisieren» gehört
  fach: "", fachNeu: 0,       // das Fach rechts: zu (leer), «spur» oder «chat», und wie viele Einträge der Arbeitsspur seit dem Schliessen dazukamen
  klartext: false,            // die Ansicht trägt das Band «lokal, Klartext»
  rueckfragen: 0,             // so viele Rückfragen warten, über alle Fälle
  quellenZahl: null,          // {bereit, alle}: für den Eintrag «Quellen» der Leiste, sobald die Liste der Fälle sie geliefert hat
  wege: [], eintrag: "", eintraege: 0, start: Date.now().toString(36), rollstand: new Map(),      // für den Rückweg: die Adressen im offenen Fall, und je Eintrag im Verlauf des Browsers der Rollstand
  spurAnzahl: null, spurHolt: false,      // Arbeitsspur: Zahl der Einträge laut Server, und ob gerade ein Abruf läuft
  aus: false };       // wahr nach «Alles abschalten»: Der Server ist beendet, das Fenster fragt nichts mehr ab
const DATEI_GROESSE = 60 * 1024 * 1024;     // wie auf dem Server: grösste einzelne Datei im Akten-Eingang

/* ---------- Symbole: nur für Orte und Handlungen, immer neben einem Wort. Gezeichnet als SVG aus diesem Skript, nichts wird geladen ---------- */

const SYMBOLE = {
  faelle: "M1.75 4.25a1 1 0 0 1 1-1h3.1l1.4 1.5h6a1 1 0 0 1 1 1v6.5a1 1 0 0 1-1 1H2.75a1 1 0 0 1-1-1z",
  plus: "M8 3v10M3 8h10",
  uebersicht: "M2.5 2.5h4.5v4.5H2.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5H2.5zM9 9h4.5v4.5H9z",
  akten: "M4 1.75h5.25L12.5 5v9.25H4zM9 1.75V5h3.5",
  freigaben: "M8 1.75l5 1.75v4.25c0 3-2.1 5.2-5 6.5-2.9-1.3-5-3.5-5-6.5V3.5zM5.75 8l1.6 1.6 2.9-3.1",
  ermittlung: "M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM7 6l3 2-3 2z",
  ergebnisse: "M8 2v8M4.75 7L8 10.25 11.25 7M2.5 11.5v1.75a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1V11.5",
  rapport: "M4 1.75h5.25L12.5 5v9.25H4zM9 1.75V5h3.5M6 8.5h4.5M6 11h4.5",
  indikatoren: "M8 3.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9zM8 1.5v3M8 11.5v3M1.5 8h3M11.5 8h3",
  belege: "M3 4h1M6 4h7M3 8h1M6 8h7M3 12h1M6 12h7",
  bedienen: "M10.75 2.5l2.75 2.75-8 8H2.75V10.5zM9 4.25L11.75 7",
  quellen: "M3 4.5c0-1.1 2.2-2 5-2s5 .9 5 2-2.2 2-5 2-5-.9-5-2zM3 4.5v7c0 1.1 2.2 2 5 2s5-.9 5-2v-7M3 8c0 1.1 2.2 2 5 2s5-.9 5-2",
  arbeitsplatz: "M2.5 3.5h11v7h-11zM6 13.5h4M8 10.5v3",
  falldb: "M2.5 5.25L8 2.5l5.5 2.75L8 8zM2.5 8.25L8 11l5.5-2.75M2.5 11.25L8 14l5.5-2.75",
  fehler: "M8 2.5l6 10.5H2zM8 6.5v3M8 11.3v.2",
  suche: "M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9zM10.5 10.5l3 3",
  spur: "M1.5 8h3l2-4.5 3 9 2-4.5h3",
  chat: "M2.5 3.5h11v7h-6l-3 2.5v-2.5h-2z",
  schloss: "M4.5 7.5h7v6h-7zM6 7.5v-2a2 2 0 0 1 4 0v2",
  winkel: "M6 4l4 4-4 4",
  zurueck: "M13 8H3M6.5 4.5L3 8l3.5 3.5",
  zu: "M4 4l8 8M12 4l-8 8",
  menue: "M2.5 4.5h11M2.5 8h11M2.5 11.5h11",
  holen: "M8 2.5v7M5 7l3 3 3-3M3 11.5v2h10v-2",
};

function symbol(name) {
  // Eine Zeichenfläche für alle: 16 auf 16, nur Strich, in der Farbe der Schrift. Ohne Text und ohne Verweis: Das Wort daneben trägt die Bedeutung
  const ns = "http://www.w3.org/2000/svg";
  const bild = document.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 16 16", width: "16", height: "16", fill: "none", stroke: "currentColor", "stroke-width": "1.5",
    "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false", class: "sym" })) bild.setAttribute(k, v);
  const strich = document.createElementNS(ns, "path");
  strich.setAttribute("d", SYMBOLE[name] || "");
  bild.append(strich);
  return bild;
}

function symboleEinrichten(wurzel) {
  // HTML vom Server nennt ein Symbol nur beim Namen (<span class="sym" data-sym="schloss">): Hier wird es gezeichnet
  for (const ort of $$("span.sym[data-sym]", wurzel)) if (SYMBOLE[ort.dataset.sym] && !ort.firstChild) ort.append(symbol(ort.dataset.sym));
}

async function antwortLesen(antwort) {
  let daten = null;
  try { daten = await antwort.json(); } catch (e) { /* keine lesbare Antwort */ }
  if (!antwort.ok || !daten) {
    const fehler = new Error((daten && daten.fehler) || `Der Server antwortet nicht wie erwartet (HTTP ${antwort.status}).`);
    fehler.daten = daten || {};       // was der Server neben dem Text mitgibt, etwa dass sich eine gesperrte Nachricht bewusst doch senden lässt
    throw fehler;
  }
  return daten;
}

async function holen(weg) {
  return antwortLesen(await fetch(weg, { headers: { Accept: "application/json" } }));
}

function weg(...teile) { return "#/" + teile.map(encodeURIComponent).join("/"); }

// Die eine Stelle, an der HTML eingesetzt wird. Es kommt immer aus einer Antwort des eigenen Servers: Fremdinhalte hat er dort als Text maskiert
function einsetzen(ziel, html) { ziel.innerHTML = html; }

/* ---------- Bedienung: Ändern geht nur mit dem Geheimnis, das der Server beim Start vergeben hat ---------- */

async function senden(pfad, angaben) {
  return antwortLesen(await fetch(pfad, { method: "POST", headers: { "Content-Type": "application/json", "X-OSINT-Geheimnis": zustand.geheimnis }, body: JSON.stringify(angaben || {}) }));
}

async function dateiSenden(ziel, name, datei) {
  // Eine Datei für den Akten-Eingang: der Rohinhalt als Körper, der Name (mit Ordnern) im Kopf. Nichts davon geht nach aussen: Der Server ist dieser Rechner
  return antwortLesen(await fetch("/api/hochladen?ziel=" + encodeURIComponent(ziel), { method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-OSINT-Geheimnis": zustand.geheimnis, "X-OSINT-Name": encodeURIComponent(name) }, body: datei }));
}

async function anmelden() {
  // Der Server öffnet den Browser mit einem Startcode in der Adresse. Er gilt einmal und wird sofort gegen das Geheimnis getauscht.
  try { zustand.geheimnis = sessionStorage.getItem("geheimnis") || ""; } catch (e) { /* ohne Speicher gilt das Geheimnis bis zum Neuladen */ }
  const m = location.hash.match(/^#start=([A-Za-z0-9_-]+)(?:&nach=(.*))?$/);
  if (m) {
    history.replaceState(null, "", location.pathname + (m[2] ? "#/fall/" + encodeURIComponent(decodeURIComponent(m[2])) : "#/"));
    try {
      const antwort = await fetch("/api/anmelden", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ startcode: m[1] }) });
      const daten = await antwort.json();
      if (antwort.ok && daten.geheimnis) {
        zustand.geheimnis = daten.geheimnis;
        try { sessionStorage.setItem("geheimnis", daten.geheimnis); } catch (e) { /* siehe oben */ }
      } else zustand.anmeldefehler = (daten && daten.fehler) || "Die Anmeldung ist nicht gelungen.";
    } catch (e) { zustand.anmeldefehler = e.message; }
  }
  try { const stand = await holen("/api/bedienung"); zustand.bedienung = Boolean(stand.aktiv); zustand.fassung = stand.fassung || null; } catch (e) { zustand.bedienung = false; }
  // Ob es eine neuere Fassung gibt, fragt die Oberfläche beim Start im Hintergrund: Die Antwort kommt etwas später
  setTimeout(async () => { try { zustand.fassung = (await holen("/api/bedienung")).fassung || null; fassungZeigen(); } catch (e) { /* bleibt, wie es ist */ } }, 12000);
}

function fassungZeigen() {
  const ort = $("#fassung"), f = zustand.fassung;
  if (!ort) return;
  ort.replaceChildren();
  if (!f || !f.text) return;
  ort.append(el("p", { klasse: "klein", text: "Arbeitsplatz: " + f.text + "." }));
  if (f.neuer && f.hinweis) ort.append(el("p", { klasse: "banner", text: f.hinweis }));
}

const bedienbar = () => Boolean(zustand.bedienung && zustand.geheimnis);

function ergebnisZeigen(feld, daten, fehler) {
  feld.replaceChildren();
  feld.className = "ergebnis " + (fehler ? "z-kritisch" : "");
  feld.append(el("p", { klasse: fehler ? "banner" : "meldung", text: fehler || daten.meldung || "Erledigt." }));
  // Verweist die Meldung auf das Fehlerprotokoll, führt ein Klick dorthin
  if (fehler && bedienbar() && /Fehlerprotokoll/.test(fehler)) feld.append(el("p", { klasse: "klein" }, el("a", { href: "#/fehler", text: "Zum Fehlerprotokoll" })));
  if (daten && daten.ausgabe) feld.append(el("pre", { klasse: "rohtext", text: daten.ausgabe }));
  if (daten && daten.zuordnung) feld.append(el("p", { klasse: "klein", text: "Zuordnungstabelle: " + daten.zuordnung + " (ausserhalb des Projektordners)" }));
  if (daten && daten.dateinamen) feld.append(el("p", { klasse: "klein", text: "Welche Datei unter welchem Namen im Fall liegt: " + daten.dateinamen + " (ausserhalb des Projektordners)" }));
}

function laufZeigen(feld, lang) {
  // Ein Schritt läuft: «Läuft …» und daneben die Zeit seit dem Start («seit 0:42»), jede Sekunde nachgeführt. Ein langer Schritt (data-lang am Formular:
  // Unterlagen und PDF erzeugen, eine Quelle testen) sagt dazu, dass es dauern kann. Bis zum 01.12.2026 stand nur «Läuft …» da, auch nach Minuten.
  // Die Zeit ist ein Zeitgeber (role=timer): Ein Vorleseprogramm sagt nicht jede Sekunde an. Zurück kommt die Funktion, die ihn anhält
  const beginn = Date.now();
  const zeit = el("span", { klasse: "lauf-zeit", role: "timer", "aria-live": "off", text: "seit 0:00" });
  feld.replaceChildren(el("p", { klasse: "meldung lauf" }, "Läuft … ", zeit));
  feld.className = "ergebnis";
  if (lang) feld.append(el("p", { klasse: "klein", text: "Das kann einige Minuten dauern." }));
  const takt = setInterval(() => {
    if (!zeit.isConnected) { clearInterval(takt); return; }
    const s = Math.floor((Date.now() - beginn) / 1000);
    zeit.textContent = `seit ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  }, 1000);
  return () => clearInterval(takt);
}

/* Meldungen, die einen Wechsel der Ansicht überstehen: ein Ort oben über der Bühne, sie schieben nichts. Höchstens drei sind zu sehen,
   die übrigen warten. Ein Erfolg geht nach acht Sekunden von selbst. Trägt er Einzelheiten (Ausgabe eines Werkzeugs, Ort der
   Zuordnungstabelle), bleibt er wie jeder Fehler stehen, bis er geschlossen wird: Nichts Wichtiges verschwindet von selbst. */
const meldungen = [];

function meldungenZeigen() {
  let feld = $("#hinweis");
  if (!feld) { feld = el("div", { id: "hinweis", role: "status" }); document.body.append(feld); }
  const sichtbar = meldungen.slice(0, 3);
  feld.replaceChildren(...sichtbar.map(m => m.knoten));
  if (meldungen.length > 3) feld.append(el("p", { klasse: "meldung-mehr", text: `+ ${meldungen.length - 3} weitere` }));
  feld.hidden = meldungen.length === 0;
  for (const m of sichtbar) if (m.frist && !m.zeit) m.zeit = setTimeout(() => meldungSchliessen(m), m.frist);       // die Frist läuft erst, wenn die Meldung zu sehen ist
}

function meldungSchliessen(m) {
  clearTimeout(m.zeit);
  if (meldungen.includes(m)) meldungen.splice(meldungen.indexOf(m), 1);
  meldungenZeigen();
}

function hinweisZeigen(text, art = "erfolg", daten = null, knopf = null) {
  // `art`: «erfolg» oder «fehler». `daten`: die Antwort des Servers, wenn die Ansicht gleich neu lädt und das Formular mit seiner Ausgabe verschwindet.
  // `knopf`: der nächste Schritt als Knopf in der Meldung ({text, tun}). Eine solche Meldung bleibt stehen, bis der Knopf oder «×» sie schliesst
  const fehler = art === "fehler";
  const gleich = meldungen.find(m => m.text === text && m.art === art);
  if (gleich) return;        // dieselbe Meldung steht schon da
  const m = { text, art, zeit: null, frist: 0 };
  const zu = el("button", { type: "button", klasse: "leise", "aria-label": "Meldung schliessen" }, symbol("zu"));
  zu.addEventListener("click", () => meldungSchliessen(m));
  const inhalt = el("div", { klasse: "meldung-text" }, el("b", { text: fehler ? "✕ Fehler" : "✓ Erledigt" }), el("span", { text }));
  const mehr = el("details", { klasse: "mehr" }, el("summary", { text: "Einzelheiten" }));
  if (daten && daten.ausgabe) mehr.append(el("pre", { klasse: "rohtext", text: daten.ausgabe }));
  if (daten && daten.zuordnung) mehr.append(el("p", { klasse: "klein", text: "Zuordnungstabelle: " + daten.zuordnung + " (ausserhalb des Projektordners)" }));
  if (daten && daten.dateinamen) mehr.append(el("p", { klasse: "klein", text: "Welche Datei unter welchem Namen im Fall liegt: " + daten.dateinamen + " (ausserhalb des Projektordners)" }));
  const einzelheiten = mehr.childElementCount > 1;
  if (einzelheiten) inhalt.append(mehr);
  if (knopf) {
    const k = el("button", { type: "button", "data-testabfrage": "", text: knopf.text });
    k.addEventListener("click", () => { meldungSchliessen(m); knopf.tun(); });
    inhalt.append(el("div", { klasse: "meldung-handlung" }, k));
  }
  m.knoten = el("div", { klasse: "meldung " + (fehler ? "fehler" : "erfolg"), ...(fehler ? { role: "alert" } : {}) }, inhalt, zu);
  m.frist = fehler || einzelheiten || knopf ? 0 : 8000;
  meldungen.push(m);
  meldungenZeigen();
}

/* ---------- Rückfrage vor einem Schritt, Eingabe eines Namens: ein eigenes Fenster statt der Dialoge des Browsers ---------- */

function dialogZeigen({ titel, text, ja = "Ja", nein = "Abbrechen", gefahr = false, eingabe = null }) {
  // Gibt bei einer Rückfrage wahr oder falsch zurück, bei einer Eingabe den Text oder null. Esc und ein Klick daneben brechen ab.
  return new Promise((fertig) => {
    const vorher = document.activeElement;
    const ebene = el("div", { klasse: "dialog-ebene" });
    const feld = eingabe !== null ? el("input", { type: "text", value: eingabe, "aria-labelledby": "dialog-text", autocomplete: "off", spellcheck: "false" }) : null;
    const knopfJa = el("button", { type: "button", klasse: gefahr ? "gefahr" : "haupt", text: ja });
    const knopfNein = el("button", { type: "button", text: nein });
    // Knöpfe rechts: «Abbrechen», dann der Schritt beim Namen (Bauplan 6.6). Bis zum 01.12.2026 stand der Schritt links von «Abbrechen».
    // Die Tabulatortaste geht in derselben Reihenfolge
    const dialog = el("div", { klasse: "dialog" + (gefahr ? " gefahr" : ""), role: gefahr ? "alertdialog" : "dialog", "aria-modal": "true", "aria-labelledby": "dialog-titel", "aria-describedby": "dialog-text" },
      el("h2", { id: "dialog-titel", text: titel }), el("p", { id: "dialog-text", text }), ...(feld ? [feld] : []), el("div", { klasse: "knopfzeile" }, knopfNein, knopfJa));
    const ziele = [feld, knopfNein, knopfJa].filter(Boolean);
    const ende = (wert) => {
      document.removeEventListener("keydown", tasten, true);
      ebene.remove();
      if (vorher && vorher.isConnected && vorher.focus) vorher.focus();
      fertig(wert);
    };
    const tasten = (e) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); ende(feld ? null : false); }
      else if (e.key === "Enter" && feld && document.activeElement === feld) { e.preventDefault(); ende(feld.value); }
      else if (e.key === "Tab") {         // der Fokus bleibt im Fenster
        e.preventDefault();
        const i = ziele.indexOf(document.activeElement);
        ziele[(i + (e.shiftKey ? ziele.length - 1 : 1) + ziele.length) % ziele.length].focus();
      }
    };
    knopfJa.addEventListener("click", () => ende(feld ? feld.value : true));
    knopfNein.addEventListener("click", () => ende(feld ? null : false));
    ebene.addEventListener("mousedown", (e) => { if (e.target === ebene) ende(feld ? null : false); });
    document.addEventListener("keydown", tasten, true);
    ebene.append(dialog);
    document.body.append(ebene);
    // Bei einem Schritt, der etwas entfernt oder beendet, steht der Fokus auf «Abbrechen»: Die Eingabetaste löst ihn nicht versehentlich aus
    (feld || (gefahr ? knopfNein : knopfJa)).focus();
    if (feld) feld.select();
  });
}

function fragen(frage, ja, gefahr) {
  // Die Frage eines Formulars: Ihr erster Satz wird die Überschrift, der Rest die Erklärung. Der Knopf zum Bestätigen heisst wie der Schritt
  const m = String(frage).match(/^(.{3,110}?\?)\s+([\s\S]+)$/);
  return dialogZeigen({ titel: m ? m[1] : "Bitte bestätigen", text: m ? m[2] : String(frage), ja: (ja || "Ja").trim(), gefahr: Boolean(gefahr) });
}

const auswahlName = (bereich) => bereich.dataset.auswahl + ":" + (bereich.dataset.ziel || bereich.dataset.fall || "");

async function formularSenden(form) {
  // Die Rückmeldung steht im Formular, oder in dem Feld, das es mit data-ergebnis nennt: so bei «PDF erzeugen» in der Zeile einer Unterlage,
  // wo sie unter der Zeile steht und nicht zwischen den Knöpfen (formulare.formular, Merkmal `ergebnis`)
  const feld = (form.dataset.ergebnis && document.getElementById(form.dataset.ergebnis)) || $(".ergebnis", form) || form.appendChild(el("div", { klasse: "ergebnis" }));
  const angaben = {};
  for (const [name, wert] of new FormData(form).entries()) if (!(wert instanceof File)) angaben[name] = wert;
  for (const kasten of $$("input[type=checkbox]", form)) angaben[kasten.name] = kasten.checked ? "1" : "";
  // Formulare, die mit der Auswahl einer Tabelle arbeiten: Sie bekommen, was dort angehakt ist
  const bereich = form.closest("[data-auswahl]") || (form.classList.contains("aufnehmen") ? $('[data-auswahl="korb"]') : null);
  const gewaehlt = bereich ? Array.from(zustand.auswahl[auswahlName(bereich)] || []) : [];
  if (form.classList.contains("mit-auswahl")) {
    if (!gewaehlt.length) return ergebnisZeigen(feld, null, "Bitte zuerst Dokumente auswählen.");
    angaben.namen = gewaehlt;
  }
  if (form.classList.contains("aufnehmen")) angaben.ids = gewaehlt;
  const knopf = $("button[type=submit]", form);
  if (form.hasAttribute("data-gesperrt")) return;        // steht da, lässt sich aber noch nicht benutzen: Der Grund steht neben dem Knopf
  // Der Knopf zum Bestätigen heisst wie der Schritt, oder wie data-ja ihn nennt (beim Pseudonymisieren «Entscheide verwerfen» statt «Abbrechen: …»)
  if (form.dataset.frage && !(await fragen(form.dataset.frage, form.dataset.ja || knopf.textContent, form.hasAttribute("data-gefahr")))) return;
  // Ein Schlüssel bleibt nie im Feld stehen: Er ist in den Angaben, das Feld wird gleich geleert
  for (const geheim of $$("input[type=password]", form)) geheim.value = "";
  knopf.disabled = true;
  const laufEnde = laufZeigen(feld, form.hasAttribute("data-lang"));
  try {
    const aktion = form.dataset.aktion;
    const daten = await senden("/api/aktion/" + aktion, angaben);
    if (daten.abgeschaltet) return abgeschaltet(daten);
    ergebnisZeigen(feld, daten);
    if (aktion === "zurueckfuehren") klartextZeigen(daten);
    // Seite «Quellen»: Ein eingetragener Schlüssel gilt als «noch nicht getestet», bis in diesem Fenster eine Testabfrage gelang (quellenEinrichten)
    const neuerSchluessel = aktion === "quelle_schluessel" && !angaben.entfernen && daten.quelle ? daten.quelle : "";
    if (neuerSchluessel) zustand.ungetestet.add(neuerSchluessel);
    else if (aktion === "quelle_schluessel" && angaben.entfernen) zustand.ungetestet.delete(angaben.quelle);
    else if (aktion === "quelle_testen" && daten.gelungen === true && !angaben.kontingent) quelleGetestet(angaben.quelle);
    if (aktion === "quelle_schluessel") ungetestetMerken();
    const gelungen = (daten.aufgenommen !== false || daten.angelegt === true) && daten.gelungen !== false && daten.uebernommen !== false;
    const danach = gelungen ? (form.dataset.danach || "") : "";
    if (gelungen && bereich && (form.classList.contains("mit-auswahl") || form.classList.contains("aufnehmen"))) delete zustand.auswahl[auswahlName(bereich)];
    // Die Ansicht lädt gleich neu oder wechselt: Was das Formular gemeldet hat, steht dann oben, samt Ausgabe und Ort der Zuordnungstabelle.
    // Nach «Schlüssel eintragen» erst nach dem Neuladen, mit dem Knopf «Testabfrage starten» (schluesselGemeldet)
    if (danach && daten.meldung && danach !== "rueckfrage" && !neuerSchluessel) hinweisZeigen(daten.meldung, "erfolg", daten);
    if (danach === "fall" && daten.fall) location.hash = weg("fall", daten.fall, daten.bleibt ? "akten" : "ermittlung");
    else if (danach === "weiter") await naechstesDokument(daten.ziel || "");
    else if (danach === "rueckfrage") rueckfragenHolen();
    else if (danach === "neu-laden") { form.reset(); await laden(); }      // was abgeschickt ist, kommt nach dem Neuladen nicht wieder (getipptLesen)
    else if (danach.startsWith("#/")) { if (aktion === "pseudo_verwerfen") zustand.warteschlange = null; if (location.hash === danach) await laden(); else location.hash = danach; }
    if (neuerSchluessel) schluesselGemeldet(neuerSchluessel, daten);
    if (aktion.startsWith("ermittlung_")) chatHolen();
    if (zustand.fall) kopfLaden(zustand.fall).catch(() => {});
  } catch (e) {
    ergebnisZeigen(feld, null, e.message);
  } finally { laufEnde(); knopf.disabled = false; }
}

function befehleZusammen(text) {
  // Ein Text als Knoten, in dem kein Befehl zum Abschreiben mitten im Schalter umbricht, dieselbe Regel wie befehle_zusammen in
  // tools/ui/formulare.py: Ein Schalter («-f», «--now») und hinter «von Hand» jedes Wort mit Bindestrich («apt-get») stehen als
  // .zusammen. Ein Wort mit / oder \ ist ein Pfad und darf umbrechen. Bis zum 30.11.2026 stand hier «rm -» am Zeilenende und
  // «f ~/.local/bin/claude» in der nächsten Zeile. Alles bleibt Text: Nichts davon wird als HTML gelesen
  const hand = /\b[Vv]on Hand\b/.exec(text);
  const ab = hand ? hand.index + hand[0].length : Infinity;
  const teile = [];
  for (const m of String(text).matchAll(/\s+|\S+/g)) {
    const wort = m[0];
    const halten = !/^\s/.test(wort) && !/[\/\\]/.test(wort) && ((wort.length > 1 && wort.startsWith("-")) || (wort.includes("-") && m.index >= ab));
    teile.push(halten ? el("span", { klasse: "zusammen", text: wort }) : wort);
  }
  return teile;
}

function abgeschaltet(daten) {
  // «Alles abschalten»: Der Server beendet sich gleich. Nichts mehr abfragen, das Geheimnis vergessen und sagen, was jetzt gilt
  zustand.aus = true;
  clearTimeout(zustand.spurTimer); clearTimeout(zustand.chat.timer); clearTimeout(zustand.rueckfrageTimer);
  zustand.geheimnis = "";
  try { sessionStorage.removeItem("geheimnis"); } catch (e) { /* ohne Speicher gibt es nichts zu räumen */ }
  const liste = el("ul");
  for (const punkt of daten.punkte || []) liste.append(el("li", {}, ...befehleZusammen(punkt)));
  if (daten.deinstalliert) {
    // «Vollständig deinstallieren»: Die Seite zeigt den Bericht, so wie er im Ordner der Sicherung liegt. Seine letzte Zeile (der
    // Projektordner) schreibt der Helfer, sobald die Oberfläche beendet ist. Der Bericht bricht nicht um: Seine Zeilen stehen wie in
    // der Datei, und der Kasten rollt für sich seitlich (tabindex: auch mit der Tastatur)
    const bleibt = el("ul");
    for (const punkt of daten.bleibt || []) bleibt.append(el("li", {}, ...befehleZusammen(punkt)));
    document.body.replaceChildren(el("main", { klasse: "abgeschaltet" }, el("h1", { text: "Arbeitsplatz deinstalliert" }),
      el("p", { text: daten.meldung || "Der Arbeitsplatz ist von diesem Rechner deinstalliert." }), liste,
      el("h2", { text: "Was bleibt" }), bleibt,
      el("h2", { text: "Bericht" }), el("p", {}, "Er liegt hier: ", el("code", { text: daten.bericht || "" }),
        ". Die letzte Zeile, ob der Projektordner verschwunden ist, kommt in wenigen Sekunden dazu."),
      el("pre", { klasse: "bericht", tabindex: "0", "aria-label": "Bericht", text: daten.bericht_text || "" }),
      el("p", { text: "Dieses Fenster kann geschlossen werden." })));
    document.title = "Deinstalliert · OSINT-Arbeitsplatz";
    return;
  }
  if (daten.geloescht) {
    // «Alles löschen»: Der Arbeitsplatz ist weg. Die Seite sagt, was gelöscht wurde, wo die Sicherung liegt und was bleibt
    const bleibt = el("ul");
    for (const punkt of daten.bleibt || []) bleibt.append(el("li", {}, ...befehleZusammen(punkt)));
    document.body.replaceChildren(el("main", { klasse: "abgeschaltet" }, el("h1", { text: "Arbeitsplatz gelöscht" }),
      el("p", { text: daten.meldung || "Der Arbeitsplatz ist von diesem Rechner gelöscht." }), liste,
      el("h2", { text: "Was bleibt" }), bleibt,
      el("p", {}, "Der Bericht dazu: ", el("code", { text: daten.bericht || "" })),
      el("p", { text: "Dieses Fenster kann geschlossen werden." })));
    document.title = "Gelöscht · OSINT-Arbeitsplatz";
    return;
  }
  document.body.replaceChildren(el("main", { klasse: "abgeschaltet" }, el("h1", { text: "Abgeschaltet" }),
    el("p", { text: daten.meldung || "Die Oberfläche ist beendet." }), liste,
    el("p", {}, "Dieses Fenster kann geschlossen werden. Wieder starten, im Terminal: ", el("code", { text: daten.start || "python3 tools/oberflaeche.py" }))));
  document.title = "Abgeschaltet · OSINT-Arbeitsplatz";
}

function klartextZeigen(daten) {
  // Der zurückgeführte Rapport: echte Angaben, nur auf diesem Bildschirm, je Datei eine Karte für genau einen Abruf
  const ziel = $("#klartext-ergebnis");
  if (!ziel) return;
  ziel.replaceChildren(el("p", { klasse: "klein", text: "Ablage: " + daten.ordner }));
  for (const d of daten.dateien || []) {
    ziel.append(el("h3", { text: d.name }));
    if (d.name.endsWith(".html")) ziel.append(el("iframe", { klasse: "dokument", title: d.name, src: "/klartext/" + encodeURIComponent(d.ticket), sandbox: "allow-same-origin" }));
    else ziel.append(el("p", {}, el("a", { href: "/klartext/" + encodeURIComponent(d.ticket), target: "_blank", rel: "noopener", text: "ansehen (einmal abrufbar)" })));
  }
}

function bedienungEinrichten(wurzel) {
  for (const form of $$("form.aktion", wurzel)) form.addEventListener("submit", (e) => { e.preventDefault(); formularSenden(form); });
  // Ein Fenster ohne das Geheimnis kann nichts ändern: Seine Formulare stehen da, sind aber gesperrt. Bis zum 30.11.2026 scheiterten sie erst beim Absenden
  if (zustand.bedienung && !zustand.geheimnis) for (const form of $$("form.aktion", wurzel)) form.setAttribute("inert", "");
  for (const verweis of $$("[data-zeigen]", wurzel)) verweis.addEventListener("click", (e) => {
    e.preventDefault();
    const ziel = document.getElementById(verweis.dataset.zeigen);
    if (ziel) { ziel.scrollIntoView({ block: "center" }); ziel.classList.add("ziel"); setTimeout(() => ziel.classList.remove("ziel"), 1600); }
  });
  for (const zone of $$("[data-hochladen]", wurzel)) hochladenEinrichten(zone);
  handlungenEinrichten(wurzel);
  for (const bereich of $$("[data-auswahl]", wurzel)) auswahlEinrichten(bereich);
  for (const feld of $$("[data-pflicht]", wurzel)) pflichtEinrichten(feld);
  const schlange = $("[data-warteschlange]", wurzel), w = zustand.warteschlange;
  if (schlange && w && w.gesamt > 1) schlange.textContent = `Dokument ${w.gesamt - w.ids.length} von ${w.gesamt} · `;
}

/* ---------- Akten-Eingang: Dateien, Ordner und ZIP hochladen ---------- */

function abgelegtes(uebertragung) {
  // Dateien und Ordner aus einem Ablegen. Die Einträge müssen gelesen sein, bevor das Ereignis zu Ende ist: deshalb zuerst alle holen, dann warten
  const liste = [], wurzeln = [];
  for (const item of Array.from(uebertragung.items || [])) {
    if (item.kind !== "file") continue;
    const eintrag = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
    if (eintrag) wurzeln.push(eintrag);
    else { const datei = item.getAsFile(); if (datei) liste.push({ name: datei.name, datei }); }
  }
  if (!wurzeln.length && !liste.length) for (const datei of Array.from(uebertragung.files || [])) liste.push({ name: datei.name, datei });
  const gehen = async (eintrag) => {
    if (eintrag.isFile) {
      const datei = await new Promise((gut, schlecht) => eintrag.file(gut, schlecht));
      liste.push({ name: (eintrag.fullPath || "").replace(/^\//, "") || datei.name, datei });
    } else if (eintrag.isDirectory) {
      const leser = eintrag.createReader();
      for (;;) {        // ein Ordner kommt in Portionen
        const teil = await new Promise((gut, schlecht) => leser.readEntries(gut, schlecht));
        if (!teil.length) break;
        for (const kind of teil) await gehen(kind);
      }
    }
  };
  return (async () => {
    for (const wurzel of wurzeln) { try { await gehen(wurzel); } catch (e) { /* was sich nicht lesen lässt, fehlt in der Liste und damit in der Meldung */ } }
    return liste;
  })();
}

const hochladeSchlange = [];
let hochladenLaeuft = false;

async function hochladen(zone, eintraege) {
  const ziel = zone.dataset.ziel || "", stand = $(".hochladen-stand", zone), meldungen = [];
  if (!eintraege.length) { stand.replaceChildren(el("li", { text: "Darin war keine Datei." })); return; }
  for (const e of eintraege) hochladeSchlange.push({ ziel, name: e.name, datei: e.datei });
  if (hochladenLaeuft) return;        // der laufende Durchgang nimmt mit, was eben dazugekommen ist
  hochladenLaeuft = true;
  zone.setAttribute("aria-busy", "true");
  const zeile = el("li");
  stand.replaceChildren(zeile);
  let angenommen = 0, nr = 0;
  while (hochladeSchlange.length) {
    const e = hochladeSchlange.shift();
    nr += 1;
    zeile.textContent = `Datei ${nr} von ${nr + hochladeSchlange.length} wird gelesen und geprüft: ${e.name}`;
    if (e.datei.size > DATEI_GROESSE) { meldungen.push(`${e.name}: grösser als ${DATEI_GROESSE / 1048576} MB, nicht angenommen.`); continue; }
    try {
      const daten = await dateiSenden(e.ziel, e.name, e.datei);
      angenommen += daten.neu || 0;
      meldungen.push(...(daten.meldungen || []));
    } catch (f) { meldungen.push(`${e.name}: ${f.message}`); }
  }
  hochladenLaeuft = false;
  zone.removeAttribute("aria-busy");
  zustand.hochgeladen = { ziel, text: `${angenommen} ${angenommen === 1 ? "Datei" : "Dateien"} in den Akten-Eingang gelegt.`, meldungen };
  await laden();
}

function hochladenEinrichten(zone) {
  const dateien = $("[data-dateien]", zone), ordner = $("[data-ordner]", zone);
  const ausEingabe = (eingabe) => { const liste = Array.from(eingabe.files).map(d => ({ name: d.webkitRelativePath || d.name, datei: d })); eingabe.value = ""; hochladen(zone, liste); };
  dateien.addEventListener("change", () => ausEingabe(dateien));
  ordner.addEventListener("change", () => ausEingabe(ordner));
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("ziel"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("ziel"));
  zone.addEventListener("drop", (e) => { e.preventDefault(); zone.classList.remove("ziel"); abgelegtes(e.dataTransfer).then(liste => hochladen(zone, liste)); });
  const h = zustand.hochgeladen;
  if (h && h.ziel === (zone.dataset.ziel || "")) {
    const stand = $(".hochladen-stand", zone);
    stand.replaceChildren(el("li", { klasse: "meldung", text: h.text }), ...h.meldungen.map(text => el("li", { text })));
  }
}

/* ---------- Auswahl in Tabellen: einzeln, alle, ein Bereich mit der Umschalttaste ---------- */

function auswahlEinrichten(bereich) {
  const name = auswahlName(bereich);
  const gemerkt = zustand.auswahl[name] || (zustand.auswahl[name] = new Set());
  const kaesten = () => $$('tbody input[name="auswahl"]', bereich);
  const sichtbar = () => kaesten().filter(k => !k.closest("tr").hidden);
  const alle = $("[data-alle]", bereich), zaehler = $("[data-gewaehlt]", bereich);
  const vorhanden = new Set(kaesten().map(k => k.value));
  for (const wert of Array.from(gemerkt)) if (!vorhanden.has(wert)) gemerkt.delete(wert);      // was nicht mehr da ist, fällt aus der Auswahl
  let letzter = null;
  const zeigen = () => {
    const liste = kaesten(), zu_sehen = sichtbar();
    for (const k of liste) { k.checked = gemerkt.has(k.value); k.closest("tr").classList.toggle("gewaehlt", k.checked); }
    if (alle) { alle.checked = zu_sehen.length > 0 && zu_sehen.every(k => k.checked); alle.indeterminate = !alle.checked && zu_sehen.some(k => k.checked); }
    if (zaehler) zaehler.textContent = gemerkt.size ? `${gemerkt.size} von ${liste.length} gewählt` : "nichts gewählt";
    for (const knopf of $$(".auswahlleiste button", bereich)) knopf.disabled = gemerkt.size === 0;
    if (!gemerkt.size) for (const knopf of $$("[data-handlung]", bereich)) handlungSetzen(knopf, false);      // ohne Auswahl kein offenes Feld eines Schritts
    const hinweis = bereich.dataset.auswahl === "korb" ? $("[data-aufnehmen-hinweis]") : null;
    if (hinweis) {      // beim Knopf steht, was er aufnehmen wird: Eine Auswahl von vorhin soll niemanden überraschen
      // bereit ist auch, wofür der Sachbearbeiter das Risiko übernommen hat
      const bereit = liste.filter(k => k.dataset.stand === "sauber" || k.dataset.stand === "risiko"), davon = bereit.filter(k => gemerkt.has(k.value)).length;
      hinweis.textContent = gemerkt.size ? `Aufgenommen werden die ${gemerkt.size} gewählten Dateien, soweit sie bereit sind: ${davon} von ${gemerkt.size}. Für alle: die Auswahl aufheben.`
        : `Nichts gewählt: Aufgenommen wird alles, was bereit ist (${bereit.length} von ${liste.length} Dateien).`;
    }
  };
  for (const k of kaesten()) k.addEventListener("click", (e) => {
    const liste = sichtbar();
    if (e.shiftKey && letzter && liste.includes(letzter)) {     // mit der Umschalttaste: alles zwischen dem letzten und diesem Haken
      const [von, bis] = [liste.indexOf(letzter), liste.indexOf(k)].sort((x, y) => x - y);
      for (const x of liste.slice(von, bis + 1)) { if (k.checked) gemerkt.add(x.value); else gemerkt.delete(x.value); }
    } else if (k.checked) gemerkt.add(k.value); else gemerkt.delete(k.value);
    letzter = k;
    zeigen();
  });
  if (alle) alle.addEventListener("click", () => {       // «alle» meint, was gerade zu sehen ist: Der Filter der Tabelle zählt
    for (const k of sichtbar()) { if (alle.checked) gemerkt.add(k.value); else gemerkt.delete(k.value); }
    zeigen();
  });
  bereich.addEventListener("input", (e) => { if (e.target.type === "search") zeigen(); });
  for (const knopf of $$("[data-korb]", bereich)) knopf.addEventListener("click", () => korbAktion(bereich, knopf, gemerkt));
  zeigen();
}

/* ---------- Leiste über «Im Fall»: Ein Knopf klappt das Feld mit den Angaben seines Schritts auf (Durch, Grund, Nach Fall), höchstens eines zugleich.
   Die Formulare darin sind dieselben wie bis zum 01.12.2026, als jedes in einem Aufklapper unter der Tabelle stand ---------- */

function handlungSetzen(knopf, offen) {
  const feld = document.getElementById(knopf.getAttribute("aria-controls") || "");
  if (!feld) return;
  feld.hidden = !offen;
  knopf.setAttribute("aria-expanded", String(offen));
}

function handlungenEinrichten(wurzel) {
  const knoepfe = $$("[data-handlung]", wurzel);
  for (const knopf of knoepfe) knopf.addEventListener("click", () => {
    const offen = knopf.getAttribute("aria-expanded") !== "true";
    for (const k of knoepfe) handlungSetzen(k, k === knopf && offen);
    // Wer aufklappt, will die Angaben eintragen: Der Fokus geht ins erste Feld. Zugeklappt bleibt er auf dem Knopf
    const erstes = offen ? $("input:not([type=hidden]), select, textarea", document.getElementById(knopf.getAttribute("aria-controls"))) : null;
    if (erstes) erstes.focus();
  });
  // Esc im Feld klappt es zu, der Fokus kehrt zum Knopf zurück. Esc geht dann nicht weiter an tasteEsc (sonst schlösse es zugleich die oberste Meldung)
  for (const feld of $$("[data-handlung-feld]", wurzel)) feld.addEventListener("keydown", (e) => {
    const knopf = knoepfe.find(k => k.getAttribute("aria-controls") === feld.id);
    if (e.key !== "Escape" || !knopf) return;
    e.preventDefault();
    e.stopPropagation();
    handlungSetzen(knopf, false);
    knopf.focus();
  });
}

async function korbAktion(bereich, knopf, gemerkt) {
  const ziel = bereich.dataset.ziel || "", art = knopf.dataset.korb, feld = $("[data-korb-ergebnis]", bereich);
  const ids = knopf.dataset.id ? [knopf.dataset.id] : Array.from(gemerkt);
  if (!ids.length) return;
  if (knopf.dataset.frage && !(await fragen(knopf.dataset.frage, knopf.textContent, true))) return;
  try {
    if (art === "pseudo" || art === "pseudo-auswahl") {
      // In der Reihenfolge der Tabelle, und nur, was sich lesen lässt
      const lesbar = $$('tbody input[name="auswahl"]', bereich).filter(k => ids.includes(k.value) && $('[data-korb="pseudo"], a[href^="#/klartext/"]', k.closest("tr"))).map(k => k.value);
      if (!lesbar.length) throw new Error("Keine der gewählten Dateien lässt sich lesen. Pseudonymisieren lässt sich nur, was sich lesen lässt.");
      zustand.warteschlange = { ziel, ids: lesbar, gesamt: lesbar.length, ausAuswahl: art === "pseudo-auswahl" };
      return await naechstesDokument(ziel);
    }
    if (art === "umbenennen") {
      const neu = await dialogZeigen({ titel: "Datei umbenennen", text: "Neuer Name der Datei. Die Endung bleibt.", ja: "Umbenennen", eingabe: knopf.dataset.name || "" });
      if (!neu || !neu.trim()) return;
      await senden("/api/aktion/korb_umbenennen", { ziel, id: ids[0], name: neu });
    } else if (art === "rolle" || art === "rolle-auswahl") await senden("/api/aktion/korb_rolle", { ziel, ids, rolle: knopf.dataset.rolle });
    else if (art === "verschieben") { const daten = await senden("/api/aktion/korb_verschieben", { ziel, ids, nach: $("[data-korb-nach]", bereich).value }); gemerkt.clear(); hinweisZeigen(daten.meldung); }
    else if (art === "entfernen") { const daten = await senden("/api/aktion/korb_entfernen", { ziel, ids }); for (const id of ids) gemerkt.delete(id); hinweisZeigen(daten.meldung); }
    await laden();
  } catch (e) { ergebnisZeigen(feld, null, e.message); }
}

async function naechstesDokument(ziel) {
  // Nach «Übernehmen»: das nächste gewählte Dokument auf den lokalen Bildschirm holen. Ist keines mehr da: zurück zum Akten-Eingang
  const w = zustand.warteschlange;
  while (w && w.ids.length) {
    const id = w.ids.shift();
    try {
      const daten = await senden("/api/aktion/korb_pseudo", { ziel: w.ziel, id });
      location.hash = weg("klartext", daten.vorgang);
      return;
    } catch (e) { hinweisZeigen(e.message, "fehler"); }     // die Datei ist nicht mehr da oder nicht lesbar: weiter mit der nächsten
  }
  if (w && w.ausAuswahl) delete zustand.auswahl["korb:" + w.ziel];      // die Auswahl galt dem Pseudonymisieren und ist damit erledigt
  zustand.warteschlange = null;
  const zurueck = ziel ? weg("fall", ziel, "akten") : "#/neu";
  if (location.hash === zurueck) await laden(); else location.hash = zurueck;
}

/* ---------- Pflichtquellen: vor dem Start anwählen, was die Ermittlung abfragen muss ---------- */

const pflichtGewaehlt = (feld) => $$("input[name=quelle]:checked", feld).map(k => k.value);

function pflichtZeigen(feld) {
  // Zähler, Marke und der Hinweis, ob die Auswahl vom gespeicherten Stand abweicht
  const alle = $$("input[name=quelle]", feld), an = pflichtGewaehlt(feld);
  let gespeichert = [];
  try { gespeichert = JSON.parse(feld.dataset.gespeichert || "[]"); } catch (e) { /* dann gilt: nichts gespeichert */ }
  const geaendert = [...gespeichert].sort().join("\n") !== [...an].sort().join("\n");
  feld.dataset.geaendert = geaendert ? "1" : "";
  $("[data-pflicht-zahl]", feld).textContent = `${an.length} von ${alle.filter(k => !k.disabled).length} angewählt`;
  $("[data-pflicht-hinweis]", feld).textContent = geaendert ? "Auswahl geändert, noch nicht gespeichert. Der Start der Ermittlung übernimmt sie." : "";
  $("[data-pflicht-speichern]", feld).disabled = !geaendert;
  const marke = $("[data-pflicht-marke]", feld);
  marke.textContent = gespeichert.length ? (gespeichert.length === 1 ? "1 Quelle vorgegeben" : `${gespeichert.length} Quellen vorgegeben`) : "keine Vorgabe";
  marke.className = "marke z-" + (gespeichert.length ? "gut" : "leer");
}

async function pflichtSpeichern(feld) {
  // Speichert die Auswahl im Fall. Gibt zurück, ob es gelungen ist: Der Start der Ermittlung wartet darauf
  const ergebnis = $(".ergebnis", feld);
  try {
    const daten = await senden("/api/aktion/pflichtquellen", { fall: feld.dataset.fall, quellen: pflichtGewaehlt(feld) });
    feld.dataset.gespeichert = JSON.stringify(daten.quellen || []);
    ergebnisZeigen(ergebnis, daten);
    pflichtZeigen(feld);
    return true;
  } catch (e) {
    ergebnisZeigen(ergebnis, null, e.message);
    feld.open = true;
    return false;
  }
}

function pflichtEinrichten(feld) {
  const alle = () => $$("input[name=quelle]", feld);
  for (const kasten of alle()) kasten.addEventListener("change", () => pflichtZeigen(feld));
  $("[data-pflicht-alle]", feld).addEventListener("click", () => { for (const k of alle()) if (!k.disabled) k.checked = true; pflichtZeigen(feld); });
  $("[data-pflicht-keine]", feld).addEventListener("click", () => { for (const k of alle()) k.checked = false; pflichtZeigen(feld); });
  $("[data-pflicht-speichern]", feld).addEventListener("click", async () => { if (await pflichtSpeichern(feld)) chatHolen(); });
  pflichtZeigen(feld);
}

/* ---------- Chat mit der Ermittlung: Vorgaben, Nachrichten, jeder Schritt ---------- */

const STATUS_WORT = { aus: "nicht gestartet", laeuft: "läuft", wartet: "wartet auf dich", angehalten: "angehalten", beendet: "beendet", fehler: "abgebrochen" };
const STATUS_FARBE = { laeuft: "gut", wartet: "warnung", fehler: "kritisch" };
const ERGEBNIS_WORT = { ok: ["● Treffer", "gut"], kein_treffer: ["○ kein Treffer", "neutral"], fehler: ["✕ Fehlschlag", "kritisch"], abgelehnt: ["⊘ abgelehnt", "warnung"],
  nicht_ausgefuehrt: ["⊘ nicht ausgeführt", "warnung"] };
const ENTSCHEID_FARBE = { offen: "warnung", erlaubt: "gut", beantwortet: "gut", abgelehnt: "kritisch", "nicht beantwortet": "kritisch" };
// Wer im Team arbeitet, wie ein Mensch es liest. Der Name des Agenten steht als Hinweis am Wort
const TEAM = { hauptsitzung: "Ermittlungsleitung", "infrastruktur-analyst": "Infrastruktur", "malware-url-analyst": "Malware und URLs", "darkweb-analyst": "Dark Web",
  "socmint-analyst": "Kanäle und Foren", "blockchain-analyst": "Blockchain", gegenpruefer: "Gegenprüfung", rapportfuehrer: "Rapport" };

/* Antworten der Ermittlung lesbar machen: Überschriften, Listen, Tabellen, Hervorhebungen.
   Claude schreibt Markdown. Daraus werden hier Elemente gebaut, nie HTML eingesetzt: Jeder Text geht über textContent.
   Verweise werden nicht anklickbar, denn was die Ermittlung nennt, kann eine Adresse der Täterseite sein. Ein Beleg (P-0007) führt zu seiner Ansicht. */
function zeileBauen(text, fall) {
  const teile = document.createDocumentFragment();
  const muster = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(\*[^*\s][^*\n]*\*)|(\[[^\]\n]+\]\([^)\s]+\))|(\b[PX]-\d{4,}\b)/g;
  let pos = 0, m;
  while ((m = muster.exec(text))) {
    if (m.index > pos) teile.append(text.slice(pos, m.index));
    const t = m[0];
    if (m[1]) teile.append(el("code", { text: t.slice(1, -1) }));
    else if (m[2]) { const fett = el("strong"); fett.append(zeileBauen(t.slice(2, -2), fall)); teile.append(fett); }
    else if (m[3]) teile.append(el("em", { text: t.slice(1, -1) }));
    else if (m[4]) { const v = t.match(/^\[([^\]]+)\]\(([^)]+)\)$/); teile.append(v[1] === v[2] ? v[1] : `${v[1]} (${v[2]})`); }
    else teile.append(fall ? el("a", { href: weg("fall", fall, "beleg", t), text: t }) : t);
    pos = m.index + t.length;
  }
  if (pos < text.length) teile.append(text.slice(pos));
  return teile;
}

function antwortBauen(text, fall) {
  const feld = el("div", { klasse: "chat-text md" });
  const zeilen = String(text).replace(/\r\n?/g, "\n").split("\n");
  const LISTE = /^(\s*)([-*+]|\d{1,3}[.)])\s+(.*)$/, TABELLE = /^\s*\|.*\|\s*$/, TRENNER = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;
  let i = 0, absatz = [];
  const absatzEnde = () => {
    if (!absatz.length) return;
    const p = el("p");
    absatz.forEach((z, n) => { if (n) p.append(el("br")); p.append(zeileBauen(z, fall)); });
    feld.append(p);
    absatz = [];
  };
  while (i < zeilen.length) {
    const z = zeilen[i];
    let m;
    if (/^\s*```/.test(z)) {            // Block im Wortlaut
      absatzEnde();
      const block = [];
      for (i += 1; i < zeilen.length && !/^\s*```/.test(zeilen[i]); i += 1) block.push(zeilen[i]);
      i += 1;
      feld.append(el("pre", { klasse: "rohtext", text: block.join("\n") }));
    } else if (!z.trim()) { absatzEnde(); i += 1; }
    else if ((m = z.match(/^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/))) {      // Überschrift: im Chat zwei Stufen tiefer als auf der Seite
      absatzEnde();
      const h = el("h" + Math.min(6, m[1].length + 2));
      h.append(zeileBauen(m[2], fall));
      feld.append(h);
      i += 1;
    } else if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(z)) { absatzEnde(); feld.append(el("hr")); i += 1; }
    else if (TABELLE.test(z) && i + 1 < zeilen.length && TRENNER.test(zeilen[i + 1])) {
      absatzEnde();
      const zellen = (s) => s.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(c => c.trim());
      const reihe = (s, art) => { const tr = el("tr"); for (const c of zellen(s)) { const zelle = el(art); zelle.append(zeileBauen(c, fall)); tr.append(zelle); } return tr; };
      const rumpf = el("tbody");
      const tabelle = el("table", {}, el("thead", {}, reihe(z, "th")), rumpf);
      for (i += 2; i < zeilen.length && TABELLE.test(zeilen[i]); i += 1) rumpf.append(reihe(zeilen[i], "td"));
      feld.append(el("div", { klasse: "md-tabelle" }, tabelle));
    } else if (LISTE.test(z)) {         // Liste, auch verschachtelt: Die Einrückung entscheidet über die Stufe
      absatzEnde();
      const stapel = [];
      while (i < zeilen.length) {
        const zeile = zeilen[i], treffer = zeile.match(LISTE);
        if (treffer) {
          const tiefe = treffer[1].replace(/\t/g, "    ").length, geordnet = /\d/.test(treffer[2]);
          while (stapel.length && stapel[stapel.length - 1].tiefe > tiefe) stapel.pop();
          if (!stapel.length || stapel[stapel.length - 1].tiefe < tiefe) {
            const liste = el(geordnet ? "ol" : "ul");
            (stapel.length && stapel[stapel.length - 1].punkt ? stapel[stapel.length - 1].punkt : feld).append(liste);
            stapel.push({ tiefe, liste, punkt: null });
          }
          const oben = stapel[stapel.length - 1];
          oben.punkt = el("li");
          oben.punkt.append(zeileBauen(treffer[3], fall));
          oben.liste.append(oben.punkt);
          i += 1;
        } else if (zeile.trim() && /^\s{2,}/.test(zeile) && stapel.length && stapel[stapel.length - 1].punkt) {      // Fortsetzung eines Punkts
          stapel[stapel.length - 1].punkt.append(" ", zeileBauen(zeile.trim(), fall));
          i += 1;
        } else if (!zeile.trim() && i + 1 < zeilen.length && LISTE.test(zeilen[i + 1])) i += 1;       // Leerzeile zwischen zwei Punkten
        else break;
      }
    } else if ((m = z.match(/^\s*>\s?(.*)$/))) {
      absatzEnde();
      const zitat = el("blockquote");
      for (; i < zeilen.length && (m = zeilen[i].match(/^\s*>\s?(.*)$/)); i += 1) { if (zitat.childNodes.length) zitat.append(el("br")); zitat.append(zeileBauen(m[1], fall)); }
      feld.append(zitat);
    } else { absatz.push(z.trim()); i += 1; }
  }
  absatzEnde();
  return feld;
}

function chatEintrag(z, fall) {
  const li = el("li", { klasse: "c-" + z.art + (z.wartet ? " wartet" : "") + (z.zurueck ? " zurueck" : "") + (z.wichtig ? " wichtig" : ""), "data-nr": String(z.nr) });
  const team = (name) => { const wort = el("span", { klasse: "chat-quelle", text: TEAM[name] || name }); if (TEAM[name] && name !== "hauptsitzung") wort.title = "Agent " + name; return wort; };
  if (z.art === "sachbearbeiter" || z.art === "claude") {
    const wer = el("b", { text: z.art === "sachbearbeiter" ? "Du" : z.wer === "hauptsitzung" ? "Ermittlung" : (TEAM[z.wer] || z.wer) });
    li.append(el("div", { klasse: "chat-wer" }, wer, el("time", { text: z.zeit })), z.art === "claude" ? antwortBauen(z.text, fall) : el("div", { klasse: "chat-text", text: z.text }));
    if (z.wartet) li.append(el("div", { klasse: "klein", text: "wartet auf das Ende des laufenden Auftrags" }));
    if (z.zurueck) li.append(el("div", { klasse: "klein", text: "zurückgenommen, nicht zugestellt" }));
    return li;
  }
  const zeile = el("div", { klasse: "chat-zeile" }, el("time", { text: z.zeit }));
  if (z.wer && z.wer !== "oberfläche") zeile.append(team(z.wer));
  zeile.append(el("span", { klasse: "chat-was", text: z.text }));
  if (z.beleg) zeile.append(el("a", { href: weg("fall", fall, "beleg", z.beleg), text: z.beleg }));
  if (z.ergebnis) { const [wort, farbe] = ERGEBNIS_WORT[z.ergebnis] || [z.ergebnis, "neutral"]; zeile.append(el("span", { klasse: "z-" + farbe, text: wort })); }
  if (z.entscheid) zeile.append(el("span", { klasse: "marke z-" + (ENTSCHEID_FARBE[z.entscheid] || "neutral"), text: z.entscheid }));
  if (z.ergebnisse) zeile.append(el("a", { klasse: "knopf", href: weg("fall", fall, "ergebnisse"), text: "Ergebnisse ansehen" }));
  li.append(zeile);
  // Unter einem Schritt: wozu er dient (das Gateway verlangt den Zweck bei jeder Abfrage) und der Name des Werkzeugs, wie er im Protokoll steht
  if (z.art === "schritt" && (z.zweck || (z.technik && z.quelle))) {
    const dazu = el("div", { klasse: "chat-dazu" });
    if (z.zweck) dazu.append(el("span", { text: "Zweck: " + z.zweck }));
    if (z.technik && z.quelle) dazu.append(el("span", { klasse: "mono", title: "Name des Werkzeugs im Protokoll", text: z.technik }));
    li.append(dazu);
  }
  return li;
}

function chatBauen(feld, fall, gross) {
  const c = zustand.chat;
  clearTimeout(c.timer);
  Object.assign(c, { fall, feld, v: 0, knoten: new Map(), merkmal: "", feldStand: "", tafelStand: "", pflichtStand: null });
  feld.replaceChildren();
  feld.classList.add("chat");
  feld.dataset.fall = fall;
  // Die Marke im Kopf des grossen Chats ist verborgen (Stilregel): In der Ansicht «Ermittlung» sagt die Marke darüber, wie es steht. Ein Stand, nicht zwei
  const kopf = el("div", { klasse: "chat-kopf" }, el("h2", { text: "Chat mit der Ermittlung", "data-chat-titel": "" }), el("span", { klasse: "marke", "data-chat-status": "", text: "…" }),
    // nach einem Abbruch: der Weg zu dem, was dazu im Fehlerprotokoll steht
    el("a", { klasse: "klein", href: "#/fehler", "data-chat-fehler": "", hidden: "", text: "Fehlerprotokoll" }));
  // Die Lage in einem Satz: was die Ermittlung gerade tut, worauf sie wartet, wie es weitergeht
  const lage = el("p", { klasse: "chat-lage", "data-chat-lage": "", role: "status", hidden: "" });
  const verlauf = el("ol", { klasse: "chat-verlauf", "aria-live": "polite", "aria-label": "Verlauf der Ermittlung", tabindex: "0" });
  const schritte = el("input", { type: "checkbox", checked: "" });
  let zeigeSchritte = true;
  try { zeigeSchritte = sessionStorage.getItem("chat-schritte") !== "0"; } catch (e) { /* ohne Speicher gilt die Vorgabe */ }
  schritte.checked = zeigeSchritte;
  feld.classList.toggle("ohne-schritte", !zeigeSchritte);
  schritte.addEventListener("change", () => {
    feld.classList.toggle("ohne-schritte", !schritte.checked);
    try { sessionStorage.setItem("chat-schritte", schritte.checked ? "1" : "0"); } catch (e) { /* siehe oben */ }
    verlauf.scrollTop = verlauf.scrollHeight;
  });
  kopf.append(el("label", { klasse: "klein" }, schritte, document.createTextNode(" jeden Schritt zeigen")));
  // Im Fach gibt es kein «einklappen» mehr: Wer den Chat nicht sehen will, schliesst das Fach
  const text = el("textarea", { name: "text", rows: "2", id: "chat-text", "aria-label": "Nachricht an die Ermittlung" });
  // Unter den Knöpfen steht als Text, was sie tun, und welcher Knopf auf Strg+Eingabe hört
  const form = el("form", { klasse: "chat-eingabe" }, text, el("div", { klasse: "knopfzeile", "data-chat-knoepfe": "" }), el("p", { klasse: "klein chat-hilfe", "data-chat-hilfe": "" }),
    el("div", { klasse: "ergebnis", "aria-live": "polite" }));
  form.addEventListener("submit", (e) => { e.preventDefault(); const erster = $("[data-chat-knoepfe] button", form); if (erster) erster.click(); });
  text.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); const erster = $("[data-chat-knoepfe] button", form); if (erster) erster.click(); } });
  feld.append(kopf, lage, verlauf, el("div", { klasse: "chat-wartend" }), form);
  if (c.beobachter) c.beobachter.disconnect();
  c.beobachter = null;
  if (gross) {
    chatHoehe();
    // Was über dem Chat steht, ändert seine Höhe (Pflichtquellen aufgeklappt, eine Meldung kommt dazu): Der Chat passt sich an
    if (typeof ResizeObserver === "function") {
      c.beobachter = new ResizeObserver(chatHoehe);
      for (const davor of [$("#ermittlung"), $("[data-vor-start]"), $("[data-pflicht]"), $("#kopf")]) if (davor) c.beobachter.observe(davor);
    }
  }
  chatHolen();
}

function chatHoehe() {
  // Der grosse Chat füllt, was vom Fenster unter ihm bleibt: So steht die Eingabe immer am unteren Rand, und der Verlauf hat den Platz
  // Vor dem ersten Start (Klasse «start») gibt es keinen Verlauf: Feld und Knopf stehen direkt unter «Vor dem Start», ohne gesetzte Höhe
  const feld = zustand.chat.feld, mitte = $("#mitte");
  if (!feld || !feld.isConnected || !feld.classList.contains("gross")) return;
  if (feld.classList.contains("start")) { feld.style.height = ""; return; }
  const oben = feld.getBoundingClientRect().top - mitte.getBoundingClientRect().top + mitte.scrollTop;
  feld.style.height = Math.max(440, mitte.clientHeight - oben - 18) + "px";
}

async function chatSenden(aktion, zusatz, textfeld, frage, ja) {
  const c = zustand.chat, feld = c.feld;
  if (!feld) return;
  const eingabe = $("textarea", feld), ergebnis = $(".chat-eingabe .ergebnis", feld);
  const text = eingabe.value.trim();
  if (textfeld === "text" && !text) { ergebnisZeigen(ergebnis, null, "Bitte zuerst eine Nachricht schreiben."); eingabe.focus(); return; }
  if (frage && !(await fragen(frage, ja))) return;
  const knoepfe = $$("[data-chat-knoepfe] button", feld);
  knoepfe.forEach(k => { k.disabled = true; });
  try {
    // Wer Pflichtquellen angewählt und noch nicht gespeichert hat, meint sie für diesen Start: erst speichern, dann starten
    const pflicht = aktion === "ermittlung_starten" ? $("[data-pflicht]") : null;
    if (pflicht && pflicht.dataset.geaendert && !(await pflichtSpeichern(pflicht))) {
      knoepfe.forEach(k => { k.disabled = false; });
      ergebnisZeigen(ergebnis, null, "Die Ermittlung ist nicht gestartet: Die Pflichtquellen liessen sich nicht speichern. Der Grund steht bei der Auswahl.");
      return;
    }
    const angaben = { fall: c.fall, ...zusatz };
    if (textfeld) angaben[textfeld] = text;
    await senden("/api/aktion/" + aktion, angaben);
    if (pflicht) pflicht.open = false;       // die Ermittlung läuft: Der Chat bekommt den Platz. Der Stand steht in der Kopfzeile der Auswahl
    if (textfeld) eingabe.value = "";
    ergebnis.replaceChildren();
  } catch (e) {
    ergebnisZeigen(ergebnis, null, e.message);
    if (e.daten && e.daten.sperrfund && textfeld && !(zusatz && zusatz.trotzdem)) {
      // Die Prüfung sieht einer Nachricht nicht an, zu wem eine Angabe gehört. Gehört sie zur Täterseite, entscheidet der Sachbearbeiter
      const trotzdem = el("button", { type: "button", text: "Trotzdem senden: Die Angabe gehört zur Täterseite" });
      trotzdem.addEventListener("click", () => chatSenden(aktion, { ...zusatz, trotzdem: "1" }, textfeld));
      ergebnis.append(el("p", { klasse: "knopfzeile" }, trotzdem), el("p", { klasse: "klein", text: "Das Sitzungsprotokoll hält fest, dass die Nachricht trotz Fund gesendet wurde." }));
    }
  }
  knoepfe.forEach(k => { k.disabled = false; });
  chatHolen();
}

function chatKnoepfe(d) {
  // Gefüllt ist höchstens der nächste Schritt, und nur in der Ansicht «Ermittlung»: vor dem ersten Start «Ermittlung starten», ist eine Sitzung
  // angehalten «Fortsetzen» (die Stufe «ruht» der Lage, Regel 6). Ist sie beendet oder abgebrochen, oder gibt es nur eine frühere, ist keiner gefüllt:
  // Was dann ansteht, sagt der Knopf im Fallband (etwa «Rapport lesen»). Arbeitet die Ermittlung, ist keiner gefüllt, und im Fach nie einer.
  // Gestartet wird nur in der Ansicht «Ermittlung»: Dort stehen Akten, Freigaben, Pflichtquellen und Abrechnung davor. Das Fach führt ohne Sitzung dorthin
  const feld = zustand.chat.feld, zeile = $("[data-chat-knoepfe]", feld), eingabe = $("textarea", feld), hilfe = $("[data-chat-hilfe]", feld);
  const gross = feld.classList.contains("gross");
  zeile.replaceChildren();
  hilfe.textContent = "";
  const knopf = (text, tun, haupt, titel) => { const k = el("button", { type: "button", klasse: haupt && gross ? "haupt" : "", text }); if (titel) k.title = titel; k.addEventListener("click", tun); zeile.append(k); };
  eingabe.disabled = Boolean(d.claude);
  eingabe.hidden = false;
  if (d.claude) { zeile.append(el("p", { klasse: "banner", text: d.claude })); bandKnopf(); return; }
  const arbeitet = d.status === "laeuft" || d.status === "wartet";
  eingabe.placeholder = arbeitet || d.sitzung || d.frueher ? "Nachricht an die Ermittlung, ohne Personendaten" : "Vorgaben für die Ermittlung (freiwillig), ohne Personendaten";
  let was = "";
  if (arbeitet) {
    knopf("Senden", () => chatSenden("ermittlung_nachricht", {}, "text"), false, "Die Nachricht wartet, bis der laufende Auftrag zu Ende ist (Strg+Eingabe)");
    knopf("Jetzt unterbrechen und senden", () => chatSenden("ermittlung_nachricht", { jetzt: "1" }, "text"), false, "Bricht den laufenden Schritt ab und gibt der Ermittlung die Nachricht sofort");
    knopf("Anhalten", () => chatSenden("ermittlung_anhalten", {}, ""), false, "Hält die Ermittlung an. Sie lässt sich fortsetzen");
    was = "Senden wartet auf das Ende des laufenden Auftrags.";
  } else if (d.sitzung || d.frueher) {
    knopf("Senden", () => chatSenden("ermittlung_nachricht", {}, "text"), false,
      d.frueher_alt ? "Die frühere Sitzung begann unter älteren Regeln des Arbeitsplatzes: Die Ermittlung beginnt neu, die Nachricht geht als Vorgabe mit (Strg+Eingabe)"
        : "Setzt die Sitzung mit dieser Nachricht fort (Strg+Eingabe)");
    knopf("Fortsetzen", () => chatSenden("ermittlung_fortsetzen", {}, ""), d.status === "angehalten",
      d.frueher_alt ? "Die frühere Sitzung begann unter älteren Regeln des Arbeitsplatzes: Die Ermittlung beginnt neu" : "Setzt die Sitzung fort, wo sie aufgehört hat");
    knopf("Neu starten", () => chatSenden("ermittlung_starten", {}, "vorgaben", "Eine neue Ermittlung starten? Sie beginnt in einer neuen Sitzung, mit dem Text im Feld als Vorgabe. Was im Arbeitsstand schon abgelegt ist " +
      "(Indikatoren, Plan, Befundmeldungen), übernimmt sie. Soll sie ganz von vorn beginnen, schreib das als Vorgabe ins Feld. Was schon abgefragt ist, bleibt im Protokoll.", "Neu starten"), false,
      "Beginnt eine neue Sitzung mit /ermittlung. Sie übernimmt den Arbeitsstand. Der Text im Feld geht als Vorgabe mit");
    was = d.frueher_alt ? "Die frühere Sitzung begann unter älteren Regeln: Jeder dieser Knöpfe beginnt eine neue Sitzung, der Chat bleibt."
      : "Fortsetzen: macht dort weiter. Neu starten: neue Sitzung, der Chat bleibt.";
  } else if (!gross) {
    eingabe.hidden = true;
    zeile.append(el("a", { klasse: "knopf", href: weg("fall", zustand.chat.fall, "ermittlung"), text: "Zur Ermittlung" }));
    bandKnopf();
    return;
  } else {
    knopf("Ermittlung starten", () => chatSenden("ermittlung_starten", {}, "vorgaben"), true, "Startet Claude Code mit /ermittlung für diesen Fall. Der Text im Feld geht als Vorgabe mit");
    was = "Der Text im Feld geht als Vorgabe mit.";
  }
  const erster = $("button", zeile);
  hilfe.textContent = `${was} Strg+Eingabe löst «${erster.textContent}» aus.`;
  bandKnopf();       // ein gefüllter Knopf im Chat: Der Knopf im Fallband tritt dann zurück
}

function chatZeigen(d) {
  const c = zustand.chat, feld = c.feld, liste = $(".chat-verlauf", feld);
  const unten = liste.scrollHeight - liste.scrollTop - liste.clientHeight < 60;
  if (d.neu_beginnen) { liste.replaceChildren(); c.knoten = new Map(); }
  for (const z of d.verlauf || []) {
    const neu = chatEintrag(z, c.fall), alt = c.knoten.get(z.nr);
    if (alt) alt.replaceWith(neu); else liste.append(neu);
    c.knoten.set(z.nr, neu);
  }
  c.v = d.v || 0;
  const gross = feld.classList.contains("gross");
  // Vor dem ersten Start: Der Chat heisst «Ermittlung starten», sein leerer Verlauf ist verborgen, und Feld und Knopf stehen direkt unter «Vor dem Start»
  const start = gross && d.status === "aus" && !d.sitzung && !d.frueher && !c.knoten.size;
  if (feld.classList.contains("start") !== start) { feld.classList.toggle("start", start); chatHoehe(); }
  $("[data-chat-titel]", feld).textContent = start ? "Ermittlung starten" : "Chat mit der Ermittlung";
  const leer = $(".chat-leer", liste);
  const leertext = d.frueher_alt ? d.frueher_alt + " Das geschieht mit «Fortsetzen», mit einer Nachricht oder mit «Neu starten»." :
    d.frueher ? "Zu diesem Fall gibt es eine frühere Sitzung. Eine Nachricht setzt sie fort." :
    gross ? "Hier erscheint jeder Schritt der Ermittlung. Vorgaben eintragen, wenn es welche gibt, und starten." : "Die Ermittlung ist nicht gestartet.";
  if (!c.knoten.size && !leer) liste.append(el("li", { klasse: "chat-leer klein", text: leertext }));
  else if (c.knoten.size && leer) leer.remove();
  else if (leer && leer.textContent !== leertext) leer.textContent = leertext;      // die Regeln wurden geändert, während die Seite offen war

  const marke = $("[data-chat-status]", feld);
  marke.textContent = STATUS_WORT[d.status] || d.status;
  marke.className = "marke z-" + (STATUS_FARBE[d.status] || "leer");
  $("[data-chat-fehler]", feld).hidden = d.status !== "fehler";
  const lage = $("[data-chat-lage]", feld);
  lage.textContent = d.lage || "";
  lage.hidden = !d.lage;
  lage.className = "chat-lage l-" + d.status;
  const wartend = $(".chat-wartend", feld);
  wartend.replaceChildren();
  for (const w of d.wartend || []) {
    const zurueck = el("button", { type: "button", klasse: "verweis klein", text: "zurücknehmen" });
    zurueck.addEventListener("click", () => chatSenden("ermittlung_nachricht_zurueck", { nachricht: w.id }, ""));
    wartend.append(el("p", { klasse: "klein" }, document.createTextNode("Wartet: " + (w.text.length > 80 ? w.text.slice(0, 79) + "…" : w.text) + " "), zurueck));
  }
  const merkmal = [d.status, d.claude, d.sitzung || "", d.frueher || "", d.frueher_alt ? "alt" : ""].join("|");
  if (merkmal !== c.merkmal) {
    const vorher = c.merkmal;
    c.merkmal = merkmal;
    chatKnoepfe(d);
    if (vorher && zustand.fall === c.fall) kopfLaden(c.fall).catch(() => {});        // der Stand der Schritte im Kopf ändert sich mit der Ermittlung
  }
  const stand = $("#ermittlung"), tafel = $("#ermittlung-wer");        // Stand mit Knöpfen und die Tafel «Wer arbeitet woran» in der Ansicht Ermittlung
  if (stand && d.feld && d.feld !== c.feldStand) {
    const offen = Boolean($("details.mehr[open]", stand));      // «Einzelheiten» (Sitzung, Modell) bleibt offen, wer es geöffnet hat
    c.feldStand = d.feld; einsetzen(stand, d.feld); bedienungEinrichten(stand);
    const mehr = $("details.mehr", stand);
    if (mehr) mehr.open = offen;
  }
  // «Vor dem Start» gilt, solange keine Ermittlung arbeitet. Arbeitet sie, bleibt davon nur die Auswahl der Pflichtquellen stehen (Stilregel zu data-arbeitet)
  const vor = $("[data-vor-start]");
  if (vor) vor.toggleAttribute("data-arbeitet", d.status === "laeuft" || d.status === "wartet");
  if (tafel && (d.tafel || "") !== c.tafelStand) { c.tafelStand = d.tafel || ""; einsetzen(tafel, d.tafel || ""); }
  const pflicht = $("#pflicht-stand"), felder = $("[data-pflicht-felder]");       // Pflichtquellen: der Stand laut Protokoll, und die Auswahl ruht, solange gearbeitet wird
  if (pflicht && (d.pflicht || "") !== c.pflichtStand) { c.pflichtStand = d.pflicht || ""; einsetzen(pflicht, d.pflicht || ""); }
  if (felder) felder.disabled = d.status === "laeuft" || d.status === "wartet";
  const kurz = $("[data-pflicht-kurz]");
  if (kurz) kurz.textContent = d.pflicht_kurz || "";
  if (unten) liste.scrollTop = liste.scrollHeight;        // wer unten war, bleibt unten: auch wenn sich nur die Höhe der Eingabe geändert hat
}

async function chatHolen() {
  const c = zustand.chat, fall = c.fall;
  clearTimeout(c.timer);
  if (!fall || !c.feld || !c.feld.isConnected) return;
  if (document.hidden) return;        // im Hintergrund ruht der Chat: sichtbarkeitGeaendert holt ihn wieder, sobald das Fenster zu sehen ist
  let pause = 4000;
  try {
    const d = await holen(`/api/fall/${encodeURIComponent(fall)}/verlauf?v=${c.v}`);
    if (fall !== zustand.chat.fall || !c.feld.isConnected) return;
    chatZeigen(d);
    pause = d.status === "laeuft" || d.status === "wartet" ? 1200 : 4000;
  } catch (e) { /* der nächste Abruf versucht es wieder */ }
  clearTimeout(c.timer);
  c.timer = setTimeout(chatHolen, pause);
}

function chatEinrichten(a) {
  // Der Chat steht gross in der Ansicht «Ermittlung» und sonst im Fach, solange es auf dem Reiter «Chat» offen ist.
  // Ist keiner zu sehen, fragt auch keiner den Server: Das Zustandswort an «Ermittlung» und das Fallband sagen, wie es steht
  const rand = $("#chatrand"), gross = $("#mitte [data-chat]");
  const klein = bedienbar() && a.fall && !gross && fachOffen() === "chat";
  if (gross && bedienbar()) { rand.replaceChildren(); if (zustand.chat.feld !== gross) chatBauen(gross, a.fall, true); }
  else if (klein) { if (zustand.chat.feld !== rand || zustand.chat.fall !== a.fall || !rand.firstChild) chatBauen(rand, a.fall, false); }
  else {
    clearTimeout(zustand.chat.timer);
    if (zustand.chat.beobachter) { zustand.chat.beobachter.disconnect(); zustand.chat.beobachter = null; }
    zustand.chat.feld = null; zustand.chat.fall = null; rand.replaceChildren();
    // Ein Fenster ohne das Geheimnis: Am Platz des Chats steht, weshalb es dort keinen gibt
    if (gross && zustand.bedienung) gross.replaceChildren(el("p", { klasse: "banner auskunft", text: OHNE_GEHEIMNIS }));
  }
}

/* ---------- Rückfrage: erscheint in jeder Ansicht, über allem anderen ---------- */

function titelSetzen() { document.title = (zustand.rueckfrage ? "● Rückfrage · " : "") + zustand.titel; }

// Woran eine Rückfrage zu erkennen ist: am Wert ihres Feldes «frage». Der Server setzt ihn maskiert, ein Anführungszeichen steht darin nie
function frageKennung(html) { const m = /name="frage" value="([^"]*)"/.exec(html || ""); return m ? m[1] : ""; }

function rueckfrageFokus(e) {
  // Der Fokus bleibt im Rückfrage-Fenster, wie im eigenen Fenster: Tab und Umschalt+Tab kreisen in ihm. Liegt ein eigenes Fenster darüber,
  // hält das den Fokus selbst (dialogZeigen)
  const ebene = $("#rueckfrage-ebene");
  if (e.key !== "Tab" || ebene.hidden || $(".dialog-ebene")) return;
  const ziele = $$("a[href], button, input, select, textarea, summary, [tabindex]", ebene)
    .filter(x => !x.disabled && x.tabIndex >= 0 && x.type !== "hidden" && x.getClientRects().length && !x.closest("[inert]"));
  if (!ziele.length) return;
  const i = ziele.indexOf(document.activeElement);
  const dorthin = e.shiftKey ? (i <= 0 ? ziele[ziele.length - 1] : null) : (i === -1 || i === ziele.length - 1 ? ziele[0] : null);
  if (dorthin) { e.preventDefault(); dorthin.focus(); }
}

async function rueckfragenHolen() {
  clearTimeout(zustand.rueckfrageTimer);
  if (!bedienbar()) return;
  try {
    const d = await holen("/api/rueckfragen");
    if (d.fehler) fehlerStand(d.fehler);      // derselbe Abruf sagt, wie viele Fehler das Fehlerprotokoll in diesem Lauf hat
    if ((d.anzahl || 0) !== zustand.rueckfragen) {
      // Eine Rückfrage kam dazu oder ist erledigt: Die Zahl steht am Eintrag «Fälle», und die Lage des offenen Falls hat sich damit geändert
      zustand.rueckfragen = d.anzahl || 0;
      navStand();
      if (zustand.fall) kopfLaden(zustand.fall).catch(() => {});
    }
    const ebene = $("#rueckfrage-ebene"), dialog = $(".rueckfrage", ebene);
    const alt = zustand.rueckfrageKennung, neu = frageKennung(d.html);
    // Dieselbe Rückfrage, und darin ist schon etwas gewählt oder getippt: Das Fenster bleibt, wie es ist. Neu eingesetzt verlöre es die Eingabe.
    // Der Satz «Danach folgen n weitere» bleibt dann beim alten Stand
    const angefangen = Boolean(dialog && neu && neu === alt && $$("input, textarea", dialog).some(x => (x.type === "radio" || x.type === "checkbox") ? x.checked
      : (x.type === "text" || x.tagName === "TEXTAREA") && x.value !== ""));
    if (d.html !== zustand.rueckfrage && !angefangen) {
      zustand.rueckfrage = d.html;
      zustand.rueckfrageKennung = neu;
      const verborgen = Boolean(neu && neu === alt && $("#rueckfrage-hinweis"));      // «Erst nachsehen» gilt, bis eine neue Rückfrage kommt
      if (!verborgen && $("#rueckfrage-hinweis")) $("#rueckfrage-hinweis").remove();
      einsetzen(ebene, d.html);         // Werkzeug und Eingabe der Rückfrage sind dort als Text maskiert
      ebene.hidden = !d.html || verborgen;
      if (d.html) {
        bedienungEinrichten(ebene);
        const fenster = $(".rueckfrage", ebene);
        const spaeter = el("button", { type: "button", klasse: "verweis klein", "data-spaeter": "", text: "Erst nachsehen: Dialog ausblenden" });
        spaeter.addEventListener("click", () => {
          ebene.hidden = true;
          if ($("#rueckfrage-hinweis")) return;
          const zurueck = el("button", { type: "button", id: "rueckfrage-hinweis", klasse: "banner", text: "Claude Code fragt nach und wartet: zur Rückfrage" });
          zurueck.addEventListener("click", () => { ebene.hidden = false; zurueck.remove(); $(".rueckfrage", ebene).focus(); });
          $("#kopf").after(zurueck);
          zurueck.focus();        // wer mit der Tastatur ausblendet, findet den Weg zurück gleich vor sich
        });
        fenster.append(spaeter);
        fenster.setAttribute("tabindex", "-1");
        if (neu !== alt && !ebene.hidden) fenster.focus();        // den Fokus nimmt das Fenster nur für eine neue Rückfrage
      }
      titelSetzen();
    }
  } catch (e) { /* der nächste Abruf versucht es wieder */ }
  clearTimeout(zustand.rueckfrageTimer);        // nie zwei Zeitgeber nebeneinander, auch wenn zwei Abrufe sich überholt haben
  zustand.rueckfrageTimer = setTimeout(rueckfragenHolen, 1500);
}

/* ---------- Fehlerprotokoll: ansehen, kopieren, speichern. Und was in diesem Fenster schiefgeht, steht auch dort ---------- */

function fehlerMarke() {
  // Die Zahl in der Navigation: Fehler, die seit dem letzten Blick ins Fehlerprotokoll dazugekommen sind
  const marke = $("#nav-fehler"), f = zustand.fehler;
  if (!marke) return;
  const neu = Math.max(0, f.zahl - f.gesehen);
  marke.hidden = neu === 0;
  marke.textContent = neu > 99 ? "99+" : String(neu);
  marke.title = neu === 1 ? "1 neuer Fehler seit dem letzten Blick ins Fehlerprotokoll" : `${neu} neue Fehler seit dem letzten Blick ins Fehlerprotokoll`;
  marke.setAttribute("aria-label", marke.title);
}

function fehlerStand(stand, gesehen) {
  // `stand`: was der Server zählt, mit der Kennung seines Laufs. Nach einem Neustart der Oberfläche oder nach «Leeren» beginnt die Zählung neu
  const f = zustand.fehler;
  if (!f.lauf) { try { const alt = JSON.parse(sessionStorage.getItem("fehler-gesehen") || "{}"); if (alt.lauf === stand.lauf) f.gesehen = Number(alt.zahl) || 0; } catch (e) { /* ohne Speicher gilt: nichts gesehen */ } }
  else if (f.lauf !== stand.lauf) f.gesehen = 0;
  f.lauf = stand.lauf || "";
  f.zahl = Number(stand.fehler) || 0;
  if (gesehen || f.gesehen > f.zahl) {
    f.gesehen = f.zahl;
    try { sessionStorage.setItem("fehler-gesehen", JSON.stringify({ lauf: f.lauf, zahl: f.gesehen })); } catch (e) { /* siehe oben */ }
  }
  fehlerMarke();
}

async function inZwischenablage(text) {
  if (navigator.clipboard && window.isSecureContext) {
    try { await navigator.clipboard.writeText(text); return; } catch (e) { /* dann der Weg über ein Textfeld */ }
  }
  const feld = el("textarea", { "aria-hidden": "true", tabindex: "-1" });
  feld.value = text;
  feld.style.cssText = "position:fixed;left:-999px;top:0;opacity:0";
  document.body.append(feld);
  feld.select();
  let gut = false;
  try { gut = document.execCommand("copy"); } catch (e) { /* gilt als nicht gelungen */ }
  feld.remove();
  if (!gut) throw new Error("Der Browser gibt die Zwischenablage nicht frei. «Als Datei speichern» geht immer.");
}

function dateiGeben(name, inhalt, typ) {
  // Eine Datei aus dem Fenster zum Speichern anbieten. Sie entsteht im Browser, nichts geht dafür nach aussen
  const verweis = el("a", { href: URL.createObjectURL(new Blob([inhalt], { type: typ })), download: name });
  document.body.append(verweis); verweis.click(); verweis.remove(); setTimeout(() => URL.revokeObjectURL(verweis.href), 1000);
}

function fehlerEinrichten(wurzel, daten) {
  const seite = $("[data-fehlerprotokoll]", wurzel);
  if (!seite) return;
  if (daten.zahl) fehlerStand(daten.zahl, true);     // wer die Seite sieht, hat die Fehler gesehen
  const meldung = $("[data-fehler-meldung]", seite);
  const sagen = (text) => { if (!meldung) return; meldung.textContent = text; clearTimeout(meldung.zeit); meldung.zeit = setTimeout(() => { meldung.textContent = ""; }, 8000); };
  // Der Text wird beim Klick frisch geholt: So fehlt nichts, was seit dem Laden der Seite dazugekommen ist
  const holenText = () => senden("/api/klartext/fehler", {});
  const kopieren = $("[data-fehler-kopieren]", seite), speichern = $("[data-fehler-speichern]", seite);
  if (kopieren) kopieren.addEventListener("click", async () => {
    try { const d = await holenText(); await inZwischenablage(d.text); sagen("In die Zwischenablage kopiert."); } catch (e) { sagen("Kopieren ist nicht gelungen: " + e.message); }
  });
  if (speichern) speichern.addEventListener("click", async () => {
    try { const d = await holenText(); dateiGeben(d.name, d.text, "text/plain;charset=utf-8"); sagen(`Gespeichert als ${d.name}, im Ordner für Downloads des Browsers.`); }
    catch (e) { sagen("Speichern ist nicht gelungen: " + e.message); }
  });
  const eintraege = $$("li.eintrag", seite), koepfe = $$("li.lauf-kopf", seite);
  const einzelheiten = (li) => { const mehr = $("pre", li); return mehr ? mehr.textContent : ""; };
  for (const li of eintraege) $("[data-fehler-eintrag]", li).addEventListener("click", async () => {
    const mehr = einzelheiten(li);
    try { await inZwischenablage(li.dataset.kopf + (mehr ? "\n" + mehr.split("\n").map(z => "    " + z).join("\n") : "") + "\n"); sagen("Eintrag kopiert."); }
    catch (e) { sagen("Kopieren ist nicht gelungen: " + e.message); }
  });
  // Filter: Suche im Text der Einträge, nur Fehler, nur dieser Lauf. Eine Zwischenzeile bleibt nur, wenn unter ihr etwas zu sehen ist
  const suche = $("[data-fehler-suche]", seite), knoepfe = $$("[data-fehler-filter]", seite), zahl = $("[data-fehler-zahl]", seite), nichts = $("[data-fehler-nichts]", seite);
  if (!suche) return;
  const texte = new Map(eintraege.map(li => [li, (li.dataset.kopf + "\n" + einzelheiten(li)).toLocaleLowerCase("de-CH")]));
  const filtern = () => {
    const q = suche.value.trim().toLocaleLowerCase("de-CH");
    const an = new Set(knoepfe.filter(k => k.getAttribute("aria-pressed") === "true").map(k => k.dataset.fehlerFilter));
    let n = 0;
    for (const li of eintraege) {
      const zeigen = (!an.has("fehler") || li.dataset.stufe === "fehler") && (!an.has("dieser") || li.dataset.lauf === "dieser") && (!q || texte.get(li).includes(q));
      li.hidden = !zeigen;
      n += zeigen ? 1 : 0;
    }
    for (const kopf of koepfe) {
      let etwas = false;
      for (let x = kopf.nextElementSibling; x && !x.classList.contains("lauf-kopf"); x = x.nextElementSibling) if (!x.hidden) etwas = true;
      kopf.hidden = !etwas;
    }
    zahl.textContent = `${n} von ${eintraege.length} ${eintraege.length === 1 ? "Eintrag" : "Einträgen"}`;
    if (nichts) nichts.hidden = n > 0;
  };
  suche.addEventListener("input", filtern);
  for (const k of knoepfe) k.addEventListener("click", () => { k.setAttribute("aria-pressed", String(k.getAttribute("aria-pressed") !== "true")); filtern(); });
  filtern();
}

/* ---------- Seite «Quellen»: filtern und suchen. Was aufgeklappt war, bleibt es nach einem Speichern ---------- */

function quellenEinrichten(wurzel) {
  const seite = $("[data-quellen]", wurzel);
  if (!seite) return;
  const merk = zustand.quellen, eintraege = $$("li.quelle", seite), knoepfe = $$("[data-quellen-filter]", seite);
  const suche = $("[data-quellen-suche]", seite), zahl = $("[data-quellen-zahl]", seite), nichts = $("[data-quellen-nichts]", seite);
  suche.value = merk.suche;
  const texte = new Map(eintraege.map(li => [li, (li.dataset.suche + " " + $(".quelle-zweck", li).textContent).toLocaleLowerCase("de-CH")]));
  const mitFormularen = Boolean($("form", seite));       // bedienbar: Jede Zeile, die bereit ist und eine Testabfrage kennt, hat ihr Formular
  let vergessen = false;
  for (const li of eintraege) {
    const mehr = $("details.quelle-mehr", li);
    mehr.open = merk.offen.has(li.dataset.name);
    mehr.addEventListener("toggle", () => { if (mehr.open) merk.offen.add(li.dataset.name); else merk.offen.delete(li.dataset.name); });
    const oeffnen = $("[data-schluessel-oeffnen]", li), feld = $("input[name=wert]", li);
    if (oeffnen && feld) oeffnen.addEventListener("click", () => { mehr.open = true; feld.focus(); feld.scrollIntoView({ block: "nearest" }); });
    // Ein Schlüssel, in diesem Fenster eingetragen und noch nicht mit Erfolg getestet: Zeichen und Wort neben dem Stand (Bauplan 8.2). Nur, wo die Zeile
    // eine Testabfrage hat: Bis zum 01.12.2026 verlangte die Marke auch bei einer Quelle ohne Testabfrage (RapidAPI Telegram) einen Test und blieb stehen.
    // Vergessen wird der Name, wenn der Schlüssel fehlt oder die Quelle bereit ist und keine Testabfrage kennt. Eine ausgeschaltete behält ihn
    if (!zustand.ungetestet.has(li.dataset.name)) continue;
    const test = $$('form[data-aktion="quelle_testen"]', li).some(f => !$('input[name="kontingent"]', f));
    if (test && li.dataset.stand !== "fehlt") {
      $(".quelle-kopf > .marke", li).after(el("span", { klasse: "marke z-warnung", "data-ungetestet": "" }, "! eingetragen, noch nicht getestet"));
    } else if (li.dataset.stand === "fehlt" || (mitFormularen && li.dataset.stand === "bereit" && !test)) {
      zustand.ungetestet.delete(li.dataset.name);
      vergessen = true;
    }
  }
  if (vergessen) ungetestetMerken();
  const filtern = () => {
    const q = suche.value.trim().toLocaleLowerCase("de-CH");
    let n = 0;
    for (const li of eintraege) {
      const zeigen = (!merk.filter || li.dataset.stand === merk.filter) && (!q || texte.get(li).includes(q));
      li.hidden = !zeigen;
      n += zeigen ? 1 : 0;
    }
    for (const k of knoepfe) k.setAttribute("aria-pressed", String(k.dataset.quellenFilter === merk.filter));
    zahl.textContent = `${n} von ${eintraege.length} Quellen`;
    nichts.hidden = n > 0;
  };
  suche.addEventListener("input", () => { merk.suche = suche.value; filtern(); });
  for (const k of knoepfe) k.addEventListener("click", () => { merk.filter = k.dataset.quellenFilter; filtern(); });
  filtern();
}

function fensterModus(wurzel) {
  // Seite «Arbeitsplatz», Block «Dieses Fenster»: Der Server weiss nur, dass die Oberfläche bedienbar ist. Hat dieses Fenster das Geheimnis des Starts
  // nicht, kann es nichts ändern: Das steht dann an der Stelle des Modus, wie in der Zeile unter der Kopfzeile
  const ort = $('[data-modus="bedienbar"]', wurzel);
  if (!ort || bedienbar()) return;
  ort.dataset.modus = "fenster-liest";
  ort.replaceChildren(symbol("schloss"), el("b", { text: "Dieses Fenster liest nur" }), ": " + OHNE_GEHEIMNIS.replace(/^Dieses Fenster kann nur lesen\. /, ""));
}

function quelleTestForm(name) {
  // Das Formular «Testabfrage» einer Quelle auf der Seite (nicht «Kontingent»), oder null, wenn es für sie keine gibt
  const li = $$("#mitte li.quelle").find(x => x.dataset.name === name);
  return li ? $$('form[data-aktion="quelle_testen"]', li).find(f => !$('input[name="kontingent"]', f)) || null : null;
}

function ungetestetLesen() {
  // Die Quellen «noch nicht getestet» aus dem Speicher dieses Fensters (ungetestetMerken). Was keine Liste kurzer Texte ist, wird verworfen
  const namen = new Set();
  try {
    const gelesen = JSON.parse(sessionStorage.getItem("quellen-ungetestet") || "[]");
    if (Array.isArray(gelesen)) for (const n of gelesen) if (typeof n === "string" && n.length <= 80) namen.add(n);
  } catch (e) { /* ohne Speicher gilt die Marke bis zum Neuladen */ }
  return namen;
}

function ungetestetMerken() {
  // Im Speicher dieses Fensters (sessionStorage) stehen nur die Namen der Quellen, wie der Server sie nach «Schlüssel eintragen» zurückgibt
  // (daten.quelle), nie ein Schlüssel. Ist die Liste leer, verschwindet der Eintrag
  try {
    if (zustand.ungetestet.size) sessionStorage.setItem("quellen-ungetestet", JSON.stringify(Array.from(zustand.ungetestet)));
    else sessionStorage.removeItem("quellen-ungetestet");
  } catch (e) { /* siehe ungetestetLesen */ }
}

function quelleGetestet(name) {
  // Eine Testabfrage gelang: Die Quelle ist nicht mehr «noch nicht getestet», die Marke geht sofort, ohne Neuladen
  zustand.ungetestet.delete(name);
  ungetestetMerken();
  const li = $$("#mitte li.quelle").find(x => x.dataset.name === name);
  if (li) for (const m of $$("[data-ungetestet]", li)) m.remove();
}

function schluesselGemeldet(name, daten) {
  // Nach «Schlüssel eintragen»: Die Meldung bleibt stehen und trägt den nächsten Schritt, «Testabfrage starten» (Bauplan 8.2). Der Knopf schickt das
  // Formular «Testabfrage» der Zeile ab, wie ein Klick darauf: mit seiner Rückfrage, wenn sie ein knappes Kontingent kostet, und der Rückmeldung unter
  // der Zeile. Gibt es für die Quelle keine Testabfrage (oder ist sie ausgeschaltet), steht die Meldung ohne Knopf da
  const form = quelleTestForm(name);
  hinweisZeigen(daten.meldung, "erfolg", daten, form ? { text: "Testabfrage starten", tun: () => {
    const jetzt = quelleTestForm(name);      // die Seite kann inzwischen neu geladen sein
    if (!jetzt) return;
    const knopf = $("button[type=submit]", jetzt);
    jetzt.closest("li.quelle").scrollIntoView({ block: "nearest" });
    knopf.focus();
    formularSenden(jetzt);
  } } : null);
}

function fehlerMelden(meldung, einzelheiten) {
  // Ein Fehler im Skript dieses Fensters. Höchstens zwanzig je Fenster: Ein Fehler in einer Schleife füllt das Protokoll nicht
  const f = zustand.fehler;
  if (!bedienbar() || zustand.aus || f.gemeldet >= 20) return;
  f.gemeldet += 1;
  const ort = (text) => String(text || "").split(location.origin).join("");
  senden("/api/aktion/fehler_melden", { meldung: ort(meldung).slice(0, 600), einzelheiten: (`Ansicht: ${zustand.ansicht || "(Start)"}\n` + ort(einzelheiten)).slice(0, 4000),
    fall: zustand.fall || "" }).catch(() => { /* ist der Server nicht erreichbar, bleibt der Fehler in der Konsole des Browsers */ });
}

/* ---------- Navigation und Adressen ---------- */

// Die Ansichten eines Falls. Jede andere Adresse zeigt die Liste der Fälle und sagt, dass es sie nicht gibt: auch …/kopf, …/spur und
// …/verlauf, denn das sind Abrufe dieses Skripts, keine Ansichten
const FALL_ANSICHTEN = ["uebersicht", "akten", "freigaben", "ermittlung", "rapport", "indikatoren", "indikator", "belege", "rohdaten", "beleg", "roh", "suche",
  "ergebnisse", "dokumente", "dokument", "bedienen", "zurueck"];
// Auf einem Klartext-Bildschirm gibt es kein Fach, keinen Chat und kein Suchfeld: Neben echten Angaben steht kein Feld, das Text an das Sprachmodell schickt
const fachFall = () => (zustand.klartext ? "" : zustand.fall || "");
// Wo eine Ansicht steht: der Eintrag der Leiste, der markiert ist, und ihr Name im Pfad und im Rückweg. Eine Unteransicht markiert ihren Elternteil
const ORTE = { uebersicht: ["uebersicht", "Fallübersicht"], akten: ["akten", "Akten"], freigaben: ["freigaben", "Freigaben"], ermittlung: ["ermittlung", "Ermittlung"],
  rapport: ["rapport", "Rapport"], indikatoren: ["indikatoren", "Indikatoren"], indikator: ["indikatoren", ""], belege: ["belege", "Belege"], rohdaten: ["belege", "Rohdaten"],
  beleg: ["belege", ""], roh: ["belege", "Rohdatei"], suche: ["", "Suche"], ergebnisse: ["ergebnisse", "Ergebnisse"], dokumente: ["ergebnisse", "Dokumente"], dokument: ["ergebnisse", ""],
  bedienen: ["bedienen", "Bedienen"], zurueck: ["bedienen", "Zurückführen"] };
const DOKUMENT_NAME = { Datenblaetter: "Datenblätter" };
const OHNE_GEHEIMNIS = "Dieses Fenster kann nur lesen. Bedienen lässt sich die Oberfläche aus dem Fenster, das sie beim Start geöffnet hat.";

function adresse() {
  let teile = [];
  try { teile = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent); } catch (e) { return { fall: null, ansicht: "?", arg: "" }; }
  if (teile[0] === "fall" && teile[1]) return { fall: teile[1], ansicht: teile[2] || "uebersicht", arg: teile.slice(3).join("/") };
  if (teile[0] === "klartext" && teile[1]) return { fall: null, ansicht: "klartext", arg: teile[1] };
  // Fall-DB: #/falldb, #/falldb/suche/<Wert>[/<Typ>], #/falldb/bezuege/<Fall-ID>. Ein Wert mit «/» (eine URL) bleibt ein Teil: weg() kodiert ihn
  if (teile[0] === "falldb") return { fall: null, ansicht: "falldb", arg: "", teile: teile.slice(1) };
  return { fall: null, ansicht: teile[0] || "faelle", arg: "" };
}

const bekannt = (a) => a.fall ? FALL_ANSICHTEN.includes(a.ansicht) : ["faelle", "neu", "quellen", "arbeitsplatz", "fehler", "klartext", "begriffe"].includes(a.ansicht)
  || a.ansicht === "falldb";

function falldbAngaben(a) {
  // Was die Seite «Fall-DB» suchen oder abrufen soll, aus ihrer Adresse. Es geht nur per POST und mit dem Geheimnis an den Server (laden)
  const t = a.teile || [];
  if (t[0] === "suche") return { art: "suche", wert: t[1] || "", typ: t[2] || "" };
  if (t[0] === "bezuege") return { art: "bezuege", fall: t[1] || "" };
  return {};
}

function falldbEinrichten(wurzel) {
  // Die zwei Formulare der Seite «Fall-DB» ändern nichts: Sie setzen die Adresse, und die Seite holt das Ergebnis (falldbAngaben)
  for (const form of $$("form[data-falldb]", wurzel)) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (form.dataset.falldb === "suche") {
        const wert = $("[name=wert]", form).value.trim(), typ = $("[name=typ]", form).value;
        if (wert) location.hash = typ ? weg("falldb", "suche", wert, typ) : weg("falldb", "suche", wert);
      } else {
        const fall = $("[name=fall]", form).value.trim();
        if (fall) location.hash = weg("falldb", "bezuege", fall);
      }
    });
  }
}

function darstellungBauen() {
  // System, Hell, Dunkel: drei verbundene Knöpfe, genau einer gilt. «System» heisst: kein Merkmal am Dokument und kein Eintrag im Speicher
  const gruppe = el("div", { klasse: "darstellung", role: "group", "aria-label": "Darstellung" });
  for (const [wert, text] of [["", "System"], ["hell", "Hell"], ["dunkel", "Dunkel"]]) {
    const knopf = el("button", { type: "button", "aria-pressed": String((document.documentElement.dataset.farbe || "") === wert), text });
    knopf.addEventListener("click", () => {
      if (wert) document.documentElement.dataset.farbe = wert; else delete document.documentElement.dataset.farbe;
      try { if (wert) localStorage.setItem("farbe", wert); else localStorage.removeItem("farbe"); } catch (e) { /* ohne Speicher gilt die Wahl bis zum Neuladen */ }
      for (const k of gruppe.children) k.setAttribute("aria-pressed", String(k === knopf));
    });
    gruppe.append(knopf);
  }
  return gruppe;
}

function navigation(a) {
  // Die Leiste zeigt das Ganze und springt nicht: oben der Arbeitsplatz, dazwischen der offene Fall (Ablauf, dann Nachschlagen), unten
  // angeheftet die Verwaltung. Gebaut wird sie nur, wenn sich Fall oder Modus ändern. Sonst wandert nur die Markierung: So hält der Fokus
  const nav = $("#nav"), fall = zustand.ort.fall;
  const merkmal = [fall || "", zustand.bedienung, Boolean(zustand.geheimnis)].join("|");
  if (nav.dataset.merkmal !== merkmal) {
    nav.dataset.merkmal = merkmal;
    const punkt = (text, ziel, name, zeichen, liste) => {
      const verweis = el("a", { href: ziel, "data-nav": name }, symbol(zeichen), el("span", { klasse: "nav-wort", text }), el("span", { klasse: "nav-stand", "data-stand": name }));
      liste.append(el("li", {}, verweis));
      return verweis;
    };
    const oben = el("ul", { klasse: "nav-gruppe", "aria-label": "Arbeitsplatz" }), unten = el("ul", { klasse: "nav-gruppe", "aria-label": "Verwaltung" });
    punkt("Fälle", "#/", "faelle", "faelle", oben);
    if (zustand.bedienung) punkt("Neuer Fall", "#/neu", "neu", "plus", oben);
    // Die Fall-DB (Werte aus allen Fällen) gibt es nur in der bedienbaren Oberfläche: Im Modus «nur lesen» fehlt der Eintrag, und ihr Weg antwortet mit 403
    if (zustand.bedienung) punkt("Fall-DB", "#/falldb", "falldb", "falldb", oben);
    const mitte = el("div", { klasse: "nav-fall" });
    if (fall) {
      const zu = (ansicht) => weg("fall", fall, ansicht);
      const ablauf = el("ul", { "aria-labelledby": "nav-ablauf" }), nachschlagen = el("ul", { "aria-labelledby": "nav-nachschlagen" });
      punkt("Fallübersicht", weg("fall", fall), "uebersicht", "uebersicht", ablauf);
      punkt("Akten", zu("akten"), "akten", "akten", ablauf);
      punkt("Freigaben", zu("freigaben"), "freigaben", "freigaben", ablauf);
      if (zustand.bedienung) punkt("Ermittlung", zu("ermittlung"), "ermittlung", "ermittlung", ablauf);
      punkt("Ergebnisse", zu("ergebnisse"), "ergebnisse", "ergebnisse", ablauf);
      punkt("Rapport", zu("rapport"), "rapport", "rapport", nachschlagen);
      punkt("Indikatoren", zu("indikatoren"), "indikatoren", "indikatoren", nachschlagen);
      punkt("Belege", zu("belege"), "belege", "belege", nachschlagen);      // Rohdaten, Beleg und Rohdatei markieren diesen Eintrag (ORTE)
      mitte.append(el("div", { klasse: "nav-fallkopf" }, el("span", { klasse: "fallid", text: fall }), el("span", { klasse: "nav-falltitel" })),
        el("p", { klasse: "nav-titel", id: "nav-ablauf", text: "Ablauf" }), ablauf, el("p", { klasse: "nav-titel", id: "nav-nachschlagen", text: "Nachschlagen" }), nachschlagen);
      if (zustand.bedienung) {
        const rest = el("ul", { klasse: "nav-rest" });
        punkt("Bedienen", zu("bedienen"), "bedienen", "bedienen", rest);
        mitte.append(rest);
      }
    }
    punkt("Quellen", "#/quellen", "quellen", "quellen", unten);
    punkt("Arbeitsplatz", "#/arbeitsplatz", "arbeitsplatz", "arbeitsplatz", unten);
    if (zustand.bedienung) {        // mit der Zahl der Fehler, die seit dem letzten Blick dazugekommen sind
      punkt("Fehlerprotokoll", "#/fehler", "fehler", "fehler", unten).append(el("span", { klasse: "nav-zahl", id: "nav-fehler", hidden: "" }));
    }
    const fuss = el("div", { klasse: "nav-fuss" }, unten, darstellungBauen());
    // Darf dieses Fenster ändern? Nur wenn nicht, steht es da: im Modus «nur lesen», oder weil das Fenster das Geheimnis des Starts nicht hat
    if (!bedienbar()) fuss.append(el("p", { klasse: "nav-modus" }, symbol("schloss"), zustand.bedienung ? "Dieses Fenster liest nur" : "Nur lesen"));
    fuss.append(el("div", { id: "fassung" }));
    nav.replaceChildren(el("div", { klasse: "nav-kopf" }, el("a", { href: "#/", text: "OSINT-Arbeitsplatz" })), oben, mitte, fuss);
    fassungZeigen();
    fehlerMarke();
  }
  // «Hier bin ich»: genau ein Eintrag trägt die Markierung. Führen zwei Einträge zur selben Ansicht, gilt der mit ihrem Namen
  const name = a.ansicht === "klartext" ? (fall ? "akten" : "neu") : a.fall ? (ORTE[a.ansicht] || [""])[0] : a.ansicht;
  const eintraege = $$("a[data-nav]", nav);
  const hier = eintraege.find(v => v.dataset.nav === name) || (a.fall ? eintraege.find(v => v.getAttribute("href") === weg("fall", a.fall, a.ansicht)) : null);
  for (const v of eintraege) { if (v === hier) v.setAttribute("aria-current", "page"); else v.removeAttribute("aria-current"); }
  navStand();
}

function navStand() {
  // Der Zustand am Eintrag: immer Zeichen und Wort, und nur, wenn es etwas zu sagen gibt. Er wird an Ort und Stelle nachgeführt, die Leiste bleibt stehen.
  // `sagt`: was ein Vorleseprogramm statt der Kurzform liest («0 von 3 erteilt» für «0/3»)
  const nav = $("#nav"), da = Boolean(zustand.kopf.nav && zustand.ort.fall && zustand.ort.fall === zustand.fall), n = da ? zustand.kopf.nav : {};
  const setzen = (name, text, sagt = "", klasse = "") => {
    const ort = $(`[data-stand="${name}"]`, nav);
    if (!ort) return;
    ort.className = "nav-stand" + (klasse ? " " + klasse : "");
    if (!text) ort.replaceChildren();
    else if (sagt) ort.replaceChildren(el("span", { "aria-hidden": "true", text }), el("span", { klasse: "nur-text", text: sagt }));
    else ort.replaceChildren(text);
  };
  const r = zustand.rueckfragen;
  setzen("faelle", r ? "! " + r : "", r === 1 ? "1 Rückfrage wartet" : `${r} Rückfragen warten`, "s-achtung");
  setzen("akten", n.akten || "", "", "s-kritisch");
  const f = String(n.freigaben || "").split("/");
  setzen("freigaben", n.freigaben || "", f.length === 2 ? `${f[0]} von ${f[1]} erteilt` : "");
  const e = n.ermittlung;
  setzen("ermittlung", e ? ((e.zeichen ? e.zeichen + " " : "") + e.wort) : "", "", e ? "s-" + e.stufe : "");
  setzen("ergebnisse", n.ergebnisse || "", "", "s-achtung");
  setzen("indikatoren", da && zustand.indikatoren.length ? String(zustand.indikatoren.length) : "");
  const b = da && typeof n.belege === "number" ? n.belege : null;        // die Zahl der Protokolleinträge
  setzen("belege", b !== null ? String(b) : "", b !== null ? (b === 1 ? "1 Eintrag im Protokoll" : `${b} Einträge im Protokoll`) : "");
  const q = zustand.quellenZahl;
  setzen("quellen", q ? `${q.bereit}/${q.alle}` : "", q ? `${q.bereit} von ${q.alle} bereit` : "");
  const titel = $(".nav-falltitel", nav);
  if (titel) { titel.textContent = da ? zustand.kopf.titel : ""; titel.dataset.schild = titel.textContent; }
}

function pfadStufen(a) {
  // Die Stufen des Pfads in der Kopfzeile, je [Text, Adresse]. Die letzte ist die Ansicht selbst
  const fall = a.ansicht === "klartext" ? zustand.ort.fall : a.fall, stufen = [["Fälle", "#/"]];
  if (!fall) {
    if (a.ansicht === "klartext") return stufen.concat([["Neuer Fall", "#/neu"], ["Pseudonymisieren", ""]]);
    if (a.ansicht === "falldb") {
      const t = a.teile || [];
      return t[0] === "suche" ? [["Fall-DB", "#/falldb"], ["Suche", ""]] : t[0] === "bezuege" ? [["Fall-DB", "#/falldb"], ["Bezüge", ""]] : [["Fall-DB", ""]];
    }
    return a.ansicht === "neu" ? stufen.concat([["Neuer Fall", ""]])
      : [[{ quellen: "Quellen", arbeitsplatz: "Arbeitsplatz", fehler: "Fehlerprotokoll", begriffe: "Begriffe und Zeichen" }[a.ansicht] || "Fälle", ""]];
  }
  const zu = (...teile) => weg("fall", fall, ...teile), name = (ORTE[a.ansicht] || ["", ""])[1];
  stufen.push([fall, zu(), "fall"]);
  if (a.ansicht === "klartext") stufen.push(["Akten", zu("akten")], ["Pseudonymisieren", ""]);
  else if (a.ansicht === "indikator") stufen.push(["Indikatoren", zu("indikatoren")], [a.arg, ""]);
  else if (a.ansicht === "beleg") stufen.push(["Belege", zu("belege")], [a.arg, ""]);
  else if (a.ansicht === "roh") stufen.push(["Belege", zu("belege")], [a.arg, zu("beleg", a.arg)], ["Rohdatei", ""]);
  else if (a.ansicht === "rohdaten") stufen.push(["Belege", zu("belege")], [name, ""]);
  else if (a.ansicht === "dokument") stufen.push(["Ergebnisse", zu("ergebnisse")], [DOKUMENT_NAME[a.arg] || a.arg, ""]);
  else if (a.ansicht === "dokumente") stufen.push(["Ergebnisse", zu("ergebnisse")], [name, ""]);
  else if (a.ansicht === "zurueck") stufen.push(["Bedienen", zu("bedienen")], [name, ""]);
  else if (a.ansicht === "rapport" && a.arg) stufen.push(["Rapport", zu("rapport")], [a.arg, ""]);
  else if (a.ansicht !== "uebersicht") stufen.push([name, ""]);
  return stufen;
}

function pfadZeigen(a) {
  const ort = $("#leiste .pfad");
  if (!ort) return;
  const stufen = pfadStufen(a), liste = el("ol");
  stufen.forEach(([text, ziel, art], i) => {
    const letzte = i === stufen.length - 1;
    const stufe = letzte ? el("span", { "aria-current": "page", text }) : el("a", { href: ziel, text });
    if (art === "fall") stufe.classList.add("fallid");
    const punkt = el("li", art === "fall" ? { klasse: "pfad-fall" } : {}, ...(i ? [symbol("winkel")] : []), stufe);
    // nach der Fall-ID leise der Titel des Falls, gekürzt
    if (art === "fall" && zustand.fall === text && zustand.kopf.titel) punkt.append(el("span", { klasse: "pfad-titel", text: zustand.kopf.titel, "data-schild": zustand.kopf.titel }));
    liste.append(punkt);
  });
  ort.replaceChildren(liste);
}

function fachKnopf(name, text) {
  const knopf = el("button", { type: "button", klasse: "fachknopf", "data-fach": name, "aria-expanded": "false", "aria-controls": "rand" }, symbol(name), text);
  if (name === "spur") knopf.append(el("span", { klasse: "fach-zahl" }), el("span", { klasse: "fach-neu" }));
  knopf.addEventListener("click", () => fachSetzen(fachOffen() === name ? "" : name));
  return knopf;
}

function leisteBauen(a) {
  // Die Kopfzeile steht in jeder Ansicht: «Menü» (nur in schmalen Fenstern), der Pfad, mit Fall die Suche und die Knöpfe zum Fach. Darunter, nur bei
  // Bedarf, eine stehende Zeile Auskunft. Gebaut wird sie nur, wenn sich ändert, was sie anbietet. Der Pfad folgt jeder Adresse
  const leiste = $("#leiste"), fall = fachFall();
  const chat = Boolean(fall) && bedienbar() && a.ansicht !== "ermittlung";
  const auskunft = zustand.anmeldefehler || (zustand.bedienung && !zustand.geheimnis ? OHNE_GEHEIMNIS : "");
  const merkmal = [fall, chat, auskunft].join("|");
  if (leiste.dataset.merkmal !== merkmal) {
    leiste.dataset.merkmal = merkmal;
    const menue = el("button", { type: "button", klasse: "leise menue-knopf", "aria-expanded": String(document.documentElement.hasAttribute("data-menue")), "aria-controls": "nav" },
      symbol("menue"), "Menü");
    menue.addEventListener("click", () => menueSetzen(!document.documentElement.hasAttribute("data-menue")));
    const zeile = el("div", { klasse: "kopfzeile" }, menue, el("nav", { klasse: "pfad", "aria-label": "Pfad" }));
    if (fall) {
      const feld = el("input", { type: "search", name: "q", placeholder: "Im Fall suchen", "aria-label": "Im Fall suchen", autocomplete: "off" });
      const suche = el("form", { klasse: "suche", role: "search" }, symbol("suche"), feld);
      suche.addEventListener("submit", (e) => { e.preventDefault(); const text = feld.value.trim(); if (text) location.hash = weg("fall", fall, "suche", text); });
      zeile.append(suche, fachKnopf("spur", "Arbeitsspur"));
      if (chat) zeile.append(fachKnopf("chat", "Chat"));
    }
    zeile.append(el("a", { klasse: "kopf-begriffe", href: "#/begriffe", text: "Begriffe" }));      // von jeder Ansicht aus (Bauplan 3.3, Punkt 6)
    leiste.replaceChildren(zeile);
    if (auskunft) leiste.append(el("p", { klasse: "auskunft" + (zustand.anmeldefehler ? " fehler" : ""), role: "note" }, ...(zustand.anmeldefehler ? [] : [symbol("schloss")]), auskunft));
  }
  pfadZeigen(a);
  const begriffe = $("#leiste a.kopf-begriffe");
  if (begriffe) { if (a.ansicht === "begriffe") begriffe.setAttribute("aria-current", "page"); else begriffe.removeAttribute("aria-current"); }
  fachKnoepfe();
}

function menueSetzen(offen) {
  // In schmalen Fenstern ist die Leiste eine Lade über der Mitte, geöffnet über den Knopf «Menü». Sie trägt dieselben Wörter, nie nur Zeichen
  const knopf = $("#leiste .menue-knopf");
  if (offen) document.documentElement.dataset.menue = "1"; else delete document.documentElement.dataset.menue;
  if (knopf) knopf.setAttribute("aria-expanded", String(offen));
  const erster = offen ? ($("#nav a[aria-current]") || $("#nav a")) : null;
  if (erster) erster.focus();
}

/* ---------- Fach: Arbeitsspur und Chat rechts, zu als Vorgabe. Es öffnet sich nie von selbst ---------- */

function fachOffen() {
  // Welcher Reiter des Fachs zu sehen ist: keiner, «spur» oder «chat». Ohne Fall und auf einem Klartext-Bildschirm gibt es kein Fach.
  // Den Chat gibt es nur bedienbar, und nicht in der Ansicht «Ermittlung»: Dort steht er gross in der Mitte
  if (!fachFall()) return "";
  if (zustand.fach === "chat" && (!bedienbar() || zustand.ansicht === "ermittlung")) return "";
  return zustand.fach === "chat" || zustand.fach === "spur" ? zustand.fach : "";
}

function fachEinrichten() {
  // Einmal beim Start: zwei Reiter und der Knopf zum Schliessen. Die Wahl gilt für dieses Fenster (sessionStorage)
  const reiter = el("div", { klasse: "fach-reiter", role: "tablist", "aria-label": "Arbeitsspur und Chat" });
  for (const [name, text, feld] of [["spur", "Arbeitsspur", "spur"], ["chat", "Chat", "chatrand"]]) {
    const knopf = el("button", { type: "button", role: "tab", id: "reiter-" + name, "data-fach": name, "aria-controls": feld, "aria-selected": "false", text });
    knopf.addEventListener("click", () => fachSetzen(name));
    reiter.append(knopf);
    $("#" + feld).setAttribute("role", "tabpanel");
  }
  reiter.addEventListener("keydown", (e) => {       // Pfeiltasten wechseln den Reiter
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    const andere = $$("[role=tab]", reiter).filter(k => !k.hidden && k !== document.activeElement)[0];
    if (andere) { e.preventDefault(); fachSetzen(andere.dataset.fach); }
  });
  const zu = el("button", { type: "button", klasse: "leise fach-zu", "aria-label": "Fach schliessen" }, symbol("zu"));
  zu.addEventListener("click", () => fachSetzen(""));
  $("#rand").prepend(el("div", { klasse: "fach-kopf" }, reiter, zu));
  try { zustand.fach = sessionStorage.getItem("fach") || ""; } catch (e) { /* ohne Speicher ist das Fach zu */ }
}

function fachSetzen(name) {
  // Öffnen, wechseln oder schliessen. Nach dem Schliessen kehrt der Fokus zum Knopf in der Kopfzeile zurück
  const vorher = fachOffen();
  zustand.fach = name;
  try { sessionStorage.setItem("fach", name); } catch (e) { /* ohne Speicher gilt die Wahl bis zum Neuladen */ }
  fachZeigen();
  tabellenBreite();       // angedockt nimmt das Fach der Mitte Breite weg (oder gibt sie zurück)
  const ziel = name ? $(`.fach-reiter [data-fach="${name}"]`) : $(`#leiste .fachknopf[data-fach="${vorher || "spur"}"]`);
  if (ziel) ziel.focus();
}

function fachZeigen() {
  // Was vom Fach zu sehen ist, folgt aus der Wahl, dem Fall und der Ansicht
  const offen = fachOffen();
  $("#rand").hidden = !offen;
  if (offen) document.documentElement.dataset.fach = offen; else delete document.documentElement.dataset.fach;
  $("#spur").hidden = offen !== "spur";
  $("#chatrand").hidden = offen !== "chat";
  for (const knopf of $$(".fach-reiter [role=tab]")) {
    knopf.setAttribute("aria-selected", String(knopf.dataset.fach === offen));
    if (knopf.dataset.fach === "chat") knopf.hidden = !bedienbar() || zustand.ansicht === "ermittlung";
  }
  if (offen === "spur") zustand.fachNeu = 0;
  fachKnoepfe();
  chatEinrichten({ fall: zustand.fall, ansicht: zustand.ansicht });
  if (offen === "spur") spurHolen();        // wer die Arbeitsspur öffnet, sieht sie sofort auf dem Stand
}

function fachKnoepfe() {
  // Die Knöpfe in der Kopfzeile: was offen ist, wie viele Einträge die Arbeitsspur hat, und leise, wie viele seit dem Schliessen dazukamen
  const offen = fachOffen(), zahl = $("#leiste .fach-zahl"), neu = $("#leiste .fach-neu");
  for (const knopf of $$("#leiste .fachknopf")) knopf.setAttribute("aria-expanded", String(knopf.dataset.fach === offen));
  if (zahl) zahl.textContent = zustand.spurFall === zustand.fall && zustand.spurAnzahl != null ? String(zustand.spurAnzahl) : "";
  if (neu) neu.textContent = zustand.fachNeu ? "+" + zustand.fachNeu : "";
}

/* ---------- Rückweg: In einer Unteransicht führt eine Zeile zurück, woher man kam ---------- */

function ortName(hash) {
  // Wie eine Adresse im Rückweg heisst: die Ansicht, bei einer Unteransicht ihre Kennung
  const teile = hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  const ansicht = teile[2] || "uebersicht", arg = teile.slice(3).join("/");
  if (ansicht === "rapport" && arg) return "Rapport, " + arg;
  if (ansicht === "roh") return "Rohdatei zu " + arg;
  if (ansicht === "beleg") return "Beleg " + arg;         // «zurück zu Beleg P-0007», nicht nur «zurück zu P-0007»
  if (ansicht === "indikator") return "Datenblatt " + arg;
  return (ORTE[ansicht] || ["", ""])[1] || DOKUMENT_NAME[arg] || arg;
}

function rueckwegZeigen(a, mitte) {
  // Ziel ist die letzte andere Adresse im selben Fall. Fehlt sie (Lesezeichen, neues Fenster), gilt der feste Elternteil.
  // Wer im Rapport aus einer Befundkarte einen Beleg öffnet, kommt an den Befund zurück (rapportEinrichten merkt ihn vor)
  if (!a.fall || !["indikator", "beleg", "roh", "dokument", "zurueck", "suche"].includes(a.ansicht)) return;
  const zu = (...teile) => weg("fall", a.fall, ...teile), w = zustand.wege;
  const eltern = { indikator: zu("indikatoren"), beleg: zu("belege"), roh: zu("beleg", a.arg), dokument: zu("ergebnisse"), zurueck: zu("bedienen"), suche: zu() }[a.ansicht];
  const ziel = w.length > 1 ? w[w.length - 2] : eltern;
  mitte.prepend(el("p", { klasse: "rueckweg nicht-drucken" }, el("a", { href: ziel }, symbol("zurueck"), "zurück zu " + ortName(ziel))));
}

function wegMerken(a) {
  // Die Adressen im offenen Fall, in der Reihenfolge des Besuchs. Führt eine Adresse zur vorletzten zurück, fällt die letzte weg.
  // Der Rapport an einem Befund (…/rapport/B-03) und der Rapport sind dabei derselbe Ort
  const w = zustand.wege, neu = location.hash;
  const gleich = (x, y) => x === y || (/\/rapport$/.test(x) && y.startsWith(x + "/")) || (/\/rapport$/.test(y) && x.startsWith(y + "/"));
  if (!a.fall || a.fall !== zustand.fall) w.length = 0;
  if (!a.fall) return;
  if (w.length > 1 && gleich(w[w.length - 2], neu)) w.pop();
  else if (!w.length || !gleich(w[w.length - 1], neu)) w.push(neu);
}

/* ---------- Schild: ein kleines Feld beim Zeiger und beim Fokus, für gekürzte Werte, die Stelle in der Rohdatei und Originalzeiten.
   Es ersetzt das Verlassen auf das Merkmal title: Das erscheint spät, lässt sich nicht gestalten und nie mit der Tastatur erreichen ---------- */

let schild = null;

function schildWeg() { if (schild) { schild.remove(); schild = null; } }

function schildZeigen(ziel) {
  schildWeg();
  if (!ziel.dataset.schild) return;
  schild = el("div", { klasse: "schild", role: "tooltip", text: ziel.dataset.schild });
  schild.ziel = ziel;
  document.body.append(schild);
  const r = ziel.getBoundingClientRect(), b = schild.getBoundingClientRect();
  schild.style.left = Math.max(8, Math.min(r.left, innerWidth - b.width - 8)) + "px";
  schild.style.top = Math.max(8, r.bottom + 6 + b.height > innerHeight ? r.top - b.height - 6 : r.bottom + 6) + "px";
}

function schildEinrichten() {
  const ziel = (e) => e.target instanceof Element ? e.target.closest("[data-schild]") : null;
  document.addEventListener("mouseover", (e) => { const z = ziel(e); if (z) { if (!schild || schild.ziel !== z) schildZeigen(z); } else schildWeg(); });
  document.addEventListener("focusin", (e) => { const z = ziel(e); if (z) schildZeigen(z); else schildWeg(); });
  document.addEventListener("scroll", schildWeg, true);
}

/* ---------- Esc und Hintergrund ---------- */

function tasteEsc(e) {
  // Esc schliesst, was obenauf liegt, eines nach dem anderen: das Rückfrage-Fenster, das Fach als Lade, die Leiste als Lade, das aufgeklappte
  // Feld des Fallbands, das Schild, die oberste Meldung. Ein eigenes Fenster fängt Esc vorher selbst ab (dialogZeigen). Im Rückfrage-Fenster
  // wirkt Esc wie «Erst nachsehen»: Es blendet das Fenster aus und beantwortet nichts. Die Ermittlung wartet weiter
  if (e.key !== "Escape" || e.defaultPrevented) return;
  const ebene = $("#rueckfrage-ebene");
  if (!ebene.hidden) {
    const spaeter = $("[data-spaeter]", ebene);
    if (spaeter) { e.preventDefault(); spaeter.click(); }
    return;
  }
  const feld = $("#kopf details.fallstand[open]");
  if (fachOffen() && matchMedia("(max-width: 1279px)").matches) fachSetzen("");
  else if (document.documentElement.hasAttribute("data-menue")) { menueSetzen(false); const knopf = $("#leiste .menue-knopf"); if (knopf) knopf.focus(); }
  else if (feld) { feld.open = false; $("summary", feld).focus(); }
  else if (schild) schildWeg();
  else if (meldungen.length) meldungSchliessen(meldungen[0]);
  else return;
  e.preventDefault();
}

function sichtbarkeitGeaendert() {
  // Im Hintergrund ruhen Arbeitsspur, Chat und der Takt des Fallbands (jeder Abruf prüft document.hidden). Kommt das Fenster wieder nach vorn,
  // holen sie gleich den Stand. Der Abruf der Rückfragen ruht nie: Er setzt den Titel des Reiters, und dort sieht man eine Rückfrage im Hintergrund
  if (document.hidden || zustand.aus) return;
  spurHolen();
  chatHolen();
  if (zustand.fall) kopfLaden(zustand.fall).catch(kopfTakt);
}

/* ---------- Getipptes bleibt: Lädt dieselbe Adresse neu (nach einer Handlung, nach dem Hochladen, wenn sich die Lage ändert), stehen getippte Angaben,
   Auswahlfelder und Haken der Formulare danach wieder da, ebenso, was aufgeklappt war, und der Rollstand einer Spalte, die für sich rollt
   (data-rollstand). Bis zum 01.12.2026 war nach jedem Neuladen leer, was noch nicht abgeschickt war, zum Beispiel Fall-ID und Titel unter «Fall anlegen»,
   sobald eine weitere Datei hochgeladen war. Gemerkt wird nur in einer Variablen dieses Skripts und nur für die Dauer eines Neuladens: nie im Speicher
   des Browsers (sessionStorage, localStorage) und nie in einem Cookie, denn auf Klartext-Bildschirmen stehen Personendaten. Nie gelesen werden
   Passwortfelder (dort stehen Schlüssel) und verborgene Felder (ihren Wert setzt der Server) ---------- */

// Was jemand füllen kann: nie ein Passwortfeld (dort stehen Schlüssel), nie ein verborgenes Feld (seinen Wert setzt der Server), nie die Wahl einer Datei
const fuellbar = (x) => Boolean(x.name) && x.type !== "password" && x.type !== "hidden" && x.type !== "file";

function getipptOrt(form, zaehler) {
  // Woran ein Formular nach dem Neuladen wiederzuerkennen ist: an seiner Handlung und den Namen der Felder, die jemand füllen kann («Ergänzen» unter den
  // vielen Formularen «annehmen» und «verwerfen»), und das wievielte dieser Art es ist. Verborgene Felder liest das Skript auch dafür nicht
  const art = form.dataset.aktion + "|" + Array.from(new Set($$("input, select, textarea", form).filter(fuellbar).map(x => x.name))).join(",");
  const n = zaehler.get(art) || 0;
  zaehler.set(art, n + 1);
  return art + "#" + n;
}

function getipptFelder(wurzel, je) {
  // Jedes Feld der Formulare, das jemand füllen kann, mit seinem Ort: Formular, Name und das wievielte Feld dieses Namens
  const zaehler = new Map();
  for (const form of $$("form.aktion", wurzel)) {
    const ort = getipptOrt(form, zaehler), namen = new Map();
    for (const x of $$("input, select, textarea", form)) {
      if (!fuellbar(x)) continue;
      const n = namen.get(x.name) || 0;
      namen.set(x.name, n + 1);
      je(ort + "|" + x.name + "#" + n, x, form);
    }
  }
}

function aufklapperOrt(d, zaehler) {
  const titel = d.querySelector(":scope > summary");
  const art = (d.id || d.className) + "|" + (titel ? titel.textContent.replace(/\s+/g, " ").trim().slice(0, 80) : "");
  const n = zaehler.get(art) || 0;
  zaehler.set(art, n + 1);
  return art + "#" + n;
}

function getipptLesen(wurzel) {
  // Nur, was jemand geändert hat: Was der Server eingesetzt hat, kommt mit dem neuen Inhalt ohnehin, vielleicht neuer
  const felder = new Map();
  getipptFelder(wurzel, (ort, x) => {
    if (x.type === "checkbox" || x.type === "radio") { if (x.checked !== x.defaultChecked) felder.set(ort, x.checked); }
    else if (x.tagName === "SELECT") { if (Array.from(x.options).some(o => o.selected !== o.defaultSelected)) felder.set(ort, x.value); }
    else if (x.value !== x.defaultValue) felder.set(ort, x.value);
  });
  const zaehler = new Map(), offen = new Set();
  for (const d of $$("details", wurzel)) { const ort = aufklapperOrt(d, zaehler); if (d.open) offen.add(ort); }
  const handlungen = new Set($$('[data-handlung][aria-expanded="true"]', wurzel).map(k => k.dataset.handlung));
  const rollen = new Map($$("[data-rollstand]", wurzel).map(r => [r.dataset.rollstand, r.scrollTop]));
  return { felder, offen, handlungen, rollen };
}

function getipptSetzen(wurzel, g) {
  if (!g) return;
  getipptFelder(wurzel, (ort, x, form) => {
    if (!g.felder.has(ort) || x.disabled || form.hasAttribute("data-gesperrt")) return;
    if (x.type === "checkbox" || x.type === "radio") x.checked = g.felder.get(ort); else x.value = g.felder.get(ort);
  });
  const zaehler = new Map();
  for (const d of $$("details", wurzel)) if (g.offen.has(aufklapperOrt(d, zaehler))) d.open = true;
  for (const k of $$("[data-handlung]", wurzel)) if (g.handlungen.has(k.dataset.handlung) && !k.disabled) handlungSetzen(k, true);
}

function rollstandSetzen(wurzel, g) {
  // nach dem Rollstand der Mitte: Wie hoch die rechte Spalte von «Pseudonymisieren» ist, hängt davon ab (randHoehe)
  randHoehe();
  if (g) for (const r of $$("[data-rollstand]", wurzel)) if (g.rollen.has(r.dataset.rollstand)) r.scrollTop = g.rollen.get(r.dataset.rollstand);
}

let randBild = 0;

function randHoehe() {
  // Die rechte Spalte von «Pseudonymisieren» rollt für sich, und «Übernehmen» klebt an ihrem Fuss. Sie endet deshalb 16 px über dem unteren Rand
  // der Mitte, auch solange sie beim Rollen noch nicht oben klebt. Bis zum 01.12.2026 hatte sie eine feste Höhe, und ihr Fuss lag dann unter dem Fenster.
  // Niedriger als ihr Fuss samt seinem Abstand oben wird sie nie: Der Abstand hält ihn sonst unten aus der Spalte, und «Abbrechen» wäre abgeschnitten.
  // Bis zur Nachbesserung vom 01.12.2026 war sie mindestens 240 px hoch: In einem niedrigen Fenster (200 %, 720 × 450) lag «Übernehmen» dann zuerst unter
  // dem Fensterrand
  const rand = $("#mitte .klartext-rand");
  if (!rand) return;
  if (getComputedStyle(rand).position !== "sticky") { rand.style.maxHeight = ""; return; }
  const m = $("#mitte").getBoundingClientRect(), kleben = parseFloat(getComputedStyle(rand).top) || 0, fuss = $(".klartext-fuss", rand);
  const platz = Math.floor(m.bottom - Math.max(rand.getBoundingClientRect().top, m.top + kleben) - 16);
  const unten = fuss ? Math.ceil(fuss.offsetHeight + (parseFloat(getComputedStyle(fuss).marginTop) || 0)) : 0;
  rand.style.maxHeight = Math.max(unten, platz) + "px";
  // Was mit der Tastatur den Fokus bekommt, rollt der Browser über den Fuss, nicht darunter (dazu fokusFrei)
  rand.style.scrollPaddingBottom = (fuss ? fuss.offsetHeight + 8 : 0) + "px";
}

async function laden() {
  if (zustand.aus) return;          // nach «Alles abschalten» gibt es nichts mehr zu laden, auch nicht über «Zurück» im Browser
  let a = adresse();
  const lauf = ++zustand.lauf;
  if (!bekannt(a)) {        // bis zum 30.11.2026 erschien dann stumm die Liste der Fälle
    hinweisZeigen("Diese Adresse gibt es nicht.", "fehler");
    a = { fall: null, ansicht: "faelle", arg: "" };
  }
  const gleiche = zustand.adresse === location.hash;
  const mitte = $("#mitte"), hoehe = mitte.scrollTop;
  let zurueckgekehrt = false;
  if (!gleiche) {
    // Jeder Eintrag im Verlauf des Browsers trägt eine Kennung, und zu jeder merkt sich das Fenster den Rollstand: «Zurück» stellt Ansicht und Stelle wieder her
    if (zustand.eintrag) zustand.rollstand.set(zustand.eintrag, hoehe);
    const kennung = history.state && history.state.nr;
    if (kennung) { zustand.eintrag = kennung; zurueckgekehrt = zustand.rollstand.has(kennung); }
    else {
      zustand.eintrag = `${zustand.start}:${++zustand.eintraege}`;
      try { history.replaceState({ nr: zustand.eintrag }, ""); } catch (e) { /* ohne Verlauf beginnt jede Ansicht oben */ }
    }
    wegMerken(a);
    const feld = $("#kopf details.fallstand[open]");
    if (feld) feld.open = false;        // das aufgeklappte Feld des Fallbands liegt über der Bühne: Es schliesst mit dem Wechsel der Ansicht
    if (document.documentElement.hasAttribute("data-menue")) menueSetzen(false);       // ebenso die Leiste als Lade in schmalen Fenstern
    schildWeg();        // ein Schild gehört zu einem Element der alten Ansicht
  }
  if (a.ansicht !== "klartext") zustand.ort.fall = a.fall;
  navigation(a);
  mitte.setAttribute("aria-busy", "true");
  try {
    if (a.fall !== zustand.fall) {
      zustand.fall = a.fall;
      $("#kopf").replaceChildren();
      clearTimeout(zustand.kopf.timer);
      Object.assign(zustand.kopf, { html: "", lage: null, nav: null, titel: "" });
      zustand.indikatoren = [];
      spurNeu(a.fall);
    }
    leisteBauen(a);
    if (!gleiche && !["neu", "akten", "klartext"].includes(a.ansicht)) zustand.hochgeladen = null;       // die Meldung zum Hochladen gehört zum Akten-Eingang
    if (a.fall) await kopfLaden(a.fall);
    if (lauf !== zustand.lauf) return;          // inzwischen wurde eine andere Ansicht verlangt
    zustand.ansicht = a.ansicht;
    const pfad = a.fall ? `/api/fall/${encodeURIComponent(a.fall)}/${encodeURIComponent(a.ansicht)}`
      + (a.arg && a.ansicht !== "rapport" ? "/" + a.arg.split("/").map(encodeURIComponent).join("/") : "")
      : `/api/${["quellen", "neu", "arbeitsplatz", "fehler"].includes(a.ansicht) ? a.ansicht : a.ansicht === "falldb" ? "falldb" : a.ansicht === "begriffe" ? "begriffe" : "faelle"}`;
    // Was echte Angaben zeigen kann, gibt der Server nur gegen das Geheimnis heraus: den Bildschirm der Pseudonymisierung, den Akten-Eingang,
    // das Fehlerprotokoll (bereinigt, aber Namen erkennt die Bereinigung nicht) und die Fall-DB (Werte aus allen Fällen). Ohne Geheimnis
    // sagt der lesende Weg nur, wo sie zu sehen sind; im Modus «nur lesen» antwortet /api/falldb mit 403
    const daten = a.ansicht === "klartext" ? await senden("/api/klartext/pseudo", { vorgang: a.arg })
      : bedienbar() && ((!a.fall && a.ansicht === "neu") || (a.fall && a.ansicht === "akten")) ? await senden("/api/klartext/korb", { ziel: a.fall || "" })
      : bedienbar() && !a.fall && a.ansicht === "fehler" ? await senden("/api/klartext/fehler", {})
      : bedienbar() && !a.fall && a.ansicht === "falldb" ? await senden("/api/falldb", falldbAngaben(a))
      : await holen(pfad);
    if (lauf !== zustand.lauf) return;
    if (daten.quellen && typeof daten.quellen.bereit === "number") { zustand.quellenZahl = daten.quellen; navStand(); }        // aus der Liste der Fälle
    const getippt = gleiche ? getipptLesen(mitte) : null;      // dieselbe Adresse: was getippt, gewählt und aufgeklappt ist, kommt danach wieder
    einsetzen(mitte, daten.html);
    // Der Balken des Ladens nimmt Platz am Anfang der Mitte ein: Er geht, bevor der Rollstand gesetzt wird, sonst liegt die Stelle danach um einen Abstand daneben
    mitte.removeAttribute("aria-busy");
    zustand.klartext = Boolean($(".klartext-band", mitte));      // Klartext-Bildschirm: kein Fach, kein Chat und kein Suchfeld neben echten Angaben (fachFall)
    mitte.toggleAttribute("data-klartext", zustand.klartext);      // ein Merkmal, keine Klasse: «klartext» heisst schon das Raster des Bildschirms «Pseudonymisieren»
    if (a.ansicht === "klartext" && zustand.ort.fall !== (daten.ziel || null)) {
      // Gehört das Dokument zu einem bestehenden Fall, zeigen Leiste und Pfad ihn, mit «Akten» markiert. Das ist nur Orientierung: Offen ist kein Fall
      zustand.ort.fall = daten.ziel || null;
      navigation(a);
    }
    zustand.titel = `${daten.titel} · OSINT-Arbeitsplatz`;
    titelSetzen();
    symboleEinrichten(mitte);
    einrichten(mitte, a);
    bedienungEinrichten(mitte);
    fehlerEinrichten(mitte, daten);
    quellenEinrichten(mitte);
    fensterModus(mitte);
    getipptSetzen(mitte, getippt);
    rueckwegZeigen(a, mitte);
    leisteBauen(a);
    fachZeigen();
    bandKnopf();
    bandHoehe();
    tabellenBreite();
    const befund = a.ansicht === "rapport" && a.arg ? document.getElementById(a.arg) : null;
    if (befund) befund.classList.add("ziel");
    if (befund && !gleiche && !zurueckgekehrt) befund.scrollIntoView();
    else mitte.scrollTop = gleiche ? hoehe : zurueckgekehrt ? zustand.rollstand.get(zustand.eintrag) || 0 : 0;        // dieselbe Ansicht neu geladen: Die Stelle bleibt
    rollstandSetzen(mitte, getippt);        // und die Stelle einer Spalte, die für sich rollt (die rechte Spalte von «Pseudonymisieren»)
    if (!gleiche) {
      mitte.removeAttribute("data-sprung");
      mitte.focus({ preventScroll: true });
      $("#ansage").textContent = String(daten.titel || "");        // ein Vorleseprogramm hört den Titel der neuen Ansicht, nicht die ganze Ansicht
    }
    zustand.adresse = location.hash;
  } catch (e) {
    if (lauf !== zustand.lauf) return;
    zustand.adresse = "";
    zustand.klartext = false;
    mitte.removeAttribute("data-klartext");
    // Gibt es den Fall nicht, führt der Weg zur Liste der Fälle: Die Fallübersicht desselben Falls zeigte nur wieder diese Seite
    const zurueck = a.ansicht === "klartext" ? ["#/neu", "Zum Akten-Eingang"] : a.fall && zustand.kopf.html ? [weg("fall", a.fall), "Zur Fallübersicht"] : ["#/", "Zur Liste der Fälle"];
    const wege = el("p", {}, el("a", { href: zurueck[0], text: zurueck[1] }));
    if (bedienbar() && a.ansicht !== "fehler") wege.append(" · ", el("a", { href: "#/fehler", text: "Zum Fehlerprotokoll" }));
    mitte.replaceChildren(el("h1", { text: "Das hat nicht geklappt" }), el("p", { klasse: "banner fehler", text: e.message }), wege);
    if (a.fall && !zustand.kopf.html) {
      // Zu diesem Fall kam kein Fallband: Es gibt ihn nicht (mehr). Dann ist auch keiner offen, und nichts fragt weiter nach seiner Arbeitsspur
      zustand.fall = null; zustand.ort.fall = null;
      spurNeu(null);
      a = { fall: null, ansicht: "", arg: "" };
      navigation(a);
    }
    leisteBauen(a);
    fachZeigen();
  }
  mitte.removeAttribute("aria-busy");
}

async function kopfLaden(fall) {
  const daten = await holen(`/api/fall/${encodeURIComponent(fall)}/kopf`);
  if (fall !== zustand.fall) return;
  const k = zustand.kopf, kopf = $("#kopf");
  if (daten.html !== k.html) {
    // Ersetzt wird das Fallband nur, wenn es sich geändert hat: So bleibt das aufgeklappte Feld offen, und was dort den Fokus hält, behält ihn
    const offen = Boolean($("details.fallstand[open]", kopf));
    einsetzen($("#kopf"), daten.html);
    k.html = daten.html;
    const feld = $("details.fallstand", kopf);
    if (feld) feld.open = offen;
    symboleEinrichten(kopf);
  }
  const titel = k.titel;
  Object.assign(k, { lage: daten.lage || null, nav: daten.nav || null, titel: daten.titel || "" });
  zustand.indikatoren = daten.indikatoren || [];
  const q = (daten.nav || {}).quellen;        // die Zahl an «Quellen» auch in einem Fenster, das direkt im Fall öffnet
  if (q && typeof q.bereit === "number") zustand.quellenZahl = q;
  navStand();
  if (titel !== k.titel) pfadZeigen(adresse());
  bandKnopf();
  lageAbgleichen();
  kopfTakt();
}

function lageAbgleichen() {
  // Der Block «Lage» der Fallübersicht sagt ausgeschrieben, was das Fallband kurz sagt. Er kam mit der Ansicht, das Band wird nachgeführt (kopfTakt).
  // Ist die Lage inzwischen eine andere (Zustandsmarke, «laut Akte», nächster Schritt, Fortschritt, Hinweise), holt das Skript die Ansicht neu, an
  // derselben Stelle: Band und Block widersprechen sich nie. Was sich in derselben Lage laufend ändert (der Satz einer laufenden Ermittlung, woran ein
  // Schritt erkannt wird, die Zeit des letzten Eintrags), übernimmt es an Ort und Stelle aus dem Band: Sonst lüde die Übersicht bei jedem Schritt neu.
  // Lädt gerade eine Ansicht, gibt es nichts abzugleichen: Sie kommt ohnehin mit dem neuesten Stand
  const mitte = $("#mitte"), block = $("section.lage", mitte), band = $("#kopf .fallzeile");
  if (!block || !band || mitte.hasAttribute("aria-busy")) return;
  const text = (x) => (x ? x.textContent.replace(/\s+/g, " ").trim() : "");
  const zug = (marke, akte, wurzel, schritte) => [text(marke), akte ? "laut Akte" : "", akte && $(".zuletzt", wurzel) ? "zuletzt" : "",
    $$("[data-naechster]", wurzel).map(x => x.dataset.naechster + ":" + text(x)).join(),
    schritte.map(li => (li.classList[0] || "") + (li.hasAttribute("aria-current") ? "*" : "")).join(),
    $$(".lage-hinweis", wurzel).map(text).join("|")].join("\n");
  const akteBand = Boolean($("summary > .klein", band)), akteBlock = Boolean($(".lage-wort > .klein", block));
  if (zug($("summary > .marke", band), akteBand, band, $$("ol.schritte > li", band)) !== zug($(".lage-wort > .marke", block), akteBlock, block, $$("ol.fortschritt > li", block))) {
    laden();
    return;
  }
  const satz = $(".lage-satz", band), aussage = $(".lage-aussage", block);
  if (satz && aussage && aussage.textContent !== satz.textContent) aussage.textContent = satz.textContent;
  const woran = $$("ol.schritte > li .woran", band);
  $$("ol.fortschritt > li .woran", block).forEach((w, i) => { if (woran[i] && w.textContent !== woran[i].textContent) w.textContent = woran[i].textContent; });
  const zeitBand = $(".zuletzt", band), zeitBlock = $(".zuletzt", block);
  if (zeitBand && zeitBlock && text(zeitBand) !== text(zeitBlock)) {
    zeitBlock.replaceChildren(...Array.from(zeitBand.cloneNode(true).childNodes));
    $$("time[title]", zeitBlock).forEach(t => { t.dataset.schild = t.title; t.removeAttribute("title"); });     // wie in einrichten: Schild statt title
  }
}

function kopfTakt() {
  // Das Fallband wird geholt bei jedem Wechsel der Ansicht, nach jeder Handlung, bei neuen Einträgen der Arbeitsspur und bei geändertem Stand von Chat
  // und Rückfragen. Dazu alle 15 Sekunden, solange ein Fall offen und das Fenster zu sehen ist: So zeigt es auch, was anderswo geschah
  clearTimeout(zustand.kopf.timer);
  if (!zustand.fall || zustand.aus || document.hidden) return;
  zustand.kopf.timer = setTimeout(() => { if (zustand.fall) kopfLaden(zustand.fall).catch(kopfTakt); }, 15000);
}

function bandKnopf() {
  // Ein gefüllter Knopf je Bildschirm, oder keiner: Zeigt die Ansicht schon das Ziel des Knopfs im Fallband, fällt er weg, ebenso, wenn sie
  // denselben Knopf selbst trägt (Block «Lage» der Fallübersicht). Hat die Ansicht einen anderen gefüllten Knopf, tritt der im Band auf den zweiten Rang zurück.
  // Der Satz des Bands steht in der Fallübersicht ausgeschrieben im Block «Lage»: Dort fällt er im Band weg, die Zustandsmarke bleibt
  const satz = $("#kopf .lage-satz");
  if (satz) satz.hidden = Boolean($("#mitte section.lage"));
  const knopf = $("#kopf [data-naechster]");
  if (!knopf) return;
  knopf.hidden = zustand.ansicht === knopf.dataset.naechster || $$("#mitte [data-naechster]").some(k => k.dataset.naechster === knopf.dataset.naechster);
  knopf.classList.toggle("haupt", !$("#mitte .haupt"));
}

function bandHoehe() {
  // Das Band «lokal, Klartext» bleibt beim Rollen oben stehen. Was sonst oben klebt (Leiste der Auswahl, rechte Spalte), rückt um seine Höhe darunter
  const band = $("#mitte .klartext-band");
  $("#mitte").style.setProperty("--band-h", band ? band.offsetHeight + "px" : "0px");
}

/* ---------- Tabellen: sortieren, filtern, CSV ---------- */

function zellwert(td) {
  const roh = td.querySelector("[data-roh]");
  if (roh) { const n = Number(roh.dataset.roh); if (!Number.isNaN(n)) return n; }
  const text = td.textContent.trim();
  const zahl = Number(text.replace(/'/g, "").replace(/\s/g, ""));
  return text !== "" && !Number.isNaN(zahl) ? zahl : text.toLocaleLowerCase("de-CH");
}

function csvSicher(text) {      // eine Zelle, die mit = + - @ beginnt, hält eine Tabellenkalkulation für eine Formel
  const t = /^[=+\-@\t\r]/.test(text) ? "'" + text : text;
  return /[";\n]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t;
}

const NACHWEIS = ["Abfragezeit", "Stelle in der Rohdatei", "Werkzeug", "Datei"];        // Spalten, die belegen, woher ein Wert stammt

function nurZahl(zelle) {
  // Eine Zahl (auch 1'234 oder 12,5) oder eine Grösse, deren genauer Wert im Merkmal steht («340 KB»)
  const roh = zelle.querySelector("[data-roh]");
  return roh && zelle.children.length === 1 ? !Number.isNaN(Number(roh.dataset.roh)) && roh.dataset.roh !== "" : /^-?\d[\d'’ ]*([.,]\d+)?$/.test(zelle.textContent.trim());
}

function kuerzen(wert) {
  // Ein langer Wert in einer Tabelle steht auf einer Zeile und ist in der Mitte gekürzt: 22 Zeichen, «…», 12 Zeichen. Im Dokument bleibt er ganz:
  // Die Mitte ist nur verborgen. Filter, Sortieren, CSV und Kopieren arbeiten mit dem vollen Wert, und das Schild zeigt ihn beim Zeiger und beim Fokus
  const text = wert.textContent;
  if (wert.childElementCount || text.length <= 36) return;
  wert.replaceChildren(text.slice(0, 22), el("span", { klasse: "kurz-mitte", text: text.slice(22, -12) }), text.slice(-12));
  wert.classList.add("kurz");
  wert.dataset.schild = text;
  wert.tabIndex = 0;
}

function tabelleEinrichten(tabelle) {
  if (tabelle.dataset.fertig || tabelle.closest("[data-ohne-leiste]")) return;      // eine Tafel, die sich laufend erneuert, bekommt keine Leiste
  if (!tabelle.tHead) {     // Tabellen des Rapports haben ihre Kopfzeile als erste Zeile: Sie wird zum Tabellenkopf
    const erste = tabelle.rows[0];
    if (!erste || !Array.from(erste.cells).every(c => c.tagName === "TH")) return;
    tabelle.createTHead().append(erste);
  }
  const koerper = tabelle.tBodies[0];
  if (!koerper) return;
  tabelle.dataset.fertig = "1";
  // Jede Tabelle steht in einer Hülle, die seitlich rollen kann, wenn die Tabelle breiter ist als die Mitte (tabellenBreite). Die meisten Tabellen
  // des Rapports bringen keine mit
  if (!tabelle.closest(".tabelle-breit")) { const huelle = el("div", { klasse: "tabelle-breit" }); tabelle.before(huelle); huelle.append(tabelle); }
  const zeilen = () => Array.from(koerper.rows);
  // Spalten einordnen: Der Nachweis (wann gefragt, wo in der Rohdatei, welches Werkzeug, welche Datei) steht leiser da, aber immer sichtbar.
  // Eine Spalte, deren Zellen nur Zahlen oder Grössen sind, steht rechtsbündig
  Array.from(tabelle.tHead.rows[0].cells).forEach((th, spalte) => {
    const zellen = zeilen().map(z => z.cells[spalte]).filter(Boolean);
    const klasse = NACHWEIS.includes(th.textContent.trim()) ? "nachweis" : zellen.length && zellen.every(nurZahl) ? "zahl" : "";
    if (klasse) for (const zelle of [th, ...zellen]) zelle.classList.add(klasse);
  });
  // Kennungen brechen nie um (Stilregel zu .kennung): ein Wert in Festbreite, ein Wert aus einer Quelle, der nur aus einem Wort besteht (Adresse,
  // Prüfsumme, Transaktion), und jede Zelle, deren Text kein Leerzeichen hat (Beleg, Port, Block). Was länger ist als 36 Zeichen, wird in der Mitte gekürzt
  for (const wert of $$("td .mono, td .w", tabelle)) {
    if (!wert.classList.contains("mono") && /\s/.test(wert.textContent.trim())) continue;
    wert.classList.add("kennung");
    kuerzen(wert);
  }
  for (const td of $$("td", tabelle)) {
    const text = td.textContent.trim();
    if (!text || /\s/.test(text) || $("div, p, br, ul, ol", td)) continue;       // zwei Angaben untereinander sind keine Kennung
    td.classList.add("kennung");
    if (!td.childElementCount) kuerzen(td);
  }
  for (const z of zeilen()) {
    // Führt die erste Zelle mit genau einem Verweis in die Oberfläche, ist die ganze Zeile sein Ziel für die Maus. Für die Tastatur bleibt es der Verweis
    const verweise = z.cells[0] ? $$("a", z.cells[0]) : [];
    if (verweise.length !== 1 || !(verweise[0].getAttribute("href") || "").startsWith("#/")) continue;
    z.classList.add("zeile-ziel");
    z.addEventListener("click", (e) => {
      if (e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || e.target.closest("a, button, input, select, textarea, label, summary, .hilfe") || String(getSelection())) return;
      location.hash = verweise[0].getAttribute("href");
    });
  }
  const leiste = el("div", { klasse: "tabellenleiste nicht-drucken" });
  const zahl = el("span", { klasse: "klein" });
  const feld = el("input", { type: "search", placeholder: "Tabelle filtern", "aria-label": "Tabelle filtern: " + (tabelle.dataset.name || "") });
  const csv = el("button", { type: "button", klasse: "leise", text: "CSV" });
  const zaehlen = () => { const sichtbar = zeilen().filter(z => !z.hidden).length; zahl.textContent = `${sichtbar} von ${zeilen().length} Zeilen`; };
  // Eine Zeile steht da, wenn sie zum Text im Filterfeld passt und zum Filter nach einer Spalte (spaltenfilterEinrichten setzt ihn als tabelle.spaltenWahl)
  tabelle.filtern = () => {
    const q = feld.value.trim().toLocaleLowerCase("de-CH"), wahl = tabelle.spaltenWahl;
    for (const z of zeilen()) z.hidden = (q !== "" && !z.textContent.toLocaleLowerCase("de-CH").includes(q)) || Boolean(wahl && !wahl(z));
    zaehlen();
  };
  feld.addEventListener("input", tabelle.filtern);
  csv.addEventListener("click", () => {
    const text = (zelle) => { const k = zelle.cloneNode(true); k.querySelectorAll(".hilfe, .nicht-csv, summary").forEach(x => x.remove()); return k.textContent.replace(/\s+/g, " ").trim(); };
    // Ein weiches Trennzeichen in einem Kopf (seiten.indikatoren_seite: «Protokoll&shy;einträge», nur für den Druck) kommt nicht in die Datei. Die Zellen
    // bleiben, wie die Quelle sie lieferte
    const kopf = Array.from(tabelle.tHead.rows[0].cells).map(th => text(th).replace(/\u00ad/g, ""));
    const inhalt = [kopf].concat(zeilen().filter(z => !z.hidden).map(z => Array.from(z.cells).map(text)));
    dateiGeben(((zustand.fall ? zustand.fall + "_" : "") + (tabelle.dataset.name || "tabelle")).replace(/[^\w.-]+/g, "_") + ".csv",
      "﻿" + inhalt.map(z => z.map(csvSicher).join(";")).join("\r\n"), "text/csv;charset=utf-8");
  });
  // Auf einem Bildschirm mit echten Angaben (Band «lokal, Klartext») bekommt keine Tabelle den Knopf «CSV»: Die Datei läge im Ordner für
  // Downloads, ausserhalb der geschützten Ablage. Bis zum 23.11.2026 liess sich so die Tabelle «Angaben und Platzhalter» speichern
  const klartext = Boolean(tabelle.closest("#mitte") && $("#mitte .klartext-band"));
  // Dazu die zweite Sicherung: Der Server kennzeichnet die zwei Tabellen mit echten Angaben selbst (data-ohne-csv), unabhängig vom Band
  const ohneCsv = tabelle.hasAttribute("data-ohne-csv");
  if (ohneCsv) leiste.append(feld, zahl);
  else leiste.append(feld, ...(klartext ? [] : [csv]), zahl);
  // Die Leiste mit Filter und Zähler steht erst ab neun Zeilen über der Tabelle. Darunter bleibt ein leises «CSV» am Fuss. Sortieren geht immer.
  // Wo über der Tabelle nur ein Filter nach einer Spalte stehen soll (die Treffer der Suche: Das Feld der Suche ist ihr Filter), bleibt es beim «CSV» am Fuss
  const huelle = tabelle.closest(".tabelle-breit") || tabelle;
  if (zeilen().length >= 9 && !tabelle.closest("[data-nur-spaltenfilter]")) huelle.before(leiste);
  else if (!ohneCsv && !klartext) huelle.after(el("p", { klasse: "tabellenfuss nicht-drucken" }, csv));
  Array.from(tabelle.tHead.rows[0].cells).forEach((th, spalte) => {
    if (th.querySelector("input")) return;        // die Spalte mit den Haken zum Auswählen sortiert nicht
    // Eine Spalte ohne Überschrift (die Knöpfe unter «Angaben und Platzhalter») auch nicht: Ihr Knopf war leer, 0 px breit und trotzdem ein Ziel der
    // Tabulatortaste, ein Fokus ohne sichtbaren Ort (gemessen am 01.12.2026, schon vor Schritt B3)
    if (!th.textContent.trim()) return;
    const knopf = el("button", { type: "button", klasse: "sortieren", title: "Nach dieser Spalte sortieren" });
    while (th.firstChild) knopf.append(th.firstChild);
    th.append(knopf);
    knopf.addEventListener("click", () => {
      const ab = th.getAttribute("aria-sort") === "ascending";
      for (const andere of tabelle.tHead.rows[0].cells) andere.removeAttribute("aria-sort");
      th.setAttribute("aria-sort", ab ? "descending" : "ascending");
      const sortiert = zeilen().sort((x, y) => {
        const a = zellwert(x.cells[spalte]), b = zellwert(y.cells[spalte]);
        const v = typeof a === "number" && typeof b === "number" ? a - b : String(a).localeCompare(String(b), "de-CH", { numeric: true });
        return ab ? -v : v;
      });
      koerper.append(...sortiert);
    });
  });
  zaehlen();
}

function tabellenBreite(wurzel = $("#mitte")) {
  // Eine Tabelle, die trotz gekürzter Werte breiter ist als die Mitte, rollt für sich seitlich (erste Spalte bleibt stehen): Sonst rollte die ganze Ansicht
  // quer, oder die Kennungen brächen um. Gemessen nach dem Einsetzen, bei geänderter Fenstergrösse und wenn das Fach auf- oder zugeht
  const huellen = $$(".tabelle-breit", wurzel).filter(h => !h.closest("[hidden]"));
  huellen.forEach(h => h.classList.remove("rollt"));
  const breit = huellen.filter(h => { const t = $("table", h); return t && t.offsetWidth > h.clientWidth + 1; });
  breit.forEach(h => h.classList.add("rollt"));
  // Wie breit die stehende erste Spalte ist: So weit hält die Hülle links frei, wenn der Browser ein Ziel hineinrollt (Stilregel .tabelle-breit.rollt)
  for (const h of breit) { const erste = ($("table", h).rows[0] || { cells: [] }).cells[0]; h.style.setProperty("--erste-spalte", (erste ? erste.offsetWidth : 0) + "px"); }
}

function fokusFrei(e) {
  // Ein Ziel mit Fokus in der Mitte liegt nie unter etwas, das klebt: unter der stehenden ersten Spalte einer Tabelle, die seitlich rollt, oder (rückwärts
  // mit Umschalt+Tab) unter einem Tabellenkopf oder einer Filterleiste, die oben klebt. Der Browser rollt ein Ziel nur, wenn es aus der rollenden Fläche
  // ragt, nicht wenn etwas Klebendes darüber liegt. Dann rollt die Hülle zurück, bis das Ziel rechts neben der Spalte steht, oder die Mitte, bis es unter
  // dem Kopf steht, je mit 8 px für den Rahmen. Geprüft gleich beim Fokus und nochmals vor dem nächsten Bild, nachdem der Browser selbst gerollt hat.
  // Bis zum 30.11.2026 lagen die Spalte über Zellen der Abdeckung und über Werten im Datenblatt, die Köpfe über Belegen, die den Fokus hatten
  const ziel = e.target instanceof Element ? e.target : null, mitte = $("#mitte");
  if (!ziel || ziel === mitte || !mitte.contains(ziel)) return;
  const freilegen = () => {
    if (document.activeElement !== ziel) return;
    // seitlich: Das Ziel steht rechts neben der ersten Spalte, auch wenn es zuvor ganz links ausserhalb der Hülle lag
    const huelle = ziel.closest(".tabelle-breit.rollt"), zelle = ziel.closest("td, th"), erste = zelle && zelle.parentElement.cells[0];
    if (huelle && zelle && zelle !== erste && getComputedStyle(erste).position === "sticky") {
      const fehlt = erste.getBoundingClientRect().right + 8 - ziel.getBoundingClientRect().left;
      if (fehlt > 0) huelle.scrollLeft -= fehlt;
    }
    // oben: Was an der linken oberen Ecke des Ziels liegt (im sichtbaren Teil der Mitte gesucht), darf nicht kleben
    const r = ziel.getBoundingClientRect(), m = mitte.getBoundingClientRect();
    const oben = document.elementFromPoint(Math.min(Math.max(r.left, m.left) + 8, r.right - 1), r.top + Math.min(r.height / 2, 8));
    if (!oben || ziel.contains(oben) || oben.contains(ziel)) return;
    let kleber = oben;
    while (kleber && kleber !== mitte && getComputedStyle(kleber).position !== "sticky") kleber = kleber.parentElement;
    if (!kleber || kleber === mitte || !mitte.contains(kleber) || kleber === erste) return;
    const k = kleber.getBoundingClientRect(), huelleOben = kleber.parentElement;
    // unten: Der Fuss der rechten Spalte von «Pseudonymisieren» klebt unten in ihr. Dann rollt die Spalte, bis das Ziel über ihm steht
    if (getComputedStyle(kleber).bottom !== "auto" && huelleOben.scrollHeight > huelleOben.clientHeight) { if (r.bottom > k.top) huelleOben.scrollTop += r.bottom + 8 - k.top; return; }
    if (k.bottom > r.top) mitte.scrollTop -= k.bottom + 8 - r.top;
  };
  freilegen();
  requestAnimationFrame(freilegen);
}

/* ---------- Filter nach einer Spalte: über den Indikatoren nach Bewertung, über den Treffern der Suche nach «Wo» ----------
   Der Server nennt die Spalte (seiten.spaltenfilter, data-spaltenfilter). Das Skript zählt ihre Werte, in der Reihenfolge, in der sie zuerst vorkommen,
   und setzt je Wert einen Knopf mit der Zahl, davor «alle». Gilt ein Wert, stehen nur seine Zeilen da. Mit dem Filterfeld der Tabelle zusammen gilt
   beides (tabelle.filtern). Gedrückt heisst umgekehrt (Tinte), wie jeder Filter. Bei weniger als zwei Werten gibt es nichts zu wählen */

function spaltenfilterEinrichten(wurzel) {
  for (const bereich of $$("[data-spaltenfilter]", wurzel)) {
    const tabelle = $("table", bereich);
    if (!tabelle || !tabelle.tHead || !tabelle.tBodies[0] || bereich.dataset.fertig) continue;
    const koepfe = Array.from(tabelle.tHead.rows[0].cells).map(th => th.textContent.replace(/\s+/g, " ").trim());
    const spalte = koepfe.indexOf(bereich.dataset.spaltenfilter);
    if (spalte < 0) continue;
    const wert = (z) => (z.cells[spalte] ? z.cells[spalte].textContent.replace(/\s+/g, " ").trim() : "");
    const zahlen = new Map();
    for (const z of tabelle.tBodies[0].rows) zahlen.set(wert(z), (zahlen.get(wert(z)) || 0) + 1);
    if (zahlen.size < 2) continue;
    bereich.dataset.fertig = "1";
    const gruppe = el("div", { klasse: "spaltenfilter nicht-drucken", role: "group", "aria-label": "Nach " + bereich.dataset.spaltenfilter + " filtern" });
    const knoepfe = [];
    const waehlen = (w) => {
      tabelle.spaltenWahl = w === null ? null : (z) => wert(z) === w;
      knoepfe.forEach(([k, kw]) => k.setAttribute("aria-pressed", String(kw === w)));
      if (tabelle.filtern) tabelle.filtern();
      else for (const z of tabelle.tBodies[0].rows) z.hidden = Boolean(tabelle.spaltenWahl && !tabelle.spaltenWahl(z));
      tabellenBreite();
    };
    for (const [w, n] of [[null, tabelle.tBodies[0].rows.length], ...zahlen]) {
      const k = el("button", { type: "button", "aria-pressed": String(w === null) }, (w === null ? "alle" : w) + " ", el("span", { klasse: "filter-zahl", text: String(n) }));
      k.addEventListener("click", () => waehlen(w));
      knoepfe.push([k, w]);
      gruppe.append(k);
    }
    // vor der Tabellenleiste, sonst vor der Hülle der Tabelle
    const huelle = tabelle.closest(".tabelle-breit") || tabelle, leiste = huelle.previousElementSibling;
    (leiste && leiste.classList.contains("tabellenleiste") ? leiste : huelle).before(gruppe);
  }
}

/* ---------- Datenblatt: Sprungmarken zu den Abschnitten ----------
   Gebaut aus den h2 nach dem Kern (seiten.blatt_kern). Ein Knopf rollt an den Abschnitt und setzt den Fokus auf seine Überschrift. Die Adresse bleibt,
   wie sie ist: Im Hash stehen die Ansichten. Vor einem Abschnitt ohne Angabe steht «○» (nichts da), das Schild sagt «keine Angabe» */

function blattEinrichten(wurzel) {
  const kern = $(".blatt-kern", wurzel);
  if (!kern || (kern.nextElementSibling && kern.nextElementSibling.classList.contains("blatt-sprung"))) return;
  const titel = $$("h2", wurzel).filter(h => !kern.contains(h));
  if (titel.length < 2) return;
  const liste = el("ul");
  for (const h of titel) {
    const leer = Boolean(h.parentElement.classList.contains("abschnitt-leer"));
    const knopf = el("button", { type: "button", klasse: "verweis" }, h.textContent.replace(/\s+/g, " ").trim());
    if (leer) {
      knopf.prepend(el("span", { klasse: "sprung-leer", "aria-hidden": "true", text: "○ " }));
      knopf.setAttribute("aria-description", "keine Angabe");
      knopf.dataset.schild = "keine Angabe";
    }
    knopf.addEventListener("click", () => { h.tabIndex = -1; h.scrollIntoView({ block: "start" }); h.focus({ preventScroll: true }); });
    liste.append(el("li", {}, knopf));
  }
  kern.after(el("nav", { klasse: "blatt-sprung nicht-drucken", "aria-label": "Abschnitte dieses Datenblatts" }, liste));
}

/* ---------- Was jede Ansicht bekommt ---------- */

function einrichten(wurzel, a) {
  $$("table", wurzel).forEach(tabelleEinrichten);       // jede Tabelle: sortieren, filtern, CSV
  spaltenfilterEinrichten(wurzel);
  blattEinrichten(wurzel);
  for (const h of $$(".hilfe", wurzel)) {       // das Hilfezeichen «?»: mit der Maus und mit Eingabe oder Leertaste
    const zeigen = () => { h.classList.toggle("offen"); h.dataset.text = h.getAttribute("title"); };
    h.addEventListener("click", zeigen);
    h.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); zeigen(); } });
  }
  const form = $(".suchform", wurzel);
  if (form) form.addEventListener("submit", (e) => { e.preventDefault(); location.hash = weg("fall", a.fall, "suche", $("#suchfeld").value.trim()); });
  falldbEinrichten(wurzel);
  // Ein Knopf, der an eine Stelle derselben Ansicht führt (Kachel «Quellen genutzt», «Offene Punkte»): Er rollt hin, setzt den Fokus dorthin
  // und lässt die Adresse, wie sie ist. Im Hash stehen die Ansichten
  for (const k of $$("button[data-sprung]", wurzel)) {
    k.addEventListener("click", () => {
      const ziel = $$("[data-sprungziel]", wurzel).find(z => z.dataset.sprungziel === k.dataset.sprung);
      if (!ziel) return;
      ziel.tabIndex = -1;
      ziel.scrollIntoView({ block: "start" });
      ziel.focus({ preventScroll: true });
    });
  }
  // Wo ein Wert in der Rohdatei steht und was eine Zeit im Original war, zeigt das Schild beim Zeiger
  $$("[data-stelle]", wurzel).forEach(w => { if (!w.dataset.schild) w.dataset.schild = "Stelle in der Rohdatei: " + (w.dataset.stelle || "(die ganze Antwort)"); });
  $$("time[title]", wurzel).forEach(t => { t.dataset.schild = t.title; t.removeAttribute("title"); });
  const rapport = $(".rapport", wurzel);
  if (rapport) rapportEinrichten(rapport, a);
}

/* ---------- Arbeitsspur: das Abfrageprotokoll, laufend nachgeführt. Sie steht im Fach, hinter dem Knopf «Arbeitsspur» der Kopfzeile ---------- */

const SPUR_FILTER = [["abfrage", "Abfragen"], ["kein_treffer", "kein Treffer"], ["fehlschlag", "Fehlschläge"], ["auswertung", "Auswertungen"], ["freigabe", "Freigaben"]];

function spurNeu(fall) {
  clearTimeout(zustand.spurTimer);
  zustand.spurStand = 0; zustand.spurFall = fall; zustand.spurAnzahl = null; zustand.fachNeu = 0;
  const spur = $("#spur");
  spur.replaceChildren();
  if (!fall) return;
  const filter = el("div", { klasse: "spurfilter", role: "group", "aria-label": "Arbeitsspur filtern" });
  for (const [name, text] of SPUR_FILTER) {
    const knopf = el("button", { type: "button", "aria-pressed": "false", text });
    knopf.addEventListener("click", () => {
      if (zustand.spurFilter.has(name)) zustand.spurFilter.delete(name); else zustand.spurFilter.add(name);
      knopf.setAttribute("aria-pressed", String(zustand.spurFilter.has(name)));
      spurFiltern();
    });
    knopf.setAttribute("aria-pressed", String(zustand.spurFilter.has(name)));
    filter.append(knopf);
  }
  spur.append(filter, el("ol", { id: "spurliste", "aria-live": "polite" }), el("div", { id: "spurfuss", klasse: "klein" }));
  spurHolen();
}

function spurFiltern() {
  const f = zustand.spurFilter;
  for (const li of $$("#spurliste li")) li.hidden = f.size > 0 && !Array.from(f).some(name => li.dataset.klassen.split(" ").includes(name));
}

async function belegeNachfuehren() {
  // «Belege» zeigt jeden Eintrag des Protokolls. Kommen während einer Ermittlung neue dazu, holt das Skript die Ansicht an derselben Adresse neu: Zahl,
  // Kette und Tabelle stimmen dann wieder mit der Leiste überein. Was jemand in der Tabelle eingestellt hat (Filter, Sortierung, Fokus im Filterfeld)
  // und wie weit er gerollt hat, gilt danach wie vorher. Bis zum 30.11.2026 blieb die Ansicht auf dem Stand beim Öffnen
  const mitte = $("#mitte"), hash = location.hash;
  const alt = $('table[data-name="Belege"]', mitte), feld = $(".tabellenleiste input", mitte);
  const fokus = Boolean(feld) && document.activeElement === feld;
  const koepfe = alt && alt.tHead ? Array.from(alt.tHead.rows[0].cells) : [];
  const spalte = koepfe.findIndex(th => th.hasAttribute("aria-sort"));
  const richtung = spalte >= 0 ? koepfe[spalte].getAttribute("aria-sort") : "";
  const roll = mitte.scrollTop;
  await laden();
  if (location.hash !== hash || zustand.ansicht !== "belege") return;       // inzwischen eine andere Ansicht
  const filter = feld ? feld.value : "";        // das alte Feld behält, was bis zum Ersetzen getippt wurde
  const neu = $('table[data-name="Belege"]', mitte), neuesFeld = $(".tabellenleiste input", mitte);
  if (neu && spalte >= 0 && neu.tHead && neu.tHead.rows[0].cells[spalte]) {
    const knopf = $(".sortieren", neu.tHead.rows[0].cells[spalte]);      // ein Klick sortiert aufsteigend, der zweite absteigend
    if (knopf) { knopf.click(); if (richtung === "descending") knopf.click(); }
  }
  if (neuesFeld && filter) { neuesFeld.value = filter; neuesFeld.dispatchEvent(new Event("input")); }
  if (neuesFeld && fokus) neuesFeld.focus({ preventScroll: true });
  mitte.scrollTop = roll;
}

function spurPause() {
  // Alle drei Sekunden, wo jemand der Ermittlung zusieht: das Fach offen auf «Arbeitsspur», die Ansicht «Ermittlung» oder «Belege», oder die Lage «läuft».
  // Sonst alle zehn: Die Zahl am Knopf und das Fallband bleiben auch dann auf dem Stand
  const lage = zustand.kopf.lage;
  return fachOffen() === "spur" || ["ermittlung", "belege"].includes(zustand.ansicht) || (lage && lage.stufe === "laeuft") ? 3000 : 10000;
}

async function spurHolen() {
  const fall = zustand.spurFall;
  clearTimeout(zustand.spurTimer);
  if (!fall || zustand.aus) return;
  if (document.hidden || zustand.spurHolt) return;       // im Hintergrund ruht der Abruf (sichtbarkeitGeaendert nimmt ihn wieder auf), und nie laufen zwei zugleich
  zustand.spurHolt = true;
  try {
    const erster = zustand.spurStand === 0;
    const daten = await holen(`/api/fall/${encodeURIComponent(fall)}/spur?ab=${zustand.spurStand}`);
    const liste = $("#spurliste");
    if (fall === zustand.spurFall && liste) {
      for (const e of daten.eintraege) {
        const klassen = [e.klasse].concat(e.freigabe || e.ergebnis === "abgelehnt" ? ["freigabe"] : []);
        const zeit = e.zeit_anzeige || "";       // Zeitzone des Arbeitsplatzes, vom Server gerechnet
        const art = e.art_wort || "passiv";      // das Wort kommt vom Server (tools/ui/daten.py), wie Zeichen und Farbe des Ergebnisses
        // Zwei Zeilen je Eintrag: oben Zeichen, Quelle und das Ziel auf einer Zeile (ganz im Schild), unten leise Beleg, Zeit und die Art, wenn sie nicht «passiv» ist
        const oben = el("div", { klasse: "spurtext" }, el("span", { klasse: "z-" + (e.farbe || "kritisch"), text: (e.zeichen || "?") + " " }),
          el("b", { text: e.quelle || "" }), el("span", { klasse: "mono spurziel", text: e.ziel || "", "data-schild": e.ziel || "" }));
        const unten = el("div", { klasse: "spurkopf" }, el("a", { href: weg("fall", fall, "beleg", e.id), text: e.id }),
          el("time", { text: zeit, "data-schild": (e.zeit || "") + " (UTC)" }));
        if (art !== "passiv") unten.append(el("span", { klasse: "marke", text: art }));
        const li = el("li", { "data-klassen": klassen.join(" ") }, oben, unten);
        if (e.aus_cache) li.append(el("div", { klasse: "klein", text: `aus dem Fall-Cache (${e.aus_cache})` }));
        if (e.fehler) li.append(el("div", { klasse: "klein", text: e.fehler }));
        liste.prepend(li);
      }
      zustand.spurAnzahl = daten.anzahl;
      if (daten.eintraege.length) {
        zustand.spurStand = daten.anzahl;
        spurFiltern();
        // Das Fach öffnet sich nie von selbst: Was dazukam, während es zu war, steht als Zahl am Knopf
        if (!erster && fachOffen() !== "spur") zustand.fachNeu += daten.eintraege.length;
        // Steht die Ansicht «Belege» offen, kommt sie mit den neuen Einträgen neu (und mit ihr das Fallband). Sonst nur das Fallband
        if (zustand.fall === fall && !erster) (zustand.ansicht === "belege" ? belegeNachfuehren() : kopfLaden(fall)).catch(() => {});
      }
      fachKnoepfe();
      const fuss = $("#spurfuss");
      fuss.replaceChildren(el("span", { text: `${daten.anzahl} Einträge · ` }),
        el("span", { klasse: daten.kette_ok ? "z-gut" : "z-kritisch", text: daten.kette_ok ? "✓ Kette unversehrt" : "✕ Kette gebrochen: " + (daten.kette_fehler[0] || "") }));
      for (const f of daten.freigaben) fuss.append(el("div", { text: `Freigabe «${f.anzeige || f.name}»: erteilt durch ${f.durch}` }));
      // Der Weg zur ganzen Liste: die Ansicht «Belege», mit allem, was die Arbeitsspur zeigt, auch ohne Rohdatei
      fuss.append(el("div", {}, el("a", { href: weg("fall", fall, "belege"), text: "Alle Belege" })));
    }
  } catch (e) {
    const fuss = $("#spurfuss");
    if (fuss) fuss.textContent = "Die Arbeitsspur ist nicht erreichbar. Läuft die Oberfläche noch? " + e.message;
  }
  zustand.spurHolt = false;
  if (fall !== zustand.spurFall) return spurHolen();        // inzwischen ist ein anderer Fall offen: gleich für ihn holen
  clearTimeout(zustand.spurTimer);
  zustand.spurTimer = setTimeout(spurHolen, spurPause());
}

/* ---------- Rapport: filtern, aufklappen, Graf, Zeitachse, Geldfluss ---------- */

function auswahl(titel, werte) {
  const wahl = el("select", { "aria-label": titel });
  wahl.append(el("option", { value: "", text: titel + ": alle" }));
  for (const [wert, text] of werte) wahl.append(el("option", { value: wert, text }));
  return wahl;
}

function rapportEinrichten(rapport, a) {
  const fall = rapport.dataset.fall;
  const karten = $$(".karte[data-sicherheit]", rapport);
  if (karten.length) {
    const einzig = (name) => Array.from(new Set(karten.flatMap(k => k.dataset[name].split(" ").filter(Boolean)))).sort();
    const s = auswahl("Sicherheit", [["hoch", "hoch"], ["mittel", "mittel"], ["tief", "tief"]]);
    const art = auswahl("Art", [["feststellung", "Feststellung"], ["bewertung", "Bewertung"], ["hypothese", "Hypothese"]]);
    const ind = auswahl("Indikator", einzig("indikatoren").map(i => [i, i]));
    const wer = auswahl("Analyst", einzig("analysten").map(i => [i, i]));
    const zahl = el("span", { klasse: "klein" });
    const filtern = () => {
      let n = 0;
      for (const k of karten) {
        const zeigen = (!s.value || k.dataset.sicherheit === s.value) && (!art.value || k.dataset.art === art.value)
          && (!ind.value || k.dataset.indikatoren.split(" ").includes(ind.value)) && (!wer.value || k.dataset.analysten.split(" ").includes(wer.value));
        k.hidden = !zeigen; n += zeigen ? 1 : 0;
      }
      zahl.textContent = `${n} von ${karten.length} Befunden`;
    };
    const leiste = el("div", { klasse: "filterleiste nicht-drucken", role: "group", "aria-label": "Befunde filtern" }, s, art, ind, wer, zahl);
    [s, art, ind, wer].forEach(w => w.addEventListener("change", filtern));
    // Die Filterleiste klebt oben, solange Befunde im Bild sind: Sie steht mit den Karten in einem eigenen Block, und nur in ihm klebt sie.
    // Der Block umfasst die Karten und was zwischen ihnen steht, in derselben Reihenfolge: Am Rapport ändert sich kein Wort
    const geschwister = karten.every(k => k.parentElement === karten[0].parentElement);
    if (geschwister) {
      const block = el("div", { klasse: "befunde-block" });
      karten[0].before(block);
      const letzte = karten[karten.length - 1];
      block.append(leiste);
      for (let x = karten[0]; x;) { const weiter = x === letzte ? null : x.nextElementSibling; block.append(x); x = weiter; }
    } else karten[0].before(leiste);
    filtern();
    for (const k of karten) {       // Befund aufklappen bis zum Beleg und zur Rohdatei
      const belege = k.dataset.belege.split(" ").filter(Boolean);
      if (!belege.length) continue;
      const auf = el("details", { klasse: "belege nicht-drucken" }, el("summary", { text: `Belege und Rohdateien (${belege.length})` }));
      const liste = el("ul");
      for (const b of belege) liste.append(el("li", {}, el("a", { href: weg("fall", fall, "beleg", b), text: `${b}: was die Quelle sagt` }), document.createTextNode(" · "),
        el("a", { href: weg("fall", fall, "roh", b), text: "Rohdatei" })));
      auf.append(liste);
      k.append(auf);
      if (k.dataset.analysten) k.append(el("p", { klasse: "klein nicht-drucken", text: "Abfragen durch: " + k.dataset.analysten.split(" ").join(", ") }));
    }
  }
  // Der Graf hat je Gruppe (und je Teil einer grossen Gruppe) ein eigenes Bild: jedes lässt sich für sich bedienen
  for (const graf of $$('svg[aria-label="Beziehungsgraf der Indikatoren"]', rapport)) grafEinrichten(graf, fall);
  const fluss = $('svg[aria-label="Geldfluss vom Start zu den Enden"]', rapport);
  if (fluss) flussEinrichten(fluss, fall, JSON.parse(rapport.dataset.fluesse || "[]"));
  const achse = $("ol.zeitachse", rapport);
  if (achse) zeitachseEinrichten(achse, JSON.parse(rapport.dataset.zeitachse || "[]"));
  sprunglisteBauen(rapport);
}

/* ---------- «Auf dieser Seite»: die Abschnitte des Rapports als Sprungliste ----------
   Gebaut aus seinen h2. Ein Eintrag rollt die Mitte an den Abschnitt und setzt den Fokus auf seine Überschrift. Die Adresse bleibt, wie sie ist:
   Im Hash stehen die Ansichten. Ist die Hülle breit genug (Fenster ab 1280 px, Fach zu), steht die Liste rechts neben dem Text und läuft mit,
   sonst zugeklappt am Anfang des Rapports. Wer sie selbst auf- oder zuklappt, dessen Wahl gilt, bis die Breite die Schwelle kreuzt */

const SPRUNG_FENSTER = 1280, SPRUNG_HUELLE = 960;
let sprungBeobachter = null;

function sprunglisteBauen(rapport) {
  const rahmen = rapport.closest(".rapport-rahmen"), titel = $$("h2", rapport);
  if (sprungBeobachter) { sprungBeobachter.disconnect(); sprungBeobachter = null; }
  if (!rahmen || titel.length < 2) return;
  const liste = el("ol");
  for (const h of titel) {
    const knopf = el("button", { type: "button", klasse: "verweis", text: h.textContent.replace(/\s+/g, " ").trim() });
    knopf.addEventListener("click", () => { h.tabIndex = -1; h.scrollIntoView({ block: "start" }); h.focus({ preventScroll: true }); sprunglisteNachfuehren(); });
    liste.append(el("li", {}, knopf));
  }
  const feld = el("details", { klasse: "sprungliste nicht-drucken" }, el("summary", { text: "Auf dieser Seite" }), el("nav", { "aria-label": "Auf dieser Seite" }, liste));
  feld.titel = titel;
  rahmen.prepend(feld);
  let seitlich = null;
  const messen = () => {
    const jetzt = innerWidth >= SPRUNG_FENSTER && rahmen.clientWidth >= SPRUNG_HUELLE;
    if (jetzt === seitlich) return;
    seitlich = jetzt;
    rahmen.classList.toggle("seitlich", jetzt);
    feld.open = jetzt;
  };
  messen();
  if (window.ResizeObserver) { sprungBeobachter = new ResizeObserver(messen); sprungBeobachter.observe(rahmen); }
  sprunglisteNachfuehren();
}

function sprunglisteNachfuehren() {
  // Der Abschnitt, in dem man liest: die letzte Überschrift, die oben aus der Mitte hinausgerollt ist oder knapp darunter steht. Er ist ein Ort,
  // keine Handlung: Tinte und Strich, nicht Blau (aria-current)
  const feld = $("#mitte .sprungliste");
  if (!feld || !feld.titel) return;
  const oben = $("#mitte").getBoundingClientRect().top + 96;
  let hier = 0;
  feld.titel.forEach((h, i) => { if (h.getBoundingClientRect().top <= oben) hier = i; });
  $$("button", feld).forEach((k, i) => { if (i === hier) k.setAttribute("aria-current", "location"); else k.removeAttribute("aria-current"); });
}

const ZUG_AB = 4;       // Pixel: Ab so viel Bewegung mit gedrückter Taste verschiebt der Zeiger das Bild, darunter ist es ein Klick

function schwenkbar(svg, leiste) {
  const start = svg.getAttribute("viewBox").split(/\s+/).map(Number);
  let box = start.slice();
  const setzen = () => svg.setAttribute("viewBox", box.join(" "));
  const zoom = (faktor) => { const b = box[2] * faktor, h = box[3] * faktor; box = [box[0] + (box[2] - b) / 2, box[1] + (box[3] - h) / 2, b, h]; setzen(); };
  const knopf = (text, titel, tun) => { const k = el("button", { type: "button", title: titel, "aria-label": titel, text }); k.addEventListener("click", tun); leiste.append(k); };
  knopf("+", "Vergrössern", () => zoom(0.8)); knopf("−", "Verkleinern", () => zoom(1.25));
  knopf("←", "Nach links", () => { box[0] -= box[2] * 0.15; setzen(); }); knopf("→", "Nach rechts", () => { box[0] += box[2] * 0.15; setzen(); });
  knopf("↑", "Nach oben", () => { box[1] -= box[3] * 0.15; setzen(); }); knopf("↓", "Nach unten", () => { box[1] += box[3] * 0.15; setzen(); });
  knopf("Ganz", "Ganzes Bild zeigen", () => { box = start.slice(); setzen(); });
  // Den Zeiger übernimmt das Bild erst, wenn er sich bewegt. Übernähme es ihn schon beim Drücken, ginge auch ein Klick ohne Bewegung an das
  // Bild und nie an den Knoten darunter: Bis zum 30.11.2026 öffnete ein Mausklick auf eine Karte deshalb kein Datenblatt, nur Enter tat es
  let zug = null, gezogen = false;
  svg.style.cursor = "grab";
  svg.addEventListener("pointerdown", (e) => { zug = { x: e.clientX, y: e.clientY, box: box.slice(), id: e.pointerId, fest: false }; gezogen = false; });
  svg.addEventListener("pointermove", (e) => {
    if (!zug || e.pointerId !== zug.id) return;
    if (!e.buttons) { zug = null; return; }        // losgelassen, ohne dass das Bild es erfahren hat (ausserhalb, vor dem ersten Zug)
    if (!zug.fest) {
      if (Math.hypot(e.clientX - zug.x, e.clientY - zug.y) < ZUG_AB) return;
      zug.fest = true; gezogen = true;
      try { svg.setPointerCapture(e.pointerId); } catch (_) { /* Zeiger schon fort: Das Bild folgt ihm trotzdem, solange er darüber ist */ }
    }
    const mass = box[2] / svg.clientWidth;
    box[0] = zug.box[0] - (e.clientX - zug.x) * mass; box[1] = zug.box[1] - (e.clientY - zug.y) * mass; setzen();
  });
  const loslassen = () => { zug = null; };
  svg.addEventListener("pointerup", loslassen); svg.addEventListener("pointercancel", loslassen);
  // Wer gezogen hat, wollte verschieben: Der Klick am Ende eines Zugs öffnet kein Datenblatt, auch wenn er über einem Knoten endet
  svg.addEventListener("click", (e) => { if (gezogen) { gezogen = false; e.stopPropagation(); e.preventDefault(); } }, true);
  svg.addEventListener("wheel", (e) => { if (e.ctrlKey || e.metaKey) { e.preventDefault(); zoom(e.deltaY < 0 ? 0.9 : 1.1); } }, { passive: false });
}

function grafEinrichten(svg, fall) {
  const leiste = el("div", { klasse: "bildleiste nicht-drucken", role: "group", "aria-label": "Beziehungsgraf bedienen" });
  svg.before(leiste);
  schwenkbar(svg, leiste);
  // Knoten sind die Gruppen mit der Klasse «knoten» (auch die Einträge einer Sammelkarte), Linien und ihre Beschriftungen
  // tragen in data-ids die Indikatoren, die sie verbinden. Anschlusskarten (Indikator aus einem anderen Teil) sind keine Knoten.
  // Eine Linie zu einer Sammelkarte (oder zu einer Anschlusskarte für mehrere) nennt in data-nabe den Indikator am anderen
  // Ende: Sie verschwindet erst, wenn er oder alle Einträge ausgeblendet sind, nicht schon mit einem einzelnen Eintrag.
  const gruppen = $$("g", svg).map(g => ({ g, titel: (g.querySelector(":scope > title") || {}).textContent || "" }));
  const knoten = gruppen.filter(x => x.g.classList.contains("knoten") && /^I-\d+ · /.test(x.titel));
  const kanten = gruppen.filter(x => x.g.dataset.ids);
  const aus = new Set();
  const verdeckt = (g) => {
    const ids = g.dataset.ids.split(" "), nabe = g.dataset.nabe;
    if (!nabe) return ids.some(i => aus.has(i));
    return aus.has(nabe) || ids.filter(i => i !== nabe).every(i => aus.has(i));
  };
  const zeigen = () => {
    for (const k of knoten) k.g.style.display = aus.has(k.titel.split(" ")[0]) ? "none" : "";
    for (const k of kanten) k.g.style.display = verdeckt(k.g) ? "none" : "";
  };
  const wahl = el("details", { klasse: "ausblenden" }, el("summary", { text: "Teile ausblenden" }));
  for (const k of knoten) {
    const id = k.titel.split(" ")[0];
    const haken = el("input", { type: "checkbox", checked: "" });
    haken.addEventListener("change", () => { if (haken.checked) aus.delete(id); else aus.add(id); zeigen(); });
    wahl.append(el("label", {}, haken, document.createTextNode(" " + k.titel)));
    k.g.style.cursor = "pointer"; k.g.setAttribute("tabindex", "0"); k.g.setAttribute("role", "link"); k.g.setAttribute("aria-label", "Datenblatt " + k.titel);
    const gehen = () => { location.hash = weg("fall", fall, "indikator", id); };
    k.g.addEventListener("click", gehen); k.g.addEventListener("keydown", (e) => { if (e.key === "Enter") gehen(); });
  }
  leiste.append(wahl, el("span", { klasse: "klein", text: "Ziehen verschiebt, Strg und Mausrad vergrössert. Ein Klick auf einen Knoten öffnet das Datenblatt." }));
}

function flussEinrichten(svg, fall, belege) {
  const tafel = el("div", { klasse: "tafel nicht-drucken", "aria-live": "polite" }, el("p", { klasse: "klein", text: "Eine Station oder ein Band anklicken zeigt die Einzelheiten." }));
  svg.after(tafel);
  for (const g of $$("g", svg)) {
    const titel = (g.querySelector("title") || {}).textContent || "";
    if (!/^Station \d+/.test(titel)) continue;
    g.style.cursor = "pointer"; g.setAttribute("tabindex", "0"); g.setAttribute("role", "button"); g.setAttribute("aria-label", titel);
    const zeigen = () => {
      tafel.replaceChildren(el("h4", { text: titel.split(":")[0] }));
      const liste = el("ul");
      for (const teil of titel.slice(titel.indexOf(":") + 1).split(" · ")) liste.append(el("li", { klasse: "mono", text: teil.trim() }));
      tafel.append(liste);
      const adresse = (titel.match(/^Station \d+: (\S+)/) || [])[1];
      const ind = zustand.indikatoren.find(i => i.wert === adresse);
      if (ind) tafel.append(el("p", {}, el("a", { href: weg("fall", fall, "indikator", ind.id), text: `Datenblatt ${ind.id}` })));
      for (const b of belege.filter(Boolean)) tafel.append(el("p", {}, el("a", { href: weg("fall", fall, "beleg", b), text: `Alle Stationen und Flüsse im Beleg ${b}` })));
    };
    g.addEventListener("click", zeigen); g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); zeigen(); } });
  }
}

function zeitachseEinrichten(liste, ereignisse) {
  const zeiten = ereignisse.map(z => Date.parse(z.zeit)).filter(t => !Number.isNaN(t));
  const punkte = $$("li", liste);
  if (zeiten.length < 2 || punkte.length !== ereignisse.length) return;
  const sortiert = ereignisse.map(z => Date.parse(z.zeit)).sort((x, y) => x - y);
  const anfang = sortiert[0], ende = sortiert[sortiert.length - 1];
  let von = anfang, bis = ende;
  const breite = 760, hoehe = 44, ns = "http://www.w3.org/2000/svg";
  const bild = document.createElementNS(ns, "svg");
  bild.setAttribute("viewBox", `0 0 ${breite} ${hoehe}`); bild.setAttribute("role", "img"); bild.setAttribute("aria-label", "Zeitachse, zoombar");
  const text = el("span", { klasse: "klein" });
  const datum = (t) => new Date(t).toLocaleString("de-CH", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const malen = () => {
    bild.replaceChildren();
    const linie = document.createElementNS(ns, "line");
    for (const [k, v] of Object.entries({ x1: 10, y1: 22, x2: breite - 10, y2: 22, stroke: "var(--achse)", "stroke-width": 1.5 })) linie.setAttribute(k, v);
    bild.append(linie);
    let sichtbar = 0;
    sortiert.forEach((t, i) => {
      const drin = t >= von && t <= bis;
      punkte[i].hidden = !drin;
      if (!drin) return;
      sichtbar += 1;
      const kreis = document.createElementNS(ns, "circle");
      for (const [k, v] of Object.entries({ cx: 10 + (bis === von ? 0.5 : (t - von) / (bis - von)) * (breite - 20), cy: 22, r: 5, fill: "var(--serie)" })) kreis.setAttribute(k, v);
      const titel = document.createElementNS(ns, "title"); titel.textContent = datum(t); kreis.append(titel);
      bild.append(kreis);
    });
    text.textContent = `${datum(von)} bis ${datum(bis)} · ${sichtbar} von ${sortiert.length} Ereignissen`;
  };
  const zoom = (faktor) => { const mitte = (von + bis) / 2, halb = Math.max(60000, (bis - von) * faktor / 2); von = Math.max(anfang, mitte - halb); bis = Math.min(ende, mitte + halb); malen(); };
  const schieben = (anteil) => { const d = (bis - von) * anteil; if (von + d < anfang || bis + d > ende) return; von += d; bis += d; malen(); };
  const leiste = el("div", { klasse: "bildleiste nicht-drucken", role: "group", "aria-label": "Zeitachse bedienen" });
  const knopf = (zeichen, titel, tun) => { const k = el("button", { type: "button", title: titel, "aria-label": titel, text: zeichen }); k.addEventListener("click", tun); leiste.append(k); };
  knopf("+", "Zeitraum enger", () => zoom(0.5)); knopf("−", "Zeitraum weiter", () => zoom(2)); knopf("←", "Früher", () => schieben(-0.25)); knopf("→", "Später", () => schieben(0.25));
  knopf("Ganz", "Ganzen Zeitraum zeigen", () => { von = anfang; bis = ende; malen(); });
  leiste.append(text);
  liste.before(el("div", { klasse: "zeitleiste nicht-drucken" }, leiste, bild));
  malen();
}

/* ---------- Start ---------- */

try { const farbe = localStorage.getItem("farbe"); if (farbe) document.documentElement.dataset.farbe = farbe; } catch (e) { /* ohne Speicher gilt die Vorgabe des Systems */ }
// Vor dem Druck geht alles Eingeklappte auf, damit nichts fehlt. Ausser dem Feld des Fallbands: Das Band druckt als eine Zeile (wer es aufklappt, druckt es mit)
addEventListener("beforeprint", () => $$("details:not(.fallstand)").forEach(d => { d.dataset.war = d.open ? "1" : ""; d.open = true; }));
addEventListener("afterprint", () => $$("details:not(.fallstand)").forEach(d => { d.open = d.dataset.war === "1"; }));
addEventListener("resize", () => { chatHoehe(); bandHoehe(); tabellenBreite(); randHoehe(); });
// Was im Skript dieses Fensters schiefgeht, steht sonst nur in der Konsole des Browsers: Es geht ins Fehlerprotokoll
addEventListener("error", (e) => fehlerMelden(e.message || "Fehler im Skript der Oberfläche", (e.filename ? `${e.filename}:${e.lineno}:${e.colno}\n` : "") + ((e.error && e.error.stack) || "")));
addEventListener("unhandledrejection", (e) => { const g = e.reason; fehlerMelden("Unbehandelter Fehler: " + ((g && g.message) || String(g)), (g && g.stack) || ""); });
// Der Sprungverweis «Zum Inhalt» setzt den Fokus und lässt die Adresse, wie sie ist: Im Hash stehen die Ansichten. Bis zum 23.11.2026
// änderte er ihn auf «#mitte», und die Oberfläche zeigte statt der offenen Ansicht die Liste der Fälle.
// Das Merkmal data-sprung lässt die Mitte ihren Fokusrahmen zeigen: nur nach dem Sprung, nicht nach jedem Wechsel der Ansicht. Es steht,
// bevor der Fokus kommt (die erste Zeile läuft vor der zweiten), und geht, sobald der Fokus die Mitte verlässt
$(".sprung").addEventListener("click", () => { $("#mitte").dataset.sprung = "1"; });
$(".sprung").addEventListener("click", (e) => { e.preventDefault(); $("#mitte").focus(); });
$("#mitte").addEventListener("blur", (e) => e.target.removeAttribute("data-sprung"));
// «Auf dieser Seite» zeigt beim Rollen, in welchem Abschnitt man liest: höchstens einmal je Bild nachgeführt
let sprungBild = 0;
$("#mitte").addEventListener("scroll", () => { if (!sprungBild) sprungBild = requestAnimationFrame(() => { sprungBild = 0; sprunglisteNachfuehren(); }); }, { passive: true });
// Rollt die Mitte, rückt die rechte Spalte von «Pseudonymisieren» hinauf, bis sie oben klebt: Ihre Höhe folgt, damit «Übernehmen» an ihrem Fuss im Bild bleibt
document.getElementById("mitte").addEventListener("scroll", () => {
  if (!randBild && $("#mitte .klartext-rand")) randBild = requestAnimationFrame(() => { randBild = 0; randHoehe(); });
}, { passive: true });
addEventListener("keydown", tasteEsc);
document.addEventListener("keydown", rueckfrageFokus);
document.addEventListener("visibilitychange", sichtbarkeitGeaendert);
document.addEventListener("focusin", fokusFrei);
fachEinrichten();
schildEinrichten();
anmelden().then(() => { addEventListener("hashchange", laden); laden(); rueckfragenHolen(); });

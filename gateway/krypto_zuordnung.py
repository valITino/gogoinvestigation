"""Wem lässt sich eine Krypto-Adresse zuordnen? Sanktionslisten, bekannte Ransomware-Adressen und
Etiketten, die Explorer und Auswerter an Adressen hängen (Börse, Mischdienst, gesperrt).

Ohne Schlüssel:
    OFAC             Sanktionsliste des US-Finanzministeriums (SDN) mit den dort genannten Krypto-Adressen
    TRM Labs         Sanktionsprüfung (öffentliche Schnittstelle)
    Ransomwhere      von Freiwilligen gepflegter Datensatz bekannter Lösegeld-Adressen (Bitcoin)
    TagPacks         lokale Etikettenliste (GraphSense TagPacks, fester Stand): Börsen, Mischdienste, Märkte, Betrugs- und
                     Lösegeld-Adressen. Es geht keine Adresse hinaus. Siehe krypto_listen.py
    Blockscout       Etiketten für Adressen der Ethereum-Familie (Börsen, Brücken, gesperrte Adressen)
    WalletExplorer   Bitcoin: Zuordnung zu benannten Diensten über gemeinsam genutzte Adressen
    Tether           TRON: Hat Tether die Adresse gesperrt? (Leseaufruf am USDT-Vertrag über TronGrid)
Mit Schlüssel:
    Tronscan         Etiketten und Risikohinweise für TRON-Adressen
    Chainabuse       Betrugsmeldungen Geschädigter (knappes Kontingent, nur auf Wunsch)
    Iknaio           GraphSense: Etiketten und Cluster für Bitcoin, Ethereum, TRON

Ein Etikett ist eine Angabe Dritter, kein Beweis. Es sagt, wo ein Editionsbegehren ansetzen kann, nicht
wer hinter einer Adresse steht. Fällt eine Quelle aus, steht das im Ergebnis: «nicht geprüft» ist etwas
anderes als «kein Eintrag».
"""
from __future__ import annotations

import base64
import csv
import io
import json
import re
from collections import Counter
from typing import Any

from . import krypto_listen
from . import kern
from .kern import Abbruch, Vorgang, einstellung, saeubern, schluessel_aus
from .krypto_ketten import KETTEN, Kette, NichtGefragt, Quellfehler, gleich, tron_gesperrt

OFAC_URLS = (
    ("https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV",
     "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_COMMENTS.CSV"),
    ("https://www.treasury.gov/ofac/downloads/sdn.csv", "https://www.treasury.gov/ofac/downloads/sdn_comments.csv"),
)
_OFAC_ADRESSE = re.compile(r"Digital Currency Address - ([A-Z0-9]{2,8}) ([A-Za-z0-9]{20,110})")
# Ein «Dienst» im Sinn dieses Moduls führt Guthaben für Kunden: Börse, Zahlungsdienst, Verwahrer. Dort endet eine
# Verfolgung, weil der Dienst die Gelder zusammenlegt und nur er weiss, wem eine Einzahlung gutgeschrieben wurde.
# Massgebend ist die Kategorie, die die Quelle vergibt. Ein Name allein genügt nicht: Namen tragen auch Adressen
# von Tätern («… Exploiter 3») und von Sanktionierten. Tauschprogramme, Brücken und Mischdienste haben keine Kunden,
# die sich erfragen liessen. Sie gelten nicht als Dienst.
_KUNDEN_MARKEN = {"exchange", "cex", "centralized-exchange", "hot-wallet", "cold-wallet", "deposit-wallet", "deposit-address",
                  "otc", "payment", "payments", "payment-processor", "custody", "custodian", "gambling", "casino"}
_MISCH_MARKEN = {"mixer", "mixing", "mixing-service", "tumbler", "coinjoin"}
_MISCH_NAME = re.compile(r"tornado[ .]?cash|mixer|mixing|tumbler|coin ?join|joinmarket|wasabi|samourai|whirlpool|bitcoin ?fog|blender\.io|sinbad|railgun",
                         re.IGNORECASE)
_WEBADRESSE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(-\w+)?$")
_WALLET_ROLLE = re.compile(r"(?<![a-z])(hot|cold|deposit|withdraw(?:al)?|wallet|exchange|custody)(?![a-z])", re.IGNORECASE)
_IKNAIO_DIENST = {"exchange", "service", "gambling", "payment_processor", "wallet_service", "hosted_wallet", "atm", "mining_pool"}
_IKNAIO_MISCHER = {"mixing_service", "mixer", "coinjoin"}
TRM_KOERPER = 900          # TRM nimmt je Anfrage höchstens 1 KB an. Grössere Listen gehen in mehreren Anfragen
QUELLEN = ("ofac", "trm", "ransomwhere", "tagpacks", "blockscout", "walletexplorer", "tether", "tronscan", "chainabuse", "iknaio")
# Rechnername laut Dokumentation des Anbieters (graphsense-lib, gelesen am 28.11.2026). Der frühere Name api.ikna.io antwortete am
# 28.11.2026 gleich (HTTP 401 ohne Schlüssel), steht aber nur noch in einer archivierten Beschreibung
IKNAIO = "https://api.iknaio.com"
# Zwei Quellen heissen im Quellenstand anders als in ihren Etiketten: Dort steht, was gefragt wurde, im Etikett, wer die Angabe
# macht. Wer wissen will, ob von einer Quelle ein Etikett im Ergebnis steht, vergleicht mit dem Namen im Etikett
ETIKETT_QUELLE = {"Tether (Sperrliste)": "Tether", "Blockscout (Etiketten)": "Blockscout"}
NICHT_GEPRUEFT_ZEIGEN = 30      # so viele Adressen nennt der Quellenstand je Quelle einzeln, der Rest steht als Zahl da


def etikett(quelle: str, art: str, name: str, detail: str = "", dienst: bool = False, beleg: str = "", betreiber: str = "",
            mischer: bool = False, laenge: int = 260) -> dict:
    """art: sanktion | ransomware | gesperrt | meldung | name | kategorie | hinweis.
    ``dienst``: Die Adresse gehört einem Dienst mit Kunden. ``betreiber``: dessen Name, wenn die Quelle ihn nennt.
    ``mischer``: Die Adresse gehört einem Mischdienst. Beides zugleich gibt es nicht. ``laenge``: so lang darf ``detail`` sein."""
    d: dict[str, Any] = {"quelle": quelle, "art": art, "name": saeubern(name, 90)}
    if detail:
        d["detail"] = saeubern(detail, laenge)
    if mischer:
        d["mischer"] = True
    elif dienst:
        d["dienst"] = True
    if betreiber:
        d["betreiber"] = saeubern(betreiber, 60)
    if beleg:
        d["beleg"] = beleg
    return d


def _ohne(name: str, fehlt: str) -> str:
    """Der Hinweis, wenn eine Quelle ausgelassen wird: Der Sachbearbeiter hat sie ausgeschaltet, oder ihr Schlüssel fehlt."""
    return "Vom Sachbearbeiter ausgeschaltet." if schluessel_aus(name) else fehlt


def _schluessel(adresse: str) -> str:
    """Vergleichsform: Adressen der Ethereum-Familie und Bech32 unabhängig von Gross- und Kleinschreibung."""
    a = adresse.strip()
    return a.lower() if a.lower().startswith(("0x", "bc1")) else a


def blockscout_etiketten(tags: list, beleg: str = "") -> list[dict]:
    """Etiketten aus der Form, in der Blockscout sie liefert, in die einheitliche Form."""
    ergebnis, ist_dienst, ist_mischer = [], False, False
    marken = []
    for t in tags or []:
        if not isinstance(t, dict):
            continue
        meta = t.get("meta")
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except json.JSONDecodeError:
                meta = {}
        meta = meta if isinstance(meta, dict) else {}
        slug, typ = str(t.get("slug") or "").lower(), str(t.get("tagType") or "")
        if typ in ("generic", "classifier") and slug in _KUNDEN_MARKEN:
            ist_dienst = True
        if slug in _MISCH_MARKEN or typ in ("name", "protocol") and _MISCH_NAME.search(str(t.get("name") or "")):
            ist_mischer = True
        marken.append((slug, typ, str(t.get("name") or ""), meta, int(t.get("ordinal") or 0)))
    for slug, typ, name, meta, _ in sorted(marken, key=lambda m: -m[4]):
        info = ", ".join(str(x) for x in meta.get("info") or [] if x)
        if slug == "sanctioned":
            ergebnis.append(etikett("Blockscout", "sanktion", "Sanktioniert", info, beleg=beleg))
        elif slug == "blocked":
            ergebnis.append(etikett("Blockscout", "gesperrt", "Vom Emittenten gesperrt", info, beleg=beleg))
        elif typ == "note":
            ergebnis.append(etikett("Blockscout", "hinweis", "Hinweis", str(meta.get("data") or ""), beleg=beleg))
        elif typ == "name":
            ergebnis.append(etikett("Blockscout", "name", name, dienst=ist_dienst, mischer=ist_mischer, beleg=beleg,
                                    betreiber=str(meta.get("main_entity") or "") if ist_dienst else ""))
        elif typ in ("generic", "classifier", "protocol"):
            ergebnis.append(etikett("Blockscout", "kategorie", name, dienst=slug in _KUNDEN_MARKEN and typ != "protocol",
                                    mischer=slug in _MISCH_MARKEN, beleg=beleg))
    return ergebnis


def ofac_lesen(sdn: str, kommentare: str) -> dict[str, list[dict]]:
    """Krypto-Adressen der SDN-Liste: Vergleichsform der Adresse -> Einträge. Lange Bemerkungen setzt die
    Liste in der Kommentardatei fort, mitten im Wort. Deshalb wird erst zusammengefügt, dann gesucht."""
    rest: dict[str, str] = {}
    for zeile in csv.reader(io.StringIO(kommentare or "")):
        if len(zeile) >= 2:
            rest[zeile[0].strip()] = rest.get(zeile[0].strip(), "") + zeile[1]
    index: dict[str, list[dict]] = {}
    for zeile in csv.reader(io.StringIO(sdn or "")):
        if len(zeile) < 12:
            continue
        nr = zeile[0].strip()
        bemerkung = zeile[11] + rest.get(nr, "")
        if "Digital Currency Address" not in bemerkung:
            continue
        for waehrung, adresse in _OFAC_ADRESSE.findall(bemerkung):
            index.setdefault(_schluessel(adresse), []).append({
                "name": zeile[1].strip(), "programm": zeile[3].strip().replace("] [", ", "), "waehrung": waehrung, "nr": nr,
                "typ": "" if zeile[2].strip().startswith("-0-") else zeile[2].strip()})
    return index


def _iknaio_unbekannt(daten: Any) -> bool:
    """Iknaio zu einer Adresse, die es nicht kennt: HTTP 404 mit «Address not found for the selected currency.» (laut Dokumentation)."""
    return isinstance(daten, dict) and "not found for" in str(daten.get("detail") or "").lower()


class Zuordner:
    """Sammelt die Etiketten zu Adressen innerhalb eines Vorgangs. Listen werden einmal geladen, jede Adresse
    wird je Quelle einmal gefragt. ``stand`` hält je Quelle fest, ob sie geprüft werden konnte."""

    def __init__(self, v: Vorgang, nur: set[str] | None = None) -> None:
        self.v, self.nur = v, nur
        self.stand: dict[str, dict] = {}
        self._ofac: dict[str, list[dict]] | None = None
        self._rw: dict[str, dict] | None = None
        self._marken: dict[tuple[str, str], list[dict]] = {}
        self._flach: set[tuple[str, str]] = set()     # gegen Listen und Sammelabfragen geprüft
        self._tief: set[tuple[str, str]] = set()      # zusätzlich einzeln abgefragt
        self._chainabuse_aus: tuple[str, str] | None = None     # Beleg und Grund, aus dem Chainabuse in diesem Vorgang nicht mehr gefragt wird
        self._chainabuse_alt: list[str] = []                    # Tage der Abfragen, aus denen Antworten des Fall-Caches stammen
        # Je Adresse die Quellen (Namen wie im Quellenstand), die für sie nicht geantwortet haben. Bis zum 29.11.2026 trug nur
        # Chainabuse hier ein: Fiel eine Sammelabfrage von TRM Labs aus, stand eine dort sanktionierte Adresse ohne Etikett und
        # ohne jeden Vermerk da, und der Hinweis verwies trotzdem auf «nicht_geprueft»
        self.ungeprueft: dict[str, list[str]] = {}
        self.alter: dict[str, dict[str, str]] = {}              # je Adresse und Quelle: von wann eine Antwort aus dem Fall-Cache stammt
        self._geantwortet: set[str] = set()                     # Quellen, die in diesem Vorgang mindestens einmal verwertbar geantwortet haben
        self.cluster: dict[str, str] = {}            # Bitcoin-Adresse -> Wallet-Kennung von WalletExplorer
        self._ofac_beleg = self._rw_beleg = self._tp_beleg = ""
        self._tp: krypto_listen.Liste | None | bool = None       # None: noch nicht versucht. False: nicht verwendbar

    def _an(self, quelle: str) -> bool:
        return self.nur is None or quelle in self.nur

    def _melden(self, name: str, ergebnis: str, beleg: str = "", hinweis: str = "", **mehr: Any) -> None:
        alt = self.stand.get(name)
        if ergebnis == "ok":
            self._gut(name)
        if alt and alt["ergebnis"] == "fehler" and ergebnis != "fehler":
            # Ein Ausfall bleibt sichtbar, auch wenn spätere Abrufe gelingen. Was der gelungene Abruf über die Quelle sagt (bei
            # Chainabuse: von wann die Antworten aus dem Fall-Cache stammen), kommt dazu: Bis zum 29.11.2026 fiel es hier weg
            alt.update(mehr)
            return
        neu = {"ergebnis": ergebnis, **({"beleg": beleg} if beleg else {}), **({"hinweis": hinweis} if hinweis else {}), **mehr}
        if ergebnis == "fehler" and name in self._geantwortet:
            # ... und umgekehrt: Was ein früherer, gelungener Abruf festgehalten hat, bleibt über den Ausfall hinweg stehen
            neu = {**neu, **{k: w for k, w in (alt or {}).items() if k not in neu and k not in ("ergebnis", "beleg", "hinweis")}, "teilweise": True}
        self.stand[name] = neu

    def _gut(self, name: str) -> None:
        """Die Quelle hat für mindestens eine Adresse verwertbar geantwortet. Fällt sie für eine andere aus, ist das ein
        Teilausfall («teilweise»), in welcher Reihenfolge auch immer. Auch für Teilquellen, die nur bei einem Ausfall im
        Quellenstand erscheinen (Risikohinweise von Tronscan, Cluster von Iknaio)."""
        self._geantwortet.add(name)
        if self.stand.get(name, {}).get("ergebnis") == "fehler":
            self.stand[name]["teilweise"] = True

    def _fehlt(self, name: str, adressen: list[str]) -> None:
        """Hält fest, für welche Adressen die Quelle ``name`` nicht geantwortet hat: Ihr fehlendes Etikett ist dort keine Aussage.
        Bei einer Sammelabfrage sind das alle Adressen der ausgefallenen Anfrage, bei einer Liste, die sich nicht laden liess,
        alle, die gegen sie geprüft werden sollten."""
        for a in adressen:
            if name not in self.ungeprueft.setdefault(a, []):
                self.ungeprueft[a].append(name)

    def quellenstand(self) -> dict[str, dict]:
        """Der Stand je Quelle, wie er im Ergebnis steht. Hat eine Quelle nicht für jede Adresse geantwortet, nennt ihr Eintrag
        unter ``nicht_geprueft`` die Adressen, für die die Auskunft fehlt. So steht es auch bei Werkzeugen da, die keine Zeile je
        Adresse haben (Geldfluss, Transaktion)."""
        aus: dict[str, dict] = {}
        for name, s in self.stand.items():
            offen = [a for a, namen in self.ungeprueft.items() if name in namen]
            aus[name] = {**s, **({"nicht_geprueft": offen[:NICHT_GEPRUEFT_ZEIGEN]} if offen else {}),
                         **({"nicht_geprueft_weitere": len(offen) - NICHT_GEPRUEFT_ZEIGEN} if len(offen) > NICHT_GEPRUEFT_ZEIGEN else {})}
        return aus

    # ----- Listen

    async def _ofac_laden(self) -> None:
        if self._ofac is not None or not self._an("ofac"):
            return
        self._ofac = {}
        for i, (sdn_url, kommentar_url) in enumerate(OFAC_URLS):
            letzter = i == len(OFAC_URLS) - 1
            a = await self.v.hole("OFAC", "SDN-Liste", "liste", sdn_url, schritt="Sanktionsliste laden", endung="csv",
                                  zeitlimit=120, nochmal=letzter)
            if a.ergebnis != "ok" or not a.text:
                if letzter:
                    self._melden("OFAC", "fehler", a.id, a.fehler or "Liste nicht lesbar")
                continue
            b = await self.v.hole("OFAC", "SDN-Liste, Fortsetzung der Bemerkungen", "liste", kommentar_url,
                                  schritt="Sanktionsliste laden", endung="csv", zeitlimit=120)
            if b.ergebnis != "ok":
                self._melden("OFAC", "fehler", b.id, "Die Fortsetzungsdatei der Liste fehlt. Ohne sie wären Adressen unvollständig.")
                return
            self._ofac = ofac_lesen(a.text, b.text or "")
            self._ofac_beleg = a.id
            if not self._ofac:
                self._melden("OFAC", "fehler", a.id, "In der Liste wurde keine einzige Krypto-Adresse gefunden. Das Format hat sich vermutlich geändert.")
            else:
                self._melden("OFAC", "ok", a.id, adressen_in_liste=len(self._ofac))
            return

    async def _ransomwhere_laden(self) -> None:
        if self._rw is not None or not self._an("ransomwhere"):
            return
        self._rw = {}
        a = await self.v.hole("Ransomwhere", "Datensatz", "liste", "https://api.ransomwhe.re/export",
                              schritt="Bekannte Lösegeld-Adressen laden", zeitlimit=120)
        zeilen = (a.daten or {}).get("result") if isinstance(a.daten, dict) else None
        if a.ergebnis != "ok" or not isinstance(zeilen, list):
            self._melden("Ransomwhere", "fehler", a.id, a.fehler or "Datensatz nicht lesbar")
            return
        for z in zeilen:
            if isinstance(z, dict) and z.get("address"):
                self._rw[_schluessel(str(z["address"]))] = z
        self._rw_beleg = a.id
        self._melden("Ransomwhere", "ok", a.id, adressen_in_liste=len(self._rw))

    def _tagpacks_laden(self) -> None:
        """Die lokale Etikettenliste. Gelesen wird sie nur, wenn ihre Prüfsumme zum Verzeichnis passt. Dass sie befragt wurde, steht
        mit Stand und Prüfsumme im Protokoll. Ist sie nicht verwendbar, heisst das «nicht geprüft», nie «kein Eintrag»."""
        if self._tp is not None or not self._an("tagpacks"):
            return
        self._tp = False
        try:
            liste = krypto_listen.laden()
        except krypto_listen.Listenfehler as e:
            self._melden(krypto_listen.QUELLE, "fehler", hinweis=str(e))
            return
        self._tp = liste
        self._tp_beleg = self.v.lokal(krypto_listen.QUELLE, f"Etikettenliste, Stand {liste.stand['stand']} vom {liste.stand['datum']}",
                                      schritt="Lokale Etikettenliste befragen (keine Anfrage nach aussen)", stand=liste.stand, groesse=liste.bytes)
        self._melden(krypto_listen.QUELLE, "ok", self._tp_beleg, liste.hinweis,
                     **{k: liste.stand[k] for k in ("stand", "datum", "umfang", "eintraege", "sha256")})

    def _aus_listen(self, kette: Kette, adresse: str) -> list[dict]:
        ergebnis = []
        if isinstance(self._tp, krypto_listen.Liste):
            for e in self._tp.suchen(kette.name, adresse)[:8]:
                m = krypto_listen.einordnen(e, self._tp.packs.get(e["pack"], ""))
                ergebnis.append(etikett(krypto_listen.QUELLE, m["art"], e["label"], m["detail"], dienst=m["dienst"], mischer=m["mischer"],
                                        betreiber=m["betreiber"], beleg=self._tp_beleg))
        for e in (self._ofac or {}).get(_schluessel(adresse), []):
            # Die Liste nennt auch natürliche Personen. Das Gateway nennt keine Person: Der Eintrag lässt sich über seine Nummer
            # in der öffentlichen Liste nachschlagen, der Name steht in der Rohdatei.
            person = e.get("typ", "").lower() == "individual"
            ergebnis.append(etikett("OFAC", "sanktion", "Sanktionierte natürliche Person (Name in der Liste)" if person else e["name"],
                                    f"SDN-Liste, Programm {e['programm']}, Eintrag {e['nr']}, geführt als {e['waehrung']}",
                                    beleg=self._ofac_beleg))
        z = (self._rw or {}).get(_schluessel(adresse))
        if z:
            zahlungen = z.get("transactions") or []
            ergebnis.append(etikett("Ransomwhere", "ransomware", str(z.get("family") or "Ransomware"),
                                    f"{len(zahlungen)} erfasste Zahlung(en), im Datensatz seit {str(z.get('createdAt') or '')[:10]}",
                                    beleg=self._rw_beleg))
        return ergebnis

    # ----- Sammelabfragen

    async def _trm(self, adressen: list[str]) -> dict[str, list[dict]]:
        ergebnis: dict[str, list[dict]] = {}
        teile: list[list[str]] = [[]]
        for x in adressen:
            if teile[-1] and len(json.dumps([{"address": y} for y in teile[-1] + [x]])) > TRM_KOERPER:
                teile.append([])
            teile[-1].append(x)
        for teil in teile if adressen else []:
            a = await self.v.hole("TRM Labs", f"{len(teil)} Adresse(n)", "wallet", "https://api.trmlabs.com/public/v1/sanctions/screening",
                                  schritt="Sanktionsprüfung", methode="POST", json_koerper=[{"address": x} for x in teil])
            if a.ergebnis != "ok" or not isinstance(a.daten, list):
                self._melden("TRM Labs", "fehler", a.id, a.fehler or "Antwort nicht lesbar")
                self._fehlt("TRM Labs", teil)      # jede Adresse dieser Anfrage: Ob sie sanktioniert ist, hat TRM Labs nicht gesagt
                continue
            self._melden("TRM Labs", "ok", a.id)
            for z in a.daten:
                if isinstance(z, dict) and z.get("isSanctioned") is True and z.get("address"):
                    ergebnis.setdefault(_schluessel(str(z["address"])), []).append(
                        etikett("TRM Labs", "sanktion", "Sanktioniert", "laut Sanktionsprüfung von TRM Labs", beleg=a.id))
        return ergebnis

    async def _blockscout(self, kette: Kette, adressen: list[str]) -> dict[str, list[dict]]:
        ergebnis: dict[str, list[dict]] = {}
        for i in range(0, len(adressen), 20):
            teil = adressen[i:i + 20]
            a = await self.v.hole("Blockscout", f"{len(teil)} Adresse(n)", "wallet", "https://metadata.services.blockscout.com/api/v1/metadata",
                                  schritt="Etiketten der Adressen", params={"addresses": ",".join(teil), "chainId": kette.chain_id, "tagsLimit": 20})
            daten = (a.daten or {}).get("addresses") if isinstance(a.daten, dict) else None
            if a.ergebnis == "fehler" or (a.ergebnis == "ok" and not isinstance(daten, dict)):
                self._melden("Blockscout (Etiketten)", "fehler", a.id, a.fehler or "Antwort nicht lesbar")
                self._fehlt("Blockscout (Etiketten)", teil)
                continue
            self._melden("Blockscout (Etiketten)", "ok", a.id)
            for adresse, inhalt in (daten or {}).items():
                marken = blockscout_etiketten((inhalt or {}).get("tags") or [], a.id)
                if marken:
                    ergebnis[_schluessel(adresse)] = marken
        return ergebnis

    # ----- Einzelabfragen

    async def _walletexplorer(self, adresse: str) -> list[dict]:
        a = await self.v.hole("WalletExplorer", adresse, "wallet", "https://www.walletexplorer.com/api/1/address-lookup",
                              schritt="Gehört die Adresse zu einem benannten Dienst?", params={"address": adresse, "caller": "osint-gateway"})
        if a.ergebnis != "ok" or not isinstance(a.daten, dict):
            self._melden("WalletExplorer", "fehler", a.id, a.fehler or "Antwort nicht lesbar")
            self._fehlt("WalletExplorer", [adresse])
            return []
        self._melden("WalletExplorer", "ok", a.id)
        if a.daten.get("wallet_id"):
            self.cluster[adresse] = str(a.daten["wallet_id"])
        if a.daten.get("label"):
            name = str(a.daten["label"])
            # WalletExplorer benennt Wallets von Diensten, sagt aber nicht, welcher Art. Kennt die lokale Liste den Namen, gilt
            # ihre Kategorie: Ein Mining-Pool oder ein Marktplatz ist kein Dienst, bei dem sich ein Kunde erfragen liesse.
            kategorie = self._we_kategorie(name)
            # Kennt die Liste den Namen nicht, bleibt nur seine Form: WalletExplorer benennt Dienste nach ihrer Webadresse
            # («Beispielboerse.com»). Ein anderer Name (eine Kampagne, ein Spitzname, ein Mensch) macht keinen Dienst.
            dienst_ = kategorie in krypto_listen.DIENST if kategorie else bool(_WEBADRESSE.match(name))
            mischer_ = kategorie in krypto_listen.MISCHER if kategorie else bool(_MISCH_NAME.search(name))
            art = f", Art laut Etikettenliste: {krypto_listen.KATEGORIE.get(kategorie, kategorie)}" if kategorie else ""
            return [etikett("WalletExplorer", "name", name,
                            f"Wallet-Kennung {a.daten.get('wallet_id')}: Zuordnung über gemeinsam ausgegebene Adressen{art}", dienst=dienst_,
                            mischer=mischer_ or bool(_MISCH_NAME.search(name)), beleg=a.id)]
        if a.daten.get("found") and a.daten.get("wallet_id"):
            return [etikett("WalletExplorer", "hinweis", "Unbenannte Wallet",
                            f"gehört zur Wallet {a.daten['wallet_id']}, der WalletExplorer keinen Namen gibt", beleg=a.id)]
        return []

    def _we_kategorie(self, name: str) -> str:
        """Kategorie, unter der die lokale Etikettenliste einen Namen von WalletExplorer führt, oder ''."""
        if not isinstance(self._tp, krypto_listen.Liste):
            return ""
        if not hasattr(self._tp, "we_namen"):
            self._tp.we_namen = {t[0].lower(): t[1] for t in self._tp._tupel if t[5] == "walletexplorer" and t[1]}
        return self._tp.we_namen.get(name.lower(), "")

    async def _tether(self, adresse: str) -> list[dict]:
        try:
            a, gesperrt = await tron_gesperrt(self.v, adresse)
        except NichtGefragt as e:
            # Kein stilles Auslassen: Der Quellenstand nennt den Grund, den Beleg der Abweisung und die Adressen ohne Auskunft
            alt = self.stand.get("Tether (Sperrliste)") or {}
            danach = ("Danach ging in diesem Vorgang keine weitere Anfrage an diese Quelle: Die Adressen unter nicht_geprueft sind bei ihr "
                      "nicht geprüft.")
            if alt.get("ergebnis") == "fehler" and alt.get("beleg") == e.antwort.id:      # die Abweisung traf schon diese Sperrliste: ihre Meldung bleibt
                if danach not in alt.get("hinweis", ""):
                    alt["hinweis"] = f"{alt.get('hinweis', '')} {danach}".strip()
            else:
                self._melden("Tether (Sperrliste)", "fehler", e.antwort.id,
                             f"Nicht gefragt: {e.antwort.quelle or 'Die Quelle'} hat in diesem Vorgang schon abgewiesen (HTTP {e.antwort.status}, "
                             f"Beleg {e.antwort.id}). {danach}")
            self._fehlt("Tether (Sperrliste)", [adresse])
            return []
        except Quellfehler as e:
            self._melden("Tether (Sperrliste)", "fehler", e.antwort.id, e.antwort.fehler or "")
            self._fehlt("Tether (Sperrliste)", [adresse])
            return []
        if gesperrt is None:
            self._melden("Tether (Sperrliste)", "fehler", a.id, a.fehler or "Antwort nicht lesbar")
            self._fehlt("Tether (Sperrliste)", [adresse])
            return []
        self._melden("Tether (Sperrliste)", "ok", a.id)
        return [etikett("Tether", "gesperrt", "Von Tether gesperrt", "USDT auf dieser Adresse ist eingefroren (Sperrliste im USDT-Vertrag)",
                        beleg=a.id)] if gesperrt else []

    async def _tronscan(self, adresse: str) -> list[dict]:
        key = einstellung("TRONSCAN_API_KEY")
        if not key:
            self._melden("Tronscan", "aus", hinweis=_ohne("TRONSCAN_API_KEY", "TRONSCAN_API_KEY fehlt. Ohne ihn gibt es für TRON keine Namen von Börsen und Diensten."))
            return []
        kopf, ergebnis = {"TRON-PRO-API-KEY": key}, []
        a = await self.v.hole("Tronscan", adresse, "wallet", "https://apilist.tronscanapi.com/api/accountv2", schritt="Etikett der Adresse",
                              params={"address": adresse}, kopf=kopf)
        if a.ergebnis != "ok" or not isinstance(a.daten, dict):
            self._melden("Tronscan", "fehler", a.id, a.fehler or "Antwort nicht lesbar")
            self._fehlt("Tronscan", [adresse])
            return []
        self._melden("Tronscan", "ok", a.id)
        d = a.daten
        vertrag = d.get("accountType") == 2 or bool(d.get("contractMap"))
        for feld in ("addressTag", "publicTag", "blueTag"):
            name = str(d.get(feld) or "").strip()
            if name and name != adresse and not any(e["name"] == saeubern(name, 90) for e in ergebnis):
                # Tronscan vergibt Namen ohne Kategorie, auch an Token, Programme und gemeldete Adressen. Ein Name allein macht
                # keinen Dienst. Als Dienst gilt die Adresse nur, wenn der Name sie als Wallet eines Dienstes ausweist
                # («Binance-Hot 2», «… Cold», «… Deposit») und sie kein Programm ist.
                ergebnis.append(etikett("Tronscan", "name", name, dienst=not vertrag and bool(_WALLET_ROLLE.search(name)),
                                        mischer=bool(_MISCH_NAME.search(name)), beleg=a.id))
        if str(d.get("redTag") or "").strip():
            ergebnis.append(etikett("Tronscan", "meldung", str(d["redTag"]), "Warnhinweis von Tronscan", beleg=a.id))
        if str(d.get("greyTag") or "").strip():
            ergebnis.append(etikett("Tronscan", "hinweis", str(d["greyTag"]), beleg=a.id))
        b = await self.v.hole("Tronscan", adresse, "wallet", "https://apilist.tronscanapi.com/api/security/account/data",
                              schritt="Risikohinweise zur Adresse", params={"address": adresse}, kopf=kopf)
        if b.ergebnis != "ok" or not isinstance(b.daten, dict):
            # Die Namen sind da, die Risikohinweise fehlen: Das steht im Quellenstand, sonst liest sich «ok» als «nichts gemeldet»
            self._melden("Tronscan (Risikohinweise)", "fehler", b.id, b.fehler or "Antwort nicht lesbar")
            self._fehlt("Tronscan (Risikohinweise)", [adresse])
        if b.ergebnis == "ok" and isinstance(b.daten, dict):
            self._gut("Tronscan (Risikohinweise)")
            for feld, text in (("is_black_list", "Auf der Sperrliste eines Stablecoin-Emittenten"),
                               ("has_fraud_transaction", "Betrugsverdächtige Transaktionen gemeldet"),
                               ("fraud_token_creator", "Hat betrügerische Token erstellt"),
                               ("send_ad_by_memo", "Verschickt Werbung über Transaktionsvermerke")):
                if b.daten.get(feld) is True:
                    ergebnis.append(etikett("Tronscan", "gesperrt" if feld == "is_black_list" else "meldung", text, beleg=b.id))
        return ergebnis

    async def _chainabuse(self, adresse: str) -> list[dict]:
        key = einstellung("CHAINABUSE_API_KEY")
        if not key:
            self._melden("Chainabuse", "aus", hinweis=_ohne("CHAINABUSE_API_KEY", "CHAINABUSE_API_KEY fehlt."))
            return []
        kopf = {"Authorization": "Basic " + base64.b64encode(f"{key}:{key}".encode()).decode()}

        def halt() -> tuple[str, str] | None:
            # Der Schlüssel aus dem Profil erlaubt laut Anbieter 10 Aufrufe im Monat (der Dienst meldete am 30.11.2026 eigene Zahlen). Nach einer Abweisung wird in diesem Vorgang keine
            # weitere Adresse gefragt: Jede Anfrage wäre wieder abgewiesen. Die Adresse gilt als nicht geprüft, nicht als unauffällig.
            # Eine Antwort, die im Fall schon liegt, wird trotzdem bedient, und jede ausgelassene Adresse steht im Protokoll
            return (self._chainabuse_aus[1], self._chainabuse_aus[0]) if self._chainabuse_aus else None
        # Kein zweiter Versuch: Er kostete einen der wenigen Aufrufe. Eine Antwort gilt im Fall sieben Tage: Kommt sie aus dem
        # Fall-Cache, nennen Quellenstand und Etikett, von wann sie stammt
        a = await self.v.hole("Chainabuse", adresse, "wallet", "https://api.chainabuse.com/v0/reports", schritt="Betrugsmeldungen zur Adresse",
                              params={"address": adresse, "perPage": 50}, kopf=kopf, nochmal=False, cache_h=168, kontingent=True, aussetzen=halt)
        meldungen = (a.daten or {}).get("reports") if isinstance(a.daten, dict) else None
        if a.ergebnis != "ok" or not isinstance(meldungen, list):
            self._melden("Chainabuse", "fehler", a.id, a.fehler or "Antwort nicht lesbar")
            self._fehlt("Chainabuse", [adresse])
            if a.status in (401, 403, 429) and not self._chainabuse_aus:
                self._chainabuse_aus = (a.id, f"{a.fehler or f'HTTP {a.status}'} Nach dieser Abweisung (Beleg {a.id}) wurde in diesem Vorgang "
                                              "keine weitere Adresse bei Chainabuse gefragt: Sie sind dort nicht geprüft.")
            return []
        stand = ""
        if a.aus_cache:      # der Eintrag trägt die Zeit von jetzt, die Antwort ist so alt wie die Abfrage von damals
            zeit = kern.stand_der_antwort(self.v.akte, a)
            stand = f"Stand der Abfrage {a.aus_cache} vom {zeit[:10] if zeit else 'unbekannten Tag'} (aus dem Fall-Cache)"
            self._chainabuse_alt.append(zeit[:10] if zeit else "unbekannt")
            # Auch ohne Meldungen und damit ohne Etikett steht an der Adresse, von wann die Auskunft stammt: Sonst liest sich eine
            # sechs Tage alte Antwort wie «heute geprüft, kein Eintrag»
            self.alter.setdefault(adresse, {})["Chainabuse"] = stand.removesuffix(" (aus dem Fall-Cache)")
        alt = self._chainabuse_alt
        self._melden("Chainabuse", "ok", a.id, **({"stand": (f"{len(alt)} Antwort(en) aus dem Fall-Cache, die älteste vom {min(alt)}. Eine Antwort "
                                                              "gilt im Fall sieben Tage.")} if alt else {}))
        if not meldungen:
            return []
        arten = Counter(str(m.get("scamCategory") or "ohne Angabe") for m in meldungen if isinstance(m, dict))
        daten = sorted(str(m.get("createdAt") or "")[:10] for m in meldungen if isinstance(m, dict) and m.get("createdAt"))
        zahl = (a.daten or {}).get("count")
        gesamt = zahl if isinstance(zahl, int) and zahl >= len(meldungen) else len(meldungen)
        geprueft = sum(1 for m in meldungen if isinstance(m, dict) and (m.get("checked") or m.get("trusted")))
        # Je Aufruf kommen höchstens 50 Meldungen. Nennt Chainabuse mehr, gelten Arten, Daten und «geprüft» nur für die gelieferten
        teil = (f"ausgewertet sind {len(meldungen)} von {gesamt} Meldungen (eine Seite, Reihenfolge von Chainabuse): "
                if gesamt > len(meldungen) else "")
        # Die Zahl der geprüften Meldungen steht vorn: Bei vielen Arten mit langen Namen fiele sie am Ende als Erstes weg
        detail = (teil + f"{geprueft} davon von Chainabuse geprüft oder von anerkannten Meldern; "
                  + ", ".join(f"{n}× {art}" for art, n in arten.most_common(5))
                  + (f"; {'früheste' if teil else 'erste'} {daten[0]}, {'späteste' if teil else 'letzte'} {daten[-1]}" if daten else "")
                  + (f"; {stand}" if stand else ""))
        return [etikett("Chainabuse", "meldung", f"{gesamt} Betrugsmeldung(en)", detail, beleg=a.id, laenge=420)]

    async def _iknaio(self, kette: Kette, adresse: str) -> list[dict]:
        key = einstellung("IKNAIO_API_KEY")
        kuerzel = {"bitcoin": "btc", "ethereum": "eth", "tron": "trx"}.get(kette.name)
        if not key or not kuerzel:
            if not key:
                self._melden("Iknaio", "aus", hinweis=_ohne("IKNAIO_API_KEY", "IKNAIO_API_KEY fehlt."))
            return []
        kopf, ergebnis = {"Authorization": key}, []
        a = await self.v.hole("Iknaio", adresse, "wallet", f"{IKNAIO}/{kuerzel}/addresses/{adresse}/tag_summary",
                              schritt="Etiketten der Adresse und ihres Clusters", params={"include_best_cluster_tag": "true"}, kopf=kopf)
        if a.ergebnis == "fehler" or (a.ergebnis == "ok" and not isinstance(a.daten, dict)):
            self._melden("Iknaio", "fehler", a.id, a.fehler or "Antwort nicht lesbar")
            self._fehlt("Iknaio", [adresse])
            return []
        self._melden("Iknaio", "ok", a.id)
        d = a.daten if isinstance(a.daten, dict) else {}
        name = str(d.get("best_label") or d.get("best_actor") or "").strip()
        kategorie = str(d.get("broad_category") or "").strip()
        if name:
            ergebnis.append(etikett("Iknaio", "name", name, f"Kategorie {kategorie or 'ohne Angabe'}, {d.get('tag_count') or 0} Etikett(en)",
                                    dienst=kategorie.lower() in _IKNAIO_DIENST, mischer=kategorie.lower() in _IKNAIO_MISCHER, beleg=a.id))
        elif kategorie and kategorie.lower() not in ("user", "unknown"):
            ergebnis.append(etikett("Iknaio", "kategorie", kategorie, dienst=kategorie.lower() in _IKNAIO_DIENST,
                                    mischer=kategorie.lower() in _IKNAIO_MISCHER, beleg=a.id))
        if kette.familie == "bitcoin":
            # Der frühere Pfad …/entity antwortet laut Anbieter seit dem 31.10.2026 mit 404 (CHANGELOG von graphsense-lib, gelesen am
            # 28.11.2026). Der Cluster kommt von …/cluster. Am echten Dienst nicht geprüft: Ein Schlüssel lag nie vor
            b = await self.v.hole("Iknaio", adresse, "wallet", f"{IKNAIO}/{kuerzel}/addresses/{adresse}/cluster",
                                  schritt="Cluster der Adresse", kopf=kopf)
            if b.ergebnis == "fehler" or (b.ergebnis == "kein_treffer" and not _iknaio_unbekannt(b.daten)):
                # Ein 404 heisst nur dann «Adresse unbekannt», wenn der Dienst das sagt. Sonst fehlt der Pfad: Das ist ein Ausfall
                self._melden("Iknaio (Cluster)", "fehler", b.id, b.fehler or f"keine verwertbare Antwort (HTTP {b.status})")
                self._fehlt("Iknaio (Cluster)", [adresse])
            else:
                self._gut("Iknaio (Cluster)")
            if b.ergebnis == "ok" and isinstance(b.daten, dict) and b.daten.get("no_addresses"):
                ergebnis.append(etikett("Iknaio", "hinweis", "Cluster",
                                        f"gehört zu einer Gruppe von {b.daten['no_addresses']} Adressen, die gemeinsam ausgegeben wurden", beleg=b.id))
        return ergebnis

    # ----- Abfrage

    def _dazu(self, kette: Kette, adresse: str, marken: list[dict]) -> None:
        vorhanden = self._marken.setdefault((kette.name, adresse), [])
        for m in marken:
            if not any(x["quelle"] == m["quelle"] and x["name"] == m["name"] and x["art"] == m["art"] for x in vorhanden):
                vorhanden.append(m)
        # Führt eine Quelle die Adresse als Dienst mit Kunden und eine andere als Mischdienst, stehen beide Angaben da, und dazu der
        # Widerspruch. Für die Verfolgung gilt die vorsichtigere: Hinter einem Mischdienst ist die Zuordnung nicht belastbar.
        dienste = sorted({m["quelle"] for m in vorhanden if m.get("dienst")})
        mischdienste = sorted({m["quelle"] for m in vorhanden if m.get("mischer")})
        if dienste and mischdienste and not any(m["name"] == "Quellen uneinig" for m in vorhanden):
            vorhanden.append(etikett("Gateway", "hinweis", "Quellen uneinig",
                                     f"{', '.join(dienste)} führt die Adresse als Dienst mit Kunden, {', '.join(mischdienste)} als Mischdienst. "
                                     "Beide Angaben stehen hier. Für die Verfolgung gilt die vorsichtigere: Mischdienst."))

    async def pruefen(self, kette: Kette, adressen: list[str], *, tief: bool = False, meldungen: bool = False) -> dict[str, list[dict]]:
        """Etiketten zu Adressen einer Kette. ``tief`` fragt zusätzlich die Quellen, die je Adresse eine eigene
        Abfrage brauchen (WalletExplorer, Tether-Sperrliste, Tronscan, Iknaio). ``meldungen``: auch Chainabuse."""
        adressen = list(dict.fromkeys(a for a in adressen if a))
        offen = [a for a in adressen if (kette.name, a) not in self._flach]
        if offen:
            await self._ofac_laden()
            self._tagpacks_laden()
            if kette.familie == "bitcoin":
                await self._ransomwhere_laden()
            # Eine Liste, die sich nicht laden oder nicht verwenden liess, hat keine dieser Adressen geprüft
            for name, gefragt in (("OFAC", self._an("ofac")), (krypto_listen.QUELLE, self._an("tagpacks")),
                                  ("Ransomwhere", kette.familie == "bitcoin" and self._an("ransomwhere"))):
                if gefragt and self.stand.get(name, {}).get("ergebnis") == "fehler":
                    self._fehlt(name, offen)
            trm = await self._trm(offen) if self._an("trm") else {}
            marken = await self._blockscout(kette, offen) if kette.familie == "evm" and self._an("blockscout") else {}
            for a in offen:
                self._dazu(kette, a, self._aus_listen(kette, a) + trm.get(_schluessel(a), []) + marken.get(_schluessel(a), []))
                self._flach.add((kette.name, a))
        for a in adressen if tief else []:
            if (kette.name, a) in self._tief:
                continue
            self._tief.add((kette.name, a))
            if kette.familie == "bitcoin" and self._an("walletexplorer"):
                self._dazu(kette, a, await self._walletexplorer(a))
            if kette.familie == "tron" and self._an("tether"):
                self._dazu(kette, a, await self._tether(a))
            if kette.familie == "tron" and self._an("tronscan"):
                self._dazu(kette, a, await self._tronscan(a))
            if self._an("iknaio"):
                self._dazu(kette, a, await self._iknaio(kette, a))
        for a in adressen if meldungen and self._an("chainabuse") else []:
            self._dazu(kette, a, await self._chainabuse(a))
        return {a: list(self._marken.get((kette.name, a), [])) for a in adressen}

    def merken(self, kette: Kette, adresse: str, marken: list[dict]) -> None:
        """Etiketten, die schon mit einer anderen Antwort kamen (Blockscout hängt sie an Transaktionen)."""
        if marken:
            self._dazu(kette, adresse, marken)

    def bekannt(self, kette: Kette, adresse: str) -> list[dict]:
        return list(self._marken.get((kette.name, adresse), []))

    def tief_geprueft(self, kette: Kette, adresse: str) -> bool:
        return (kette.name, adresse) in self._tief

    def quellen_mit_treffer(self) -> set[str]:
        return {e["quelle"] for liste in self._marken.values() for e in liste}


def _abfrage_zuerst(marken: list[dict]) -> list[dict]:
    """Für den Namen eines Dienstes zählt zuerst, was eine Abfragequelle heute sagt. Die lokale Liste führt Akteure unter einer
    Kennung und mit dem Stand ihres Datums: Sie benennt, wo keine Abfragequelle einen Namen hat."""
    return sorted(marken, key=lambda m: m["quelle"] == krypto_listen.QUELLE)


def mischer(marken: list[dict]) -> str | None:
    """Name des Mischdienstes, wenn ein Etikett die Adresse einem zuordnet. Sonst None."""
    marken = _abfrage_zuerst(marken)
    namen = [m["name"] for m in marken if m.get("mischer")]
    return (next((m["name"] for m in marken if m.get("mischer") and m["art"] == "name"), None) or namen[0]) if namen else None


def dienst(marken: list[dict]) -> str | None:
    """Name des Dienstes mit Kunden (Börse, Zahlungsdienst), wenn die Etiketten die Adresse einem zuordnen. Sonst None."""
    if mischer(marken):
        return None
    marken = _abfrage_zuerst(marken)
    namen = [m.get("betreiber") or m["name"] for m in marken if m.get("dienst") and m["art"] == "name"]
    if namen:
        return namen[0]
    arten = [m["name"] for m in marken if m.get("dienst")]
    return arten[0] if arten else None


def kurz(marken: list[dict]) -> list[str]:
    """Etiketten als kurze Texte für Listen und Diagramme: «Binance: Hot Wallet (Blockscout)»."""
    texte = []
    for m in marken:
        if m["art"] == "hinweis" and m["name"] == "Hinweis":
            continue
        t = f"{m['name']} ({m['quelle']})"
        if t not in texte:
            texte.append(t)
    return texte


def quellen_pruefen(namen: list[str] | None) -> set[str] | None:
    if not namen:
        return None
    gewaehlt = {n.strip().lower() for n in namen if n and n.strip()}
    fremd = gewaehlt - set(QUELLEN)
    if fremd:
        raise Abbruch(f"Unbekannte Quelle(n): {', '.join(sorted(fremd))}. Möglich: {', '.join(QUELLEN)}.")
    return gewaehlt


__all__ = ["Zuordner", "blockscout_etiketten", "dienst", "etikett", "kurz", "ofac_lesen", "quellen_pruefen", "KETTEN", "gleich"]

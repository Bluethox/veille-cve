#!/usr/bin/env python3
"""Mise à jour des données de veille : CERT-FR, NVD, CVE.org, CISA KEV, résumés Gemini.

Lancé toutes les heures par GitHub Actions. Peut aussi être lancé à la main :
    python scripts/update.py --minutes 10
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from veille import certfr, cvelist, gemini, kev, nvd, sorties  # noqa: E402
from veille.catalogue import Catalogue  # noqa: E402
from veille.common import (ERREURS, Echeance, ecrire_json, erreur, iso, lire_json,  # noqa: E402
                           log, maintenant, parse_date)

RACINE = Path(__file__).resolve().parent.parent
RETENTION_JOURS = int(os.environ.get("RETENTION_JOURS", "") or "183")  # 6 mois
# Version du format des données : la changer relance le parcours complet de l'historique.
# 2 : toutes les CVE (plus seulement celles du catalogue), 6 mois, CVE.org.
SCHEMA = 2
# Un bulletin CERT-FR qui cite beaucoup de CVE anciennes (noyau Linux, bibliothèques
# tierces) n'ajoute ces CVE que s'il concerne un produit du catalogue.
MAX_CVE_BULLETIN_HORS_CATALOGUE = 25


class Stockage:
    """Fiches CVE (data/cve/AAAA/ID.json) et bulletins CERT-FR (data/certfr/REF.json)."""

    def __init__(self, dossier: Path):
        self.dossier = dossier
        self.recs: dict[str, dict] = {}
        self.bulletins: dict[str, dict] = {}
        self.sales: set[str] = set()
        self.bulletins_sales: set[str] = set()
        for f in (dossier / "cve").glob("*/*.json"):
            r = lire_json(f)
            if r:
                self.recs[r["id"]] = r
        for f in (dossier / "certfr").glob("*.json"):
            b = lire_json(f)
            if b:
                self.bulletins[b["ref"]] = b

    def chemin(self, cid: str) -> Path:
        annee = cid.split("-")[1] if cid.count("-") >= 2 else "autres"
        return self.dossier / "cve" / annee / f"{cid}.json"

    def obtenir(self, cid: str) -> dict:
        r = self.recs.get(cid)
        if r is None:
            r = {"id": cid, "vu_le": iso(maintenant()), "certfr": [], "produits_certfr": []}
            self.recs[cid] = r
        self.sales.add(cid)
        return r

    def supprimer(self, cid: str) -> None:
        self.recs.pop(cid, None)
        self.sales.discard(cid)
        try:
            self.chemin(cid).unlink()
        except FileNotFoundError:
            pass

    def enregistrer(self) -> None:
        for cid in self.sales:
            if cid in self.recs:
                ecrire_json(self.chemin(cid), self.recs[cid])
        for ref in self.bulletins_sales:
            if ref in self.bulletins:
                ecrire_json(self.dossier / "certfr" / f"{ref}.json", self.bulletins[ref])
        self.sales.clear()
        self.bulletins_sales.clear()


def site_url() -> str:
    url = os.environ.get("SITE_URL", "").strip()
    if not url:
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        if "/" in repo:
            proprio, nom = repo.split("/", 1)
            if nom.lower() == f"{proprio.lower()}.github.io":
                url = f"https://{proprio.lower()}.github.io/"
            else:
                url = f"https://{proprio.lower()}.github.io/{nom}/"
        else:
            url = "http://localhost:8000/"
    return url if url.endswith("/") else url + "/"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--donnees", default=str(RACINE / "site" / "data"))
    ap.add_argument("--catalogue", default=str(RACINE / "site" / "catalog.json"))
    ap.add_argument("--minutes", type=float, default=float(os.environ.get("DUREE_MAX_MINUTES", "40")))
    ap.add_argument("--sans-reseau", action="store_true", help="régénère seulement les fichiers du site")
    args = ap.parse_args()

    dossier = Path(args.donnees)
    dossier.mkdir(parents=True, exist_ok=True)
    cat = Catalogue(Path(args.catalogue))
    st = Stockage(dossier)
    etat = lire_json(dossier / "etat.json", {}) or {}
    debut_execution = maintenant()
    limite = debut_execution - timedelta(days=RETENTION_JOURS)
    ech = Echeance(args.minutes)
    sources = etat.setdefault("sources", {})

    empreinte_cat = cat.empreinte()
    if etat.get("schema") != SCHEMA:
        # Nouveau format de données : parcours complet de l'historique CERT-FR et NVD
        log(f"Nouveau format de données ({SCHEMA}) : parcours complet de l'historique")
        for k in ("historique_fini", "curseurs", "finis", "vus"):
            etat.setdefault("certfr", {}).pop(k, None)
        for k in ("historique_fini", "curseur_historique", "debut_historique"):
            etat.setdefault("nvd", {}).pop(k, None)
        etat["schema"] = SCHEMA
        etat["catalogue"] = empreinte_cat
        for r in st.recs.values():
            if r.pop("traduction", None) is not None:  # traductions abandonnées
                st.sales.add(r["id"])

    # Catalogue modifié (produit ajouté, règles changées) : toutes les CVE et tous les
    # bulletins CERT-FR sont déjà collectés, les produits sont recalculés à chaque
    # collecte. On repasse seulement les bulletins enregistrés (sans réseau), pour
    # rattacher les CVE anciennes qu'ils citent aux nouveaux produits.
    retraiter_bulletins = etat.get("catalogue") != empreinte_cat and bool(st.recs)
    etat["catalogue"] = empreinte_cat
    log(f"{len(st.recs)} CVE et {len(st.bulletins)} bulletins en stock ; limite {limite.date()}")

    def sauver_etat():
        ecrire_json(dossier / "etat.json", etat, compact=False)

    # ------------------------------------------------------------------ KEV
    kev_data = None
    if not args.sans_reseau:
        kev_data = kev.charger()
        if kev_data is not None:
            sources["kev"] = {"ok": iso(maintenant()), "n": len(kev_data)}
            # Failles anciennes ajoutées récemment au catalogue KEV : alertes du jour
            for cid, k in kev_data.items():
                if cid not in st.recs and (k.get("ajout") or "") >= limite.date().isoformat():
                    st.obtenir(cid)

    # -------------------------------------------------------------- CERT-FR
    ecf = etat.setdefault("certfr", {})
    vus = ecf.setdefault("vus", {})

    def traiter_bulletin(b: dict) -> None:
        vus[b["ref"]] = b["maj"]
        d = parse_date(b["date"])
        if d and d < limite:
            return
        prods = cat.par_certfr(certfr.texte_correspondance(b))
        b["produits"] = prods
        st.bulletins[b["ref"]] = b
        st.bulletins_sales.add(b["ref"])
        ids = b["cves"] or [b["ref"]]  # bulletin sans CVE : il devient lui-même une alerte
        creer = bool(prods) or len(ids) <= MAX_CVE_BULLETIN_HORS_CATALOGUE
        for cid in ids:
            if cid not in st.recs and not creer:
                continue
            r = st.obtenir(cid)
            if b["ref"] not in r["certfr"]:
                r["certfr"].append(b["ref"])
            r["produits_certfr"] = sorted(set(r["produits_certfr"]) | set(prods))
            if not b["cves"]:
                r["sans_cve"] = True
                r["description"] = b["resume"]
                r["publie"] = b["date"]

    if retraiter_bulletins:
        log("Catalogue modifié : bulletins CERT-FR repassés avec les nouveaux produits")
        for b in list(st.bulletins.values()):
            traiter_bulletin(b)
        st.enregistrer()

    if not args.sans_reseau:
        try:
            refs = certfr.lire_flux()
            max_connu: dict[str, int] = {}
            for ref in refs:
                a, t, n = certfr.numero(ref)
                max_connu[f"{a}-{t}"] = max(max_connu.get(f"{a}-{t}", 0), n)
            nouveaux = 0
            for ref in refs:
                if ref in vus:
                    continue
                b = certfr.telecharger(ref)
                if b:
                    traiter_bulletin(b)
                    nouveaux += 1
            # Les bulletins récents sont souvent révisés (nouveaux correctifs, CVE) :
            # on les relit toutes les 6 heures.
            dern = parse_date(ecf.get("relecture"))
            if not dern or maintenant() - dern > timedelta(hours=6):
                recents = [b for b in st.bulletins.values()
                           if (parse_date(b.get("maj")) or limite) > maintenant() - timedelta(days=21)
                           or (b["type"] == "alerte" and not b.get("cloture"))]
                for b in recents:
                    if ech.depassee(300):
                        break
                    nb = certfr.telecharger(b["ref"])
                    if nb and nb["maj"] != b.get("maj"):
                        traiter_bulletin(nb)
                ecf["relecture"] = iso(maintenant())
            log(f"CERT-FR : {len(refs)} bulletins dans les flux, {nouveaux} nouveaux")
            if not ecf.get("historique_fini"):
                annees = list(range(limite.year, debut_execution.year + 1))
                n = certfr.parcourir_historique(ecf, annees, max_connu, ech, traiter_bulletin)
                log(f"CERT-FR : {n} bulletins lus dans l'historique")
                if all(f"{a}-{t}" in ecf.get("finis", []) for a in annees for t in ("ALE", "AVI")):
                    ecf["historique_fini"] = True
            sources["certfr"] = {"ok": iso(maintenant()), "historique_fini": bool(ecf.get("historique_fini"))}
        except Exception as e:  # noqa: BLE001
            erreur(f"CERT-FR : {e}")
        st.enregistrer()
        sauver_etat()

    # ------------------------------------------------------------------ NVD
    env = etat.setdefault("nvd", {})
    api = nvd.Nvd()

    def fusionner(ex: dict) -> None:
        r = st.recs.get(ex["id"])
        if r and r.get("nvd") and r.get("modifie") == ex["modifie"] and r.get("publie") == ex["publie"]:
            return
        r = st.obtenir(ex["id"])
        r.update(ex)
        r["nvd"] = True

    jour_limite = limite.date().isoformat()

    def traiter_cve(cve: dict) -> None:
        """Toutes les CVE publiées dans la période de conservation sont gardées."""
        cid = cve.get("id")
        if not cid:
            return
        ex = nvd.extraire(cve)
        if ex["rejetee"]:
            if cid in st.recs:
                st.supprimer(cid)
            return
        if cid in st.recs or (ex["publie"] or "") >= jour_limite:
            fusionner(ex)

    if not args.sans_reseau:
        try:
            if not env.get("historique_fini"):
                env.setdefault("debut_historique", iso(debut_execution))
                fin = parse_date(env["debut_historique"])
                cur = env.setdefault("curseur_historique", {})
                if nvd.parcourir(api, {"critere": "pub"}, limite, fin, cur, ech, traiter_cve):
                    env["historique_fini"] = True
                    env["derniere_modif"] = env["debut_historique"]
                    log("NVD : historique terminé")
            if env.get("historique_fini") and not ech.depassee(300):
                debut = parse_date(env["derniere_modif"]) - timedelta(hours=2)
                cur = env.setdefault("curseur_incr", {})
                if nvd.parcourir(api, {"critere": "lastMod"}, debut, debut_execution, cur, ech, traiter_cve):
                    env["derniere_modif"] = iso(debut_execution)
                    env["curseur_incr"] = {}
            # CVE connues seulement par le CERT-FR : on va chercher leur fiche NVD une par une.
            if env.get("historique_fini"):
                max_unitaires = 300 if api.cle else 40
                hier = iso(maintenant() - timedelta(days=1))
                manquantes = [r for r in st.recs.values()
                              if not r.get("nvd") and not r.get("sans_cve")
                              and (r.get("nvd_essai") or "") < hier]
                for r in manquantes[:max_unitaires]:
                    if ech.depassee(240):
                        break
                    r["nvd_essai"] = iso(maintenant())
                    st.sales.add(r["id"])
                    cve = api.cve(r["id"])
                    if cve:
                        fusionner(nvd.extraire(cve))
            sources["nvd"] = {"ok": iso(maintenant()), "historique_fini": bool(env.get("historique_fini")),
                              "cle": bool(api.cle)}
        except Exception as e:  # noqa: BLE001
            erreur(f"NVD : {e}")
        st.enregistrer()
        sauver_etat()

    # -------------------------------------------------------------- CVE.org
    # Éditeur, produits et titre déclarés par l'éditeur : disponibles dès la publication,
    # bien avant l'analyse du NVD. Les CVE récentes sont relues deux fois par jour.
    if not args.sans_reseau:
        try:
            semaine = (maintenant() - timedelta(days=7)).date().isoformat()
            il_y_a_12h = iso(maintenant() - timedelta(hours=12))
            a_lire = [r for r in st.recs.values()
                      if r["id"].startswith("CVE-") and not r.get("sans_cve")
                      and (not r.get("cna") or ((r.get("date") or r.get("publie") or "") >= semaine
                                                and r["cna"].get("le", "") < il_y_a_12h))]
            a_lire.sort(key=lambda r: (r.get("cna") is None, r.get("date") or r.get("publie") or ""), reverse=True)
            lues = cvelist.recuperer([r["id"] for r in a_lire], ech, marge=min(900, args.minutes * 60 * 0.35))
            for cid, fiche in lues.items():
                st.recs[cid]["cna"] = fiche
                st.sales.add(cid)
            reste = len(a_lire) - len(lues)
            log(f"CVE.org : {len(lues)} fiches lues, {reste} en attente")
            sources["cveorg"] = {"ok": iso(maintenant()), "en_attente": reste}
        except Exception as e:  # noqa: BLE001
            erreur(f"CVE.org : {e}")
        st.enregistrer()

    # --------------------------------------------- KEV, produits, rétention
    if kev_data is not None:
        for cid, r in st.recs.items():
            k = kev_data.get(cid)
            if k != r.get("kev"):
                if k:
                    r["kev"] = k
                else:
                    r.pop("kev", None)
                st.sales.add(cid)

    for cid in list(st.recs):
        r = st.recs[cid]
        prods = cat.produits_finaux(r)
        dates = []
        if r.get("publie") and r["publie"] >= limite.date().isoformat():
            dates.append(r["publie"][:10])
        for ref in r.get("certfr") or []:
            b = st.bulletins.get(ref)
            if b and b.get("date") and b["date"] >= limite.date().isoformat():
                dates.append(b["date"])
        if r.get("kev", {}).get("ajout") and r["kev"]["ajout"] >= limite.date().isoformat():
            dates.append(r["kev"]["ajout"])
        if not dates or r.get("rejetee") or (r.get("cna") or {}).get("etat") == "REJECTED":
            st.supprimer(cid)
            continue
        date = min(dates)
        if prods != r.get("produits") or date != r.get("date"):
            r["produits"] = prods
            r["date"] = date
            st.sales.add(cid)
    for ref in list(st.bulletins):
        if (st.bulletins[ref].get("date") or "") < limite.date().isoformat():
            st.bulletins.pop(ref)
            (dossier / "certfr" / f"{ref}.json").unlink(missing_ok=True)

    # --------------------------------------------------------------- Gemini
    g = gemini.Gemini()
    noms = {p.id: p.nom for p in cat.produits}
    if g.actif and not args.sans_reseau:
        # Ordre : de l'alerte la plus récente à la plus ancienne. GEMINI_JOURS (facultatif)
        # limite l'âge des alertes résumées ; 0 = toutes.
        jours = int(os.environ.get("GEMINI_JOURS", "0") or 0)
        recent = (maintenant() - timedelta(days=jours)).date().isoformat() if jours else ""
        sans, perimees = [], []
        for r in st.recs.values():
            if not r["produits"]:  # résumés réservés aux produits du catalogue
                continue
            if recent and r["date"] < recent and not r.get("kev"):
                continue
            e = gemini.entree(r, st.bulletins, [noms[p] for p in r["produits"]])
            if not r.get("fiche"):
                sans.append((r, e))
            elif r["fiche"].get("empreinte") != gemini.empreinte(e):
                perimees.append((r, e))
        cle = lambda x: (x[0]["date"], (x[0].get("cvss") or {}).get("score", 0))  # noqa: E731
        sans.sort(key=cle, reverse=True)
        perimees.sort(key=cle, reverse=True)
        a_faire = sans + perimees
        faites = gemini.resumer(g, a_faire, ech)
        for r, _ in a_faire:
            if r.get("fiche"):
                st.sales.add(r["id"])
        log(f"Gemini : {faites} fiches générées, {len(sans)} sans résumé avant ce passage")

        sources["gemini"] = {"ok": iso(maintenant()), "modele": g.modele, "jours": jours,
                             "en_attente": max(0, len(sans) - faites)}

    st.enregistrer()

    # -------------------------------------------------------------- sorties
    recs = list(st.recs.values())
    mois = sorties.ecrire_listes(dossier, recs, st.bulletins, sorties.lire_alias(RACINE / "site" / "alias.json"))
    sorties.ecrire_rss(dossier, recs, st.bulletins, cat, site_url())
    sans_fiche = sum(1 for r in recs if r["produits"] and not r.get("fiche"))
    sorties.ecrire_index(dossier, mois, recs, etat, {
        "sources": sources,
        "historique": {"certfr": bool(ecf.get("historique_fini")), "nvd": bool(env.get("historique_fini"))},
        "resumes": {"actif": g.actif, "sans_resume": sans_fiche},
        "erreurs": ERREURS[-10:],
        "retention_jours": RETENTION_JOURS,
    })
    sauver_etat()
    log(f"Terminé : {len(recs)} alertes, {len(ERREURS)} erreur(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Catalogue des produits et règles de correspondance."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .common import lire_json
from .editeurs import cle as cle_editeur


@dataclass
class Produit:
    id: str
    nom: str
    editeur: str
    categorie: str
    mode: str = "cpe"          # cpe | union | motscles
    cpe: list[str] = field(default_factory=list)
    certfr: list[re.Pattern] = field(default_factory=list)
    motscles: list[re.Pattern] = field(default_factory=list)
    plateforme: bool = False   # retenir aussi les CVE où le produit n'est que la plateforme
    inventaire: list[re.Pattern] = field(default_factory=list)     # noms dans l'inventaire (logiciels)
    inventaire_os: list[re.Pattern] = field(default_factory=list)  # « nom version » du système


class Catalogue:
    def __init__(self, path: Path):
        brut = lire_json(path)
        self.categories = brut.get("categories", [])
        self.produits: list[Produit] = []
        ids = set()
        for p in brut["produits"]:
            if p["id"] in ids:
                raise ValueError(f"Identifiant en double dans le catalogue : {p['id']}")
            ids.add(p["id"])
            self.produits.append(Produit(
                id=p["id"], nom=p["nom"], editeur=p.get("editeur", ""),
                categorie=p.get("categorie", "Autres"), mode=p.get("mode", "cpe"),
                cpe=[c.lower() for c in p.get("cpe", [])],
                certfr=[re.compile(x, re.I) for x in p.get("certfr", [])],
                motscles=[re.compile(x, re.I) for x in p.get("motscles", [])],
                plateforme=bool(p.get("plateforme")),
                inventaire=[re.compile(x, re.I) for x in p.get("inventaire", [])],
                inventaire_os=[re.compile(x, re.I) for x in p.get("inventaire_os", [])],
            ))
        self.par_id = {p.id: p for p in self.produits}
        for p in self.produits:
            # « VMware (Broadcom) », « Bitwarden, Vaultwarden » → plusieurs noms d'éditeur
            noms = re.split(r"[,/()]| et ", p.editeur)
            p.cles_editeur = {k for k in (cle_editeur(n) for n in [p.editeur, *noms]) if k}

    def empreinte(self) -> str:
        """Empreinte des règles de correspondance (change si un produit est ajouté ou modifié)."""
        import hashlib, json
        regles = [[p.id, p.mode, p.cpe, [r.pattern for r in p.certfr], [r.pattern for r in p.motscles],
                   p.plateforme] for p in self.produits]
        return hashlib.sha256(json.dumps(regles, sort_keys=True).encode()).hexdigest()[:16]

    # --- correspondances brutes -------------------------------------------------
    def par_cpe(self, cpes: list[str]) -> list[str]:
        """Produits dont un préfixe CPE correspond à l'une des CPE vulnérables."""
        res = []
        for p in self.produits:
            if any(c.startswith(pref) for pref in p.cpe for c in cpes):
                res.append(p.id)
        return res

    def par_motscles(self, texte: str) -> list[str]:
        return [p.id for p in self.produits if any(r.search(texte) for r in p.motscles)]

    def par_certfr(self, texte: str) -> list[str]:
        return [p.id for p in self.produits if any(r.search(texte) for r in p.certfr)]

    def par_cna(self, aff: list) -> set[str]:
        """Produits déclarés sur CVE.org ([éditeur, produit]). Les noms de produits
        (règles certfr) ne comptent que si l'éditeur est celui du catalogue : « Teams »
        ou « Copilot » d'un autre éditeur ne sont pas ceux de Microsoft."""
        res: set[str] = set()
        for v, pr in aff:
            texte = f"{v} {pr}"
            cv = cle_editeur(v)
            for p in self.produits:
                if p.id in res:
                    continue
                meme = bool(cv) and cv in p.cles_editeur
                if any(r.search(texte) for r in p.motscles) or (meme and any(r.search(texte) for r in p.certfr)):
                    res.add(p.id)
        return res

    # --- attribution finale -----------------------------------------------------
    def produits_finaux(self, rec: dict) -> list[str]:
        """Combine les correspondances NVD (CPE, mots-clés) et CERT-FR selon le mode
        de chaque produit. Recalculé à chaque génération : une modification du
        catalogue s'applique aux CVE déjà enregistrées."""
        cpes = rec.get("cpes") or []
        a_cpe = bool(cpes)
        texte = " ".join(filter(None, [rec.get("description"), (rec.get("kev") or {}).get("nom")]))
        p_cpe = set(self.par_cpe(cpes)) if a_cpe else set()
        # Plateformes (ex. Windows Server pour une faille .NET) : seulement pour les
        # produits marqués « plateforme » dans le catalogue (les systèmes d'exploitation).
        plat = set(self.par_cpe(rec.get("plateformes") or []))
        p_cpe |= {p.id for p in self.produits if p.plateforme and p.id in plat}
        # Produits déclarés par l'éditeur sur CVE.org (disponibles dès la publication)
        p_cna = self.par_cna((rec.get("cna") or {}).get("aff") or [])
        p_mc = set(self.par_motscles(texte))
        p_cf = set(rec.get("produits_certfr") or [])
        res = []
        for p in self.produits:
            if p.id in p_cna:
                res.append(p.id)
                continue
            if p.mode == "union":
                ok = p.id in p_cpe or p.id in p_cf or (not a_cpe and p.id in p_mc)
            elif p.mode == "motscles":
                ok = p.id in p_mc or p.id in p_cf
            elif a_cpe:
                ok = p.id in p_cpe
            elif p.motscles and texte and not rec.get("sans_cve"):
                # Pas encore de CPE : un bulletin CERT-FR couvre souvent plusieurs produits
                # d'un éditeur, on exige donc que le texte de la CVE cite le produit.
                ok = p.id in p_mc
            else:
                ok = p.id in p_mc or p.id in p_cf
            if ok:
                res.append(p.id)
        return res

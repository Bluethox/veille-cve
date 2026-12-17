"""Catalogue des produits et règles de correspondance."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .common import lire_json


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
            ))
        self.par_id = {p.id: p for p in self.produits}

    def empreinte(self) -> str:
        """Empreinte des règles de correspondance (change si un produit est ajouté ou modifié)."""
        import hashlib, json
        regles = [[p.id, p.mode, p.cpe, [r.pattern for r in p.certfr], [r.pattern for r in p.motscles]]
                  for p in self.produits]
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

    # --- attribution finale -----------------------------------------------------
    def produits_finaux(self, rec: dict) -> list[str]:
        """Combine les correspondances NVD (CPE, mots-clés) et CERT-FR selon le mode
        de chaque produit. Recalculé à chaque génération : une modification du
        catalogue s'applique aux CVE déjà enregistrées."""
        cpes = rec.get("cpes") or []
        a_cpe = bool(cpes)
        texte = " ".join(filter(None, [rec.get("description"), (rec.get("kev") or {}).get("nom")]))
        p_cpe = set(self.par_cpe(cpes)) if a_cpe else set()
        p_mc = set(self.par_motscles(texte))
        p_cf = set(rec.get("produits_certfr") or [])
        res = []
        for p in self.produits:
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

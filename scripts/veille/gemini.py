"""Résumés en français générés par Gemini (palier gratuit Google AI Studio)."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from .common import HttpError, erreur, http, iso, log, maintenant

API = "https://generativelanguage.googleapis.com/v1beta/models/{modele}:generateContent"

# Consignes partagées avec le site (génération à la demande depuis le navigateur)
CONSIGNES = (Path(__file__).resolve().parents[2] / "site" / "assets" / "gemini-consignes.txt").read_text(encoding="utf-8")

CONSIGNES_TRADUCTION = """Tu traduis en français des fiches de vulnérabilités (CVE) pour une équipe
d'exploitation française. Pour chaque élément fourni, renvoie :
- "titre" : un titre court en français (90 caractères max) qui nomme le type de faille et le
  produit, ex. « Élévation de privilèges dans le noyau Windows »
- "description" : la traduction fidèle et complète de "description" en français, sans rien ajouter
- "action_kev" : la traduction de "action_kev" s'il est présent, sinon chaîne vide
Garde tels quels les noms de produits, de fonctions, de fichiers, les numéros de version et
les identifiants. Réponds uniquement avec un objet JSON dont les clés sont les identifiants.
"""

CHAMPS_TRADUCTION = ("titre", "description", "action_kev")

CHAMPS = ("titre", "resume", "impact", "versions", "correctif", "contournement", "priorite")


# Modèles essayés dans l'ordre quand le précédent est surchargé (503), introuvable (404)
# ou à court de quota (429). Chaque modèle a son propre quota gratuit.
MODELES_SECOURS = "gemini-3.5-flash,gemini-3.6-flash,gemini-flash-lite-latest,gemini-3.5-flash-lite,gemini-3.1-flash-lite"
# Traduction : modèles légers d'abord (quotas plus larges, réponses rapides).
MODELES_TRADUCTION = "gemini-3.5-flash-lite,gemini-3.1-flash-lite,gemini-flash-lite-latest,gemini-3.5-flash,gemini-flash-latest"


class QuotaAtteint(Exception):
    pass


class Indisponible(Exception):
    pass


class Gemini:
    def __init__(self, principal: str = "", secours: str = ""):
        self.cle = os.environ.get("GEMINI_API_KEY", "").strip()
        # Modèle principal puis modèle de secours (quotas gratuits distincts par modèle),
        # utilisé si le premier est surchargé (503) ou si son quota est épuisé (429).
        principal = principal or os.environ.get("GEMINI_MODEL", "").strip() or "gemini-flash-latest"
        secours = secours or os.environ.get("GEMINI_MODEL_SECOURS", "").strip() or MODELES_SECOURS
        self.modeles = [principal, *[m.strip() for m in secours.split(",")]]
        self.modeles = list(dict.fromkeys(m for m in self.modeles if m))
        self.modele = self.modeles[0]
        self.max_appels = int(os.environ.get("GEMINI_MAX_APPELS", "12") or 12)
        self.par_lot = int(os.environ.get("GEMINI_PAR_LOT", "5") or 5)
        self.pause = float(os.environ.get("GEMINI_PAUSE", "7") or 7)
        self.appels = 0

    @property
    def actif(self) -> bool:
        return bool(self.cle)

    def lister_modeles(self) -> None:
        """Note dans le journal les modèles accessibles avec la clé (aide au diagnostic)."""
        if getattr(self, "_listes", False):
            return
        self._listes = True
        try:
            d = json.loads(http("https://generativelanguage.googleapis.com/v1beta/models?pageSize=200",
                                headers={"x-goog-api-key": self.cle}, timeout=30, essais=1))
            noms = sorted(m["name"].split("/")[-1] for m in d.get("models", [])
                          if "generateContent" in m.get("supportedGenerationMethods", []))
            log("Gemini : modèles disponibles : " + ", ".join(noms))
        except Exception as e:  # noqa: BLE001
            log(f"Gemini : liste des modèles indisponible ({e})")

    def generer(self, entrees: list[dict]) -> dict[str, dict]:
        """Un appel pour un lot de CVE. Renvoie {cve_id: fiche}."""
        return self._appel(CONSIGNES, entrees, CHAMPS)

    def traduire(self, entrees: list[dict]) -> dict[str, dict]:
        """Traduction des titres et descriptions d'un lot de CVE."""
        return self._appel(CONSIGNES_TRADUCTION, entrees, CHAMPS_TRADUCTION)

    def _appel(self, consignes: str, entrees: list[dict], champs) -> dict[str, dict]:
        if self.appels:
            time.sleep(self.pause)
        self.appels += 1
        corps = {
            "systemInstruction": {"parts": [{"text": consignes}]},
            "contents": [{"role": "user", "parts": [{"text": json.dumps(entrees, ensure_ascii=False)}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
        }
        while True:
            try:
                brut = http(API.format(modele=self.modele),
                            headers={"x-goog-api-key": self.cle, "Content-Type": "application/json"},
                            data=json.dumps(corps).encode("utf-8"), timeout=300, essais=2, attente=15)
                break
            except HttpError as e:
                if e.code not in (429, 500, 502, 503, 504, 404):
                    raise
                suivant = self.modeles.index(self.modele) + 1
                if suivant < len(self.modeles):
                    log(f"Gemini : {self.modele} indisponible (HTTP {e.code}), bascule sur {self.modeles[suivant]}")
                    self.modele = self.modeles[suivant]
                    continue
                self.lister_modeles()
                if e.code == 429:
                    raise QuotaAtteint(e.body) from None
                raise Indisponible(f"HTTP {e.code}") from None
        rep = json.loads(brut)
        texte = ""
        for c in rep.get("candidates") or []:
            for p in (c.get("content") or {}).get("parts") or []:
                if not p.get("thought"):
                    texte += p.get("text", "")
        texte = texte.strip()
        if texte.startswith("```"):
            texte = texte.strip("`")
            texte = texte[texte.find("{"):]
        obj = json.loads(texte)
        res = {}
        if isinstance(obj, list):  # certains modèles renvoient une liste
            obj = {o.get("id") or o.get("cve"): o for o in obj if isinstance(o, dict)}
        for cid, fiche in obj.items():
            if isinstance(fiche, dict):
                res[cid] = {k: str(fiche.get(k) or "").strip() for k in champs}
        return res


def entree(rec: dict, bulletins: dict, noms_produits: list[str]) -> dict:
    """Textes sources envoyés au modèle pour une CVE."""
    e = {
        "id": rec["id"],
        "produits_surveilles": noms_produits,
        "description_nvd": (rec.get("description") or "")[:2500],
        "cvss": rec.get("cvss"),
        "faiblesses": rec.get("cwe"),
        "plages_versions_nvd": [p for p in (rec.get("plages") or [])][:25],
    }
    if rec.get("kev"):
        e["cisa_kev"] = {"exploitee_activement": True, "action_requise": rec["kev"].get("action"),
                         "notes": rec["kev"].get("notes", "")[:500]}
    bs = []
    for ref in rec.get("certfr") or []:
        b = bulletins.get(ref)
        if not b:
            continue
        bs.append({"reference": ref, "titre": b["titre"], "resume": b["resume"][:1200],
                   "risques": b["risques"], "systemes_affectes": b["systemes"][:25],
                   "solution": b["solution"][:1200],
                   "avis_editeurs": [a["titre"] + " " + a["url"] for a in b["avis_editeurs"][:8]]})
    if bs:
        e["bulletins_certfr"] = bs[:3]
    e["references_correctifs"] = [r["url"] for r in rec.get("references") or []
                                  if set(r.get("tags") or []) & {"Patch", "Vendor Advisory", "Mitigation"}][:10]
    return e


def empreinte(e: dict) -> str:
    return hashlib.sha256(json.dumps(e, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def resumer(g: Gemini, a_traiter: list[tuple[dict, dict]], echeance) -> int:
    """a_traiter : [(enregistrement, entree)] par ordre de priorité. Modifie les
    enregistrements sur place. Renvoie le nombre de fiches générées."""
    faites = 0
    for i in range(0, len(a_traiter), g.par_lot):
        if g.appels >= g.max_appels or echeance.depassee(60):
            break
        lot = a_traiter[i:i + g.par_lot]
        try:
            fiches = g.generer([e for _, e in lot])
        except QuotaAtteint:
            log("Gemini : quota gratuit atteint, les résumés reprendront à la prochaine collecte")
            break
        except Indisponible as e:
            log(f"Gemini : service surchargé ({e}), nouvel essai à la prochaine collecte")
            break
        except HttpError as e:
            msg = "clé refusée (vérifier GEMINI_API_KEY)" if e.code in (400, 401, 403) else f"HTTP {e.code}"
            erreur(f"Résumés Gemini : {msg}")
            break
        except Exception as e:  # noqa: BLE001
            log(f"Gemini : réponse inutilisable ({e}), lot ignoré")
            continue
        for rec, ent in lot:
            f = fiches.get(rec["id"])
            if f and f.get("resume"):
                f["empreinte"] = empreinte(ent)
                f["modele"] = g.modele
                f["date"] = iso(maintenant())
                rec["fiche"] = f
                faites += 1
    return faites


def entree_traduction(rec: dict) -> dict:
    e = {"id": rec["id"], "description": (rec.get("description") or "")[:3000]}
    if rec.get("kev") and rec["kev"].get("action"):
        e["action_kev"] = rec["kev"]["action"][:800]
    return e


def traduire(g: Gemini, a_traiter: list[tuple[dict, dict]], echeance, max_appels: int, par_lot: int = 40) -> int:
    """Traduit titres et descriptions NVD, par lots. Renvoie le nombre traduit."""
    faites = 0
    debut = g.appels
    for i in range(0, len(a_traiter), par_lot):
        if g.appels - debut >= max_appels or echeance.depassee(60):
            break
        lot = a_traiter[i:i + par_lot]
        try:
            res = g.traduire([e for _, e in lot])
        except (QuotaAtteint, Indisponible) as e:
            log(f"Gemini (traduction) : {type(e).__name__}, reprise à la prochaine collecte")
            break
        except HttpError as e:
            log(f"Gemini (traduction) : HTTP {e.code}")
            break
        except Exception as e:  # noqa: BLE001
            log(f"Gemini (traduction) : réponse inutilisable ({e}), lot ignoré")
            continue
        for rec, ent in lot:
            t = res.get(rec["id"])
            if t and t.get("description"):
                t["empreinte"] = empreinte(ent)
                rec["traduction"] = t
                faites += 1
    return faites

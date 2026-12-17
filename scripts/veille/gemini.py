"""Résumés en français générés par Gemini (palier gratuit Google AI Studio)."""
from __future__ import annotations

import hashlib
import json
import os
import time

from .common import HttpError, erreur, http, iso, log, maintenant

API = "https://generativelanguage.googleapis.com/v1beta/models/{modele}:generateContent"

CONSIGNES = """Tu es analyste en cybersécurité dans une équipe d'exploitation française.
Pour chaque vulnérabilité fournie, rédige une fiche en français, claire et concise,
UNIQUEMENT à partir des textes sources fournis (description NVD, bulletins CERT-FR,
avis des éditeurs, catalogue CISA KEV). N'invente aucune version, aucun numéro de
correctif, aucune commande ni aucun lien. Si une information manque dans les sources,
écris-le simplement (par exemple « Non précisé dans les sources : consulter l'avis de
l'éditeur »). Les numéros de version et de KB doivent être recopiés tels quels.

Réponds uniquement avec un objet JSON dont les clés sont les identifiants CVE, et
dont chaque valeur est un objet avec ces champs (chaînes de caractères) :
- "titre" : titre court (90 caractères max), ex. « Exécution de code à distance dans FortiOS SSL-VPN »
- "resume" : 2 à 4 phrases décrivant la faille et le composant touché
- "impact" : ce qu'un attaquant peut obtenir et les conditions (authentification, accès réseau…)
- "versions" : versions affectées et versions corrigées si les sources les donnent
- "correctif" : comment corriger (mise à jour, KB, version à installer), en étapes courtes
- "contournement" : mesure temporaire si les sources en donnent une, sinon chaîne vide
- "priorite" : « Critique », « Haute », « Moyenne » ou « Faible », selon le score CVSS,
  l'exploitation active (KEV) et l'exposition typique du produit
"""

CHAMPS = ("titre", "resume", "impact", "versions", "correctif", "contournement", "priorite")


class QuotaAtteint(Exception):
    pass


class Gemini:
    def __init__(self):
        self.cle = os.environ.get("GEMINI_API_KEY", "").strip()
        self.modele = os.environ.get("GEMINI_MODEL", "").strip() or "gemini-flash-latest"
        self.max_appels = int(os.environ.get("GEMINI_MAX_APPELS", "12") or 12)
        self.par_lot = int(os.environ.get("GEMINI_PAR_LOT", "5") or 5)
        self.pause = float(os.environ.get("GEMINI_PAUSE", "7") or 7)
        self.appels = 0

    @property
    def actif(self) -> bool:
        return bool(self.cle)

    def generer(self, entrees: list[dict]) -> dict[str, dict]:
        """Un appel pour un lot de CVE. Renvoie {cve_id: fiche}."""
        if self.appels:
            time.sleep(self.pause)
        self.appels += 1
        corps = {
            "systemInstruction": {"parts": [{"text": CONSIGNES}]},
            "contents": [{"role": "user", "parts": [{"text": json.dumps(entrees, ensure_ascii=False)}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
        }
        try:
            brut = http(API.format(modele=self.modele),
                        headers={"x-goog-api-key": self.cle, "Content-Type": "application/json"},
                        data=json.dumps(corps).encode("utf-8"), timeout=180, essais=2, attente=20)
        except HttpError as e:
            if e.code == 429:
                raise QuotaAtteint(e.body) from None
            raise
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
                res[cid] = {k: str(fiche.get(k) or "").strip() for k in CHAMPS}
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
            log("Gemini : quota atteint, les résumés restants seront faits plus tard")
            break
        except HttpError as e:
            erreur(f"Gemini : {e} {e.body[:200]}")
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

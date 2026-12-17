"""Source CVE.org (dépôt officiel CVEProject/cvelistV5 sur GitHub).

Le NVD n'indique les produits d'une CVE qu'après l'avoir analysée, ce qui peut
prendre des jours. La fiche officielle publiée par l'éditeur ou l'organisme qui a
attribué la CVE (le « CNA ») donne dès la publication : l'éditeur, les produits
touchés et un titre court."""
from __future__ import annotations

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor

from .common import HttpError, http, iso, log, maintenant

BRUT = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{annee}/{groupe}xxx/{id}.json"
VIDES = {"", "n/a", "na", "unknown", "unspecified", "none", "-", "*", "not applicable"}


def url(cid: str) -> str | None:
    m = re.fullmatch(r"CVE-(\d{4})-(\d+)", cid)
    if not m:
        return None
    num = m.group(2)
    return BRUT.format(annee=m.group(1), groupe=num[:-3] or "0", id=cid)


def extraire(j: dict) -> dict:
    meta = j.get("cveMetadata") or {}
    cna = (j.get("containers") or {}).get("cna") or {}
    aff: list[list[str]] = []
    for a in cna.get("affected") or []:
        v = str(a.get("vendor") or "").strip()
        p = str(a.get("product") or a.get("packageName") or "").strip()
        if v.lower() in VIDES:
            v = ""
        if p.lower() in VIDES:
            p = ""
        if (v or p) and [v, p] not in aff and len(aff) < 25:
            aff.append([v[:80], p[:120]])
    return {
        "titre": str(cna.get("title") or "").strip()[:200],
        "aff": aff,
        "org": meta.get("assignerShortName", ""),
        "etat": meta.get("state", ""),
        "le": iso(maintenant()),
    }


def _un(cid: str, entetes: dict) -> tuple[str, dict | None]:
    u = url(cid)
    if not u:
        return cid, None
    try:
        return cid, extraire(json.loads(http(u, headers=entetes, timeout=30, essais=2, attente=5)))
    except HttpError as e:
        if e.code == 404:  # pas (encore) dans le dépôt : réessai plus tard si elle est récente
            return cid, {"le": iso(maintenant()), "absente": True}
        raise
    except ValueError:
        return cid, {"le": iso(maintenant()), "absente": True}


def _entetes() -> dict:
    """Jeton GitHub (limites de débit plus larges), seulement s'il est accepté : un jeton
    refusé fait répondre 404 à raw.githubusercontent.com."""
    jeton = os.environ.get("GITHUB_TOKEN", "").strip()
    if not jeton:
        return {}
    entetes = {"Authorization": f"token {jeton}"}
    try:
        http(url("CVE-2024-3400"), headers=entetes, timeout=20, essais=1)
        return entetes
    except Exception:  # noqa: BLE001
        log("CVE.org : jeton GitHub refusé, lecture sans jeton")
        return {}


def recuperer(ids: list[str], echeance, marge: float = 240, fils: int = 16) -> dict[str, dict]:
    """Télécharge les fiches CVE.org de `ids` (dans l'ordre), tant que le temps le permet."""
    entetes = _entetes()
    res: dict[str, dict] = {}
    erreurs = 0
    with ThreadPoolExecutor(max_workers=fils) as pool:
        for i in range(0, len(ids), 400):
            if echeance.depassee(marge) or erreurs > 50:
                break
            for cid, fiche in pool.map(lambda c: _un_sur(c, entetes), ids[i:i + 400]):
                if fiche == "erreur":
                    erreurs += 1
                elif fiche:
                    res[cid] = fiche
    if erreurs:
        log(f"CVE.org : {erreurs} fiches non téléchargées (réessai à la prochaine collecte)")
    return res


def _un_sur(cid: str, entetes: dict):
    try:
        return _un(cid, entetes)
    except Exception:  # noqa: BLE001
        return cid, "erreur"

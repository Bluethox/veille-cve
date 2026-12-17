"""Source NVD (API CVE 2.0 du NIST)."""
from __future__ import annotations

import os
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from .common import HttpError, http_json, iso, log, maintenant

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FENETRE_MAX = timedelta(days=119)   # l'API refuse les plages de plus de 120 jours
PAR_PAGE = 2000
PARIS = ZoneInfo("Europe/Paris")


def jour_paris(horodatage: str | None) -> str | None:
    """Date (AAAA-MM-JJ) en heure de Paris d'un horodatage NVD exprimé en UTC."""
    if not horodatage:
        return None
    try:
        d = datetime.fromisoformat(horodatage[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return horodatage[:10] or None
    return d.astimezone(PARIS).date().isoformat()


class Nvd:
    def __init__(self):
        self.cle = os.environ.get("NVD_API_KEY", "").strip()
        # Limites publiques : 5 requêtes / 30 s sans clé, 50 / 30 s avec clé.
        self.pause = 0.8 if self.cle else 6.5
        self._dernier = 0.0

    def _get(self, params: dict) -> dict:
        attente = self.pause - (time.monotonic() - self._dernier)
        if attente > 0:
            time.sleep(attente)
        headers = {"apiKey": self.cle} if self.cle else {}
        url = API + "?" + urlencode(params)
        try:
            return http_json(url, headers=headers, timeout=120, essais=4, attente=15)
        finally:
            self._dernier = time.monotonic()

    def page(self, params: dict, start: int) -> dict:
        p = dict(params, startIndex=start, resultsPerPage=PAR_PAGE)
        return self._get(p)

    def cve(self, cve_id: str) -> dict | None:
        try:
            d = self._get({"cveId": cve_id})
        except HttpError as e:
            if e.code == 404:
                return None
            raise
        v = d.get("vulnerabilities") or []
        return v[0]["cve"] if v else None


def fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fenetres(debut: datetime, fin: datetime):
    d = debut
    while d < fin:
        f = min(d + FENETRE_MAX, fin)
        yield d, f
        d = f


# --- extraction --------------------------------------------------------------

def _cvss(metrics: dict) -> dict | None:
    for cle, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                         ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        lst = metrics.get(cle) or []
        if not lst:
            continue
        lst = sorted(lst, key=lambda m: 0 if m.get("type") == "Primary" else 1)
        m = lst[0]
        d = m.get("cvssData", {})
        score = d.get("baseScore")
        if score is None:
            continue
        sev = d.get("baseSeverity") or m.get("baseSeverity") or ""
        return {"score": float(score), "version": version,
                "vecteur": d.get("vectorString", ""), "severite": sev.upper(),
                "source": m.get("source", "")}
    return None


def _cpes(cve: dict) -> tuple[list[str], list[list], list[str]]:
    """CPE de la CVE : (préfixes vulnérables vendeur/produit/version, plages de versions,
    plateformes). Les plateformes sont les CPE « non vulnérables » d'une configuration :
    le système sur lequel tourne le produit vulnérable (ex. Windows Server pour .NET)."""
    prefixes: list[str] = []
    plages: list[list] = []
    plateformes: list[str] = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = m.get("criteria", "").lower().split(":")
                if len(parts) < 6:
                    continue
                p = ":".join(parts[:6])
                if not m.get("vulnerable"):
                    if p not in plateformes:
                        plateformes.append(p)
                    continue
                if p not in prefixes:
                    prefixes.append(p)
                plage = [p, m.get("versionStartIncluding", ""), m.get("versionStartExcluding", ""),
                         m.get("versionEndIncluding", ""), m.get("versionEndExcluding", "")]
                if plage not in plages and len(plages) < 60:
                    plages.append(plage)
    plateformes = [p for p in plateformes if p not in prefixes]
    return prefixes[:80], plages, plateformes[:40]


def extraire(cve: dict) -> dict:
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    cwe = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in cwe:
                cwe.append(v)
    refs = []
    for r in cve.get("references") or []:
        if r.get("url") and len(refs) < 30:
            refs.append({"url": r["url"], "tags": r.get("tags") or []})
    prefixes, plages, plateformes = _cpes(cve)
    return {
        "id": cve["id"],
        "publie": jour_paris(cve.get("published")),
        "modifie": (cve.get("lastModified") or "")[:19] or None,
        "statut_nvd": cve.get("vulnStatus", ""),
        "description": desc,
        "cvss": _cvss(cve.get("metrics") or {}),
        "cwe": cwe,
        "references": refs,
        "cpes": prefixes,
        "plages": plages,
        "plateformes": plateformes,
        "rejetee": cve.get("vulnStatus") == "Rejected",
    }


def parcourir(nvd: Nvd, params_base: dict, debut: datetime, fin: datetime,
              curseur: dict, echeance, traiter) -> bool:
    """Parcourt les CVE de [debut, fin] fenêtre par fenêtre, page par page.

    `curseur` (modifié sur place) garde la progression : {"debut": iso, "index": n}.
    `params_base` choisit le critère de date : "pub" ou "lastMod".
    Renvoie True si tout a été parcouru, False si le temps est écoulé."""
    from .common import parse_date
    cle = params_base["critere"]
    if curseur.get("debut"):
        # Reprise exactement là où la collecte précédente s'est arrêtée
        debut = parse_date(curseur["debut"])
    for d, f in fenetres(debut, fin):
        index = curseur.get("index", 0) if curseur.get("debut") == iso(d) else 0
        while True:
            if echeance.depassee(90):
                curseur.update(debut=iso(d), index=index)
                return False
            params = {f"{cle}StartDate": fmt(d), f"{cle}EndDate": fmt(f)}
            res = nvd.page(params, index)
            vulns = res.get("vulnerabilities") or []
            for v in vulns:
                traiter(v["cve"])
            total = res.get("totalResults", 0)
            index += len(vulns)
            log(f"NVD {cle} {d.date()}→{f.date()} : {index}/{total}")
            curseur.update(debut=iso(d), index=index)
            if not vulns or index >= total:
                break
        curseur.update(debut=iso(f), index=0)
    return True

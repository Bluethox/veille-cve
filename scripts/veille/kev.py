"""Source CISA KEV (vulnérabilités activement exploitées)."""
from __future__ import annotations

from .common import erreur, http_json

URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # Miroir officiel de la CISA sur GitHub, en secours
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]


def charger() -> dict[str, dict] | None:
    for url in URLS:
        try:
            d = http_json(url, timeout=60)
        except Exception as e:  # noqa: BLE001
            print(f"KEV indisponible sur {url} : {e}")
            continue
        res = {}
        for v in d.get("vulnerabilities") or []:
            cid = v.get("cveID")
            if not cid:
                continue
            res[cid] = {
                "ajout": v.get("dateAdded"),
                "action": v.get("requiredAction", ""),
                "echeance": v.get("dueDate"),
                "rancongiciel": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                "nom": v.get("vulnerabilityName", ""),
                "notes": v.get("notes", ""),
            }
        return res
    erreur("Catalogue CISA KEV indisponible")
    return None

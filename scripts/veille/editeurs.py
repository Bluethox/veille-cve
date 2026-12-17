"""Éditeurs des CVE, tirés des CPE du NVD et des fiches CVE.org."""
from __future__ import annotations

import re

SUFFIXES = {"inc", "incorporated", "corp", "corporation", "co", "company", "ltd", "limited", "llc",
            "gmbh", "ag", "sa", "sas", "srl", "bv", "plc", "kg", "oy", "ab", "as", "pty", "spa", "the"}
# Noms différents pour le même éditeur (CPE ↔ CVE.org)
ALIAS = {
    "apachesoftwarefoundation": "apache",
    "linuxkernelorganization": "linux",
    "googlellc": "google",
    "mozillafoundation": "mozilla",
    "mozillacorporation": "mozilla",
    "hewlettpackardenterprise": "hpe",
    "hpinc": "hp",
    "vmwarebybroadcom": "vmware",
    "broadcomvmware": "vmware",
    "wordpressorg": "wordpress",
    "theinternetsystemsconsortium": "isc",
    "internetsystemsconsortium": "isc",
}
VIDES = {"", "na", "n a", "unknown", "unspecified", "none", "notapplicable"}


def cle(nom: str) -> str:
    mots = re.sub(r"[^0-9a-z]+", " ", nom.lower().replace("_", " ")).split()
    while mots and mots[-1] in SUFFIXES:
        mots.pop()
    while mots and mots[0] == "the":
        mots.pop(0)
    k = "".join(mots)
    return "" if k in VIDES else ALIAS.get(k, k)


def affichage_cpe(vendeur: str) -> str:
    return " ".join(m.capitalize() if m.islower() else m for m in vendeur.replace("_", " ").split())


def editeurs_detail(rec: dict) -> list[tuple[str, str, bool]]:
    """[(clé, nom affiché, nom donné par l'éditeur lui-même sur CVE.org)] sans doublon."""
    res: dict[str, tuple[str, str, bool]] = {}
    for v, _ in (rec.get("cna") or {}).get("aff") or []:
        k = cle(v)
        if k and k not in res:
            res[k] = (k, v.strip(), True)
    for c in rec.get("cpes") or []:
        parts = c.split(":")
        if len(parts) > 3:
            k = cle(parts[3])
            if k and k not in res:
                res[k] = (k, affichage_cpe(parts[3]), False)
    return list(res.values())[:6]


def editeurs(rec: dict) -> list[tuple[str, str]]:
    """[(clé, nom affiché)] des éditeurs d'une CVE, sans doublon."""
    return [(k, n) for k, n, _ in editeurs_detail(rec)]

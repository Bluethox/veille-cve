"""Génération des fichiers lus par le site : index, listes mensuelles, flux RSS."""
from __future__ import annotations

import re
import shutil
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape

from .common import ecrire_json, iso, maintenant

SEV = {"CRITICAL": "C", "HIGH": "H", "MEDIUM": "M", "LOW": "F"}


def titre_de(rec: dict, bulletins: dict) -> str:
    f = rec.get("fiche") or {}
    if f.get("titre"):
        return f["titre"]
    if (rec.get("traduction") or {}).get("titre"):
        return rec["traduction"]["titre"]
    if rec.get("kev") and rec["kev"].get("nom"):
        return rec["kev"]["nom"]
    d = (rec.get("description") or "").strip()
    if d:
        phrase = re.split(r"(?<=[.!?])\s", d, maxsplit=1)[0]
        return phrase if len(phrase) <= 160 else phrase[:157].rstrip() + "…"
    for ref in rec.get("certfr") or []:
        if ref in bulletins:
            return bulletins[ref]["titre"]
    return rec["id"]


def entree_liste(rec: dict, bulletins: dict) -> dict:
    c = rec.get("cvss") or {}
    e = {
        "id": rec["id"],
        "t": titre_de(rec, bulletins),
        "d": rec["date"],
        "p": rec["produits"],
        "n": rec.get("vu_le", "")[:16],
    }
    if c.get("score") is not None:
        e["s"] = c["score"]
        e["v"] = SEV.get(c.get("severite", ""), "")
    if rec.get("kev"):
        e["k"] = 1
    if rec.get("certfr"):
        e["c"] = rec["certfr"][:5]
    if rec.get("fiche"):
        e["r"] = 1
    return e


def ecrire_listes(dossier: Path, recs: list[dict], bulletins: dict) -> list[dict]:
    par_mois: dict[str, list] = {}
    for r in recs:
        par_mois.setdefault(r["date"][:7], []).append(entree_liste(r, bulletins))
    mdir = dossier / "mois"
    if mdir.exists():
        for f in mdir.glob("*.json"):
            if f.stem not in par_mois:
                f.unlink()
    resume = []
    for m in sorted(par_mois, reverse=True):
        lst = sorted(par_mois[m], key=lambda e: (e["d"], e.get("s", -1), e["id"]), reverse=True)
        ecrire_json(mdir / f"{m}.json", lst)
        resume.append({"m": m, "n": len(lst)})
    return resume


def _rfc822(jour: str) -> str:
    d = datetime.fromisoformat(jour[:10]).replace(tzinfo=timezone.utc, hour=8)
    return format_datetime(d)


def _flux(titre: str, description: str, lien_site: str, lien_flux: str,
          items: list[dict], bulletins: dict, produits: dict) -> str:
    lignes = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
        "<channel>",
        f"<title>{escape(titre)}</title>",
        f"<link>{escape(lien_site)}</link>",
        f'<atom:link href="{escape(lien_flux)}" rel="self" type="application/rss+xml"/>',
        f"<description>{escape(description)}</description>",
        "<language>fr</language>",
        f"<lastBuildDate>{format_datetime(maintenant())}</lastBuildDate>",
    ]
    for r in items:
        c = r.get("cvss") or {}
        prefixe = []
        if r.get("kev"):
            prefixe.append("EXPLOITÉE")
        if c.get("score") is not None:
            prefixe.append(f"CVSS {c['score']}")
        t = (f"[{' · '.join(prefixe)}] " if prefixe else "") + f"{r['id']} — {titre_de(r, bulletins)}"
        f = r.get("fiche") or {}
        corps = f.get("resume") or (r.get("traduction") or {}).get("description") or r.get("description") or ""
        noms = ", ".join(produits[p] for p in r["produits"] if p in produits)
        desc = f"<p><b>Produits :</b> {escape(noms)}</p><p>{escape(corps)}</p>"
        if f.get("correctif"):
            desc += f"<p><b>Correctif :</b> {escape(f['correctif'])}</p>"
        lien = f"{lien_site}alerte.html?id={r['id']}"
        lignes += [
            "<item>",
            f"<title>{escape(t)}</title>",
            f"<link>{escape(lien)}</link>",
            f'<guid isPermaLink="false">{escape(r["id"])}</guid>',
            f"<pubDate>{_rfc822(r['date'])}</pubDate>",
            f"<description>{escape(desc)}</description>",
            "</item>",
        ]
    lignes += ["</channel>", "</rss>", ""]
    return "\n".join(lignes)


def ecrire_rss(dossier: Path, recs: list[dict], bulletins: dict, catalogue, site_url: str) -> None:
    rdir = dossier / "rss"
    if rdir.exists():
        shutil.rmtree(rdir)
    rdir.mkdir(parents=True)
    tries = sorted(recs, key=lambda r: (r["date"], r.get("vu_le", "")), reverse=True)
    noms = {p.id: p.nom for p in catalogue.produits}
    (rdir / "global.xml").write_text(_flux(
        "Veille CVE — toutes les alertes", "Alertes de sécurité pour tous les produits du catalogue",
        site_url, f"{site_url}data/rss/global.xml", tries[:150], bulletins, noms), encoding="utf-8")
    for p in catalogue.produits:
        items = [r for r in tries if p.id in r["produits"]][:60]
        (rdir / f"{p.id}.xml").write_text(_flux(
            f"Veille CVE — {p.nom}", f"Alertes de sécurité concernant {p.nom}",
            site_url, f"{site_url}data/rss/{p.id}.xml", items, bulletins, noms), encoding="utf-8")


def ecrire_index(dossier: Path, mois: list[dict], recs: list[dict], etat: dict, extra: dict) -> None:
    compte: dict[str, int] = {}
    for r in recs:
        for p in r["produits"]:
            compte[p] = compte.get(p, 0) + 1
    idx = {
        "maj": iso(maintenant()),
        "total": len(recs),
        "mois": mois,
        "produits": compte,
        **extra,
    }
    ecrire_json(dossier / "index.json", idx, compact=False)

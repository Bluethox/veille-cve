"""Source CERT-FR (ANSSI) : flux RSS + bulletins au format JSON."""
from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET

from .common import HttpError, erreur, http, http_json, log, parse_date

BASE = "https://cert.cyber.gouv.fr"  # anciennement www.cert.ssi.gouv.fr
FLUX = {"alerte": f"{BASE}/alerte/feed/", "avis": f"{BASE}/avis/feed/"}
TYPES = {"ALE": "alerte", "AVI": "avis"}
RE_REF = re.compile(r"CERTFR-(\d{4})-(AVI|ALE)-(\d+)")
RE_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
PAUSE = 0.4  # politesse envers le serveur du CERT-FR


def url_bulletin(ref: str) -> str:
    m = RE_REF.search(ref)
    return f"{BASE}/{TYPES[m.group(2)]}/{ref}/"


def ref_de(annee: int, type_: str, num: int) -> str:
    return f"CERTFR-{annee}-{type_}-{num:03d}" if type_ == "ALE" else f"CERTFR-{annee}-{type_}-{num:04d}"


def lire_flux() -> list[str]:
    """Références des bulletins présents dans les flux RSS (les plus récents)."""
    refs: list[str] = []
    for nom, url in FLUX.items():
        try:
            racine = ET.fromstring(http(url, timeout=30))
        except Exception as e:  # noqa: BLE001
            erreur(f"Flux RSS CERT-FR « {nom} » illisible : {e}")
            continue
        for item in racine.iter("item"):
            texte = " ".join((item.findtext(k) or "") for k in ("link", "guid", "title"))
            m = RE_REF.search(texte)
            if m and m.group(0) not in refs:
                refs.append(m.group(0))
    return refs


def _texte(x) -> str:
    if x is None:
        return ""
    if isinstance(x, str):
        return x
    if isinstance(x, dict):
        for k in ("description", "name", "title", "text"):
            if isinstance(x.get(k), str):
                return x[k]
        return " ".join(_texte(v) for v in x.values() if isinstance(v, (str, dict)))
    if isinstance(x, list):
        return " ".join(_texte(v) for v in x)
    return str(x)


def _section(markdown: str, titre: str) -> str:
    """Extrait une section « ## Titre » d'un contenu markdown."""
    m = re.search(rf"^#+\s*{titre}\s*$(.*?)(?=^#+\s|\Z)", markdown, re.M | re.S | re.I)
    return m.group(1).strip() if m else ""


def telecharger(ref: str) -> dict | None:
    """Télécharge un bulletin. None si absent (404)."""
    try:
        brut = http_json(url_bulletin(ref) + "json/", timeout=30, essais=2)
    except HttpError as e:
        if e.code == 404:
            return None
        raise
    except ValueError:
        # Le site renvoie parfois une page HTML (code 200) pour un bulletin inexistant.
        return None
    finally:
        time.sleep(PAUSE)
    return normaliser(ref, brut)


def normaliser(ref: str, j: dict) -> dict:
    """Convertit le JSON du CERT-FR en un format compact et stable."""
    revisions = j.get("revisions") or []
    dates = [parse_date(r.get("revision_date") or r.get("date")) for r in revisions if isinstance(r, dict)]
    dates = [d for d in dates if d]
    date = min(dates) if dates else parse_date(j.get("published_at") or j.get("date"))
    maj = max(dates) if dates else date

    systemes = []
    for s in j.get("affected_systems") or []:
        if isinstance(s, dict):
            desc = s.get("description") or ""
            prod = s.get("product") or {}
            nom = prod.get("name", "") if isinstance(prod, dict) else ""
            if nom.strip().upper() in ("N/A", "NA", "-"):
                nom = ""
            editeur = ""
            if isinstance(prod, dict) and isinstance(prod.get("vendor"), dict):
                editeur = prod["vendor"].get("name", "")
            ligne = " ".join(x for x in (editeur, nom) if x)
            if desc and desc.lower() not in ligne.lower():
                ligne = (ligne + " — " + desc) if ligne else desc
            systemes.append(ligne.strip())
        elif isinstance(s, str):
            systemes.append(s)
    if not systemes and j.get("affected_systems_content"):
        systemes = [l.strip("-* ").strip() for l in str(j["affected_systems_content"]).splitlines() if l.strip()]

    contenu = j.get("content") or ""
    solution = _section(contenu, "Solutions?") if contenu else ""
    resume = j.get("summary") or _section(contenu, "Résumé") or ""

    cves = []
    for c in j.get("cves") or []:
        nom = c.get("name") if isinstance(c, dict) else str(c)
        if nom and RE_CVE.fullmatch(nom.strip()) and nom.strip() not in cves:
            cves.append(nom.strip())
    if not cves:  # repli : CVE citées dans le texte
        for nom in RE_CVE.findall(contenu + " " + resume):
            if nom not in cves:
                cves.append(nom)

    avis = []
    for v in j.get("vendor_advisories") or []:
        if isinstance(v, dict) and v.get("url"):
            avis.append({"titre": v.get("title") or v["url"], "url": v["url"]})
    liens = []
    for v in j.get("links") or []:
        if isinstance(v, dict) and v.get("url"):
            liens.append({"titre": v.get("title") or v["url"], "url": v["url"]})

    m = RE_REF.search(ref)
    return {
        "ref": ref,
        "type": TYPES[m.group(2)],
        "titre": (j.get("title") or ref).strip(),
        "date": date.date().isoformat() if date else None,
        "maj": maj.date().isoformat() if maj else None,
        "url": url_bulletin(ref),
        "resume": resume.strip()[:3000],
        "risques": [_texte(r).strip() for r in (j.get("risks") or []) if _texte(r).strip()],
        "systemes": systemes[:80],
        "solution": solution[:3000],
        "avis_editeurs": avis[:30],
        "liens": liens[:30],
        "cves": cves,
        "cloture": bool(j.get("closed_at")),
    }


def texte_correspondance(b: dict) -> str:
    return b["titre"] + "\n" + "\n".join(b["systemes"])


def references_backfill(etat: dict, annees: list[int], max_connu: dict[str, int]):
    """Génère les prochaines références à parcourir pour remonter l'historique.

    etat["curseurs"]["2025-AVI"] = prochain numéro ; un type d'année est terminé
    après 15 numéros absents consécutifs au-delà du plus grand numéro connu."""
    curseurs = etat.setdefault("curseurs", {})
    finis = etat.setdefault("finis", [])
    for annee in annees:
        for t in ("ALE", "AVI"):
            cle = f"{annee}-{t}"
            if cle in finis:
                continue
            yield cle, annee, t


def numero(ref: str) -> tuple[int, str, int]:
    m = RE_REF.search(ref)
    return int(m.group(1)), m.group(2), int(m.group(3))


def parcourir_historique(etat: dict, annees: list[int], max_connu: dict[str, int],
                         echeance, traiter) -> int:
    """Remonte les bulletins numéro par numéro, dans la limite de temps.

    `traiter(bulletin)` est appelé pour chaque bulletin trouvé. Renvoie le nombre
    de bulletins lus."""
    curseurs = etat.setdefault("curseurs", {})
    finis = etat.setdefault("finis", [])
    vus = etat.setdefault("vus", {})
    lus = 0
    for cle, annee, t in list(references_backfill(etat, annees, max_connu)):
        num = curseurs.get(cle, 1)
        absents = 0
        while not echeance.depassee(120):
            ref = ref_de(annee, t, num)
            if ref in vus:
                num += 1
                curseurs[cle] = num
                absents = 0
                continue
            try:
                b = telecharger(ref)
            except Exception as e:  # noqa: BLE001
                erreur(f"CERT-FR {ref} : {e}")
                break
            if b is None:
                absents += 1
                if absents >= 15 and num > max_connu.get(cle, 0):
                    finis.append(cle)
                    log(f"CERT-FR : historique {cle} terminé")
                    break
            else:
                absents = 0
                lus += 1
                traiter(b)
            num += 1
            curseurs[cle] = num
        if echeance.depassee(120):
            break
    return lus

"""Exécute update.py hors ligne avec des réponses simulées des sources.

    python tests/simulation.py /chemin/vers/dossier-donnees
"""
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE / "scripts"))

from veille import common  # noqa: E402

AUJ = datetime.now(timezone.utc)


def j(d):
    return (AUJ - timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%S.000")


def cve(i, cpe, desc, jours, score, sev):
    return {"cve": {
        "id": f"CVE-2026-{i:05d}", "published": j(jours), "lastModified": j(jours),
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                    "cvssData": {"baseScore": score, "baseSeverity": sev,
                                 "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe,
                            "versionStartIncluding": "7.0.0", "versionEndExcluding": "7.4.5"}]}]}] if cpe else [],
        "references": [{"url": f"https://example.com/advisory/{i}", "tags": ["Vendor Advisory"]}],
    }}


PRODUITS = [
    ("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "A heap-based buffer overflow in FortiOS SSL-VPN allows remote code execution."),
    ("cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*", "Windows Kernel Elevation of Privilege Vulnerability."),
    ("cpe:2.3:o:vmware:esxi:8.0:*:*:*:*:*:*:*", "VMware ESXi contains a use-after-free vulnerability in the XHCI controller."),
    ("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "Type confusion in V8 in Google Chrome allows a remote attacker to exploit heap corruption."),
    ("cpe:2.3:a:vmware:vcenter_server:8.0:*:*:*:*:*:*:*", "vCenter Server contains a heap-overflow vulnerability in the DCERPC protocol."),
    ("cpe:2.3:a:acme:unrelated:1.0:*:*:*:*:*:*:*", "Some unrelated product vulnerability."),
    (None, "A flaw in Microsoft Hyper-V allows guest to host escape."),
]
SEVS = [(9.8, "CRITICAL"), (7.8, "HIGH"), (5.5, "MEDIUM"), (3.1, "LOW")]
CVES = [cve(i, *PRODUITS[i % len(PRODUITS)], jours=(i * 3) % 700, score=SEVS[i % 4][0], sev=SEVS[i % 4][1])
        for i in range(1, 400)]
# CVE du jour, pas encore analysée par le NVD (pas de CPE) : produit connu par CVE.org
CVES.append(cve(500, None, "Windows SMB Server Remote Code Execution Vulnerability.", 0, 8.8, "HIGH"))
# Faille .NET : Windows Server n'est que la plateforme ; site dédié nemesiis.org
_n = cve(501, "cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*", "Code injection in .NET Framework allows remote code execution.", 1, 9.8, "CRITICAL")
_n["cve"]["configurations"][0]["nodes"].append({"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*"}]})
_n["cve"]["references"].append({"url": "https://nemesiis.org/", "tags": []})
CVES.append(_n)
CNA = {
    "CVE-2026-00500": ("Windows SMB Server Remote Code Execution Vulnerability", [["Microsoft", "Windows Server 2025"], ["Microsoft", "Windows 11 Version 25H2"]]),
    "CVE-2026-00006": ("Unrelated product flaw", [["Acme Corp.", "Unrelated"]]),
}

BULLETINS = {
    "CERTFR-2026-AVI-0001": {"title": "Multiples vulnérabilités dans le noyau Linux de Debian",
        "summary": "De multiples vulnérabilités ont été découvertes dans le noyau Linux de Debian.",
        "risks": [{"description": "Élévation de privilèges"}, {"description": "Déni de service"}],
        "affected_systems": [{"description": "Debian bookworm versions antérieures à 6.1.119-1",
                              "product": {"name": "Debian", "vendor": {"name": "Debian"}}}],
        "cves": [{"name": "CVE-2025-99001"}, {"name": "CVE-2025-99002"}],
        "vendor_advisories": [{"title": "Bulletin de sécurité Debian DSA-5818-1", "url": "https://www.debian.org/security/2026/dsa-5818"}],
        "revisions": [{"description": "Version initiale", "revision_date": j(5)}],
        "content": "## Solution\n\nSe référer au bulletin de sécurité de l'éditeur pour l'obtention des correctifs."},
    "CERTFR-2026-ALE-001": {"title": "Vulnérabilité dans Fortinet FortiOS",
        "summary": "Une vulnérabilité activement exploitée a été découverte dans FortiOS.",
        "risks": [{"description": "Exécution de code arbitraire à distance"}],
        "affected_systems": [{"description": "FortiOS versions 7.4.x antérieures à 7.4.5", "product": {"name": "FortiOS", "vendor": {"name": "Fortinet"}}}],
        "cves": [{"name": "CVE-2026-00001"}],
        "vendor_advisories": [{"title": "Fortinet FG-IR-26-001", "url": "https://fortiguard.fortinet.com/psirt/FG-IR-26-001"}],
        "revisions": [{"revision_date": j(2)}], "closed_at": None,
        "content": "## Contournement provisoire\n\nDésactiver le SSL-VPN.\n\n## Solution\n\nMettre à jour vers FortiOS 7.4.5."},
    "CERTFR-2026-AVI-0002": {"title": "Vulnérabilité dans un produit sans intérêt", "summary": "x",
        "affected_systems": [{"description": "Truc 1.0"}], "cves": [{"name": "CVE-2026-00006"}],
        "revisions": [{"revision_date": j(1)}]},
}


def http(url, **kw):
    if "known_exploited" in url:
        return json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2026-00001", "dateAdded": AUJ.strftime("%Y-%m-%d"), "requiredAction": "Apply mitigations per vendor instructions.",
             "dueDate": "2027-01-07", "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "Fortinet FortiOS Heap Overflow"}]}).encode()
    if url.endswith("/feed/"):
        items = "".join(f"<item><title>{v['title']}</title><link>https://cert.cyber.gouv.fr/x/{k}/</link></item>"
                        for k, v in BULLETINS.items())
        return f"<rss><channel>{items}</channel></rss>".encode()
    m = re.search(r"(CERTFR-\d{4}-(AVI|ALE)-\d+)/json/", url)
    if m:
        if m.group(1) in BULLETINS:
            return json.dumps(BULLETINS[m.group(1)]).encode()
        raise common.HttpError(404, url)
    if "services.nvd.nist.gov" in url:
        from urllib.parse import parse_qs, urlparse
        q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
        if "cveId" in q:
            n = q["cveId"]
            return json.dumps({"vulnerabilities": [{"cve": {"id": n, "published": j(30), "lastModified": j(30),
                "descriptions": [{"lang": "en", "value": "In the Linux kernel, a use-after-free was fixed in netfilter."}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]}]}]}}]}).encode()
        cle = "pub" if "pubStartDate" in q else "lastMod"
        d0 = common.parse_date(q[f"{cle}StartDate"]); d1 = common.parse_date(q[f"{cle}EndDate"])
        champ = "published" if cle == "pub" else "lastModified"
        sel = [c for c in CVES if d0 <= common.parse_date(c["cve"][champ]) <= d1]
        s = int(q.get("startIndex", 0)); n = int(q.get("resultsPerPage", 2000))
        return json.dumps({"totalResults": len(sel), "vulnerabilities": sel[s:s + n]}).encode()
    if "cvelistV5" in url:
        cid = url.rsplit("/", 1)[1][:-5]
        titre, aff = CNA.get(cid, ("", [["Acme", "Produit"]]))
        return json.dumps({"cveMetadata": {"cveId": cid, "state": "PUBLISHED", "assignerShortName": "test"},
                           "containers": {"cna": {"title": titre, "affected": [{"vendor": v, "product": p} for v, p in aff]}}}).encode()
    if "generativelanguage" in url:
        corps = json.loads(kw["data"])
        entrees = json.loads(corps["contents"][0]["parts"][0]["text"])
        rep = {e["id"]: {"titre": f"Titre simulé {e['id']}", "resume": "Résumé simulé de la faille.",
                         "impact": "Exécution de code.", "versions": "7.0.0 à 7.4.4", "correctif": "Mettre à jour en 7.4.5.",
                         "contournement": "", "priorite": "Haute"} for e in entrees}
        return json.dumps({"candidates": [{"content": {"parts": [{"text": json.dumps(rep)}]}}]}).encode()
    raise common.HttpError(404, url)


common.http = http
import veille.certfr, veille.nvd, veille.kev, veille.gemini, veille.cvelist  # noqa: E401,E402
for mod in (veille.certfr, veille.kev, veille.gemini, veille.cvelist):
    mod.http = http
veille.certfr.PAUSE = 0
import os  # noqa: E402
os.environ.setdefault("GEMINI_API_KEY", "simulee")
os.environ["GEMINI_PAUSE"] = "0"
veille.nvd.Nvd.__init__.__defaults__  # noqa: B018
_orig = veille.nvd.Nvd.__init__
def _init(self):
    _orig(self); self.pause = 0
veille.nvd.Nvd.__init__ = _init
veille.nvd.http_json = lambda url, **kw: json.loads(http(url, **kw))
veille.kev.http_json = veille.nvd.http_json
veille.certfr.http_json = veille.nvd.http_json

import update  # noqa: E402
sys.argv = ["update.py", "--donnees", sys.argv[1] if len(sys.argv) > 1 else "/tmp/veille-sim", "--minutes", "5"]
sys.exit(update.main())

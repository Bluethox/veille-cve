"""Outils partagés : HTTP, fichiers JSON, dates, journal."""
from __future__ import annotations

from http.client import HTTPException
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

USER_AGENT = "veille-cve/1.0 (+https://github.com)"

ERREURS: list[str] = []


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def erreur(msg: str) -> None:
    """Note une erreur non bloquante (affichée sur le site)."""
    log("ERREUR : " + msg)
    ERREURS.append(msg)


class HttpError(Exception):
    def __init__(self, code: int, url: str, body: str = ""):
        super().__init__(f"HTTP {code} sur {url}")
        self.code = code
        self.url = url
        self.body = body


def http(url: str, *, headers: dict | None = None, data: bytes | None = None,
         timeout: int = 60, essais: int = 3, attente: float = 5.0) -> bytes:
    """Requête HTTP avec nouvelles tentatives sur erreurs réseau et 5xx.

    Les erreurs 4xx sont renvoyées immédiatement (HttpError)."""
    h = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if headers:
        h.update(headers)
    derniere: Exception | None = None
    for i in range(essais):
        req = urllib.request.Request(url, headers=h, data=data)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", "replace")[:500]
            except Exception:
                pass
            if e.code < 500 and e.code not in (408,):
                raise HttpError(e.code, url, body) from None
            derniere = HttpError(e.code, url, body)
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, HTTPException) as e:
            derniere = e
        if i < essais - 1:
            time.sleep(attente * (i + 1))
    assert derniere is not None
    raise derniere


def http_json(url: str, **kw):
    return json.loads(http(url, **kw).decode("utf-8"))


def lire_json(path: Path, defaut=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return defaut


def ecrire_json(path: Path, obj, compact: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        if compact:
            json.dump(obj, f, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
        else:
            json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def maintenant() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_date(s: str | None) -> datetime | None:
    """Lit les formats de date rencontrés (ISO avec ou sans fuseau, RFC 822)."""
    if not s:
        return None
    s = str(s).strip()
    try:
        from email.utils import parsedate_to_datetime
        if s[:3].isalpha() and "," in s[:5]:
            d = parsedate_to_datetime(s)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    t = s.replace("Z", "+00:00")
    for essai in (t, t[:26], t[:19], t[:10]):
        try:
            d = datetime.fromisoformat(essai)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


class Echeance:
    """Budget de temps d'une exécution (pour ne pas dépasser la durée du job)."""

    def __init__(self, minutes: float):
        self.fin = time.monotonic() + minutes * 60

    def restant(self) -> float:
        return self.fin - time.monotonic()

    def depassee(self, marge: float = 0) -> bool:
        return self.restant() <= marge


def il_y_a(jours: int) -> datetime:
    return maintenant() - timedelta(days=jours)

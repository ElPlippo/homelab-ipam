"""Blocklisten (Response Policy Zone): Listen laden, parsen und RPZ-Eintraege erzeugen."""
import os
import re
from datetime import datetime, timezone

import httpx
from sqlalchemy.orm import Session

from . import config
from .models import RpzList, RpzRule
from .util import validate_domain

PRESETS = [
    {"name": "StevenBlack Unified Hosts", "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
    {"name": "HaGeZi Multi Pro", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt"},
    {"name": "HaGeZi Threat Intelligence", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.txt"},
    {"name": "OISD small", "url": "https://small.oisd.nl/domainswild2"},
]
_ADBLOCK = re.compile(r"^\|\|([^\^/$]+)\^(\$.*)?$")
_SKIP = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
         "0.0.0.0", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"}


def cache_path(lst_id: int) -> str:
    return f"{config.RPZ_CACHE_DIR}/list-{lst_id}.txt"


def parse_list(text: str) -> list[str]:
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("!") or line.startswith("["):
            continue
        m = _ADBLOCK.match(line)
        if m:
            cand = m.group(1)
        else:
            parts = line.split()
            if len(parts) >= 2 and re.match(r"^[0-9a-fA-F:.]+$", parts[0]):
                cand = parts[1]           # hosts-Format
            elif len(parts) == 1:
                cand = parts[0]           # reine Domainliste
            else:
                continue
        cand = cand.lower().lstrip("*.").rstrip(".")
        if cand in _SKIP:
            continue
        d = validate_domain(cand)
        if d:
            out.add(d)
    return sorted(out)


def refresh_list(db: Session, lst: RpzList) -> int:
    os.makedirs(config.RPZ_CACHE_DIR, exist_ok=True)
    try:
        r = httpx.get(lst.url, timeout=60, follow_redirects=True, headers={"User-Agent": "homelab-ipam/1.0"})
        r.raise_for_status()
        domains = parse_list(r.text)
        if not domains:
            raise ValueError("Liste enthaelt keine gueltigen Domains")
        with open(cache_path(lst.id) + ".tmp", "w") as f:
            f.write("\n".join(domains) + "\n")
        os.replace(cache_path(lst.id) + ".tmp", cache_path(lst.id))
        lst.entry_count = len(domains)
        lst.last_status = "ok"
    except Exception as e:
        lst.last_status = f"Fehler: {e}"[:500]
    lst.last_update = datetime.now(timezone.utc)
    db.commit()
    return lst.entry_count


def collect_rpz_entries(db: Session) -> list[str]:
    rules = db.query(RpzRule).all()
    allow_exact, allow_wild = set(), set()
    lines = []
    for r in rules:
        if r.action == "allow":
            (allow_wild if r.wildcard else allow_exact).add(r.domain)

    def allowed(d: str) -> bool:
        if d in allow_exact or d in allow_wild:
            return True
        parts = d.split(".")
        return any(".".join(parts[i:]) in allow_wild for i in range(1, len(parts)))

    custom = set()
    for r in rules:
        names = [r.domain] + ([f"*.{r.domain}"] if r.wildcard else [])
        for n in names:
            if r.action == "allow":
                lines.append(f"{n} CNAME rpz-passthru.")
            elif r.action == "redirect" and r.target:
                t = r.target.strip()
                if re.match(r"^[0-9.]+$", t):
                    lines.append(f"{n} A {t}")
                elif ":" in t:
                    lines.append(f"{n} AAAA {t}")
                else:
                    lines.append(f"{n} CNAME {t.rstrip('.')}.")
            else:
                lines.append(f"{n} CNAME .")
            custom.add(n)
    seen = set(custom)
    for lst in db.query(RpzList).filter(RpzList.enabled.is_(True)).all():
        p = cache_path(lst.id)
        if not os.path.exists(p):
            continue
        with open(p) as f:
            for d in f:
                d = d.strip()
                if not d or d in seen or allowed(d):
                    continue
                seen.add(d)
                lines.append(f"{d} CNAME .")
    return lines

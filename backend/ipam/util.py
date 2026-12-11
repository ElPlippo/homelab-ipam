"""Hilfsfunktionen: IP-Rechnung, Namensvalidierung, Einstellungen."""
import ipaddress
import re
from typing import Iterable, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session

from . import config
from .models import Setting

LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")
RPZ_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{1,63}$")


def bad(msg: str, code: int = 400):
    raise HTTPException(status_code=code, detail=msg)


# ---------------------------------------------------------------- IP
def parse_net(cidr: str) -> ipaddress._BaseNetwork:
    try:
        return ipaddress.ip_network(cidr.strip(), strict=True)
    except ValueError as e:
        bad(f"Ungueltiges Netz '{cidr}': {e}")


def parse_ip(ip: str) -> ipaddress._BaseAddress:
    try:
        return ipaddress.ip_address(ip.strip())
    except ValueError:
        bad(f"Ungueltige IP-Adresse '{ip}'")


def ip_key(ip: str) -> tuple:
    a = ipaddress.ip_address(ip)
    return (a.version, int(a))


def usable_bounds(net) -> tuple:
    """Erste/letzte vergebbare Adresse (IPv4 ohne Netz-/Broadcastadresse)."""
    if net.version == 4 and net.prefixlen <= 30:
        return net.network_address + 1, net.broadcast_address - 1
    if net.version == 6 and net.prefixlen < 127:
        return net.network_address + 1, net.broadcast_address
    return net.network_address, net.broadcast_address


def usable_count(net) -> int:
    lo, hi = usable_bounds(net)
    return int(hi) - int(lo) + 1


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    h = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(h) != 12:
        bad(f"Ungueltige MAC-Adresse '{mac}'")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).lower()


def normalize_duid(duid: Optional[str]) -> Optional[str]:
    if not duid:
        return None
    h = re.sub(r"[^0-9a-fA-F]", "", duid)
    if len(h) < 4 or len(h) % 2 or len(h) > 260:
        bad(f"Ungueltige DUID '{duid}'")
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2)).lower()


# ---------------------------------------------------------------- DNS-Namen
def norm_zone(name: str) -> str:
    n = name.strip().lower().rstrip(".")
    if not n or len(n) > 253 or not all(LABEL_RE.match(l) for l in n.split(".")):
        bad(f"Ungueltiger Zonenname '{name}'")
    return n


def norm_label(name: str, allow_apex=True, allow_wildcard=True) -> str:
    n = name.strip().lower().rstrip(".")
    if n in ("", "@"):
        if not allow_apex:
            bad("Name darf nicht leer sein")
        return "@"
    parts = n.split(".")
    for i, l in enumerate(parts):
        if l == "*" and i == 0 and allow_wildcard:
            continue
        if not LABEL_RE.match(l):
            bad(f"Ungueltiger Name '{name}'")
    return n


def fqdn(label: str, zone: str) -> str:
    """Absoluter Name mit Punkt."""
    return f"{zone}." if label in ("@", "") else f"{label}.{zone}."


def is_reverse(zone: str) -> bool:
    return zone.endswith("in-addr.arpa") or zone.endswith("ip6.arpa")


def reverse_zone_names(net) -> list[str]:
    """Reverse-Zonen (auf Oktett/Nibble-Grenzen), die ein Netz vollstaendig abdecken."""
    if net.version == 4:
        if net.prefixlen >= 24:
            subs, p = [net.supernet(new_prefix=24) if net.prefixlen > 24 else net], 24
        else:
            p = max(8, ((net.prefixlen + 7) // 8) * 8)
            subs = list(net.subnets(new_prefix=p)) if p > net.prefixlen else [net]
            if len(subs) > 16:
                p = max(8, (net.prefixlen // 8) * 8)
                subs = [net.supernet(new_prefix=p)] if p < net.prefixlen else [net]
        out = []
        for s in subs:
            octets = str(s.network_address).split(".")[: p // 8]
            out.append(".".join(reversed(octets)) + ".in-addr.arpa")
        return sorted(set(out))
    p = ((net.prefixlen + 3) // 4) * 4
    subs = [net] if p == net.prefixlen else list(net.subnets(new_prefix=p))
    if len(subs) > 16:
        p = (net.prefixlen // 4) * 4
        subs = [net.supernet(new_prefix=p)]
    out = []
    for s in subs:
        nibbles = s.network_address.exploded.replace(":", "")[: p // 4]
        out.append(".".join(reversed(nibbles)) + ".ip6.arpa")
    return sorted(set(out))


def ptr_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer + "."


def best_zone(name: str, zones: Iterable[str]) -> Optional[str]:
    """Laengste passende Zone fuer einen absoluten Namen."""
    n = name.rstrip(".").lower()
    best = None
    for z in zones:
        if n == z or n.endswith("." + z):
            if best is None or len(z) > len(best):
                best = z
    return best


HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")
# RFC-3986-Pfadzeichen ohne " und \ (die Werte landen in Lua- und BIND-Strings)
DOH_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,254}$")


def valid_tls_name(s: str) -> bool:
    """Zertifikatsname eines DoT/DoH-Forwarders: Hostname oder IP-Adresse."""
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return bool(HOSTNAME_RE.match(s))


def valid_doh_path(s: str) -> bool:
    return bool(DOH_PATH_RE.match(s))


def validate_domain(d: str) -> Optional[str]:
    d = d.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    return d if RPZ_DOMAIN_RE.match(d) else None


# ---------------------------------------------------------------- Einstellungen
def get_settings(db: Session) -> dict:
    s = dict(config.DEFAULT_SETTINGS)
    for row in db.query(Setting).all():
        if not row.key.startswith("_"):
            s[row.key] = row.value
    return s


def get_setting(db: Session, key: str, default=None):
    row = db.get(Setting, key)
    if row is None:
        return config.DEFAULT_SETTINGS.get(key, default)
    return row.value


def set_setting(db: Session, key: str, value):
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value


def server_ips(settings: dict, family: int) -> list[str]:
    """Nicht-Loopback-Adressen, auf denen der DNS-Server lauscht."""
    key = "dns_listen_v4" if family == 4 else "dns_listen_v6"
    out = []
    for a in settings.get(key, []):
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if not ip.is_loopback and not ip.is_unspecified:
            out.append(str(ip))
    return out

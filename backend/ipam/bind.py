"""BIND: Konfigurationsgenerator, Zonendateien, RPZ und Record-Synchronisation per RFC 2136."""
import ipaddress
import os
import subprocess
import tempfile
from collections import defaultdict

import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
import dns.update
import dns.zone
from sqlalchemy.orm import Session

from . import config
from .kea import tsig_secrets
from .models import Forwarder, Host, PublishedRR, Record, Zone
from .util import best_zone, fqdn, get_settings, is_reverse, ptr_name, server_ips, valid_tls_name

BASE_ACL4 = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
BASE_ACL6 = ["::1", "fc00::/7", "fe80::/10"]
SKIP_TYPES = {"SOA", "DHCID", "RRSIG", "NSEC", "NSEC3", "DNSKEY", "NSEC3PARAM", "TYPE65534"}


class BindError(Exception):
    pass


def run(cmd: list[str], check=True) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if check and r.returncode != 0:
        raise BindError((r.stderr or r.stdout).strip() or f"{cmd[0]} fehlgeschlagen")
    return (r.stdout + r.stderr).strip()


def rndc(*args: str) -> str:
    return run(["rndc", "-k", config.RNDC_KEY, *args])


# ------------------------------------------------------------------ Forwarder
def doh_port(f: Forwarder) -> int:
    return config.DNSDIST_BASE_PORT + f.id


def forwarder_entries(fwds: list[Forwarder]) -> list[str]:
    out = []
    for f in fwds:
        if f.protocol == "doh":
            out.append(f"127.0.0.1 port {doh_port(f)};")
            continue
        for ip in f.servers:
            ip = str(ipaddress.ip_address(ip))
            if f.protocol == "dot":
                out.append(f"{ip} port {f.port or 853} tls \"fwd-{f.id}\";")
            else:
                out.append(f"{ip} port {f.port or 53};")
    return out


def tls_blocks(fwds: list[Forwarder]) -> str:
    out = []
    for f in fwds:
        if f.protocol == "dot":
            name = (f.tls_name or "").lower()
            if name and not valid_tls_name(name):   # auch Altdaten pruefen: der Wert steht in named.conf
                raise BindError(f"Forwarder {f.id}: ungueltiger Zertifikatsname")
            rh = f'remote-hostname "{name}"; ' if name else ""
            out.append(f'tls "fwd-{int(f.id)}" {{ {rh}ca-file "{config.CA_BUNDLE}"; }};')
    return "\n".join(out)


# ------------------------------------------------------------------ Generatoren
def ns_name(db: Session, s: dict, zone: Zone) -> str:
    if not is_reverse(zone.name):
        return f"ns.{zone.name}."
    if s.get("dns_ns_name"):
        return s["dns_ns_name"].rstrip(".") + "."
    first = db.query(Zone).filter(Zone.type == "primary").order_by(Zone.id).all()
    for z in first:
        if not is_reverse(z.name):
            return f"ns.{z.name}."
    return "localhost."


def build_options(db: Session) -> str:
    s = get_settings(db)
    fwd_all = {f.id: f for f in db.query(Forwarder).all()}
    acl = BASE_ACL4 + BASE_ACL6 + list(s.get("dns_allowed_extra") or [])
    # "0.0.0.0" / "::" bedeuten "alle Adressen" -> in BIND "any" (sonst waere es nur die Adresse :: selbst)
    l4 = ["any" if a == "0.0.0.0" else a for a in (s.get("dns_listen_v4") or ["127.0.0.1"])]
    l6 = ["any" if a in ("::", "0:0:0:0:0:0:0:0") else a for a in (s.get("dns_listen_v6") or ["::1"])]
    if "any" in l4: l4 = ["any"]
    if "any" in l6: l6 = ["any"]
    lines = [
        "// generiert durch IPAM - nicht manuell bearbeiten",
        "acl internal { %s };" % " ".join(f"{a};" for a in acl),
        tls_blocks(list(fwd_all.values())),
        "options {",
        '  directory "/var/cache/bind";',
        "  listen-on port 53 { %s };" % " ".join(f"{a};" for a in l4),
        "  listen-on-v6 port 53 { %s };" % " ".join(f"{a};" for a in l6),
        "  allow-query { internal; };",
        "  allow-query-cache { internal; };",
        "  allow-recursion { internal; };",
        "  allow-transfer { none; };",
        "  recursion yes;",
        "  notify no;",
        "  version none;", "  hostname none;", "  server-id none;",
        "  minimal-responses no-auth-recursive;",
        f"  dnssec-validation {'auto' if s.get('dnssec_validation') else 'no'};",
        f"  querylog {'yes' if s.get('query_logging') else 'no'};",
    ]
    # Forward-Zonen standardmaessig von der Validierung ausnehmen (z.B. fritz.box unter signiertem .box)
    except_ = [z.name for z in db.query(Zone).filter(Zone.type == "forward").all() if not z.dnssec_validate]
    if except_ and s.get("dnssec_validation"):
        lines.append("  validate-except { %s };" % " ".join(f'"{z}";' for z in except_))
    if s.get("dns_resolution") == "forward":
        fw = [fwd_all[i] for i in s.get("dns_forwarders", []) if i in fwd_all]
        ent = forwarder_entries(fw)
        if ent:
            lines.append(f"  forward {s.get('dns_forward_policy') or 'only'};")
            lines.append("  forwarders { %s };" % " ".join(ent))
    if s.get("rpz_enabled"):
        lines.append(f'  response-policy {{ zone "{config.RPZ_ZONE}" log yes; }} qname-wait-recurse no break-dnssec yes;')
    lines += [
        "};",
        'statistics-channels { inet 127.0.0.1 port 8053 allow { 127.0.0.1; }; };',
        "logging {",
        f'  channel ipam_default {{ file "{config.BIND_LOG_DIR}/named.log" versions 3 size 20m; '
        "print-time iso8601; print-severity yes; print-category yes; severity info; };",
        f'  channel ipam_queries {{ file "{config.QUERY_LOG}" versions 3 size 50m; print-time iso8601; severity info; }};',
        f'  channel ipam_rpz {{ file "{config.RPZ_LOG}" versions 3 size 20m; print-time iso8601; severity info; }};',
        "  category default { ipam_default; default_stderr; };",
        "  category queries { ipam_queries; };",
        "  category rpz { ipam_rpz; };",
        "  category lame-servers { null; };",
        "  category edns-disabled { null; };",
        "};",
    ]
    return "\n".join(l for l in lines if l) + "\n"


def zone_file(name: str) -> str:
    return f"{config.BIND_ZONE_DIR}/db.{name}"


def build_zones(db: Session) -> str:
    s = get_settings(db)
    fwd_all = {f.id: f for f in db.query(Forwarder).all()}
    out = ["// generiert durch IPAM - nicht manuell bearbeiten"]
    for z in db.query(Zone).order_by(Zone.name).all():
        if z.type == "primary":
            upd = f'key "{config.TSIG_IPAM}";' + (f' key "{config.TSIG_KEA}";' if z.allow_ddns else "")
            out.append(f'zone "{z.name}" {{ type primary; file "{zone_file(z.name)}"; '
                       f'allow-update {{ {upd} }}; allow-transfer {{ key "{config.TSIG_IPAM}"; }}; '
                       f'notify no; check-names ignore; }};')
        elif z.type == "forward":
            ent = forwarder_entries([fwd_all[i] for i in z.forwarder_ids if i in fwd_all])
            if ent:
                out.append(f'zone "{z.name}" {{ type forward; forward {z.forward_policy or "only"}; '
                           f'forwarders {{ {" ".join(ent)} }}; }};')
    if s.get("rpz_enabled"):
        out.append(f'zone "{config.RPZ_ZONE}" {{ type primary; file "{zone_file(config.RPZ_ZONE)}"; '
                   f'allow-query {{ localhost; }}; allow-transfer {{ none; }}; notify no; check-names ignore; }};')
    return "\n".join(out) + "\n"


def initial_zone(db: Session, z: Zone) -> str:
    s = get_settings(db)
    ns = ns_name(db, s, z)
    lines = [f"$TTL {z.ttl}",
             f"@ IN SOA {ns} hostmaster.{z.name}. ( 1 {z.refresh} {z.retry} {z.expire} {z.minimum} )",
             f"@ IN NS {ns}"]
    if not is_reverse(z.name):
        v4, v6 = server_ips(s, 4), server_ips(s, 6)
        for ip in v4 or ["127.0.0.1"]:
            lines.append(f"ns IN A {ip}")
        for ip in v6:
            lines.append(f"ns IN AAAA {ip}")
    return "\n".join(lines) + "\n"


def ensure_zone_files(db: Session) -> list[str]:
    created = []
    for z in db.query(Zone).filter(Zone.type == "primary").all():
        path = zone_file(z.name)
        if not os.path.exists(path):
            write_file(path, initial_zone(db, z), mode=0o664)
            run(["named-checkzone", z.name, path])
            created.append(z.name)
    return created


def write_file(path: str, content: str, mode=0o640):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".ipam-")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def check_config(options: str, zones: str):
    """Prueft die neue Konfiguration mit named-checkconf, bevor sie aktiv wird."""
    d = config.BIND_CONF_DIR
    files = {}
    try:
        for n, c in (("options", options), ("zones", zones)):
            fd, p = tempfile.mkstemp(dir=d, prefix=f".check-{n}-", suffix=".conf")
            with os.fdopen(fd, "w") as f:
                f.write(c)
            files[n] = p
        fd, main = tempfile.mkstemp(dir=d, prefix=".check-main-", suffix=".conf")
        with os.fdopen(fd, "w") as f:
            f.write(f'include "{config.RNDC_KEY}";\ninclude "{config.BIND_KEYS_FILE}";\n'
                    f'include "{files["options"]}";\ninclude "{files["zones"]}";\n')
        files["main"] = main
        run(["named-checkconf", main])
    finally:
        for p in files.values():
            try:
                os.unlink(p)
            except OSError:
                pass


# ------------------------------------------------------------------ RPZ
def build_rpz(db: Session) -> str:
    from .rpz import collect_rpz_entries
    entries = collect_rpz_entries(db)
    head = [f"$TTL 60",
            f"@ IN SOA localhost. hostmaster.localhost. ( {int(__import__('time').time())} 3600 600 86400 60 )",
            "@ IN NS localhost."]
    return "\n".join(head + entries) + "\n"


# ------------------------------------------------------------------ Soll-Records
def desired_records(db: Session) -> dict[str, dict[tuple, tuple]]:
    """zone -> {(abs_name, type): (ttl, set(rdata_text))}"""
    s = get_settings(db)
    zones = {z.name: z for z in db.query(Zone).filter(Zone.type == "primary").all()}
    names = list(zones)
    out: dict[str, dict] = {z: defaultdict(lambda: [None, set()]) for z in zones}

    def add(zone: str, name: str, rtype: str, value: str, ttl: int):
        e = out[zone][(name.lower(), rtype)]
        e[0] = ttl if e[0] is None else min(e[0], ttl)
        e[1].add(value)

    for z in zones.values():
        ns = ns_name(db, s, z)
        add(z.name, f"{z.name}.", "NS", ns, z.ttl)
        if not is_reverse(z.name):
            for ip in server_ips(s, 4) or ["127.0.0.1"]:
                add(z.name, f"ns.{z.name}.", "A", ip, z.ttl)
            for ip in server_ips(s, 6):
                add(z.name, f"ns.{z.name}.", "AAAA", ip, z.ttl)

    for r in db.query(Record).all():
        z = zones.get(db.get(Zone, r.zone_id).name) if r.zone_id else None
        if not z:
            continue
        add(z.name, fqdn(r.name, z.name), r.type.upper(), r.value.strip(), r.ttl or z.ttl)

    for h in db.query(Host).filter(Host.dns_enabled.is_(True)).all():
        if not h.zone or h.zone.name not in zones:
            continue
        zt = h.ttl or h.zone.ttl
        name = fqdn(h.name, h.zone.name)
        for a in h.addresses:
            rtype = "AAAA" if ":" in a.ip else "A"
            add(h.zone.name, name, rtype, a.ip, zt)
            if h.create_ptr:
                pn = ptr_name(a.ip)
                rz = best_zone(pn, [n for n in names if is_reverse(n)])
                if rz:
                    add(rz, pn, "PTR", name, zt)
        for al in h.aliases or []:
            al = al.strip().lower().rstrip(".")
            if not al:
                continue
            afq = al + "." if "." in al and best_zone(al, names) else fqdn(al, h.zone.name)
            az = best_zone(afq, names)
            if az:
                add(az, afq, "CNAME", name, zt)
    return {z: {k: (v[0], v[1]) for k, v in d.items()} for z, d in out.items()}


# ------------------------------------------------------------------ Sync
def _keyring():
    k = tsig_secrets()[config.TSIG_IPAM]
    return dns.tsigkeyring.from_text({config.TSIG_IPAM: (k["algorithm"], k["secret"])}), k["algorithm"]


def axfr(zone: str) -> dict[tuple, tuple]:
    kr, alg = _keyring()
    z = dns.zone.from_xfr(dns.query.xfr(config.DNS_SERVER, zone, keyring=kr, keyalgorithm=alg, lifetime=20, relativize=False),
                          relativize=False)
    out = {}
    for name, node in z.nodes.items():
        for rds in node.rdatasets:
            t = dns.rdatatype.to_text(rds.rdtype)
            out[(name.to_text().lower(), t)] = (rds.ttl, {r.to_text() for r in rds})
    return out


def _canon(zone: str, rtype: str, value: str) -> str:
    """Normalisiert rdata-Text so, wie BIND ihn per AXFR liefert."""
    try:
        rd = dns.rdata.from_text(dns.rdataclass.IN, rtype, value, origin=dns.name.from_text(zone), relativize=False)
        return rd.to_text()
    except Exception as e:
        raise BindError(f"Ungueltiger {rtype}-Wert '{value}': {e}") from e


def sync_zone(db: Session, zone: str, desired: dict[tuple, tuple]) -> dict:
    current = axfr(zone)
    published = {(p.name.lower(), p.type) for p in db.query(PublishedRR).filter(PublishedRR.zone_name == zone)}
    want = {k: (ttl, {_canon(zone, k[1], v) for v in vals}) for k, (ttl, vals) in desired.items()}
    kr, alg = _keyring()
    upd = dns.update.UpdateMessage(zone, keyring=kr, keyalgorithm=alg)
    changes = 0
    for key in set(want) | published:
        name, rtype = key
        if rtype in SKIP_TYPES:
            continue
        cur = current.get(key)
        if key in want:
            ttl, vals = want[key]
            if cur and cur[0] == ttl and cur[1] == vals:
                continue
            if rtype == "CNAME":
                # CNAME darf nicht neben anderen Daten existieren
                for (n2, t2) in list(current):
                    if n2 == name and t2 not in ("CNAME", "DHCID") and (n2, t2) not in want:
                        upd.delete(name, t2)
            upd.delete(name, rtype)
            for v in vals:
                upd.add(name, ttl, rtype, v)
            changes += 1
        elif cur:
            upd.delete(name, rtype)
            changes += 1
    if changes:
        resp = dns.query.tcp(upd, config.DNS_SERVER, timeout=20)
        if resp.rcode() != dns.rcode.NOERROR:
            raise BindError(f"Update der Zone {zone} abgelehnt: {dns.rcode.to_text(resp.rcode())}")
    db.query(PublishedRR).filter(PublishedRR.zone_name == zone).delete()
    for (name, rtype) in want:
        db.add(PublishedRR(zone_name=zone, name=name, type=rtype))
    db.commit()
    return {"changes": changes}


def zone_view(db: Session, zone: Zone) -> list[dict]:
    """Alle Records einer Zone mit Herkunft: manuell / host / system / dynamisch."""
    desired = desired_records(db).get(zone.name, {})
    manual = {}
    for r in db.query(Record).filter(Record.zone_id == zone.id).all():
        manual.setdefault((fqdn(r.name, zone.name).lower(), r.type.upper()), []).append(r)
    try:
        current = axfr(zone.name)
        live_ok = True
    except Exception:
        current, live_ok = {}, False
    dhcid_names = {n for (n, t) in current if t == "DHCID"}
    hosts_by_name = {}
    for h in db.query(Host).all():
        if h.zone:
            hosts_by_name[fqdn(h.name, h.zone.name).lower()] = h
    rows = []
    origin = zone.name + "."

    def rel(n):
        return "@" if n == origin else n[: -len(origin) - 1] if n.endswith("." + origin) else n

    seen = set()
    for key, (ttl, vals) in desired.items():
        name, rtype = key
        seen.add(key)
        src, ref = "system", None
        if key in manual:
            src = "manuell"
        else:
            for v in vals:
                h = hosts_by_name.get(name) if rtype in ("A", "AAAA") else hosts_by_name.get(v.lower().rstrip(".") + ".") \
                    if rtype in ("PTR", "CNAME") else None
                if h:
                    src, ref = "host", h.id
                    break
        cur = current.get(key)
        in_sync = (not live_ok) or (cur is not None and cur[1] == {_canon(zone.name, rtype, v) for v in vals})
        for v in sorted(vals):
            rec_id = None
            if src == "manuell":
                for r in manual[key]:
                    if r.value.strip() == v:
                        rec_id = r.id
            rows.append({"name": rel(name), "fqdn": name, "type": rtype, "ttl": ttl, "value": v, "source": src,
                         "record_id": rec_id, "host_id": ref, "in_sync": in_sync})
    for key, (ttl, vals) in current.items():
        name, rtype = key
        if key in seen or rtype in ("SOA",) or rtype in SKIP_TYPES - {"DHCID"}:
            continue
        src = "dynamisch" if name in dhcid_names else "extern"
        for v in sorted(vals):
            rows.append({"name": rel(name), "fqdn": name, "type": rtype, "ttl": ttl, "value": v, "source": src,
                         "record_id": None, "host_id": None, "in_sync": True})
    rows.sort(key=lambda r: (r["name"] != "@", r["name"], r["type"]))
    return rows


def zone_soa(zone: str) -> dict | None:
    try:
        q = dns.message.make_query(zone, "SOA")
        r = dns.query.udp(q, config.DNS_SERVER, timeout=3)
        for rr in r.answer:
            for x in rr:
                return {"serial": x.serial, "mname": x.mname.to_text()}
    except Exception:
        return None
    return None

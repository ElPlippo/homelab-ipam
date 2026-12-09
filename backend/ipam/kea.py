"""Kea: Steuer-Socket-Client und Konfigurationsgenerator (DHCPv4, DHCPv6, DDNS)."""
import ipaddress
import json
import re
import socket
import subprocess

from sqlalchemy.orm import Session

from . import config
from .models import HostAddress, Network, Zone
from .util import get_settings, is_reverse, server_ips


class KeaError(Exception):
    pass


def kea_cmd(service: str, command: str, arguments: dict | None = None, timeout: float = 15) -> dict:
    """Sendet ein Kommando an den Unix-Steuer-Socket und liefert die Antwort (erstes Element)."""
    path = config.KEA_SOCKETS[service]
    msg = {"command": command}
    if arguments is not None:
        msg["arguments"] = arguments
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        s.sendall(json.dumps(msg).encode())
        buf = b""
        dec = json.JSONDecoder()
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            try:
                obj, _ = dec.raw_decode(buf.decode())
                break
            except ValueError:
                continue
        else:
            obj = None
        if not buf:
            raise KeaError(f"Keine Antwort von {service}")
        obj = json.loads(buf.decode()) if obj is None else obj
    except (OSError, ValueError) as e:
        raise KeaError(f"{service}: {e}") from e
    finally:
        s.close()
    if isinstance(obj, list):
        obj = obj[0]
    return obj


def kea_ok(service: str, command: str, arguments: dict | None = None) -> dict:
    r = kea_cmd(service, command, arguments)
    if r.get("result") not in (0, 3):   # 3 = leer / nicht gefunden
        raise KeaError(f"{service} {command}: {r.get('text')}")
    return r


def tsig_secrets() -> dict:
    """Liest Algorithmus/Secret der TSIG-Keys aus keys.conf."""
    txt = open(config.BIND_KEYS_FILE).read()
    out = {}
    for m in re.finditer(r'key\s+"([^"]+)"\s*\{\s*algorithm\s+([\w-]+);\s*secret\s+"([^"]+)";', txt):
        out[m.group(1)] = {"algorithm": m.group(2), "secret": m.group(3)}
    return out


def _onlink_ifaces() -> dict:
    """Netz -> Interface fuer direkt angeschlossene Netze (fuer DHCPv6 noetig)."""
    out = {}
    try:
        data = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True).stdout)
    except Exception:
        return out
    for link in data:
        for a in link.get("addr_info", []):
            try:
                n = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network
            except (KeyError, ValueError):
                continue
            out[str(n)] = link["ifname"]
    return out


def _options4(net: Network, s: dict, zone: Zone | None) -> list:
    opts = []
    if net.gateway:
        opts.append({"name": "routers", "data": net.gateway})
    dns = net.dns_servers or s.get("dhcp_default_dns4") or server_ips(s, 4)
    dns4 = [d for d in dns if ":" not in d]
    if dns4:
        opts.append({"name": "domain-name-servers", "data": ", ".join(dns4)})
    if zone:
        opts.append({"name": "domain-name", "data": zone.name})
    search = net.domain_search or ([zone.name] if zone else [])
    if search:
        opts.append({"name": "domain-search", "data": ", ".join(search)})
    if net.ntp_servers:
        opts.append({"name": "ntp-servers", "data": ", ".join(n for n in net.ntp_servers if ":" not in n)})
    for o in net.options or []:
        if o.get("name") and "data" in o:
            entry = {"data": str(o["data"])}
            if str(o["name"]).isdigit():
                entry["code"] = int(o["name"])
            else:
                entry["name"] = o["name"]
            opts.append(entry)
    return opts


def _options6(net: Network, s: dict, zone: Zone | None) -> list:
    opts = []
    dns = net.dns_servers or s.get("dhcp_default_dns6") or server_ips(s, 6)
    dns6 = [d for d in dns if ":" in d]
    if dns6:
        opts.append({"name": "dns-servers", "data": ", ".join(dns6)})
    search = net.domain_search or ([zone.name] if zone else [])
    if search:
        opts.append({"name": "domain-search", "data": ", ".join(search)})
    if net.ntp_servers:
        v6 = [n for n in net.ntp_servers if ":" in n]
        if v6:
            opts.append({"name": "sntp-servers", "data": ", ".join(v6)})
    for o in net.options or []:
        if o.get("name") and "data" in o:
            entry = {"data": str(o["data"])}
            if str(o["name"]).isdigit():
                entry["code"] = int(o["name"])
            else:
                entry["name"] = o["name"]
            opts.append(entry)
    return opts


def _common(svc: str, sock: str, s: dict, ifaces: list, any_ddns: bool) -> dict:
    return {
        "interfaces-config": {"interfaces": ifaces, "service-sockets-require-all": False,
                              "service-sockets-max-retries": 1000000, "service-sockets-retry-wait-time": 5000},
        "control-sockets": [{"socket-type": "unix", "socket-name": sock}],
        "lease-database": {"type": "memfile", "persist": True, "lfc-interval": 3600,
                           "name": f"/var/lib/kea/kea-leases{svc[-1]}.csv"},
        "hooks-libraries": [{"library": "libdhcp_lease_cmds.so"}, {"library": "libdhcp_stat_cmds.so"}],
        "valid-lifetime": int(s.get("dhcp_default_lease") or 86400),
        "dhcp-ddns": {"enable-updates": any_ddns, "server-ip": "127.0.0.1", "server-port": config.KEA_D2_PORT},
        "ddns-send-updates": False,
        "ddns-override-client-update": True,
        "ddns-override-no-update": True,
        "ddns-update-on-renew": True,
        "ddns-replace-client-name": "never",
        "ddns-conflict-resolution-mode": "check-with-dhcid",
        "hostname-char-set": "[^A-Za-z0-9.-]",
        "hostname-char-replacement": "-",
        "reservations-in-subnet": True,
        "reservations-out-of-pool": False,
        "loggers": [{"name": f"kea-{svc}", "output-options": [{"output": "stdout"}], "severity": "INFO"}],
    }


def build_dhcp4(db: Session) -> dict:
    s = get_settings(db)
    nets = [n for n in db.query(Network).filter(Network.dhcp_enabled.is_(True)).all()
            if ipaddress.ip_network(n.cidr).version == 4] if s.get("dhcp4_enabled") else []
    subnets = []
    for n in sorted(nets, key=lambda x: x.id):
        zone = n.zone
        sub = {"id": n.id, "subnet": n.cidr, "user-context": {"ipam-name": n.name},
               "pools": [{"pool": f"{r.start} - {r.end}"} for r in n.ranges],
               "option-data": _options4(n, s, zone), "reservations": []}
        if n.lease_time:
            sub["valid-lifetime"] = n.lease_time
        if n.dhcp_interface:
            sub["interface"] = n.dhcp_interface
        if n.ddns_enabled and zone:
            sub["ddns-send-updates"] = True
            sub["ddns-qualifying-suffix"] = zone.name + "."
        for a in db.query(HostAddress).filter(HostAddress.network_id == n.id, HostAddress.dhcp.is_(True)).all():
            if not a.mac:
                continue
            r = {"hw-address": a.mac, "ip-address": a.ip}
            h = a.host
            if h.zone:
                r["hostname"] = (h.zone.name if h.name == "@" else f"{h.name}.{h.zone.name}")
            else:
                r["hostname"] = h.name
            sub["reservations"].append(r)
        subnets.append(sub)
    cfg = _common("dhcp4", "kea4-ctrl-socket", s, s.get("dhcp_interfaces4") if s.get("dhcp4_enabled") else [],
                  any(n.ddns_enabled for n in nets))
    cfg["subnet4"] = subnets
    return {"Dhcp4": cfg}


def build_dhcp6(db: Session) -> dict:
    s = get_settings(db)
    nets = [n for n in db.query(Network).filter(Network.dhcp_enabled.is_(True)).all()
            if ipaddress.ip_network(n.cidr).version == 6] if s.get("dhcp6_enabled") else []
    onlink = _onlink_ifaces()
    subnets = []
    for n in sorted(nets, key=lambda x: x.id):
        zone = n.zone
        sub = {"id": n.id, "subnet": n.cidr, "user-context": {"ipam-name": n.name},
               "pools": [{"pool": f"{r.start} - {r.end}"} for r in n.ranges],
               "option-data": _options6(n, s, zone), "reservations": []}
        if n.lease_time:
            sub["valid-lifetime"] = n.lease_time
            sub["preferred-lifetime"] = int(n.lease_time * 0.75)
        iface = n.dhcp_interface or onlink.get(n.cidr)
        if iface:
            sub["interface"] = iface
        if n.ddns_enabled and zone:
            sub["ddns-send-updates"] = True
            sub["ddns-qualifying-suffix"] = zone.name + "."
        for a in db.query(HostAddress).filter(HostAddress.network_id == n.id, HostAddress.dhcp.is_(True)).all():
            if not (a.duid or a.mac):
                continue
            r = {"ip-addresses": [a.ip]}
            if a.duid:
                r["duid"] = a.duid
            else:
                r["hw-address"] = a.mac
            h = a.host
            r["hostname"] = (h.zone.name if h.name == "@" else f"{h.name}.{h.zone.name}") if h.zone else h.name
            sub["reservations"].append(r)
        subnets.append(sub)
    cfg = _common("dhcp6", "kea6-ctrl-socket", s, s.get("dhcp_interfaces6") if s.get("dhcp6_enabled") else [],
                  any(n.ddns_enabled for n in nets))
    cfg["preferred-lifetime"] = int(cfg["valid-lifetime"] * 0.75)
    cfg["subnet6"] = subnets
    return {"Dhcp6": cfg}


def build_d2(db: Session) -> dict:
    keys = tsig_secrets()
    k = keys.get(config.TSIG_KEA)
    # Kea 3 akzeptiert keine Klartext-Secrets -> Secret-Datei (einmalig beim Setup angelegt)
    tsig = [{"name": config.TSIG_KEA, "algorithm": k["algorithm"].upper(),
             "secret-file": config.KEA_TSIG_FILE}] if k else []
    fwd, rev = [], []
    for z in db.query(Zone).filter(Zone.type == "primary", Zone.allow_ddns.is_(True)).order_by(Zone.name).all():
        d = {"name": z.name + ".", "key-name": config.TSIG_KEA,
             "dns-servers": [{"ip-address": config.DNS_SERVER, "port": 53}]}
        (rev if is_reverse(z.name) else fwd).append(d)
    return {"DhcpDdns": {
        "ip-address": "127.0.0.1", "port": config.KEA_D2_PORT, "dns-server-timeout": 2000,
        "control-sockets": [{"socket-type": "unix", "socket-name": "kea-ddns-ctrl-socket"}],
        "tsig-keys": tsig,
        "forward-ddns": {"ddns-domains": fwd},
        "reverse-ddns": {"ddns-domains": rev},
        "loggers": [{"name": "kea-dhcp-ddns", "output-options": [{"output": "stdout"}], "severity": "INFO"}],
    }}


def push(service: str, cfg: dict) -> str:
    """config-test -> config-set -> config-write. Fehler werfen KeaError."""
    t = kea_cmd(service, "config-test", cfg)
    if t.get("result") != 0:
        raise KeaError(f"Konfigurationstest fehlgeschlagen: {t.get('text')}")
    r = kea_cmd(service, "config-set", cfg)
    if r.get("result") != 0:
        raise KeaError(f"config-set fehlgeschlagen: {r.get('text')}")
    w = kea_cmd(service, "config-write", {})
    if w.get("result") != 0:
        raise KeaError(f"config-write fehlgeschlagen: {w.get('text')}")
    return r.get("text", "ok")


def leases(family: int) -> list[dict]:
    svc = "dhcp4" if family == 4 else "dhcp6"
    r = kea_cmd(svc, f"lease{family}-get-all")
    if r.get("result") == 3:
        return []
    if r.get("result") != 0:
        raise KeaError(r.get("text"))
    return r.get("arguments", {}).get("leases", [])

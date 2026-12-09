"""REST-API: DHCP-Leases und Status."""
import ipaddress
import time
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from . import kea
from .api_ipam import HostAddrIn, HostIn, create_host
from .auth import editor, reader
from .db import get_db
from .models import HostAddress, Network
from .util import bad, ip_key

router = APIRouter(prefix="/api/dhcp")
STATES = {0: "aktiv", 1: "abgelehnt", 2: "abgelaufen", 3: "freigegeben"}


@router.get("/leases")
def list_leases(family: int = 4, network_id: Optional[int] = None, db: Session = Depends(get_db), _=Depends(reader)):
    if family not in (4, 6):
        bad("family muss 4 oder 6 sein")
    try:
        raw = kea.leases(family)
    except kea.KeaError as e:
        bad(f"Kea nicht erreichbar: {e}", 503)
    nets = [(n, ipaddress.ip_network(n.cidr)) for n in db.query(Network).all()]
    hosts = {a.ip: a for a in db.query(HostAddress).all()}
    now = time.time()
    out = []
    for l in raw:
        ip = l["ip-address"]
        a = ipaddress.ip_address(ip)
        net = next((n for n, nn in nets if a in nn), None)
        if network_id and (not net or net.id != network_id):
            continue
        h = hosts.get(ip)
        exp = l.get("cltt", 0) + l.get("valid-lft", 0)
        out.append({
            "ip": ip, "mac": l.get("hw-address"), "duid": l.get("duid"), "hostname": l.get("hostname", ""),
            "state": STATES.get(l.get("state", 0), str(l.get("state"))), "subnet_id": l.get("subnet-id"),
            "start": l.get("cltt"), "expires": exp, "remaining": max(0, int(exp - now)),
            "type": l.get("type"), "iaid": l.get("iaid"),
            "network_id": net.id if net else None, "network": net.cidr if net else None,
            "reserved": bool(h and h.dhcp), "host_id": h.host_id if h else None,
        })
    out.sort(key=lambda x: ip_key(x["ip"]))
    return out


@router.delete("/leases/{family}/{ip}")
def delete_lease(family: int, ip: str, _=Depends(editor)):
    svc = "dhcp4" if family == 4 else "dhcp6"
    args = {"ip-address": ip}
    if family == 6:
        args["type"] = "IA_NA"
    r = kea.kea_cmd(svc, f"lease{family}-del", args)
    if r.get("result") not in (0, 3):
        bad(r.get("text", "Fehler"))
    return {"ok": True}


class LeaseToHost(BaseModel):
    name: str
    zone_id: Optional[int] = None
    keep_ip: bool = True
    description: str = ""


@router.post("/leases/{family}/{ip}/to-host")
def lease_to_host(family: int, ip: str, body: LeaseToHost, db: Session = Depends(get_db), user=Depends(editor)):
    """Macht aus einem dynamischen Lease einen festen Host mit DHCP-Reservierung."""
    leases = {l["ip-address"]: l for l in kea.leases(family)}
    l = leases.get(ip) or bad("Lease nicht gefunden", 404)
    addr = HostAddrIn(ip=ip if body.keep_ip else None, mac=l.get("hw-address"), duid=l.get("duid"), dhcp=True)
    if not body.keep_ip:
        a = ipaddress.ip_address(ip)
        net = next((n for n in db.query(Network).all() if a in ipaddress.ip_network(n.cidr)), None)
        if not net:
            bad("Kein Netz gefunden")
        addr.network_id = net.id
    return create_host(HostIn(name=body.name, zone_id=body.zone_id, description=body.description,
                              addresses=[addr], dns_enabled=bool(body.zone_id)), db=db, _=user)


@router.get("/stats")
def dhcp_stats(_=Depends(reader)):
    out = {}
    for fam, svc in ((4, "dhcp4"), (6, "dhcp6")):
        try:
            r = kea.kea_cmd(svc, f"stat-lease{fam}-get", {})
            args = r.get("arguments", {})
            rs = args.get("result-set", {})
            cols, rows = rs.get("columns", []), rs.get("rows", [])
            out[svc] = [dict(zip(cols, row)) for row in rows]
        except Exception as e:
            out[svc] = {"error": str(e)}
    return out

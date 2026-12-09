"""REST-API: Adressraum (Bloecke, Netze, Bereiche, Reservierungen), VLANs, Hosts, Suche."""
import ipaddress
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from . import deploy, kea
from .auth import editor, reader
from .db import get_db
from .models import (Block, DhcpRange, Discovered, Host, HostAddress, Network, Record, Reservation, Vlan, Zone)
from .util import (bad, fqdn, ip_key, norm_label, normalize_duid, normalize_mac, parse_ip, parse_net,
                   reverse_zone_names, usable_bounds, usable_count)

router = APIRouter(prefix="/api")


# ================================================================== VLANs
class VlanIn(BaseModel):
    vid: int = Field(ge=1, le=4094)
    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    status: str = "aktiv"


def vlan_out(v: Vlan, db: Session) -> dict:
    nets = db.query(Network).filter(Network.vlan_id == v.id).all()
    return {"id": v.id, "vid": v.vid, "name": v.name, "description": v.description, "status": v.status,
            "networks": [{"id": n.id, "cidr": n.cidr, "name": n.name} for n in nets]}


@router.get("/vlans")
def list_vlans(db: Session = Depends(get_db), _=Depends(reader)):
    return [vlan_out(v, db) for v in db.query(Vlan).order_by(Vlan.vid).all()]


@router.post("/vlans")
def create_vlan(body: VlanIn, db: Session = Depends(get_db), _=Depends(editor)):
    if body.status not in ("aktiv", "reserviert", "veraltet"):
        bad("Ungueltiger Status")
    if db.query(Vlan).filter(Vlan.vid == body.vid).first():
        bad(f"VLAN {body.vid} existiert bereits")
    v = Vlan(**body.model_dump())
    db.add(v)
    db.commit()
    return vlan_out(v, db)


@router.put("/vlans/{vid}")
def update_vlan(vid: int, body: VlanIn, db: Session = Depends(get_db), _=Depends(editor)):
    v = db.get(Vlan, vid) or bad("VLAN nicht gefunden", 404)
    other = db.query(Vlan).filter(Vlan.vid == body.vid, Vlan.id != vid).first()
    if other:
        bad(f"VLAN {body.vid} existiert bereits")
    for k, val in body.model_dump().items():
        setattr(v, k, val)
    db.commit()
    return vlan_out(v, db)


@router.delete("/vlans/{vid}")
def delete_vlan(vid: int, db: Session = Depends(get_db), _=Depends(editor)):
    v = db.get(Vlan, vid) or bad("VLAN nicht gefunden", 404)
    db.delete(v)
    db.commit()
    return {"ok": True}


# ================================================================== Bloecke
class BlockIn(BaseModel):
    cidr: str
    name: str = ""
    description: str = ""


def _containing_block(db: Session, net, exclude_id: Optional[int] = None) -> Optional[Block]:
    best = None
    for b in db.query(Block).all():
        if b.id == exclude_id:
            continue
        bn = ipaddress.ip_network(b.cidr)
        if bn.version == net.version and net != bn and net.subnet_of(bn):
            if best is None or bn.prefixlen > ipaddress.ip_network(best.cidr).prefixlen:
                best = b
    return best


def _reparent(db: Session):
    """Ordnet Bloecke und Netze jeweils dem spezifischsten umschliessenden Block zu."""
    blocks = db.query(Block).all()
    for b in blocks:
        p = _containing_block(db, ipaddress.ip_network(b.cidr), exclude_id=b.id)
        b.parent_id = p.id if p else None
    for n in db.query(Network).all():
        net = ipaddress.ip_network(n.cidr)
        best = None
        for b in blocks:
            bn = ipaddress.ip_network(b.cidr)
            if bn.version == net.version and net.subnet_of(bn):
                if best is None or bn.prefixlen > ipaddress.ip_network(best.cidr).prefixlen:
                    best = b
        n.block_id = best.id if best else None


def _check_block(db: Session, net, exclude_id=None):
    for b in db.query(Block).all():
        if b.id == exclude_id:
            continue
        bn = ipaddress.ip_network(b.cidr)
        if bn.version != net.version:
            continue
        if bn == net:
            bad(f"Block {net} existiert bereits")
        if net.overlaps(bn) and not (net.subnet_of(bn) or bn.subnet_of(net)):
            bad(f"Block {net} ueberschneidet sich teilweise mit {bn}")
    for n in db.query(Network).all():
        nn = ipaddress.ip_network(n.cidr)
        if nn.version == net.version and net.overlaps(nn) and not nn.subnet_of(net):
            bad(f"Block {net} wuerde das Netz {nn} zerschneiden")


@router.post("/blocks")
def create_block(body: BlockIn, db: Session = Depends(get_db), _=Depends(editor)):
    net = parse_net(body.cidr)
    _check_block(db, net)
    b = Block(cidr=str(net), name=body.name, description=body.description)
    db.add(b)
    db.flush()
    _reparent(db)
    db.commit()
    return {"id": b.id, "cidr": b.cidr, "name": b.name, "description": b.description, "parent_id": b.parent_id}


@router.put("/blocks/{bid}")
def update_block(bid: int, body: BlockIn, db: Session = Depends(get_db), _=Depends(editor)):
    b = db.get(Block, bid) or bad("Block nicht gefunden", 404)
    net = parse_net(body.cidr)
    if str(net) != b.cidr:
        _check_block(db, net, exclude_id=bid)
        # Netze, die bisher drin lagen, muessen weiter hineinpassen
        for n in db.query(Network).filter(Network.block_id == bid).all():
            if not ipaddress.ip_network(n.cidr).subnet_of(net):
                bad(f"Netz {n.cidr} liegt nicht im neuen Block")
    b.cidr, b.name, b.description = str(net), body.name, body.description
    _reparent(db)
    db.commit()
    return {"id": b.id, "cidr": b.cidr, "name": b.name, "description": b.description, "parent_id": b.parent_id}


@router.delete("/blocks/{bid}")
def delete_block(bid: int, db: Session = Depends(get_db), _=Depends(editor)):
    b = db.get(Block, bid) or bad("Block nicht gefunden", 404)
    for c in db.query(Block).filter(Block.parent_id == bid).all():
        c.parent_id = b.parent_id
    for n in db.query(Network).filter(Network.block_id == bid).all():
        n.block_id = b.parent_id
    db.flush()
    db.delete(b)
    db.commit()
    return {"ok": True}


@router.get("/blocks/{bid}/free")
def free_subnets(bid: int, prefix: int = Query(...), limit: int = 20, db: Session = Depends(get_db), _=Depends(reader)):
    """Freie Subnetze einer Groesse innerhalb eines Blocks (BlueCat 'Next available network')."""
    b = db.get(Block, bid) or bad("Block nicht gefunden", 404)
    bn = ipaddress.ip_network(b.cidr)
    if prefix < bn.prefixlen or prefix > bn.max_prefixlen:
        bad("Ungueltige Praefixlaenge")
    used = [ipaddress.ip_network(n.cidr) for n in db.query(Network).all()]
    used = [u for u in used if u.version == bn.version and u.overlaps(bn)]
    out, count = [], 0
    step = 2 ** (bn.max_prefixlen - prefix)
    cur = int(bn.network_address)
    end = int(bn.broadcast_address)
    while cur <= end and len(out) < limit and count < 1_000_000:
        cand = ipaddress.ip_network((cur, prefix)) if bn.version == 4 else ipaddress.IPv6Network((cur, prefix))
        hit = next((u for u in used if u.overlaps(cand)), None)
        if hit is None:
            out.append(str(cand))
            cur += step
        else:
            nxt = int(hit.broadcast_address) + 1
            cur = max(cur + step, ((nxt + step - 1) // step) * step)
        count += 1
    return out


# ================================================================== Netze
class NetworkIn(BaseModel):
    cidr: str
    name: str = ""
    description: str = ""
    location: str = ""
    vlan_id: Optional[int] = None
    gateway: Optional[str] = None
    zone_id: Optional[int] = None
    dhcp_enabled: bool = False
    ddns_enabled: bool = False
    dhcp_interface: str = ""
    lease_time: Optional[int] = Field(default=None, ge=60, le=31536000)
    dns_servers: list[str] = []
    ntp_servers: list[str] = []
    domain_search: list[str] = []
    options: list[dict] = []
    discovery_enabled: bool = False
    create_reverse_zone: bool = False


def _leases_by_ip() -> dict[str, dict]:
    out = {}
    for fam in (4, 6):
        try:
            for l in kea.leases(fam):
                if l.get("state", 0) == 0:
                    out[l["ip-address"]] = l
        except Exception:
            pass
    return out


def _used_ips(db: Session, net_id: int, leases: dict, net) -> set[str]:
    used = {a.ip for a in db.query(HostAddress).filter(HostAddress.network_id == net_id)}
    used |= {r.ip for r in db.query(Reservation).filter(Reservation.network_id == net_id)}
    used |= {d.ip for d in db.query(Discovered).filter(Discovered.network_id == net_id)}
    used |= {ip for ip in leases if ipaddress.ip_address(ip) in net}
    return used


def network_out(n: Network, db: Session, leases: Optional[dict] = None) -> dict:
    net = ipaddress.ip_network(n.cidr)
    d = {c: getattr(n, c) for c in ("id", "cidr", "name", "description", "location", "vlan_id", "gateway", "zone_id",
                                     "dhcp_enabled", "ddns_enabled", "dhcp_interface", "lease_time", "dns_servers",
                                     "ntp_servers", "domain_search", "options", "discovery_enabled", "block_id")}
    d["family"] = net.version
    d["last_discovery"] = n.last_discovery.isoformat() if n.last_discovery else None
    d["vlan"] = {"id": n.vlan.id, "vid": n.vlan.vid, "name": n.vlan.name} if n.vlan else None
    d["zone"] = n.zone.name if n.zone else None
    d["ranges"] = [{"id": r.id, "start": r.start, "end": r.end, "description": r.description} for r in n.ranges]
    total = usable_count(net)
    if leases is not None:
        used = len(_used_ips(db, n.id, leases, net))
        d["used"], d["total"] = used, total
        d["utilization"] = round(100 * used / total, 1) if total and net.version == 4 else None
    return d


def _validate_network(db: Session, body: NetworkIn, exclude_id=None):
    net = parse_net(body.cidr)
    if net.version == 4 and net.prefixlen > 30 and net.prefixlen != 32:
        pass
    for n in db.query(Network).all():
        if n.id == exclude_id:
            continue
        nn = ipaddress.ip_network(n.cidr)
        if nn.version == net.version and nn.overlaps(net):
            bad(f"Netz {net} ueberschneidet sich mit {nn} ({n.name or 'ohne Namen'})")
    for b in db.query(Block).all():
        bn = ipaddress.ip_network(b.cidr)
        if bn.version == net.version and bn.overlaps(net) and not net.subnet_of(bn):
            bad(f"Netz {net} ist groesser als Block {bn} oder ueberschneidet ihn")
    if body.gateway:
        if parse_ip(body.gateway) not in net:
            bad("Gateway liegt nicht im Netz")
    if body.vlan_id and not db.get(Vlan, body.vlan_id):
        bad("VLAN nicht gefunden")
    if body.zone_id:
        z = db.get(Zone, body.zone_id)
        if not z or z.type != "primary":
            bad("DNS-Zone nicht gefunden oder keine Primary-Zone")
    if body.ddns_enabled and not body.zone_id:
        bad("Fuer DDNS muss eine DNS-Zone zugeordnet sein")
    for ip in body.dns_servers + body.ntp_servers:
        parse_ip(ip)
    for o in body.options:
        if not str(o.get("name", "")).strip() or "data" not in o:
            bad("DHCP-Optionen brauchen 'name' (oder Code) und 'data'")
    return net


@router.get("/networks")
def list_networks(db: Session = Depends(get_db), _=Depends(reader)):
    leases = _leases_by_ip()
    nets = db.query(Network).all()
    nets.sort(key=lambda n: (ipaddress.ip_network(n.cidr).version, ipaddress.ip_network(n.cidr)))
    return [network_out(n, db, leases) for n in nets]


@router.get("/networks/{nid}")
def get_network(nid: int, db: Session = Depends(get_db), _=Depends(reader)):
    n = db.get(Network, nid) or bad("Netz nicht gefunden", 404)
    return network_out(n, db, _leases_by_ip())


@router.post("/networks")
def create_network(body: NetworkIn, db: Session = Depends(get_db), _=Depends(editor)):
    net = _validate_network(db, body)
    data = body.model_dump(exclude={"create_reverse_zone"})
    data["cidr"] = str(net)
    n = Network(**data)
    db.add(n)
    db.flush()
    _reparent(db)
    if body.create_reverse_zone:
        for rz in reverse_zone_names(net):
            if not db.query(Zone).filter(Zone.name == rz).first():
                db.add(Zone(name=rz, type="primary", description=f"Reverse-Zone fuer {net}"))
    db.commit()
    deploy.trigger()
    return network_out(n, db, {})


@router.put("/networks/{nid}")
def update_network(nid: int, body: NetworkIn, db: Session = Depends(get_db), _=Depends(editor)):
    n = db.get(Network, nid) or bad("Netz nicht gefunden", 404)
    net = _validate_network(db, body, exclude_id=nid)
    if str(net) != n.cidr:
        for a in db.query(HostAddress).filter(HostAddress.network_id == nid):
            if ipaddress.ip_address(a.ip) not in net:
                bad(f"Adresse {a.ip} ({a.host.name}) liegt nicht im neuen Netz")
        for r in db.query(Reservation).filter(Reservation.network_id == nid):
            if ipaddress.ip_address(r.ip) not in net:
                bad(f"Reservierung {r.ip} liegt nicht im neuen Netz")
        for r in n.ranges:
            if ipaddress.ip_address(r.start) not in net or ipaddress.ip_address(r.end) not in net:
                bad(f"DHCP-Bereich {r.start}-{r.end} liegt nicht im neuen Netz")
    data = body.model_dump(exclude={"create_reverse_zone"})
    data["cidr"] = str(net)
    for k, v in data.items():
        setattr(n, k, v)
    _reparent(db)
    if body.create_reverse_zone:
        for rz in reverse_zone_names(net):
            if not db.query(Zone).filter(Zone.name == rz).first():
                db.add(Zone(name=rz, type="primary", description=f"Reverse-Zone fuer {net}"))
    db.commit()
    deploy.trigger()
    return network_out(n, db, {})


@router.delete("/networks/{nid}")
def delete_network(nid: int, force: bool = False, db: Session = Depends(get_db), _=Depends(editor)):
    n = db.get(Network, nid) or bad("Netz nicht gefunden", 404)
    addrs = db.query(HostAddress).filter(HostAddress.network_id == nid).all()
    if addrs and not force:
        bad(f"Im Netz sind noch {len(addrs)} Host-Adressen vergeben. Erst entfernen oder 'force' verwenden.")
    for a in addrs:
        h = a.host
        db.delete(a)
        db.flush()
        if not h.addresses:
            db.delete(h)
    db.delete(n)
    db.commit()
    deploy.trigger()
    return {"ok": True}


@router.get("/ipam/tree")
def tree(db: Session = Depends(get_db), _=Depends(reader)):
    leases = _leases_by_ip()
    blocks = db.query(Block).all()
    nets = db.query(Network).all()

    def sort_key(c):
        n = ipaddress.ip_network(c)
        return (n.version, n)

    def node_block(b: Block) -> dict:
        bn = ipaddress.ip_network(b.cidr)
        children = [node_block(c) for c in sorted([x for x in blocks if x.parent_id == b.id], key=lambda x: sort_key(x.cidr))]
        nlist = [network_out(n, db, leases) | {"kind": "network"} for n in
                 sorted([x for x in nets if x.block_id == b.id], key=lambda x: sort_key(x.cidr))]
        assigned = sum(ipaddress.ip_network(n["cidr"]).num_addresses for n in nlist) + \
            sum(c["assigned"] for c in children if c.get("assigned"))
        # Belegung = Anteil des Blocks, der durch Netze belegt ist
        sub_nets = sum(ipaddress.ip_network(n.cidr).num_addresses for n in nets
                       if ipaddress.ip_network(n.cidr).version == bn.version and ipaddress.ip_network(n.cidr).subnet_of(bn))
        return {"kind": "block", "id": b.id, "cidr": b.cidr, "name": b.name, "description": b.description,
                "parent_id": b.parent_id, "family": bn.version, "children": children + nlist,
                "assigned": assigned, "allocation": round(100 * sub_nets / bn.num_addresses, 1)}

    roots = [node_block(b) for b in sorted([x for x in blocks if x.parent_id is None], key=lambda x: sort_key(x.cidr))]
    loose = [network_out(n, db, leases) | {"kind": "network"} for n in
             sorted([x for x in nets if x.block_id is None], key=lambda x: sort_key(x.cidr))]
    return roots + loose


# ------------------------------------------------------------------ Adressen eines Netzes
def _range_of(ip, ranges):
    for r in ranges:
        if ipaddress.ip_address(r.start) <= ip <= ipaddress.ip_address(r.end):
            return r
    return None


@router.get("/networks/{nid}/addresses")
def network_addresses(nid: int, only_used: bool = False, db: Session = Depends(get_db), _=Depends(reader)):
    n = db.get(Network, nid) or bad("Netz nicht gefunden", 404)
    net = ipaddress.ip_network(n.cidr)
    leases = {ip: l for ip, l in _leases_by_ip().items() if ipaddress.ip_address(ip) in net}
    hosts = {a.ip: a for a in db.query(HostAddress).filter(HostAddress.network_id == nid)}
    resv = {r.ip: r for r in db.query(Reservation).filter(Reservation.network_id == nid)}
    disc = {d.ip: d for d in db.query(Discovered).filter(Discovered.network_id == nid)}
    ranges = n.ranges

    def entry(ip) -> dict:
        s = str(ip)
        e = {"ip": s, "state": "frei", "name": "", "mac": None, "host_id": None, "reservation_id": None,
             "lease": None, "discovered": None, "in_range": None, "conflict": None}
        r = _range_of(ip, ranges)
        if r:
            e["in_range"] = r.id
        if net.version == 4 and net.prefixlen <= 30 and ip in (net.network_address, net.broadcast_address):
            e["state"] = "netz" if ip == net.network_address else "broadcast"
            return e
        if s in hosts:
            a = hosts[s]
            h = a.host
            e.update(state="host", host_id=h.id, mac=a.mac,
                     name=fqdn(h.name, h.zone.name).rstrip(".") if h.zone else h.name, dhcp=a.dhcp)
        elif s in resv:
            e.update(state="reserviert", reservation_id=resv[s].id, name=resv[s].name)
        if n.gateway == s and e["state"] == "frei":
            e.update(state="gateway", name="Gateway")
        if s in leases:
            l = leases[s]
            e["lease"] = {"mac": l.get("hw-address"), "hostname": l.get("hostname"), "duid": l.get("duid"),
                          "expires": l.get("cltt", 0) + l.get("valid-lft", 0)}
            if e["state"] == "frei":
                e.update(state="lease", name=l.get("hostname") or "", mac=l.get("hw-address"))
        if s in disc:
            d = disc[s]
            e["discovered"] = {"mac": d.mac, "last_seen": d.last_seen.isoformat()}
            if e["state"] == "frei":
                e.update(state="entdeckt", mac=d.mac)
                e["conflict"] = "Aktiv im Netz, aber nicht dokumentiert"
            elif e["state"] == "host" and d.mac and e["mac"] and d.mac != e["mac"]:
                e["conflict"] = f"MAC weicht ab (gesehen: {d.mac})"
        if e["state"] == "host" and e["lease"] and e["lease"]["mac"] and e["mac"] and e["lease"]["mac"] != e["mac"]:
            e["conflict"] = f"Lease an andere MAC vergeben ({e['lease']['mac']})"
        return e

    total = net.num_addresses
    if total <= 1024 and not only_used:
        items = [entry(ip) for ip in (net if net.prefixlen < net.max_prefixlen else [net.network_address])]
        mode = "full"
    else:
        ips = set(hosts) | set(resv) | set(leases) | set(disc) | ({n.gateway} if n.gateway else set())
        items = [entry(ipaddress.ip_address(i)) for i in sorted(ips, key=ip_key)]
        mode = "used"
    return {"network": network_out(n, db, leases), "mode": mode, "items": items}


@router.get("/networks/{nid}/next-free")
def next_free(nid: int, count: int = 1, in_range: bool = False, db: Session = Depends(get_db), _=Depends(reader)):
    n = db.get(Network, nid) or bad("Netz nicht gefunden", 404)
    net = ipaddress.ip_network(n.cidr)
    used = _used_ips(db, nid, _leases_by_ip(), net)
    if n.gateway:
        used.add(n.gateway)
    lo, hi = usable_bounds(net)
    out, cur, tries = [], int(lo), 0
    while cur <= int(hi) and len(out) < count and tries < 200000:
        ip = ipaddress.ip_address(cur)
        r = _range_of(ip, n.ranges)
        if str(ip) not in used and (in_range or r is None):
            out.append(str(ip))
        cur += 1
        tries += 1
    if not out:
        bad("Keine freie Adresse ausserhalb der DHCP-Bereiche gefunden")
    return out


@router.post("/networks/{nid}/discover")
async def discover_now(nid: int, db: Session = Depends(get_db), _=Depends(editor)):
    import asyncio
    from .tasks import discover_network
    db.get(Network, nid) or bad("Netz nicht gefunden", 404)
    try:
        return await asyncio.to_thread(discover_network, nid)
    except ValueError as e:
        bad(str(e))


@router.delete("/networks/{nid}/discovered")
def clear_discovered(nid: int, db: Session = Depends(get_db), _=Depends(editor)):
    db.query(Discovered).filter(Discovered.network_id == nid).delete()
    db.commit()
    return {"ok": True}


# ------------------------------------------------------------------ DHCP-Bereiche
class RangeIn(BaseModel):
    start: str
    end: str
    description: str = ""


def _check_range(db: Session, n: Network, body: RangeIn, exclude_id=None):
    net = ipaddress.ip_network(n.cidr)
    a, b = parse_ip(body.start), parse_ip(body.end)
    if a not in net or b not in net:
        bad("Bereich muss im Netz liegen")
    if a > b:
        bad("Start muss vor Ende liegen")
    if net.version == 4 and net.prefixlen <= 30 and (a == net.network_address or b == net.broadcast_address):
        bad("Netz- und Broadcastadresse duerfen nicht im Bereich liegen")
    for r in n.ranges:
        if r.id == exclude_id:
            continue
        if not (b < ipaddress.ip_address(r.start) or a > ipaddress.ip_address(r.end)):
            bad(f"Ueberschneidung mit Bereich {r.start} - {r.end}")
    if n.gateway and a <= ipaddress.ip_address(n.gateway) <= b:
        bad("Das Gateway liegt im Bereich")
    return str(a), str(b)


@router.post("/networks/{nid}/ranges")
def add_range(nid: int, body: RangeIn, db: Session = Depends(get_db), _=Depends(editor)):
    n = db.get(Network, nid) or bad("Netz nicht gefunden", 404)
    a, b = _check_range(db, n, body)
    r = DhcpRange(network_id=nid, start=a, end=b, description=body.description)
    db.add(r)
    db.commit()
    deploy.trigger()
    return {"id": r.id, "start": r.start, "end": r.end, "description": r.description}


@router.put("/ranges/{rid}")
def update_range(rid: int, body: RangeIn, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(DhcpRange, rid) or bad("Bereich nicht gefunden", 404)
    n = db.get(Network, r.network_id)
    r.start, r.end = _check_range(db, n, body, exclude_id=rid)
    r.description = body.description
    db.commit()
    deploy.trigger()
    return {"id": r.id, "start": r.start, "end": r.end, "description": r.description}


@router.delete("/ranges/{rid}")
def delete_range(rid: int, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(DhcpRange, rid) or bad("Bereich nicht gefunden", 404)
    db.delete(r)
    db.commit()
    deploy.trigger()
    return {"ok": True}


# ------------------------------------------------------------------ Reservierungen
class ReservationIn(BaseModel):
    ip: str
    name: str = ""
    description: str = ""


def _network_for_ip(db: Session, ip) -> Network:
    for n in db.query(Network).all():
        if ip in ipaddress.ip_network(n.cidr):
            return n
    bad(f"Zu {ip} existiert kein Netz im IPAM. Bitte zuerst das Netz anlegen.")


def _ip_taken(db: Session, ip: str, host_addr_id=None, resv_id=None):
    a = db.query(HostAddress).filter(HostAddress.ip == ip).first()
    if a and a.id != host_addr_id:
        bad(f"{ip} ist bereits an Host '{a.host.name}' vergeben")
    r = db.query(Reservation).filter(Reservation.ip == ip).first()
    if r and r.id != resv_id:
        bad(f"{ip} ist bereits reserviert ({r.name})")


@router.post("/reservations")
def create_reservation(body: ReservationIn, db: Session = Depends(get_db), _=Depends(editor)):
    ip = parse_ip(body.ip)
    n = _network_for_ip(db, ip)
    _ip_taken(db, str(ip))
    r = Reservation(network_id=n.id, ip=str(ip), name=body.name, description=body.description)
    db.add(r)
    db.commit()
    return {"id": r.id, "ip": r.ip, "name": r.name, "description": r.description, "network_id": n.id}


@router.put("/reservations/{rid}")
def update_reservation(rid: int, body: ReservationIn, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(Reservation, rid) or bad("Reservierung nicht gefunden", 404)
    ip = parse_ip(body.ip)
    n = _network_for_ip(db, ip)
    _ip_taken(db, str(ip), resv_id=rid)
    r.ip, r.network_id, r.name, r.description = str(ip), n.id, body.name, body.description
    db.commit()
    return {"id": r.id, "ip": r.ip, "name": r.name, "description": r.description, "network_id": n.id}


@router.delete("/reservations/{rid}")
def delete_reservation(rid: int, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(Reservation, rid) or bad("Reservierung nicht gefunden", 404)
    db.delete(r)
    db.commit()
    return {"ok": True}


# ================================================================== Hosts
class HostAddrIn(BaseModel):
    ip: Optional[str] = None
    network_id: Optional[int] = None     # ohne ip: naechste freie Adresse in diesem Netz
    mac: Optional[str] = None
    duid: Optional[str] = None
    dhcp: bool = False


class HostIn(BaseModel):
    name: str
    zone_id: Optional[int] = None
    description: str = ""
    aliases: list[str] = []
    ttl: Optional[int] = Field(default=None, ge=0, le=604800)
    dns_enabled: bool = True
    create_ptr: bool = True
    addresses: list[HostAddrIn] = Field(min_length=1)


def host_out(h: Host) -> dict:
    return {"id": h.id, "name": h.name, "zone_id": h.zone_id, "zone": h.zone.name if h.zone else None,
            "fqdn": fqdn(h.name, h.zone.name).rstrip(".") if h.zone else h.name,
            "description": h.description, "aliases": h.aliases or [], "ttl": h.ttl, "dns_enabled": h.dns_enabled,
            "create_ptr": h.create_ptr, "updated_at": h.updated_at.isoformat() if h.updated_at else None,
            "addresses": [{"id": a.id, "ip": a.ip, "network_id": a.network_id,
                           "network": a.network.cidr if a.network else None,
                           "mac": a.mac, "duid": a.duid, "dhcp": a.dhcp} for a in h.addresses]}


def _save_host(db: Session, h: Host, body: HostIn):
    name = norm_label(body.name, allow_wildcard=False)
    if body.zone_id:
        z = db.get(Zone, body.zone_id)
        if not z or z.type != "primary":
            bad("Zone nicht gefunden")
    elif body.dns_enabled:
        bad("Fuer DNS-Eintraege muss eine Zone gewaehlt werden")
    q = db.query(Host).filter(Host.name == name, Host.zone_id == body.zone_id)
    if h.id:
        q = q.filter(Host.id != h.id)
    if q.first():
        bad(f"Es gibt bereits einen Host '{name}' in dieser Zone")
    if body.zone_id and db.query(Record).filter(Record.zone_id == body.zone_id, Record.name == name,
                                                Record.type == "CNAME").first():
        bad(f"Fuer '{name}' existiert bereits ein CNAME-Record")
    h.name, h.zone_id, h.description = name, body.zone_id, body.description
    h.aliases = [norm_label(a, allow_apex=False) for a in body.aliases if a.strip()]
    h.ttl, h.dns_enabled, h.create_ptr = body.ttl, body.dns_enabled, body.create_ptr
    existing = {a.ip: a for a in h.addresses}
    new_addrs, seen = [], set()
    for ai in body.addresses:
        if ai.ip:
            ip = parse_ip(ai.ip)
            net = _network_for_ip(db, ip)
        elif ai.network_id:
            net = db.get(Network, ai.network_id) or bad("Netz nicht gefunden")
            free = next_free(net.id, count=1 + len(seen), in_range=False, db=db, _=None)
            free = [f for f in free if f not in seen]
            if not free:
                bad(f"Keine freie Adresse in {net.cidr}")
            ip = ipaddress.ip_address(free[0])
        else:
            bad("Jede Adresse braucht eine IP oder ein Netz")
        s = str(ip)
        if s in seen:
            bad(f"Adresse {s} doppelt angegeben")
        seen.add(s)
        nn = ipaddress.ip_network(net.cidr)
        if nn.version == 4 and nn.prefixlen <= 30 and ip in (nn.network_address, nn.broadcast_address):
            bad(f"{s} ist Netz- oder Broadcastadresse")
        cur = existing.get(s)
        _ip_taken(db, s, host_addr_id=cur.id if cur else None)
        mac, duid = normalize_mac(ai.mac), normalize_duid(ai.duid)
        if ai.dhcp:
            if not net.dhcp_enabled:
                bad(f"DHCP ist im Netz {net.cidr} nicht aktiviert")
            if nn.version == 4 and not mac:
                bad(f"Fuer die DHCP-Reservierung von {s} wird eine MAC-Adresse benoetigt")
            if nn.version == 6 and not (duid or mac):
                bad(f"Fuer die DHCPv6-Reservierung von {s} wird eine DUID oder MAC benoetigt")
            if mac:
                dup = db.query(HostAddress).join(Network).filter(HostAddress.mac == mac, HostAddress.dhcp.is_(True),
                                                                  HostAddress.network_id == net.id,
                                                                  HostAddress.ip != s).first()
                if dup and dup.host_id != h.id:
                    bad(f"MAC {mac} ist im Netz bereits fuer {dup.ip} reserviert")
        if cur:
            cur.mac, cur.duid, cur.dhcp, cur.network_id = mac, duid, ai.dhcp, net.id
            new_addrs.append(cur)
        else:
            new_addrs.append(HostAddress(ip=s, network_id=net.id, mac=mac, duid=duid, dhcp=ai.dhcp))
    h.addresses = new_addrs


@router.get("/hosts")
def list_hosts(q: str = "", network_id: Optional[int] = None, zone_id: Optional[int] = None,
               db: Session = Depends(get_db), _=Depends(reader)):
    qry = db.query(Host)
    if zone_id:
        qry = qry.filter(Host.zone_id == zone_id)
    if network_id:
        qry = qry.join(HostAddress).filter(HostAddress.network_id == network_id)
    if q:
        like = f"%{q.lower()}%"
        qry = qry.outerjoin(HostAddress, HostAddress.host_id == Host.id) if not network_id else qry
        qry = qry.filter(or_(Host.name.like(like), Host.description.like(like), HostAddress.ip.like(like),
                             HostAddress.mac.like(like)))
    hosts = qry.distinct().all()
    return sorted([host_out(h) for h in hosts], key=lambda x: x["fqdn"])


@router.get("/hosts/{hid}")
def get_host(hid: int, db: Session = Depends(get_db), _=Depends(reader)):
    return host_out(db.get(Host, hid) or bad("Host nicht gefunden", 404))


@router.post("/hosts")
def create_host(body: HostIn, db: Session = Depends(get_db), _=Depends(editor)):
    h = Host()
    db.add(h)
    with db.no_autoflush:
        _save_host(db, h, body)
    db.commit()
    deploy.trigger()
    return host_out(h)


@router.put("/hosts/{hid}")
def update_host(hid: int, body: HostIn, db: Session = Depends(get_db), _=Depends(editor)):
    h = db.get(Host, hid) or bad("Host nicht gefunden", 404)
    with db.no_autoflush:
        _save_host(db, h, body)
    db.commit()
    deploy.trigger()
    return host_out(h)


@router.delete("/hosts/{hid}")
def delete_host(hid: int, db: Session = Depends(get_db), _=Depends(editor)):
    h = db.get(Host, hid) or bad("Host nicht gefunden", 404)
    db.delete(h)
    db.commit()
    deploy.trigger()
    return {"ok": True}


# ================================================================== Suche
@router.get("/search")
def search(q: str = Query(min_length=1), db: Session = Depends(get_db), _=Depends(reader)):
    q = q.strip().lower()
    like = f"%{q}%"
    res = []
    try:
        ip = ipaddress.ip_address(q)
        for n in db.query(Network).all():
            if ip in ipaddress.ip_network(n.cidr):
                res.append({"kind": "address", "label": str(ip), "sub": f"in {n.cidr} {n.name}", "network_id": n.id})
    except ValueError:
        pass
    for n in db.query(Network).filter(or_(Network.cidr.like(like), Network.name.like(like),
                                          Network.description.like(like))).limit(20):
        res.append({"kind": "network", "label": n.cidr, "sub": n.name, "network_id": n.id})
    for b in db.query(Block).filter(or_(Block.cidr.like(like), Block.name.like(like))).limit(10):
        res.append({"kind": "block", "label": b.cidr, "sub": b.name, "block_id": b.id})
    for h in db.query(Host).outerjoin(HostAddress).filter(
            or_(Host.name.like(like), HostAddress.ip.like(like), HostAddress.mac.like(like),
                Host.description.like(like))).distinct().limit(20):
        o = host_out(h)
        res.append({"kind": "host", "label": o["fqdn"], "sub": ", ".join(a["ip"] for a in o["addresses"]),
                    "host_id": h.id})
    for v in db.query(Vlan).filter(or_(Vlan.name.like(like), Vlan.description.like(like))).limit(10):
        res.append({"kind": "vlan", "label": f"VLAN {v.vid}", "sub": v.name, "vlan_id": v.id})
    if q.isdigit():
        v = db.query(Vlan).filter(Vlan.vid == int(q)).first()
        if v:
            res.append({"kind": "vlan", "label": f"VLAN {v.vid}", "sub": v.name, "vlan_id": v.id})
    for z in db.query(Zone).filter(Zone.name.like(like)).limit(10):
        res.append({"kind": "zone", "label": z.name, "sub": "Zone", "zone_id": z.id})
    for r in db.query(Reservation).filter(or_(Reservation.ip.like(like), Reservation.name.like(like))).limit(10):
        res.append({"kind": "reservation", "label": r.ip, "sub": f"Reserviert: {r.name}", "network_id": r.network_id})
    return res[:60]

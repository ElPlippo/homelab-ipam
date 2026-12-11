"""REST-API: DNS-Zonen, Records, Forwarder, Aufloesung, Blocklisten, Statistik."""
import ipaddress
import re
import time
from typing import Optional

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import Integer, func
from sqlalchemy.orm import Session

from . import bind, config, deploy
from .auth import admin, editor, reader
from .db import get_db
from .models import Forwarder, Host, Network, PublishedRR, QueryLog, Record, RpzHit, RpzList, RpzRule, Zone
from .rpz import PRESETS, refresh_list
from .util import (bad, fqdn, get_settings, is_reverse, norm_label, norm_zone, set_setting, valid_doh_path,
                   valid_tls_name, validate_domain)

router = APIRouter(prefix="/api/dns")
RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "CAA", "SSHFP", "TLSA", "HTTPS", "SVCB",
                "NAPTR", "DNAME", "LOC"]


# ================================================================== Zonen
class ZoneIn(BaseModel):
    name: str
    type: str = "primary"
    description: str = ""
    ttl: int = Field(default=3600, ge=0, le=604800)
    refresh: int = Field(default=3600, ge=60)
    retry: int = Field(default=900, ge=60)
    expire: int = Field(default=1209600, ge=3600)
    minimum: int = Field(default=300, ge=0, le=86400)
    allow_ddns: bool = True
    forwarder_ids: list[int] = []
    forward_policy: str = "only"
    dnssec_validate: bool = False


def zone_out(z: Zone, db: Session) -> dict:
    d = {c: getattr(z, c) for c in ("id", "name", "type", "description", "ttl", "refresh", "retry", "expire",
                                     "minimum", "allow_ddns", "forwarder_ids", "forward_policy", "dnssec_validate")}
    d["reverse"] = is_reverse(z.name)
    d["hosts"] = db.query(Host).filter(Host.zone_id == z.id).count()
    d["records"] = db.query(Record).filter(Record.zone_id == z.id).count()
    d["networks"] = [n.cidr for n in db.query(Network).filter(Network.zone_id == z.id)]
    return d


def _validate_zone(db: Session, body: ZoneIn, exclude_id=None) -> str:
    name = norm_zone(body.name)
    if body.type not in ("primary", "forward"):
        bad("Typ muss 'primary' oder 'forward' sein")
    if name == config.RPZ_ZONE:
        bad("Name ist reserviert")
    q = db.query(Zone).filter(Zone.name == name)
    if exclude_id:
        q = q.filter(Zone.id != exclude_id)
    if q.first():
        bad(f"Zone {name} existiert bereits")
    if body.type == "forward":
        if not body.forwarder_ids:
            bad("Eine Forward-Zone braucht mindestens einen Forwarder")
        for fid in body.forwarder_ids:
            if not db.get(Forwarder, fid):
                bad(f"Forwarder {fid} nicht gefunden")
        if body.forward_policy not in ("only", "first"):
            bad("Ungueltige Forward-Policy")
    return name


@router.get("/zones")
def list_zones(db: Session = Depends(get_db), _=Depends(reader)):
    zs = db.query(Zone).all()
    zs.sort(key=lambda z: (z.type != "primary", is_reverse(z.name), z.name))
    out = []
    for z in zs:
        o = zone_out(z, db)
        o["serial"] = (bind.zone_soa(z.name) or {}).get("serial") if z.type == "primary" else None
        out.append(o)
    return out


@router.post("/zones")
def create_zone(body: ZoneIn, db: Session = Depends(get_db), _=Depends(editor)):
    name = _validate_zone(db, body)
    z = Zone(**(body.model_dump() | {"name": name}))
    db.add(z)
    db.commit()
    deploy.trigger()
    return zone_out(z, db)


@router.get("/zones/{zid}")
def get_zone(zid: int, db: Session = Depends(get_db), _=Depends(reader)):
    z = db.get(Zone, zid) or bad("Zone nicht gefunden", 404)
    o = zone_out(z, db)
    o["soa"] = bind.zone_soa(z.name) if z.type == "primary" else None
    return o


@router.put("/zones/{zid}")
def update_zone(zid: int, body: ZoneIn, db: Session = Depends(get_db), _=Depends(editor)):
    z = db.get(Zone, zid) or bad("Zone nicht gefunden", 404)
    name = _validate_zone(db, body, exclude_id=zid)
    if name != z.name or body.type != z.type:
        bad("Name und Typ einer Zone koennen nicht geaendert werden. Bitte neu anlegen.")
    for k, v in body.model_dump().items():
        if k not in ("name", "type"):
            setattr(z, k, v)
    if z.type == "primary":
        # SOA-Parameter per Update setzen
        try:
            _update_soa(z)
        except Exception as e:
            bad(f"SOA konnte nicht aktualisiert werden: {e}")
    db.commit()
    deploy.trigger()
    return zone_out(z, db)


def _update_soa(z: Zone):
    import dns.update
    soa = bind.zone_soa(z.name)
    if not soa:
        return
    kr, alg = bind._keyring()
    u = dns.update.UpdateMessage(z.name, keyring=kr, keyalgorithm=alg)
    u.replace("@", z.ttl, "SOA", f"{soa['mname']} hostmaster.{z.name}. {soa['serial'] + 1} {z.refresh} {z.retry} "
                                f"{z.expire} {z.minimum}")
    dns.query.tcp(u, config.DNS_SERVER, timeout=10)


@router.delete("/zones/{zid}")
def delete_zone(zid: int, db: Session = Depends(get_db), _=Depends(editor)):
    z = db.get(Zone, zid) or bad("Zone nicht gefunden", 404)
    n = db.query(Host).filter(Host.zone_id == zid).count()
    if n:
        bad(f"Die Zone wird noch von {n} Hosts verwendet")
    db.query(PublishedRR).filter(PublishedRR.zone_name == z.name).delete()
    db.delete(z)
    db.commit()
    deploy.trigger()
    return {"ok": True}


@router.get("/zones/{zid}/records")
def zone_records(zid: int, db: Session = Depends(get_db), _=Depends(reader)):
    z = db.get(Zone, zid) or bad("Zone nicht gefunden", 404)
    if z.type != "primary":
        return []
    return bind.zone_view(db, z)


# ================================================================== Records
class RecordIn(BaseModel):
    zone_id: int
    name: str
    type: str
    ttl: Optional[int] = Field(default=None, ge=0, le=604800)
    value: str
    comment: str = ""


def _validate_record(db: Session, body: RecordIn, exclude_id=None) -> tuple[str, str, str]:
    z = db.get(Zone, body.zone_id)
    if not z or z.type != "primary":
        bad("Zone nicht gefunden")
    t = body.type.upper()
    if t not in RECORD_TYPES:
        bad(f"Record-Typ {t} wird nicht unterstuetzt")
    name = norm_label(body.name)
    value = body.value.strip()
    if t in ("A", "AAAA"):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            bad(f"Ungueltige IP-Adresse '{value}'")
        if (t == "A") != (ip.version == 4):
            bad(f"{t}-Record braucht eine IPv{'4' if t == 'A' else '6'}-Adresse")
    try:
        dns.rdata.from_text(dns.rdataclass.IN, t, value, origin=dns.name.from_text(z.name))
    except Exception as e:
        bad(f"Ungueltiger Wert fuer {t}: {e}")
    if t == "CNAME" and name == "@":
        bad("Am Zonen-Apex ist kein CNAME erlaubt")
    others = db.query(Record).filter(Record.zone_id == z.id, Record.name == name)
    if exclude_id:
        others = others.filter(Record.id != exclude_id)
    others = others.all()
    host_here = db.query(Host).filter(Host.zone_id == z.id, Host.name == name).first()
    if t == "CNAME" and (others or host_here):
        bad(f"Fuer '{name}' existieren bereits andere Eintraege; CNAME ist dort nicht moeglich")
    if any(o.type == "CNAME" for o in others):
        bad(f"Fuer '{name}' existiert bereits ein CNAME")
    if any(o.type == t and o.value.strip() == value for o in others):
        bad("Dieser Record existiert bereits")
    return name, t, value


@router.post("/records")
def create_record(body: RecordIn, db: Session = Depends(get_db), _=Depends(editor)):
    name, t, value = _validate_record(db, body)
    r = Record(zone_id=body.zone_id, name=name, type=t, ttl=body.ttl, value=value, comment=body.comment)
    db.add(r)
    db.commit()
    deploy.trigger()
    return {"id": r.id}


@router.put("/records/{rid}")
def update_record(rid: int, body: RecordIn, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(Record, rid) or bad("Record nicht gefunden", 404)
    name, t, value = _validate_record(db, body, exclude_id=rid)
    r.zone_id, r.name, r.type, r.ttl, r.value, r.comment = body.zone_id, name, t, body.ttl, value, body.comment
    db.commit()
    deploy.trigger()
    return {"id": r.id}


@router.get("/records/{rid}")
def get_record(rid: int, db: Session = Depends(get_db), _=Depends(reader)):
    r = db.get(Record, rid) or bad("Record nicht gefunden", 404)
    return {"id": r.id, "zone_id": r.zone_id, "name": r.name, "type": r.type, "ttl": r.ttl, "value": r.value,
            "comment": r.comment}


@router.delete("/records/{rid}")
def delete_record(rid: int, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(Record, rid) or bad("Record nicht gefunden", 404)
    db.delete(r)
    db.commit()
    deploy.trigger()
    return {"ok": True}


@router.delete("/zones/{zid}/dynamic")
def delete_dynamic(zid: int, name: str, rtype: str, db: Session = Depends(get_db), _=Depends(editor)):
    """Entfernt einen dynamischen (DDNS) oder fremden Eintrag direkt aus BIND."""
    import dns.update
    z = db.get(Zone, zid) or bad("Zone nicht gefunden", 404)
    kr, alg = bind._keyring()
    u = dns.update.UpdateMessage(z.name, keyring=kr, keyalgorithm=alg)
    u.delete(name, rtype)
    if rtype in ("A", "AAAA"):
        u.delete(name, "DHCID")
    r = dns.query.tcp(u, config.DNS_SERVER, timeout=10)
    if r.rcode() != dns.rcode.NOERROR:
        bad(f"BIND lehnte ab: {dns.rcode.to_text(r.rcode())}")
    return {"ok": True}


# ================================================================== Forwarder
class ForwarderIn(BaseModel):
    name: str = Field(min_length=1)
    protocol: str = "dns"
    servers: list[str] = Field(min_length=1)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    tls_name: str = ""
    doh_path: str = "/dns-query"
    description: str = ""


def _validate_fwd(body: ForwarderIn):
    if body.protocol not in ("dns", "dot", "doh"):
        bad("Protokoll muss dns, dot oder doh sein")
    servers = []
    for s in body.servers:
        try:
            servers.append(str(ipaddress.ip_address(s.strip())))
        except ValueError:
            bad(f"'{s}' ist keine IP-Adresse (Forwarder werden per IP angegeben, der Name fuer TLS separat)")
    if re.search(r"[\x00-\x1f\x7f]", body.name) or not body.name.strip():
        bad("Der Name darf keine Steuerzeichen enthalten")
    tls_name = body.tls_name.strip().lower()
    if body.protocol in ("dot", "doh") and not tls_name:
        bad("Fuer DoT/DoH wird der Zertifikatsname (z.B. dns.quad9.net) benoetigt")
    if tls_name and not valid_tls_name(tls_name):
        bad(f"'{body.tls_name}' ist kein gueltiger Hostname und keine IP-Adresse")
    if body.protocol == "doh" and not valid_doh_path(body.doh_path):
        bad("Der DoH-Pfad muss mit / beginnen und darf nur URL-Pfadzeichen enthalten")
    return servers


def fwd_out(f: Forwarder) -> dict:
    d = {c: getattr(f, c) for c in ("id", "name", "protocol", "servers", "port", "tls_name", "doh_path", "description")}
    d["doh_local_port"] = bind.doh_port(f) if f.protocol == "doh" else None
    return d


@router.get("/forwarders")
def list_forwarders(db: Session = Depends(get_db), _=Depends(reader)):
    return [fwd_out(f) for f in db.query(Forwarder).order_by(Forwarder.name)]


@router.post("/forwarders")
def create_forwarder(body: ForwarderIn, db: Session = Depends(get_db), _=Depends(editor)):
    servers = _validate_fwd(body)
    f = Forwarder(**(body.model_dump() | {"servers": servers, "tls_name": body.tls_name.strip().lower()}))
    db.add(f)
    db.commit()
    deploy.trigger()
    return fwd_out(f)


@router.put("/forwarders/{fid}")
def update_forwarder(fid: int, body: ForwarderIn, db: Session = Depends(get_db), _=Depends(editor)):
    f = db.get(Forwarder, fid) or bad("Forwarder nicht gefunden", 404)
    servers = _validate_fwd(body)
    for k, v in (body.model_dump() | {"servers": servers, "tls_name": body.tls_name.strip().lower()}).items():
        setattr(f, k, v)
    db.commit()
    deploy.trigger()
    return fwd_out(f)


@router.delete("/forwarders/{fid}")
def delete_forwarder(fid: int, db: Session = Depends(get_db), _=Depends(editor)):
    f = db.get(Forwarder, fid) or bad("Forwarder nicht gefunden", 404)
    users = [z.name for z in db.query(Zone).filter(Zone.type == "forward").all() if fid in (z.forwarder_ids or [])]
    if users:
        bad(f"Forwarder wird noch von Zonen verwendet: {', '.join(users)}")
    s = get_settings(db)
    if fid in (s.get("dns_forwarders") or []):
        set_setting(db, "dns_forwarders", [i for i in s["dns_forwarders"] if i != fid])
    db.delete(f)
    db.commit()
    deploy.trigger()
    return {"ok": True}


# ================================================================== Aufloesung (global)
class ResolutionIn(BaseModel):
    dns_resolution: str
    dns_forwarders: list[int] = []
    dns_forward_policy: str = "only"
    dnssec_validation: bool = True
    query_logging: bool = True
    rpz_enabled: bool = True


@router.get("/resolution")
def get_resolution(db: Session = Depends(get_db), _=Depends(reader)):
    s = get_settings(db)
    return {k: s.get(k) for k in ResolutionIn.model_fields}


@router.put("/resolution")
def set_resolution(body: ResolutionIn, db: Session = Depends(get_db), _=Depends(admin)):
    if body.dns_resolution not in ("iterative", "forward"):
        bad("Ungueltiger Modus")
    if body.dns_forward_policy not in ("only", "first"):
        bad("Ungueltige Policy")
    if body.dns_resolution == "forward" and not body.dns_forwarders:
        bad("Bitte mindestens einen Forwarder auswaehlen")
    for fid in body.dns_forwarders:
        if not db.get(Forwarder, fid):
            bad(f"Forwarder {fid} nicht gefunden")
    for k, v in body.model_dump().items():
        set_setting(db, k, v)
    db.commit()
    deploy.trigger()
    return body.model_dump()


@router.get("/lookup")
def lookup(name: str, type: str = "A", server: str = config.DNS_SERVER, _=Depends(reader)):
    try:
        rdtype = dns.rdatatype.from_text(type.upper())
        q = dns.message.make_query(name, rdtype, want_dnssec=True)
        t0 = time.time()
        r = dns.query.udp(q, server, timeout=5)
        if r.flags & dns.flags.TC:
            r = dns.query.tcp(q, server, timeout=5)
        ms = round((time.time() - t0) * 1000, 1)
    except Exception as e:
        bad(f"Abfrage fehlgeschlagen: {e}")
    return {"rcode": dns.rcode.to_text(r.rcode()), "time_ms": ms,
            "flags": dns.flags.to_text(r.flags),
            "ad": bool(r.flags & dns.flags.AD),
            "answer": [rr.to_text() for rr in r.answer],
            "authority": [rr.to_text() for rr in r.authority]}


# ================================================================== Blocklisten
class RpzListIn(BaseModel):
    name: str = Field(min_length=1)
    url: str = Field(pattern=r"^https?://")
    enabled: bool = True
    refresh_hours: int = Field(default=24, ge=1, le=720)


class RpzRuleIn(BaseModel):
    domain: str
    action: str = "block"
    target: str = ""
    wildcard: bool = True
    comment: str = ""


def list_out(l: RpzList) -> dict:
    return {"id": l.id, "name": l.name, "url": l.url, "enabled": l.enabled, "refresh_hours": l.refresh_hours,
            "last_update": l.last_update.isoformat() if l.last_update else None, "last_status": l.last_status,
            "entry_count": l.entry_count}


@router.get("/rpz/presets")
def rpz_presets(_=Depends(reader)):
    return PRESETS


@router.get("/rpz/lists")
def rpz_lists(db: Session = Depends(get_db), _=Depends(reader)):
    return [list_out(l) for l in db.query(RpzList).order_by(RpzList.name)]


@router.post("/rpz/lists")
async def create_rpz_list(body: RpzListIn, db: Session = Depends(get_db), _=Depends(editor)):
    import asyncio
    l = RpzList(**body.model_dump())
    db.add(l)
    db.commit()
    await asyncio.to_thread(refresh_list, db, l)
    deploy.trigger()
    return list_out(l)


@router.put("/rpz/lists/{lid}")
def update_rpz_list(lid: int, body: RpzListIn, db: Session = Depends(get_db), _=Depends(editor)):
    l = db.get(RpzList, lid) or bad("Liste nicht gefunden", 404)
    for k, v in body.model_dump().items():
        setattr(l, k, v)
    db.commit()
    deploy.trigger()
    return list_out(l)


@router.post("/rpz/lists/{lid}/refresh")
async def refresh_rpz_list(lid: int, db: Session = Depends(get_db), _=Depends(editor)):
    import asyncio
    l = db.get(RpzList, lid) or bad("Liste nicht gefunden", 404)
    await asyncio.to_thread(refresh_list, db, l)
    deploy.trigger()
    return list_out(l)


@router.delete("/rpz/lists/{lid}")
def delete_rpz_list(lid: int, db: Session = Depends(get_db), _=Depends(editor)):
    import os
    from .rpz import cache_path
    l = db.get(RpzList, lid) or bad("Liste nicht gefunden", 404)
    try:
        os.unlink(cache_path(l.id))
    except OSError:
        pass
    db.delete(l)
    db.commit()
    deploy.trigger()
    return {"ok": True}


@router.get("/rpz/rules")
def rpz_rules(db: Session = Depends(get_db), _=Depends(reader)):
    return [{"id": r.id, "domain": r.domain, "action": r.action, "target": r.target, "wildcard": r.wildcard,
             "comment": r.comment} for r in db.query(RpzRule).order_by(RpzRule.domain)]


def _validate_rule(body: RpzRuleIn) -> str:
    d = validate_domain(body.domain)
    if not d:
        bad("Ungueltige Domain")
    if body.action not in ("block", "allow", "redirect"):
        bad("Ungueltige Aktion")
    if body.action == "redirect" and not body.target.strip():
        bad("Fuer eine Umleitung wird ein Ziel (IP oder Name) benoetigt")
    return d


@router.post("/rpz/rules")
def create_rpz_rule(body: RpzRuleIn, db: Session = Depends(get_db), _=Depends(editor)):
    d = _validate_rule(body)
    if db.query(RpzRule).filter(RpzRule.domain == d).first():
        bad("Fuer diese Domain gibt es bereits eine Regel")
    r = RpzRule(**(body.model_dump() | {"domain": d}))
    db.add(r)
    db.commit()
    deploy.trigger()
    return {"id": r.id}


@router.put("/rpz/rules/{rid}")
def update_rpz_rule(rid: int, body: RpzRuleIn, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(RpzRule, rid) or bad("Regel nicht gefunden", 404)
    d = _validate_rule(body)
    for k, v in (body.model_dump() | {"domain": d}).items():
        setattr(r, k, v)
    db.commit()
    deploy.trigger()
    return {"id": r.id}


@router.delete("/rpz/rules/{rid}")
def delete_rpz_rule(rid: int, db: Session = Depends(get_db), _=Depends(editor)):
    r = db.get(RpzRule, rid) or bad("Regel nicht gefunden", 404)
    db.delete(r)
    db.commit()
    deploy.trigger()
    return {"ok": True}


# ================================================================== Statistik
@router.get("/stats")
def stats(hours: int = Query(24, ge=1, le=24 * 31), db: Session = Depends(get_db), _=Depends(reader)):
    since = time.time() - hours * 3600
    total = db.query(func.count(QueryLog.id)).filter(QueryLog.ts >= since).scalar() or 0
    blocked = db.query(func.count(RpzHit.id)).filter(RpzHit.ts >= since).scalar() or 0
    bucket = 3600 if hours > 6 else 600 if hours > 1 else 60
    series_q = db.query((func.cast(QueryLog.ts / bucket, Integer)).label("b"),
                        func.count(QueryLog.id)).filter(QueryLog.ts >= since).group_by("b").all()
    series_b = db.query((func.cast(RpzHit.ts / bucket, Integer)).label("b"),
                        func.count(RpzHit.id)).filter(RpzHit.ts >= since).group_by("b").all()
    bq, bb = dict(series_q), dict(series_b)
    start = int(since // bucket)
    end = int(time.time() // bucket)
    series = [{"t": b * bucket, "queries": bq.get(b, 0), "blocked": bb.get(b, 0)} for b in range(start + 1, end + 1)]

    def top(col, model=QueryLog, n=10):
        return [{"key": k, "count": c} for k, c in db.query(col, func.count(model.id)).filter(model.ts >= since)
                .group_by(col).order_by(func.count(model.id).desc()).limit(n)]

    clients = db.query(func.count(func.distinct(QueryLog.client))).filter(QueryLog.ts >= since).scalar() or 0
    return {"hours": hours, "total": total, "blocked": blocked, "clients": clients,
            "blocked_pct": round(100 * blocked / total, 1) if total else 0, "bucket": bucket, "series": series,
            "top_domains": top(QueryLog.qname), "top_clients": top(QueryLog.client),
            "top_blocked": top(RpzHit.qname, RpzHit), "qtypes": top(QueryLog.qtype, n=12),
            "server": _bind_stats()}


def _bind_stats() -> dict:
    import httpx
    try:
        j = httpx.get(f"{config.BIND_STATS_URL}/server", timeout=2).json()
        rc = j.get("rcodes", {})
        return {"boot_time": j.get("boot-time"), "config_time": j.get("config-time"),
                "rcodes": {k: rc.get(k, 0) for k in ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED")},
                "version": j.get("version")}
    except Exception:
        return {}


@router.get("/querylog")
def querylog(limit: int = Query(200, le=2000), q: str = "", client: str = "", db: Session = Depends(get_db),
             _=Depends(reader)):
    qry = db.query(QueryLog)
    if q:
        qry = qry.filter(QueryLog.qname.like(f"%{q.lower()}%"))
    if client:
        qry = qry.filter(QueryLog.client == client)
    rows = qry.order_by(QueryLog.ts.desc()).limit(limit).all()
    if rows:
        hits = db.query(RpzHit).filter(RpzHit.ts >= rows[-1].ts - 2).all()
        hit_keys = {(h.client, h.qname, int(h.ts)) for h in hits}
    else:
        hit_keys = set()

    def is_blocked(r):
        return any((r.client, r.qname, int(r.ts) + d) in hit_keys for d in (-1, 0, 1))

    return [{"ts": r.ts, "client": r.client, "qname": r.qname, "qtype": r.qtype, "blocked": is_blocked(r)}
            for r in rows]

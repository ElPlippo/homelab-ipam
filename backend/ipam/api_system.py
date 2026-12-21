"""REST-API: Anmeldung, Benutzer, API-Tokens, Einstellungen, Systemstatus, Backup/Export."""
import csv
import gzip
import io
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Optional

import pyotp
import qrcode
import qrcode.image.svg
from fastapi import APIRouter, Depends, File, Request, Response, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import config, deploy, kea, tls
from .auth import (COOKIE, ROLES, admin, create_session, current_user, editor, hash_password, new_api_token, reader,
                   sha, verify_password)
from .db import engine, get_db
from .models import (ApiToken, Block, DhcpRange, Forwarder, Host, HostAddress, LeCertificate, Network, Record, Reservation, RpzList,
                     RpzRule, Setting, User, Vlan, WebSession, Zone)
from .util import bad, fqdn, get_settings, norm_label, parse_ip, parse_net, set_setting

router = APIRouter(prefix="/api")
_fails: dict[str, list[float]] = {}


# ================================================================== Auth
class LoginIn(BaseModel):
    username: str
    password: str
    totp: str = ""


def me_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name or u.username, "role": u.role,
            "totp_enabled": u.totp_enabled}


@router.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    import time
    client = request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0]
    recent = [t for t in _fails.get(client, []) if time.time() - t < 300]
    if len(recent) >= 10:
        bad("Zu viele Fehlversuche. Bitte 5 Minuten warten.", 429)
    u = db.query(User).filter(User.username == body.username.strip().lower()).first()
    if not u or not u.active or not verify_password(u.password_hash, body.password):
        _fails[client] = recent + [time.time()]
        bad("Benutzername oder Passwort falsch", 401)
    if u.totp_enabled:
        if not body.totp:
            return {"totp_required": True}
        if not pyotp.TOTP(u.totp_secret).verify(body.totp.strip(), valid_window=1):
            _fails[client] = recent + [time.time()]
            bad("Bestaetigungscode ungueltig", 401)
    token = create_session(db, u, client)
    response.set_cookie(COOKIE, token, httponly=True, secure=True, samesite="strict",
                        max_age=config.SESSION_HOURS * 3600, path="/")
    _fails.pop(client, None)
    return {"user": me_out(u)}


@router.post("/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    c = request.cookies.get(COOKIE)
    if c:
        db.query(WebSession).filter(WebSession.id == sha(c)).delete()
        db.commit()
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return me_out(user)


class PasswordIn(BaseModel):
    old_password: str
    new_password: str


@router.post("/auth/password")
def change_password(body: PasswordIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if not verify_password(u.password_hash, body.old_password):
        bad("Aktuelles Passwort ist falsch")
    u.password_hash = hash_password(body.new_password)
    db.commit()
    return {"ok": True}


@router.post("/auth/totp/setup")
def totp_setup(db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if u.totp_enabled:
        # sonst liesse sich die aktive Zwei-Faktor-Anmeldung ohne Code abschalten (siehe /auth/totp/disable)
        bad("Die Zwei-Faktor-Anmeldung ist bereits aktiv. Zum Neueinrichten zuerst mit einem Code deaktivieren.", 409)
    u.totp_secret = pyotp.random_base32()
    db.commit()
    uri = pyotp.TOTP(u.totp_secret).provisioning_uri(name=u.username, issuer_name="Homelab IPAM")
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    buf = io.BytesIO()
    img.save(buf)
    return {"secret": u.totp_secret, "uri": uri, "svg": buf.getvalue().decode()}


class TotpIn(BaseModel):
    code: str


@router.post("/auth/totp/enable")
def totp_enable(body: TotpIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if not u.totp_secret or not pyotp.TOTP(u.totp_secret).verify(body.code.strip(), valid_window=1):
        bad("Code ungueltig")
    u.totp_enabled = True
    db.commit()
    return me_out(u)


@router.post("/auth/totp/disable")
def totp_disable(body: TotpIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if u.totp_enabled and not pyotp.TOTP(u.totp_secret).verify(body.code.strip(), valid_window=1):
        bad("Code ungueltig")
    u.totp_enabled, u.totp_secret = False, None
    db.commit()
    return me_out(u)


# ================================================================== Benutzer
class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-zA-Z0-9._-]{2,64}$")
    display_name: str = ""
    role: str = "reader"
    active: bool = True
    password: Optional[str] = None
    reset_totp: bool = False


def user_out(u: User) -> dict:
    return me_out(u) | {"active": u.active, "created_at": u.created_at.isoformat() if u.created_at else None,
                        "last_login": u.last_login.isoformat() if u.last_login else None}


@router.get("/users")
def list_users(db: Session = Depends(get_db), _=Depends(admin)):
    return [user_out(u) for u in db.query(User).order_by(User.username)]


@router.post("/users")
def create_user(body: UserIn, db: Session = Depends(get_db), _=Depends(admin)):
    if body.role not in ROLES:
        bad("Ungueltige Rolle")
    name = body.username.lower()
    if db.query(User).filter(User.username == name).first():
        bad("Benutzername existiert bereits")
    if not body.password:
        bad("Passwort erforderlich")
    u = User(username=name, display_name=body.display_name, role=body.role, active=body.active,
             password_hash=hash_password(body.password))
    db.add(u)
    db.commit()
    return user_out(u)


def _admins_left(db: Session, exclude_id: int) -> int:
    return db.query(User).filter(User.role == "admin", User.active.is_(True), User.id != exclude_id).count()


@router.put("/users/{uid}")
def update_user(uid: int, body: UserIn, db: Session = Depends(get_db), me_: User = Depends(admin)):
    u = db.get(User, uid) or bad("Benutzer nicht gefunden", 404)
    if body.role not in ROLES:
        bad("Ungueltige Rolle")
    if (body.role != "admin" or not body.active) and u.role == "admin" and _admins_left(db, uid) == 0:
        bad("Es muss mindestens ein aktiver Administrator bleiben")
    u.display_name, u.role, u.active = body.display_name, body.role, body.active
    if body.password:
        u.password_hash = hash_password(body.password)
    if body.reset_totp:
        u.totp_enabled, u.totp_secret = False, None
    if not u.active:
        db.query(WebSession).filter(WebSession.user_id == uid).delete()
    db.commit()
    return user_out(u)


@router.delete("/users/{uid}")
def delete_user(uid: int, db: Session = Depends(get_db), me_: User = Depends(admin)):
    u = db.get(User, uid) or bad("Benutzer nicht gefunden", 404)
    if u.id == me_.id:
        bad("Du kannst dich nicht selbst loeschen")
    if u.role == "admin" and _admins_left(db, uid) == 0:
        bad("Es muss mindestens ein aktiver Administrator bleiben")
    db.delete(u)
    db.commit()
    return {"ok": True}


# ================================================================== API-Tokens
class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    days: Optional[int] = Field(default=None, ge=1, le=3650)


@router.get("/tokens")
def list_tokens(db: Session = Depends(get_db), user: User = Depends(current_user)):
    q = db.query(ApiToken)
    if user.role != "admin":
        q = q.filter(ApiToken.user_id == user.id)
    return [{"id": t.id, "name": t.name, "prefix": t.prefix, "user": t.user.username, "role": t.user.role,
             "created_at": t.created_at.isoformat(), "last_used": t.last_used.isoformat() if t.last_used else None,
             "expires_at": t.expires_at.isoformat() if t.expires_at else None} for t in q.order_by(ApiToken.id)]


@router.post("/tokens")
def create_token(body: TokenIn, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if getattr(request.state, "via_token", False):
        bad("Tokens koennen nur im Web-Frontend erstellt werden", 403)
    token, h, prefix = new_api_token()
    exp = datetime.now(timezone.utc) + timedelta(days=body.days) if body.days else None
    t = ApiToken(user_id=user.id, name=body.name, token_hash=h, prefix=prefix, expires_at=exp)
    db.add(t)
    db.commit()
    return {"id": t.id, "token": token, "name": t.name}


@router.delete("/tokens/{tid}")
def delete_token(tid: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    t = db.get(ApiToken, tid) or bad("Token nicht gefunden", 404)
    if t.user_id != user.id and user.role != "admin":
        bad("Nicht erlaubt", 403)
    db.delete(t)
    db.commit()
    return {"ok": True}


# ================================================================== Einstellungen
SETTING_KEYS = ["dns_listen_v4", "dns_listen_v6", "dns_allowed_extra", "dns_ns_name", "querylog_retention_days",
                "dhcp4_enabled", "dhcp6_enabled", "dhcp_interfaces4", "dhcp_interfaces6", "dhcp_default_lease",
                "dhcp_default_dns4", "dhcp_default_dns6", "discovery_interval_min", "backup_keep", "backup_hour",
                "web_http_port", "web_https_port", "web_local_only", "guard_extra_ports"]


def interfaces() -> list[dict]:
    try:
        data = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True).stdout)
    except Exception:
        return []
    return [{"name": l["ifname"], "state": l.get("operstate"), "mac": l.get("address"),
             "addresses": [f"{a['local']}/{a['prefixlen']}" for a in l.get("addr_info", [])]}
            for l in data]


@router.get("/settings")
def read_settings(db: Session = Depends(get_db), _=Depends(reader)):
    s = get_settings(db)
    return {k: s.get(k) for k in SETTING_KEYS}


@router.put("/settings")
def write_settings(body: dict, db: Session = Depends(get_db), _=Depends(admin)):
    ifnames = {i["name"] for i in interfaces()}
    local_ips = {a.split("/")[0] for i in interfaces() for a in i["addresses"]}
    for k, v in body.items():
        if k not in SETTING_KEYS:
            bad(f"Unbekannte Einstellung {k}")
        if k in ("dns_listen_v4", "dns_listen_v6"):
            fam = 4 if k.endswith("v4") else 6
            if not v:
                bad("Mindestens eine Listen-Adresse angeben")
            for ip in v:
                a = parse_ip(ip)
                if a.version != fam:
                    bad(f"{ip} ist keine IPv{fam}-Adresse")
                if str(a) not in local_ips and not a.is_unspecified:
                    bad(f"{ip} ist auf diesem Host nicht konfiguriert")
        elif k == "dns_allowed_extra":
            v = [str(parse_net(str(ipaddress.ip_network(p, strict=False)))) for p in v]
        elif k in ("dhcp_interfaces4", "dhcp_interfaces6"):
            for i in v:
                if i not in ifnames:
                    bad(f"Interface {i} existiert nicht")
        elif k in ("dhcp_default_dns4", "dhcp_default_dns6"):
            for ip in v:
                parse_ip(ip)
        elif k == "dns_ns_name" and v:
            norm_label(v, allow_apex=False, allow_wildcard=False)
        elif k in ("web_http_port", "web_https_port"):
            try:
                v = int(v)
            except (TypeError, ValueError):
                bad("Ports müssen Zahlen sein")
            if not 1 <= v <= 65535:
                bad(f"Ungültiger Port {v}")
            if v in (53, 853, 8000, 8053, 953, 53001):
                bad(f"Port {v} wird bereits von DNS/IPAM verwendet")
        elif k == "web_local_only":
            v = bool(v)
        elif k == "guard_extra_ports":
            out = []
            for p in v:
                try:
                    p = int(p)
                except (TypeError, ValueError):
                    bad(f"Ungültiger Port '{p}'")
                if not 1 <= p <= 65535:
                    bad(f"Ungültiger Port {p}")
                out.append(p)
            v = sorted(set(out))
        elif k in ("querylog_retention_days", "dhcp_default_lease", "discovery_interval_min", "backup_keep",
                   "backup_hour"):
            try:
                v = int(v)
            except (TypeError, ValueError):
                bad(f"{k} muss eine Zahl sein")
        set_setting(db, k, v)
    s = get_settings(db)
    if int(s.get("web_http_port", 80)) == int(s.get("web_https_port", 443)):
        bad("HTTP- und HTTPS-Port müssen verschieden sein")
    db.commit()
    deploy.trigger()
    return read_settings(db)


@router.get("/system/interfaces")
def get_interfaces(_=Depends(reader)):
    return interfaces()


# ================================================================== Status
def _active(unit: str) -> str:
    if config.RUNTIME == "docker":
        r = subprocess.run(["supervisorctl", "-c", "/etc/supervisor/supervisord.conf", "status", unit],
                           capture_output=True, text=True)
        state = (r.stdout.split() + ["", ""])[1]
        return {"RUNNING": "active", "STARTING": "activating", "STOPPED": "inactive", "EXITED": "inactive",
                "BACKOFF": "failed", "FATAL": "failed"}.get(state, "unknown")
    r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True)
    return r.stdout.strip() or "unknown"


def _version(cmd: list[str], pattern=r"([0-9]+\.[0-9]+\.[0-9]+\S*)") -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        m = re.search(pattern, out.stdout + out.stderr)
        return m.group(1) if m else "?"
    except Exception:
        return "?"


_versions: dict = {}


@router.get("/system/status")
def system_status(db: Session = Depends(get_db), _=Depends(reader)):
    if not _versions:
        _versions.update({
            "named": _version(["named", "-v"]),
            "isc-kea-dhcp4-server": _version(["kea-dhcp4", "-v"]),
            "isc-kea-dhcp6-server": _version(["kea-dhcp6", "-v"]),
            "isc-kea-dhcp-ddns-server": _version(["kea-dhcp-ddns", "-v"]),
            "dnsdist": _version(["dnsdist", "--version"]),
            "caddy": _version(["caddy", "version"], r"v?([0-9]+\.[0-9]+\.[0-9]+)"),
            "ipam": "1.0.0",
        })
    services = [{"unit": u, "label": l, "state": _active(u), "version": _versions.get(u)} for u, l in
                config.SERVICES.items()]
    counts = {"blocks": db.query(Block).count(), "networks": db.query(Network).count(), "hosts": db.query(Host).count(),
              "vlans": db.query(Vlan).count(), "zones": db.query(Zone).count(),
              "addresses": db.query(HostAddress).count()}
    try:
        counts["leases4"] = len([l for l in kea.leases(4) if l.get("state", 0) == 0])
    except Exception:
        counts["leases4"] = None
    try:
        counts["leases6"] = len([l for l in kea.leases(6) if l.get("state", 0) == 0])
    except Exception:
        counts["leases6"] = None
    from .api_le import export_ok
    le_errors = [{"name": c.names[0], "error": c.last_error} for c in
                 db.query(LeCertificate).filter(LeCertificate.last_error != "").all()]
    le_errors += [{"name": c.names[0], "error": "Übergabe fehlgeschlagen"} for c in
                  db.query(LeCertificate).filter(LeCertificate.export.is_(True), LeCertificate.last_error == "").all()
                  if not export_ok(c)]
    return {"services": services, "deploy": deploy.STATUS, "counts": counts, "le_errors": le_errors,
            "hostname": os.uname().nodename, "server_time": datetime.now(timezone.utc).isoformat()}


@router.post("/system/deploy")
async def run_deploy(force: bool = True, _=Depends(editor)):
    import asyncio
    return await asyncio.to_thread(deploy.deploy_now, force)


@router.post("/system/restart/{unit}")
def restart_unit(unit: str, _=Depends(admin)):
    if unit not in config.SERVICES or unit == "ipam":
        bad("Dienst nicht erlaubt")
    try:
        deploy.helper("restart", unit)
    except Exception as e:
        bad(str(e))
    return {"ok": True, "state": _active(unit)}


@router.get("/system/logs/{unit}")
def logs(unit: str, lines: int = 200, _=Depends(admin)):
    if unit not in config.SERVICES:
        bad("Dienst nicht erlaubt")
    lines = max(10, min(lines, 2000))
    if unit == "named":
        try:
            with open(f"{config.BIND_LOG_DIR}/named.log", "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - 400 * lines))
                text = f.read().decode(errors="replace").splitlines()[-lines:]
            return {"lines": text}
        except OSError:
            pass
    if config.RUNTIME == "docker":
        try:
            with open(f"{config.SUPERVISOR_LOG_DIR}/{unit}.log", "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 400 * lines))
                return {"lines": f.read().decode(errors="replace").splitlines()[-lines:]}
        except OSError as e:
            return {"lines": [f"Log nicht lesbar: {e}"]}
    r = subprocess.run(["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"],
                       capture_output=True, text=True, timeout=15)
    return {"lines": (r.stdout or r.stderr).splitlines()}


# ================================================================== Backups
def _bfile(name: str) -> str:
    if not re.match(r"^ipam-[0-9-]+-[a-z]+\.db\.gz$", name):
        bad("Ungueltiger Dateiname")
    p = os.path.join(config.BACKUP_DIR, name)
    if not os.path.exists(p):
        bad("Backup nicht gefunden", 404)
    return p


@router.get("/backups")
def list_backups(_=Depends(admin)):
    os.makedirs(config.BACKUP_DIR, exist_ok=True)
    out = []
    for f in sorted(os.listdir(config.BACKUP_DIR), reverse=True):
        if f.endswith(".db.gz"):
            st = os.stat(os.path.join(config.BACKUP_DIR, f))
            out.append({"name": f, "size": st.st_size,
                        "created": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                        "kind": "automatisch" if f.endswith("-auto.db.gz") else "manuell"})
    return out


@router.post("/backups")
def make_backup(_=Depends(admin)):
    from .tasks import create_backup
    return {"name": create_backup("manual")}


@router.get("/backups/{name}")
def download_backup(name: str, _=Depends(admin)):
    return FileResponse(_bfile(name), filename=name, media_type="application/gzip")


@router.delete("/backups/{name}")
def delete_backup(name: str, _=Depends(admin)):
    os.unlink(_bfile(name))
    return {"ok": True}


def _restore_from_gz(data: bytes):
    from .tasks import create_backup
    try:
        raw = gzip.decompress(data)
    except OSError:
        raw = data
    if not raw.startswith(b"SQLite format 3"):
        bad("Keine gueltige IPAM-Sicherung")
    tmp = config.DB_PATH + ".restore"
    with open(tmp, "wb") as f:
        f.write(raw)
    con = sqlite3.connect(tmp)
    try:
        ok = con.execute("PRAGMA integrity_check").fetchone()[0]
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        con.close()
    if ok != "ok" or not {"networks", "hosts", "zones", "users"} <= tables:
        os.unlink(tmp)
        bad("Sicherung ist beschaedigt oder unvollstaendig")
    create_backup("prerestore")
    engine.dispose()
    for suffix in ("-wal", "-shm"):
        try:
            os.unlink(config.DB_PATH + suffix)
        except OSError:
            pass
    os.replace(tmp, config.DB_PATH)
    engine.dispose()
    deploy.trigger()


@router.post("/backups/{name}/restore")
def restore_backup(name: str, _=Depends(admin)):
    with open(_bfile(name), "rb") as f:
        _restore_from_gz(f.read())
    return {"ok": True}


@router.post("/backups/upload")
async def upload_backup(file: UploadFile = File(...), _=Depends(admin)):
    data = await file.read()
    if len(data) > 200 * 1024 * 1024:
        bad("Datei zu gross")
    _restore_from_gz(data)
    return {"ok": True}


# ================================================================== Export / Import
def _rows(db: Session, model) -> list[dict]:
    out = []
    for o in db.query(model).all():
        d = {}
        for c in model.__table__.columns:
            v = getattr(o, c.name)
            d[c.name] = v.isoformat() if isinstance(v, datetime) else v
        out.append(d)
    return out


@router.get("/export/json")
def export_json(db: Session = Depends(get_db), _=Depends(admin)):
    data = {"format": "homelab-ipam", "version": 1, "exported": datetime.now(timezone.utc).isoformat()}
    for name, model in (("vlans", Vlan), ("blocks", Block), ("zones", Zone), ("networks", Network),
                        ("ranges", DhcpRange), ("reservations", Reservation), ("hosts", Host),
                        ("host_addresses", HostAddress), ("records", Record), ("forwarders", Forwarder),
                        ("rpz_lists", RpzList), ("rpz_rules", RpzRule)):
        data[name] = _rows(db, model)
    data["settings"] = {s.key: s.value for s in db.query(Setting).all() if not s.key.startswith("_")}
    body = json.dumps(data, indent=2, ensure_ascii=False)
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="ipam-export-{datetime.now():%Y%m%d}.json"'})


CSV_COLUMNS = {
    "vlans": ["vid", "name", "description", "status"],
    "networks": ["cidr", "name", "description", "location", "vlan", "gateway", "zone", "dhcp_enabled", "ddns_enabled"],
    "hosts": ["fqdn", "ip", "mac", "duid", "dhcp", "aliases", "description"],
}


@router.get("/export/csv/{kind}")
def export_csv(kind: str, db: Session = Depends(get_db), _=Depends(reader)):
    if kind not in CSV_COLUMNS:
        bad("Unbekannter Typ")
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(CSV_COLUMNS[kind])
    if kind == "vlans":
        for v in db.query(Vlan).order_by(Vlan.vid):
            w.writerow([v.vid, v.name, v.description, v.status])
    elif kind == "networks":
        for n in db.query(Network).all():
            w.writerow([n.cidr, n.name, n.description, n.location, n.vlan.vid if n.vlan else "", n.gateway or "",
                        n.zone.name if n.zone else "", int(n.dhcp_enabled), int(n.ddns_enabled)])
    else:
        for h in db.query(Host).all():
            name = fqdn(h.name, h.zone.name).rstrip(".") if h.zone else h.name
            for a in h.addresses:
                w.writerow([name, a.ip, a.mac or "", a.duid or "", int(a.dhcp), ",".join(h.aliases or []),
                            h.description])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="ipam-{kind}.csv"'})


@router.post("/import/csv/{kind}")
async def import_csv(kind: str, file: UploadFile = File(...), db: Session = Depends(get_db), user=Depends(editor)):
    from fastapi import HTTPException
    from .api_ipam import (HostAddrIn, HostIn, NetworkIn, VlanIn, create_host, create_network, create_vlan)
    if kind not in CSV_COLUMNS:
        bad("Unbekannter Typ")
    text = (await file.read()).decode("utf-8-sig", errors="replace")
    dialect = ";" if text.split("\n", 1)[0].count(";") >= text.split("\n", 1)[0].count(",") else ","
    reader_ = csv.DictReader(io.StringIO(text), delimiter=dialect)
    ok, errors = 0, []
    truthy = lambda v: str(v).strip().lower() in ("1", "true", "ja", "yes", "x")
    for i, row in enumerate(reader_, start=2):
        row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        try:
            if kind == "vlans":
                create_vlan(VlanIn(vid=int(row["vid"]), name=row.get("name") or f"VLAN{row['vid']}",
                                   description=row.get("description", ""), status=row.get("status") or "aktiv"),
                            db=db, _=user)
            elif kind == "networks":
                vlan = db.query(Vlan).filter(Vlan.vid == int(row["vlan"])).first() if row.get("vlan") else None
                zone = db.query(Zone).filter(Zone.name == row["zone"].rstrip(".").lower()).first() if row.get("zone") else None
                create_network(NetworkIn(cidr=row["cidr"], name=row.get("name", ""),
                                         description=row.get("description", ""), location=row.get("location", ""),
                                         vlan_id=vlan.id if vlan else None, gateway=row.get("gateway") or None,
                                         zone_id=zone.id if zone else None,
                                         dhcp_enabled=truthy(row.get("dhcp_enabled", "")),
                                         ddns_enabled=truthy(row.get("ddns_enabled", "")) and bool(zone)),
                               db=db, _=user)
            else:
                name = row["fqdn"].rstrip(".").lower()
                zones = [z.name for z in db.query(Zone).filter(Zone.type == "primary")]
                from .util import best_zone
                zn = best_zone(name, zones)
                zone = db.query(Zone).filter(Zone.name == zn).first() if zn else None
                label = (name[: -len(zn) - 1] or "@") if zn and name != zn else "@" if zn else name
                create_host(HostIn(name=label, zone_id=zone.id if zone else None, description=row.get("description", ""),
                                   aliases=[a for a in row.get("aliases", "").split(",") if a.strip()],
                                   dns_enabled=bool(zone),
                                   addresses=[HostAddrIn(ip=row["ip"], mac=row.get("mac") or None,
                                                         duid=row.get("duid") or None, dhcp=truthy(row.get("dhcp", "")))]),
                            db=db, _=user)
            ok += 1
        except HTTPException as e:
            db.rollback()
            errors.append(f"Zeile {i}: {e.detail}")
        except (KeyError, ValueError) as e:
            db.rollback()
            errors.append(f"Zeile {i}: fehlender/ungueltiger Wert {e}")
    deploy.trigger()
    return {"imported": ok, "errors": errors}


# ================================================================== CA-Zertifikat
@router.get("/ca.crt", include_in_schema=False)
def ca_cert(db: Session = Depends(get_db)):
    """Root-Zertifikat (IPAM-CA, sonst lokale Caddy-CA) - oeffentlich, zum Import in Browser/Betriebssystem."""
    from .api_pki import _ca_file, get_ca
    ca = get_ca(db)
    if ca:
        return _ca_file(ca, "pem")
    p = os.path.join(config.DATA_DIR, "ca.crt")
    if not os.path.exists(p):
        bad("Zertifikat nicht vorhanden", 404)
    return FileResponse(p, filename="homelab-ipam-ca.crt", media_type="application/x-x509-ca-cert")


# ================================================================== HTTPS-Zertifikat
class TlsIn(BaseModel):
    cert: str = Field("", max_length=200_000)
    key: str = Field("", max_length=50_000)
    passphrase: str = ""
    dry_run: bool = False


def _le_web_off(db: Session):
    """Zertifikat manuell ersetzt oder entfernt: Let's Encrypt darf es bei der Verlaengerung nicht ueberschreiben."""
    db.query(LeCertificate).filter(LeCertificate.use_web.is_(True)).update({"use_web": False})
    db.commit()


def _tls_state(db: Session) -> dict:
    from .api_pki import get_ca
    ca = get_ca(db)
    st = tls.current()
    st["letsencrypt"] = db.query(LeCertificate).filter(LeCertificate.use_web.is_(True)).count() > 0
    st["issuer"] = {"kind": "ipam", "name": ca.name} if ca else {"kind": "local", "name": "Homelab IPAM CA"}
    st["ca_available"] = bool(ca) or st.get("ca_available", False)
    return st


@router.get("/system/tls")
def tls_get(db: Session = Depends(get_db), _=Depends(reader)):
    return _tls_state(db)


@router.post("/system/tls")
def tls_set(body: TlsIn, db: Session = Depends(get_db), _=Depends(admin)):
    chain, key, info = tls.prepare(body.cert, body.key, body.passphrase)
    if body.dry_run:
        return {"check": info}
    try:
        deploy.helper("tls-custom", stdin=json.dumps({"cert": chain, "key": key}))
    except RuntimeError as e:
        bad(str(e))
    _le_web_off(db)
    return _tls_state(db) | {"check": info}


@router.delete("/system/tls")
def tls_reset(db: Session = Depends(get_db), _=Depends(admin)):
    try:
        deploy.helper("tls-internal")
    except RuntimeError as e:
        bad(str(e))
    _le_web_off(db)
    return _tls_state(db)


# ================================================================== intern
@router.get("/internal/tls-ask")
def tls_ask(domain: str, request: Request, db: Session = Depends(get_db)):
    """Caddy fragt hier, ob fuer einen Namen ein (internes) Zertifikat ausgestellt werden darf."""
    if not request.client or request.client.host not in ("127.0.0.1", "::1"):
        bad("Nur lokal", 403)
    d = domain.strip().lower().rstrip(".")
    local_ips = {a.split("/")[0] for i in interfaces() for a in i["addresses"]}
    if d in local_ips or d in ("localhost", os.uname().nodename.lower()):
        return {"ok": True}
    zones = [z.name for z in db.query(Zone).filter(Zone.type == "primary")]
    if any(d == z or d.endswith("." + z) for z in zones) or "." not in d or d.endswith(".fritz.box") \
            or d.endswith(".local") or d.endswith(".home.arpa") or d.endswith(".internal") or d.endswith(".lan"):
        return {"ok": True}
    bad("Nicht erlaubt", 403)

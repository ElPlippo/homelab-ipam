"""Let's Encrypt: Einstellungen, Bestellen und Verlaengern von Zertifikaten per DNS-01-Challenge."""
import asyncio
import json
import logging
import re
import threading
from datetime import datetime, timedelta
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import acme, deploy, tls
from .api_pki import KEY_TYPES, P12In, _aware, _fname, gen_key, norm_names, p12_response, pem, utcnow
from .auth import admin, editor, reader
from .db import get_db, session_scope
from .models import LeCertificate, User
from .util import bad, get_setting, set_setting

log = logging.getLogger("ipam.acme")
router = APIRouter(prefix="/api/pki/le")

SETTING = "_letsencrypt"    # "_": wird weder ueber /settings noch im JSON-Export ausgegeben (enthaelt Geheimnisse)
ENVS = {"production": "Produktiv", "staging": "Test"}
LE_KEYS = ("ec256", "ec384", "rsa2048", "rsa3072", "rsa4096")
REASONS = {"unspecified": 0, "key_compromise": 1, "superseded": 4, "cessation_of_operation": 5}
INTERNAL_TLDS = ("lan", "local", "internal", "localhost", "home.arpa", "fritz.box", "test", "example", "invalid", "home", "corp")
_lock = threading.Lock()    # immer nur eine Bestellung: alle nutzen denselben _acme-challenge-Namen


# ------------------------------------------------------------------ Einstellungen
def _conf(db: Session) -> dict:
    return {"provider": "dode", "token": "", "env": "staging", "terms": False, "accounts": {}} | (get_setting(db, SETTING) or {})


def _conf_out(c: dict) -> dict:
    return {"provider": c["provider"], "providers": {k: p.label for k, p in acme.PROVIDERS.items()}, "env": c["env"],
            "token_set": bool(c["token"]), "terms": c["terms"], "ready": bool(c["token"] and c["terms"])}


class ConfIn(BaseModel):
    provider: str = "dode"
    env: str = "staging"
    token: Optional[str] = Field(None, max_length=200)   # None = unveraendert, "" = entfernen
    terms: bool = False


@router.get("/settings")
def le_settings(db: Session = Depends(get_db), _=Depends(reader)):
    return _conf_out(_conf(db))


@router.put("/settings")
def le_settings_set(body: ConfIn, db: Session = Depends(get_db), _=Depends(admin)):
    if body.provider not in acme.PROVIDERS or body.env not in ENVS:
        bad("Unbekannter DNS-Anbieter oder unbekannte Umgebung")
    c = _conf(db) | {"provider": body.provider, "env": body.env, "terms": body.terms}
    if body.token is not None:
        t = body.token.strip()
        if t and not re.fullmatch(r"[\x21-\x7e]+", t):
            bad("Der API-Token enthält ungültige Zeichen")
        c["token"] = t
    set_setting(db, SETTING, c)
    db.commit()
    return _conf_out(c)


@router.get("/terms")
def le_terms(_=Depends(reader)):
    return {"url": acme.terms_url("production")}


# ------------------------------------------------------------------ Zertifikate
def _split(chain: str) -> list[str]:
    return [m.strip() + "\n" for m in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", chain, re.S)]


def le_out(c: LeCertificate) -> dict:
    now = utcnow()
    na = _aware(c.not_after) if c.not_after else None
    if c.revoked_at:
        status = "revoked"
    elif c.running and not na:
        status = "pending"
    elif not na:
        status = "failed"
    else:
        status = "expired" if na < now else "expiring" if na < now + timedelta(days=14) else "valid"
    out = {"id": c.id, "le": True, "env": c.env, "common_name": c.names[0], "dns_names": c.names, "ip_addresses": [],
           "profile": "server", "source": "le", "key_type": c.key_type, "key_type_label": KEY_TYPES.get(c.key_type, c.key_type),
           "has_key": bool(c.key_pem), "description": c.description, "serial": "", "status": status, "running": c.running,
           "step": c.step, "last_error": c.last_error, "auto_renew": c.auto_renew, "use_web": c.use_web,
           "export": c.export, "export_result": c.export_result, "export_ok": export_ok(c),
           "not_before": _aware(c.not_before).isoformat() if c.not_before else None, "not_after": na.isoformat() if na else None,
           "days_left": (na - now).days if na else None, "renew_at": None,
           "next_attempt": _aware(c.next_attempt).isoformat() if c.next_attempt else None,
           "revoked_at": _aware(c.revoked_at).isoformat() if c.revoked_at else None, "revoke_reason": c.revoke_reason,
           "created_by": c.created_by, "created_at": _aware(c.created_at).isoformat() if c.created_at else None}
    if na and c.auto_renew and not c.revoked_at:
        out["renew_at"] = _renew_at(c).isoformat()
    return out


def _renew_at(c: LeCertificate) -> datetime:
    """Nach zwei Dritteln der Laufzeit (funktioniert auch mit kuerzeren Laufzeiten)."""
    nb, na = _aware(c.not_before), _aware(c.not_after)
    return nb + (na - nb) * 2 / 3


class OrderIn(BaseModel):
    names: list[str] = Field(max_length=100)
    key_type: str = "ec256"
    description: str = Field("", max_length=1000)
    auto_renew: bool = True


class LeUpdate(BaseModel):
    auto_renew: Optional[bool] = None
    use_web: Optional[bool] = None
    export: Optional[bool] = None


class RevokeIn(BaseModel):
    reason: str = "unspecified"


def check_names(raw: list[str]) -> list[str]:
    names, ips = norm_names(raw, [])
    if ips:
        bad("Let's Encrypt stellt hier keine Zertifikate für IP-Adressen aus. Dafür die eigene CA verwenden.")
    if not names:
        bad("Mindestens ein DNS-Name ist erforderlich")
    for n in names:
        base = n.removeprefix("*.")
        if "." not in base or "_" in base or any(base == t or base.endswith("." + t) for t in INTERNAL_TLDS):
            bad(f"„{n}“ ist kein öffentlicher Domainname. Für interne Namen die eigene CA verwenden.")
        parent = "*." + base.split(".", 1)[1]
        if not n.startswith("*.") and parent in names:
            bad(f"„{n}“ ist bereits durch „{parent}“ abgedeckt. Let's Encrypt lehnt solche Doppelungen ab.")
    return names


def _need(db: Session, cid: int) -> LeCertificate:
    return db.get(LeCertificate, cid) or bad("Zertifikat nicht gefunden", 404)


def _need_ready(db: Session):
    if not _conf_out(_conf(db))["ready"]:
        bad("Let's Encrypt ist noch nicht eingerichtet (PKI › Zertifizierungsstelle)", 409)


@router.get("/certs")
def le_list(db: Session = Depends(get_db), _=Depends(reader)):
    return [le_out(c) for c in db.query(LeCertificate).order_by(LeCertificate.created_at.desc()).all()]


@router.get("/certs/{cid}")
def le_get(cid: int, db: Session = Depends(get_db), _=Depends(reader)):
    c = _need(db, cid)
    out = le_out(c)
    if c.chain_pem:
        x = x509.load_pem_x509_certificate(c.chain_pem.encode())
        out |= {"serial": format(x.serial_number, "x"), "fingerprint": x.fingerprint(hashes.SHA256()).hex(":").upper(),
                "subject": x.subject.rfc4514_string(), "issuer": x.issuer.rfc4514_string()}
    return out


@router.post("/certs")
def le_order(body: OrderIn, db: Session = Depends(get_db), user: User = Depends(editor)):
    _need_ready(db)
    if body.key_type not in LE_KEYS:
        bad("Unbekannter Schlüsseltyp")
    names, env = check_names(body.names), _conf(db)["env"]
    for o in db.query(LeCertificate).filter(LeCertificate.env == env, LeCertificate.revoked_at.is_(None)).all():
        if set(o.names) == set(names):
            bad("Für diese Namen gibt es bereits ein Zertifikat. Bitte dort „Erneuern“ verwenden.", 409)
    c = LeCertificate(names=names, env=env, key_type=body.key_type, description=body.description.strip(),
                      auto_renew=body.auto_renew, created_by=user.username)
    db.add(c)
    db.commit()
    start(db, c)
    return le_out(c)


@router.post("/certs/{cid}/renew")
def le_renew(cid: int, db: Session = Depends(get_db), _=Depends(editor)):
    c = _need(db, cid)
    _need_ready(db)
    if c.revoked_at:
        bad("Das Zertifikat ist widerrufen. Bitte ein neues bestellen.")
    if not start(db, c):
        bad("Die Bestellung läuft bereits", 409)
    db.refresh(c)
    return le_out(c)


@router.put("/certs/{cid}")
def le_update(cid: int, body: LeUpdate, db: Session = Depends(get_db), _=Depends(admin)):
    c = _need(db, cid)
    if body.use_web is not None and body.use_web != c.use_web:
        if body.use_web:
            if c.env != "production":
                bad("Testzertifikate werden von Browsern nicht akzeptiert und können nicht für die Weboberfläche verwendet werden")
            if not c.chain_pem or c.revoked_at:
                bad("Es liegt kein gültiges Zertifikat vor")
            try:
                install_web(c)
            except RuntimeError as e:
                bad(str(e))
            db.query(LeCertificate).filter(LeCertificate.id != c.id).update({"use_web": False})
        else:
            try:
                deploy.helper("tls-internal")
            except RuntimeError as e:
                bad(str(e))
        c.use_web = body.use_web
    if body.export is not None and body.export != c.export:
        if body.export:
            if c.env != "production":
                bad("Testzertifikate können nicht an andere Dienste übergeben werden")
            if not c.chain_pem or c.revoked_at:
                bad("Es liegt kein gültiges Zertifikat vor")
            if c.running:
                bad("Die Bestellung läuft noch", 409)
            if any(export_name(o) == export_name(c) for o in
                   db.query(LeCertificate).filter(LeCertificate.export.is_(True), LeCertificate.id != c.id)):
                bad(f"Der Ordner „{export_name(c)}“ wird bereits von einem anderen Zertifikat verwendet", 409)
            c.export_result = run_export(c)
            if not c.export_result["path"]:
                bad(c.export_result["error"])
        else:
            try:
                deploy.helper("cert-unexport", stdin=json.dumps({"name": export_name(c)}))
            except RuntimeError as e:
                bad(str(e))
            c.export_result = None
        c.export = body.export
    if body.auto_renew is not None:
        c.auto_renew = body.auto_renew
    db.commit()
    return le_out(c)


def _not_busy(c: LeCertificate):
    if c.running:
        bad("Die Bestellung läuft noch", 409)
    if c.use_web:
        bad("Das Zertifikat wird von der Weboberfläche verwendet. Bitte dort zuerst abschalten.", 409)
    if c.export:
        bad("Das Zertifikat wird an andere Dienste übergeben. Bitte die Übergabe zuerst abschalten.", 409)


@router.post("/certs/{cid}/export")
def le_export_again(cid: int, db: Session = Depends(get_db), _=Depends(admin)):
    c = _need(db, cid)
    if not c.export or c.running or not c.chain_pem:
        bad("Die Übergabe ist nicht eingeschaltet oder eine Bestellung läuft noch", 409)
    c.export_result = run_export(c)
    db.commit()
    return le_out(c)


@router.post("/certs/{cid}/revoke")
def le_revoke(cid: int, body: RevokeIn, db: Session = Depends(get_db), _=Depends(admin)):
    c = _need(db, cid)
    _not_busy(c)
    if c.revoked_at or not c.chain_pem:
        bad("Es liegt kein gültiges Zertifikat vor")
    if body.reason not in REASONS:
        bad("Dieser Grund wird von Let's Encrypt nicht unterstützt")
    key = _conf(db)["accounts"].get(c.env) or bad("Das Let's-Encrypt-Konto fehlt")
    try:
        with acme.Client(acme.DIRECTORIES[c.env], key) as cl:
            cl.revoke(c.chain_pem, REASONS[body.reason])
    except acme.AcmeError as e:
        bad(str(e))
    c.revoked_at, c.revoke_reason, c.auto_renew, c.last_error = utcnow(), body.reason, False, ""
    db.commit()
    return le_out(c)


@router.delete("/certs/{cid}")
def le_delete(cid: int, db: Session = Depends(get_db), _=Depends(admin)):
    c = _need(db, cid)
    _not_busy(c)
    db.delete(c)
    db.commit()
    return {"ok": True}


class _Name:   # fuer _fname
    def __init__(self, c):
        self.common_name, self.id = c.names[0], c.id


@router.get("/certs/{cid}/download")
def le_download(cid: int, fmt: str = "crt", db: Session = Depends(get_db), _=Depends(editor)):
    c = _need(db, cid)
    if not c.chain_pem or not c.key_pem:
        bad("Es liegt noch kein Zertifikat vor", 409)
    fn = _fname(_Name(c))
    data, name = {"crt": (_split(c.chain_pem)[0], f"{fn}.crt"), "chain": (c.chain_pem, f"{fn}.fullchain.pem"),
                  "key": (c.key_pem, f"{fn}.key"),
                  "bundle": (c.key_pem.strip() + "\n" + c.chain_pem, f"{fn}.pem")}.get(fmt) or bad("Unbekanntes Format")
    return Response(data, media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@router.post("/certs/{cid}/p12")
def le_p12(cid: int, body: P12In, db: Session = Depends(get_db), _=Depends(editor)):
    c = _need(db, cid)
    if not c.chain_pem or not c.key_pem:
        bad("Es liegt noch kein Zertifikat vor", 409)
    certs = _split(c.chain_pem)
    return p12_response(c.names[0], _fname(_Name(c)), c.key_pem, certs[0], certs[1:], body)


# ------------------------------------------------------------------ Uebergabe an andere Dienste (/srv/certs)
def export_name(c: LeCertificate) -> str:
    return c.names[0].replace("*", "wildcard")


def export_ok(c: LeCertificate) -> bool:
    r = c.export_result
    return not c.export or bool(r and not r["error"] and all(t["ok"] for t in r["targets"]))


def run_export(c: LeCertificate) -> dict:
    out = {"path": "", "targets": [], "error": ""}
    try:
        out = json.loads(deploy.helper("cert-export", stdin=json.dumps(
            {"name": export_name(c), "cert": c.chain_pem, "key": c.key_pem})))
    except Exception as e:     # auch Zeitueberschreitung: darf keine neue Bestellung ausloesen
        out["error"] = str(e)[:500] if isinstance(e, RuntimeError) else f"Übergabe fehlgeschlagen ({type(e).__name__})"
    out["time"] = utcnow().isoformat()
    if out["error"] or not all(t["ok"] for t in out["targets"]):
        log.warning("Übergabe von %s: %s", c.names[0], out["error"] or [t for t in out["targets"] if not t["ok"]])
    return out


# ------------------------------------------------------------------ Ausfuehrung
def install_web(c: LeCertificate):
    try:
        chain, key, _ = tls.prepare(c.chain_pem, c.key_pem)
    except HTTPException as e:
        raise RuntimeError(str(e.detail)) from None
    deploy.helper("tls-custom", stdin=json.dumps({"cert": chain, "key": key}))


def reset_running():
    """Nach einem Neustart des Dienstes laeuft keine Bestellung mehr."""
    with session_scope() as db:
        for c in db.query(LeCertificate).filter(LeCertificate.running.is_(True)).all():
            c.running, c.step = False, ""
            c.last_error = "Die Bestellung wurde durch einen Neustart des IPAM unterbrochen"


def start(db: Session, c: LeCertificate) -> bool:
    # atomar, damit zwei gleichzeitige Anfragen nicht doppelt bestellen
    n = db.query(LeCertificate).filter(LeCertificate.id == c.id, LeCertificate.running.is_(False)).update(
        {"running": True, "step": "Wartet auf Ausführung"})
    db.commit()
    if n:
        threading.Thread(target=run, args=(c.id,), daemon=True, name=f"acme-{c.id}").start()
    return bool(n)


def _save(cid: int, **values):
    with session_scope() as db:
        db.query(LeCertificate).filter(LeCertificate.id == cid).update(values)


def run(cid: int):
    with _lock:
        try:
            _run(cid)
        except Exception as e:
            if not isinstance(e, (acme.AcmeError, RuntimeError)):
                log.exception("Bestellung %s", cid)
            msg = str(e) if isinstance(e, (acme.AcmeError, RuntimeError)) else f"Interner Fehler ({type(e).__name__})"
            log.warning("Let's Encrypt, Zertifikat %s: %s", cid, msg)
            with session_scope() as db:
                c = db.get(LeCertificate, cid)
                if c:
                    c.fail_count += 1
                    c.running, c.step, c.last_error = False, "", msg[:1500]
                    # Limits von Let's Encrypt schonen: 6 h, danach taeglich
                    c.next_attempt = utcnow() + timedelta(hours=6 if c.fail_count == 1 else 24)


def _run(cid: int):
    with session_scope() as db:
        c = db.get(LeCertificate, cid)
        names, env, key_type = list(c.names), c.env, c.key_type
        conf = _conf(db)
        if not conf["token"]:
            raise acme.AcmeError("Es ist kein API-Token für den DNS-Anbieter hinterlegt")
        if env not in conf["accounts"]:
            conf["accounts"] = conf["accounts"] | {env: acme.new_account_key()}
            set_setting(db, SETTING, conf)
    provider = acme.PROVIDERS[conf["provider"]](conf["token"])
    key = gen_key(key_type)     # bei jeder Verlaengerung ein neuer Schluessel
    with acme.Client(acme.DIRECTORIES[env], conf["accounts"][env]) as cl:
        chain = cl.order(names, key, provider, lambda s: _save(cid, step=s))
    certs = _split(chain)
    if not certs:
        raise acme.AcmeError("Let's Encrypt hat kein Zertifikat geliefert")
    x = x509.load_pem_x509_certificate(certs[0].encode())
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if x.public_key().public_bytes(*spki) != key.public_key().public_bytes(*spki):
        raise acme.AcmeError("Das gelieferte Zertifikat passt nicht zum Schlüssel")
    _save(cid, chain_pem="".join(certs), key_pem=pem(key), not_before=x.not_valid_before_utc,
          not_after=x.not_valid_after_utc, last_error="", fail_count=0, next_attempt=None)
    log.info("Let's Encrypt: Zertifikat %s ausgestellt, gültig bis %s", cid, x.not_valid_after_utc.date())
    with session_scope() as db:     # use_web erst jetzt lesen: kann waehrend der Bestellung geaendert worden sein
        c = db.get(LeCertificate, cid)
        if c.use_web:
            c_web = c
            db.expunge(c)
        else:
            c_web = None
    if c_web:
        _install_or_note(cid, c_web)
    with session_scope() as db:
        c = db.get(LeCertificate, cid)
        exporting = c.export
        db.expunge(c)
    if exporting:
        _save(cid, export_result=run_export(c))
    _save(cid, running=False, step="")


def _install_or_note(cid: int, c: LeCertificate):
    """Ein Fehler beim Einspielen darf keine neue Bestellung ausloesen - das Zertifikat selbst ist in Ordnung."""
    try:
        install_web(c)
        _save(cid, last_error="")
    except RuntimeError as e:
        _save(cid, last_error=f"Das neue Zertifikat konnte nicht in die Weboberfläche übernommen werden: {e}"[:1500])


def due(db: Session) -> list[LeCertificate]:
    now = utcnow()
    return [c for c in db.query(LeCertificate).filter(LeCertificate.auto_renew.is_(True), LeCertificate.running.is_(False),
                                                      LeCertificate.revoked_at.is_(None), LeCertificate.not_after.isnot(None))
            if _renew_at(c) <= now and (not c.next_attempt or _aware(c.next_attempt) <= now)]


def retry_exports():
    """Fehlgeschlagene Uebergaben wiederholen (z.B. Container war gestoppt)."""
    with session_scope() as db:
        failed = [c.id for c in db.query(LeCertificate).filter(LeCertificate.export.is_(True), LeCertificate.running.is_(False))
                  if not export_ok(c)]
    for cid in failed:
        with session_scope() as db:
            c = db.get(LeCertificate, cid)
            db.expunge(c)
        _save(cid, export_result=run_export(c))


async def renew_loop():
    await asyncio.sleep(60)
    while True:
        try:
            with session_scope() as db:
                for c in due(db):
                    start(db, c)
            await asyncio.to_thread(retry_exports)
        except Exception:
            log.exception("Let's-Encrypt-Verlängerung")
        await asyncio.sleep(3600)

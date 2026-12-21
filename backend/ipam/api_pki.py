"""PKI: Root-CA des IPAM, Ausstellen/Erneuern/Widerrufen von Zertifikaten, CRL, ACME (ueber Caddy)."""
import ipaddress
import json
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import deploy
from .auth import admin, editor, reader
from .db import get_db
from .models import Certificate, Host, PkiCa, User
from .util import bad, fqdn, get_settings, server_ips

router = APIRouter(prefix="/api/pki")
public = APIRouter(prefix="/pki")   # oeffentlich per HTTP: CRL und CA-Zertifikat

KEY_TYPES = {"ec256": "EC P-256", "ec384": "EC P-384", "rsa2048": "RSA 2048", "rsa3072": "RSA 3072", "rsa4096": "RSA 4096"}
PROFILES = {"server": "Server (TLS)", "client": "Client", "both": "Server + Client"}
REASONS = {"unspecified": x509.ReasonFlags.unspecified, "key_compromise": x509.ReasonFlags.key_compromise,
           "superseded": x509.ReasonFlags.superseded, "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
           "affiliation_changed": x509.ReasonFlags.affiliation_changed}
DNS_RE = re.compile(r"(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")


def utcnow():
    return datetime.now(timezone.utc)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# ------------------------------------------------------------------ Krypto
def gen_key(kind: str):
    if kind == "ec256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "ec384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind in ("rsa2048", "rsa3072", "rsa4096"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    bad("Unbekannter Schlüsseltyp")


def key_type_of(pub) -> str:
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"secp256r1": "ec256", "secp384r1": "ec384"}.get(pub.curve.name, "ec-" + pub.curve.name)
    if isinstance(pub, rsa.RSAPublicKey):
        return f"rsa{pub.key_size}"
    return "unbekannt"


def _hash_for(key):
    return hashes.SHA384() if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.key_size >= 384 else hashes.SHA256()


def pem(obj) -> str:
    if isinstance(obj, x509.Certificate):
        return obj.public_bytes(serialization.Encoding.PEM).decode()
    return obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def load_ca(ca: PkiCa):
    return x509.load_pem_x509_certificate(ca.cert_pem.encode()), serialization.load_pem_private_key(ca.key_pem.encode(), None)


def new_serial() -> int:
    return int.from_bytes(secrets.token_bytes(16), "big") >> 1


def norm_names(dns: list[str], ips: list[str]) -> tuple[list[str], list[str]]:
    d_out, i_out = [], []
    for n in dns:
        n = n.strip().lower().rstrip(".")
        if not n:
            continue
        try:
            ipaddress.ip_address(n)
            i_out.append(n)
            continue
        except ValueError:
            pass
        try:
            n = n.encode("idna").decode() if not n.isascii() else n
        except UnicodeError:
            bad(f"Ungültiger DNS-Name '{n}'")
        if len(n) > 253 or not DNS_RE.fullmatch(n):
            bad(f"Ungültiger DNS-Name '{n}'")
        d_out.append(n)
    for i in ips:
        i = i.strip()
        if i:
            try:
                i_out.append(str(ipaddress.ip_address(i)))
            except ValueError:
                bad(f"Ungültige IP-Adresse '{i}'")
    return list(dict.fromkeys(d_out)), list(dict.fromkeys(i_out))


# ------------------------------------------------------------------ Namensbeschraenkung (Name Constraints)
DEFAULT_DOMAINS = ["lan", "home.arpa", "internal", "local", "fritz.box"]
DEFAULT_NETWORKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
                    "fc00::/7", "fe80::/10"]


def _covered(name: str, domains: list[str]) -> bool:
    return any(name == d or name.endswith("." + d) for d in domains)


def default_constraints(db: Session) -> tuple[list[str], list[str]]:
    """Vorschlag: eigene Zonen, uebliche interne Endungen, private Netze und die Adressen dieses Servers."""
    import os
    from .models import Zone
    from .util import is_reverse
    zones = [z.name for z in db.query(Zone).filter(Zone.type == "primary").all() if not is_reverse(z.name)]
    cand = DEFAULT_DOMAINS + sorted(zones, key=lambda z: z.count("."))
    host = os.uname().nodename.lower()
    if DNS_RE.fullmatch(host):
        cand.append(host)
    domains = []
    for d in cand:
        if not _covered(d, domains):
            domains.append(d)
    s = get_settings(db)
    nets = [ipaddress.ip_network(n) for n in DEFAULT_NETWORKS]
    for n in list(s.get("dns_allowed_extra") or []):
        try:
            nets.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            pass
    for ip in server_ips(s, 4) + server_ips(s, 6):
        a = ipaddress.ip_address(ip)
        if not any(a in n for n in nets):
            nets.append(ipaddress.ip_network(a))
    return domains, [str(n) for n in dict.fromkeys(nets)]


def norm_constraints(domains: list[str], networks: list[str]) -> tuple[list[str], list[str]]:
    d_out, n_out = [], []
    for d in domains:
        d = d.strip().lower().strip(".")
        if not d:
            continue
        if d.startswith("*") or not DNS_RE.fullmatch(d) or len(d) > 253:
            bad(f"Ungültige Domain für die Namensbeschränkung: '{d}'")
        d_out.append(d)
    for n in networks:
        n = n.strip()
        if not n:
            continue
        try:
            n_out.append(str(ipaddress.ip_network(n, strict=False)))
        except ValueError:
            bad(f"Ungültiges Netz für die Namensbeschränkung: '{n}'")
    if not d_out:
        bad("Für die Namensbeschränkung ist mindestens eine Domain erforderlich")
    if len(d_out) + len(n_out) > 100:
        bad("Zu viele Einträge in der Namensbeschränkung (maximal 100)")
    return list(dict.fromkeys(d_out)), list(dict.fromkeys(n_out))


def ca_constraints(ca_cert: x509.Certificate) -> Optional[x509.NameConstraints]:
    try:
        return ca_cert.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return None


def check_constraints(ca_cert: x509.Certificate, dns: list[str], ips: list[str]):
    """Lehnt Namen ab, die ausserhalb der Namensbeschraenkung der CA liegen (Clients wuerden sie ohnehin ablehnen)."""
    nc = ca_constraints(ca_cert)
    if not nc:
        return
    perm, excl = nc.permitted_subtrees or [], nc.excluded_subtrees or []
    p_dns = [g.value.lower().lstrip(".") for g in perm if isinstance(g, x509.DNSName)]
    x_dns = [g.value.lower().lstrip(".") for g in excl if isinstance(g, x509.DNSName)]
    p_ip = [g.value for g in perm if isinstance(g, x509.IPAddress)]
    x_ip = [g.value for g in excl if isinstance(g, x509.IPAddress)]
    for n in dns:
        base = n[2:] if n.startswith("*.") else n
        if (p_dns and not _covered(base, p_dns)) or _covered(base, x_dns):
            bad(f"„{n}“ liegt außerhalb der Namensbeschränkung der CA (erlaubt: {', '.join(p_dns)})")
    for i in ips:
        a = ipaddress.ip_address(i)
        ok = lambda nets: any(a.version == net.version and a in net for net in nets)
        if (p_ip and not ok(p_ip)) or ok(x_ip):
            bad(f"{i} liegt außerhalb der Namensbeschränkung der CA (erlaubt: {', '.join(map(str, p_ip)) or 'keine IP-Adressen'})")


def issue(ca: PkiCa, pub, cn: str, dns: list[str], ips: list[str], profile: str, days: int) -> x509.Certificate:
    ca_cert, ca_key = load_ca(ca)
    check_constraints(ca_cert, dns, ips)
    now = utcnow()
    not_after = min(now + timedelta(days=days), ca_cert.not_valid_after_utc)
    if not_after <= now + timedelta(hours=1):
        bad("Die CA läuft zu bald ab, um noch Zertifikate auszustellen")
    eku = {"server": [ExtendedKeyUsageOID.SERVER_AUTH], "client": [ExtendedKeyUsageOID.CLIENT_AUTH],
           "both": [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]}[profile]
    is_rsa = isinstance(pub, rsa.RSAPublicKey)
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn[:64])]))
         .issuer_name(ca_cert.subject).public_key(pub).serial_number(new_serial())
         .not_valid_before(now - timedelta(minutes=5)).not_valid_after(not_after)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=is_rsa,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                      crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
         .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
             [x509.UniformResourceIdentifier(f"{ca.base_url}/pki/crl.der")], None, None, None)]), critical=False)
         .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
             x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
             x509.UniformResourceIdentifier(f"{ca.base_url}/pki/ca.crt"))]), critical=False))
    san = [x509.DNSName(n) for n in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return b.sign(ca_key, _hash_for(ca_key))


def cert_names(cert: x509.Certificate) -> tuple[str, list[str], list[str]]:
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = san.get_values_for_type(x509.DNSName)
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns, ips = [], []
    return (cn[0].value if cn else ""), dns, ips


def build_crl(ca: PkiCa, revoked: list[Certificate]) -> x509.CertificateRevocationList:
    ca_cert, ca_key = load_ca(ca)
    now = utcnow()
    b = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
         .last_update(now - timedelta(minutes=5)).next_update(now + timedelta(days=7))
         .add_extension(x509.CRLNumber(int(time.time())), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    for c in revoked:
        rb = (x509.RevokedCertificateBuilder().serial_number(int(c.serial, 16))
              .revocation_date(_aware(c.revoked_at)))
        if c.revoke_reason in REASONS and c.revoke_reason != "unspecified":
            rb = rb.add_extension(x509.CRLReason(REASONS[c.revoke_reason]), critical=False)
        b = b.add_revoked_certificate(rb.build())
    return b.sign(ca_key, _hash_for(ca_key))


# ------------------------------------------------------------------ Hilfen
def get_ca(db: Session) -> Optional[PkiCa]:
    return db.query(PkiCa).first()


def need_ca(db: Session) -> PkiCa:
    return get_ca(db) or bad("Es ist noch keine Zertifizierungsstelle eingerichtet", 409)


def _helper(*args, stdin=None):
    try:
        deploy.helper(*args, stdin=stdin)
    except RuntimeError as e:
        bad(str(e))


def ca_out(ca: Optional[PkiCa], db: Session) -> Optional[dict]:
    if not ca:
        return None
    c = x509.load_pem_x509_certificate(ca.cert_pem.encode())
    host = urlparse(ca.base_url).hostname or ""
    hp = f"[{host}]" if ":" in host else host
    counts = {"total": db.query(Certificate).count(),
              "revoked": db.query(Certificate).filter(Certificate.revoked_at.isnot(None)).count()}
    nc = ca_constraints(c)
    constraints = {"domains": [g.value for g in nc.permitted_subtrees or [] if isinstance(g, x509.DNSName)],
                   "networks": [str(g.value) for g in nc.permitted_subtrees or [] if isinstance(g, x509.IPAddress)]} \
        if nc else None
    return {"name": ca.name, "organization": ca.organization, "key_type": ca.key_type, "name_constraints": constraints,
            "key_type_label": KEY_TYPES.get(ca.key_type, ca.key_type), "subject": c.subject.rfc4514_string(),
            "not_before": c.not_valid_before_utc.isoformat(), "not_after": c.not_valid_after_utc.isoformat(),
            "days_left": (c.not_valid_after_utc - utcnow()).days, "serial": format(c.serial_number, "x"),
            "fingerprint": c.fingerprint(hashes.SHA256()).hex(":").upper(),
            "public_host": host, "default_days": ca.default_days,
            "acme_enabled": ca.acme_enabled, "acme_days": ca.acme_days,
            "acme_directory": f"https://{hp}/acme/{ca.caddy_id}/directory",
            "crl_url": f"{ca.base_url}/pki/crl.der", "ca_url": f"{ca.base_url}/pki/ca.crt",
            "created_at": ca.created_at.isoformat() if ca.created_at else None, "counts": counts}


def cert_out(c: Certificate) -> dict:
    now = utcnow()
    na = _aware(c.not_after)
    status = "revoked" if c.revoked_at else "expired" if na < now else "expiring" if na < now + timedelta(days=30) else "valid"
    return {"id": c.id, "serial": c.serial, "common_name": c.common_name, "dns_names": c.dns_names or [],
            "ip_addresses": c.ip_addresses or [], "profile": c.profile, "source": c.source, "key_type": c.key_type,
            "key_type_label": KEY_TYPES.get(c.key_type, c.key_type), "has_key": bool(c.key_pem),
            "not_before": _aware(c.not_before).isoformat(), "not_after": na.isoformat(), "days_left": (na - now).days,
            "status": status, "revoked_at": _aware(c.revoked_at).isoformat() if c.revoked_at else None,
            "revoke_reason": c.revoke_reason, "description": c.description, "host_id": c.host_id,
            "host": (fqdn(c.host.name, c.host.zone.name).rstrip(".") if c.host and c.host.zone else c.host.name if c.host else None),
            "renewed_from": c.renewed_from, "created_by": c.created_by,
            "created_at": _aware(c.created_at).isoformat() if c.created_at else None}


def _store(db: Session, cert: x509.Certificate, key_pem: Optional[str], profile: str, source: str, user: User,
           description: str = "", host_id: Optional[int] = None, renewed_from: Optional[int] = None) -> Certificate:
    cn, dns, ips = cert_names(cert)
    row = Certificate(serial=format(cert.serial_number, "x"), common_name=cn, dns_names=dns, ip_addresses=ips,
                      profile=profile, source=source, key_type=key_type_of(cert.public_key()), cert_pem=pem(cert),
                      key_pem=key_pem, not_before=cert.not_valid_before_utc, not_after=cert.not_valid_after_utc,
                      description=description, host_id=host_id, renewed_from=renewed_from, created_by=user.username)
    db.add(row)
    db.commit()
    return row


def _default_public_host(db: Session) -> str:
    s = get_settings(db)
    ips = server_ips(s, 4) + server_ips(s, 6)
    from .models import HostAddress
    for ip in ips:
        a = db.query(HostAddress).filter(HostAddress.ip == ip).first()
        if a and a.host and a.host.zone:
            return fqdn(a.host.name, a.host.zone.name).rstrip(".")
    return ips[0] if ips else ""


def _norm_host(h: str) -> str:
    h = h.strip().lower().rstrip(".").removeprefix("http://").removeprefix("https://").split("/")[0]
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        ip = ipaddress.ip_address(h)
        return f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        pass
    if not h or not DNS_RE.fullmatch(h) or h.startswith("*"):
        bad("Ungültiger Hostname für CRL/CA-Download")
    return h


# ------------------------------------------------------------------ CA
class CaIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    organization: str = Field("", max_length=64)
    key_type: str = "ec384"
    years: int = Field(10, ge=1, le=30)
    public_host: str
    default_days: int = Field(365, ge=1, le=3650)
    acme_enabled: bool = True
    acme_days: int = Field(30, ge=1, le=397)
    # Namensbeschraenkung: Ohne sie vertrauen Geraete mit importierter CA ihr fuer *jede* Domain.
    name_constraints: bool = True
    permitted_domains: Optional[list[str]] = None    # None = Vorschlag aus default_constraints()
    permitted_networks: Optional[list[str]] = None


class CaUpdate(BaseModel):
    public_host: Optional[str] = None
    default_days: Optional[int] = Field(None, ge=1, le=3650)
    acme_enabled: Optional[bool] = None
    acme_days: Optional[int] = Field(None, ge=1, le=397)


@router.get("/ca")
def ca_get(db: Session = Depends(get_db), _=Depends(reader)):
    domains, networks = default_constraints(db)
    return {"ca": ca_out(get_ca(db), db),
            "defaults": {"public_host": _default_public_host(db), "permitted_domains": domains,
                         "permitted_networks": networks},
            "key_types": KEY_TYPES, "profiles": PROFILES}


@router.post("/ca")
def ca_create(body: CaIn, db: Session = Depends(get_db), user: User = Depends(admin)):
    if get_ca(db):
        bad("Es gibt bereits eine Zertifizierungsstelle. Zum Neuaufbau zuerst löschen.")
    if body.key_type not in ("ec256", "ec384", "rsa2048", "rsa3072", "rsa4096"):
        bad("Unbekannter Schlüsseltyp")
    host = _norm_host(body.public_host)
    key = gen_key(body.key_type)
    attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, body.organization.strip())] if body.organization.strip() else []
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, body.name.strip()))
    name = x509.Name(attrs)
    nc = None
    if body.name_constraints:
        dflt_d, dflt_n = default_constraints(db)
        domains, networks = norm_constraints(dflt_d if body.permitted_domains is None else body.permitted_domains,
                                             dflt_n if body.permitted_networks is None else body.permitted_networks)
        nets = [ipaddress.ip_network(n) for n in networks]
        # Ohne erlaubte Netze einer Adressfamilie waeren IP-Adressen dieser Familie unbeschraenkt -> ausschliessen
        excluded = [x509.IPAddress(ipaddress.ip_network(n)) for n, v in (("0.0.0.0/0", 4), ("::/0", 6))
                    if not any(x.version == v for x in nets)]
        nc = x509.NameConstraints(permitted_subtrees=[x509.DNSName(d) for d in domains] + [x509.IPAddress(n) for n in nets],
                                  excluded_subtrees=excluded or None)
    now = utcnow()
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(new_serial()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365 * body.years + body.years // 4))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if nc:
        builder = builder.add_extension(nc, critical=True)
    cert = builder.sign(key, _hash_for(key))
    ca = PkiCa(caddy_id="ipam" + secrets.token_hex(4), name=body.name.strip(), organization=body.organization.strip(),
               key_type=body.key_type, cert_pem=pem(cert), key_pem=pem(key), base_url=f"http://{host}",
               default_days=body.default_days, acme_enabled=body.acme_enabled, acme_days=body.acme_days)
    _helper("ca-install", stdin=json.dumps({"cert": ca.cert_pem, "key": ca.key_pem, "id": ca.caddy_id, "name": ca.name,
                                            "acme": ca.acme_enabled, "acme_hours": ca.acme_days * 24}))
    db.add(ca)
    db.commit()
    return ca_out(ca, db)


@router.put("/ca")
def ca_update(body: CaUpdate, db: Session = Depends(get_db), _=Depends(admin)):
    ca = need_ca(db)
    if body.public_host is not None:
        ca.base_url = f"http://{_norm_host(body.public_host)}"
    if body.default_days is not None:
        ca.default_days = body.default_days
    acme_changed = (body.acme_enabled is not None and body.acme_enabled != ca.acme_enabled) or \
                   (body.acme_days is not None and body.acme_days != ca.acme_days)
    if body.acme_enabled is not None:
        ca.acme_enabled = body.acme_enabled
    if body.acme_days is not None:
        ca.acme_days = body.acme_days
    if acme_changed:
        _helper("ca-config", stdin=json.dumps({"acme": ca.acme_enabled, "acme_hours": ca.acme_days * 24}))
    db.commit()
    return ca_out(ca, db)


@router.delete("/ca")
def ca_delete(db: Session = Depends(get_db), _=Depends(admin)):
    ca = need_ca(db)
    _helper("ca-remove")
    db.query(Certificate).delete()
    db.delete(ca)
    db.commit()
    return {"ok": True}


@router.get("/ca/download")
def ca_download(fmt: str = "pem", db: Session = Depends(get_db), _=Depends(reader)):
    return _ca_file(need_ca(db), fmt)


def _ca_file(ca: PkiCa, fmt: str) -> Response:
    c = x509.load_pem_x509_certificate(ca.cert_pem.encode())
    fn = re.sub(r"[^A-Za-z0-9._-]+", "-", ca.name).strip("-") or "ipam-ca"
    if fmt == "der":
        return Response(c.public_bytes(serialization.Encoding.DER), media_type="application/pkix-cert",
                        headers={"Content-Disposition": f'attachment; filename="{fn}.cer"'})
    return Response(ca.cert_pem, media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": f'attachment; filename="{fn}.crt"'})


# ------------------------------------------------------------------ Zertifikate
class CertIn(BaseModel):
    mode: str = "key"                     # key | csr
    common_name: str = ""
    dns_names: list[str] = []
    ip_addresses: list[str] = []
    profile: str = "server"
    key_type: str = "ec256"
    days: Optional[int] = Field(None, ge=1, le=3650)
    csr: str = Field("", max_length=50_000)
    description: str = Field("", max_length=1000)
    host_id: Optional[int] = None


class CsrIn(BaseModel):
    csr: str = Field(max_length=50_000)


class RevokeIn(BaseModel):
    reason: str = "unspecified"


class P12In(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    legacy: bool = False


def _load_csr(text: str) -> x509.CertificateSigningRequest:
    t = text.strip()
    try:
        csr = x509.load_pem_x509_csr(t.encode()) if "-----BEGIN" in t else x509.load_der_x509_csr(
            __import__("base64").b64decode(t))
    except Exception:
        bad("CSR kann nicht gelesen werden. Erwartet wird PEM (-----BEGIN CERTIFICATE REQUEST-----).")
    if not csr.is_signature_valid:
        bad("Die Signatur des CSR ist ungültig")
    return csr


def _csr_names(csr) -> tuple[str, list[str], list[str]]:
    cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns, ips = san.get_values_for_type(x509.DNSName), [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns, ips = [], []
    return (cn[0].value if cn else ""), dns, ips


@router.get("/certs")
def certs_list(host_id: Optional[int] = None, db: Session = Depends(get_db), _=Depends(reader)):
    q = db.query(Certificate)
    if host_id:
        q = q.filter(Certificate.host_id == host_id)
    return [cert_out(c) for c in q.order_by(Certificate.created_at.desc()).all()]


@router.get("/certs/{cid}")
def cert_get(cid: int, db: Session = Depends(get_db), _=Depends(reader)):
    c = db.get(Certificate, cid) or bad("Zertifikat nicht gefunden", 404)
    out = cert_out(c)
    x = x509.load_pem_x509_certificate(c.cert_pem.encode())
    out["fingerprint"] = x.fingerprint(hashes.SHA256()).hex(":").upper()
    out["subject"] = x.subject.rfc4514_string()
    out["issuer"] = x.issuer.rfc4514_string()
    out["pem"] = c.cert_pem
    return out


@router.post("/csr/parse")
def csr_parse(body: CsrIn, _=Depends(editor)):
    csr = _load_csr(body.csr)
    cn, dns, ips = _csr_names(csr)
    return {"common_name": cn, "dns_names": dns, "ip_addresses": ips, "key_type": key_type_of(csr.public_key()),
            "key_type_label": KEY_TYPES.get(key_type_of(csr.public_key()), key_type_of(csr.public_key())),
            "subject": csr.subject.rfc4514_string()}


@router.get("/host-prefill/{hid}")
def host_prefill(hid: int, db: Session = Depends(get_db), _=Depends(reader)):
    h = db.get(Host, hid) or bad("Host nicht gefunden", 404)
    dns = []
    if h.zone:
        from .models import Zone
        zones = [z.name for z in db.query(Zone).all()]
        dns.append(fqdn(h.name, h.zone.name).rstrip("."))
        for al in h.aliases or []:
            al = al.strip().lower().rstrip(".")
            if al:   # wie in bind.py: voll qualifiziert, wenn der Name in einer bekannten Zone liegt
                dns.append(al if "." in al and any(al == z or al.endswith("." + z) for z in zones)
                           else fqdn(al, h.zone.name).rstrip("."))
    else:
        dns.append(h.name)
    return {"host_id": h.id, "common_name": dns[0], "dns_names": list(dict.fromkeys(dns)),
            "ip_addresses": [a.ip for a in h.addresses], "description": h.description or ""}


@router.post("/certs")
def cert_create(body: CertIn, db: Session = Depends(get_db), user: User = Depends(editor)):
    ca = need_ca(db)
    if body.profile not in PROFILES:
        bad("Unbekanntes Profil")
    if body.host_id and not db.get(Host, body.host_id):
        bad("Host nicht gefunden")
    key_pem = None
    if body.mode == "csr":
        csr = _load_csr(body.csr)
        pub = csr.public_key()
        if not isinstance(pub, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
            bad("Schlüsseltyp des CSR wird nicht unterstützt (nur RSA und EC)")
        if isinstance(pub, rsa.RSAPublicKey) and pub.key_size < 2048:
            bad("RSA-Schlüssel unter 2048 Bit werden nicht signiert")
        cn0, dns0, ips0 = _csr_names(csr)
        dns_in = body.dns_names if (body.dns_names or body.ip_addresses) else dns0
        ips_in = body.ip_addresses if (body.dns_names or body.ip_addresses) else ips0
        cn = body.common_name.strip() or cn0
    elif body.mode == "key":
        if body.key_type not in KEY_TYPES:
            bad("Unbekannter Schlüsseltyp")
        key = gen_key(body.key_type)
        pub, key_pem = key.public_key(), pem(key)
        dns_in, ips_in, cn = body.dns_names, body.ip_addresses, body.common_name.strip()
    else:
        bad("Unbekannter Modus")
    dns, ips = norm_names(dns_in, ips_in)
    cn = cn or (dns[0] if dns else ips[0] if ips else "")
    if not cn:
        bad("Mindestens ein Name (Common Name, DNS-Name oder IP-Adresse) ist erforderlich")
    if body.profile != "client":
        cn_l = cn.lower()
        try:
            ipaddress.ip_address(cn_l)
            if cn_l not in ips:
                ips.append(str(ipaddress.ip_address(cn_l)))
        except ValueError:
            if not DNS_RE.fullmatch(cn_l):
                bad(f"Der Name „{cn}“ ist kein gültiger DNS-Name. Für Server-Zertifikate muss er ein Hostname oder eine IP-Adresse sein.")
            if cn_l not in dns:
                dns.insert(0, cn_l)
        if not dns and not ips:
            bad("Für Server-Zertifikate ist mindestens ein DNS-Name oder eine IP-Adresse erforderlich")
    cert = issue(ca, pub, cn, dns, ips, body.profile, body.days or ca.default_days)
    row = _store(db, cert, key_pem, body.profile, body.mode, user, body.description.strip(), body.host_id)
    return cert_out(row)


@router.post("/certs/{cid}/renew")
def cert_renew(cid: int, db: Session = Depends(get_db), user: User = Depends(editor)):
    ca = need_ca(db)
    old = db.get(Certificate, cid) or bad("Zertifikat nicht gefunden", 404)
    x = x509.load_pem_x509_certificate(old.cert_pem.encode())
    days = max(1, ((_aware(old.not_after) - _aware(old.not_before)).days)) if old.not_after else ca.default_days
    if old.key_pem:   # neuer Schluessel gleichen Typs
        key = gen_key(old.key_type) if old.key_type in KEY_TYPES else gen_key("ec256")
        pub, key_pem = key.public_key(), pem(key)
    else:             # CSR: gleicher oeffentlicher Schluessel
        pub, key_pem = x.public_key(), None
    cert = issue(ca, pub, old.common_name, list(old.dns_names or []), list(old.ip_addresses or []), old.profile, days)
    row = _store(db, cert, key_pem, old.profile, old.source, user, old.description, old.host_id, renewed_from=old.id)
    return cert_out(row)


@router.post("/certs/{cid}/revoke")
def cert_revoke(cid: int, body: RevokeIn, db: Session = Depends(get_db), _=Depends(editor)):
    c = db.get(Certificate, cid) or bad("Zertifikat nicht gefunden", 404)
    if c.revoked_at:
        bad("Zertifikat ist bereits widerrufen")
    if body.reason not in REASONS:
        bad("Unbekannter Grund")
    c.revoked_at, c.revoke_reason = utcnow(), body.reason
    db.commit()
    return cert_out(c)


@router.delete("/certs/{cid}")
def cert_delete(cid: int, db: Session = Depends(get_db), _=Depends(admin)):
    c = db.get(Certificate, cid) or bad("Zertifikat nicht gefunden", 404)
    if _aware(c.not_after) > utcnow():
        # widerrufene Zertifikate muessen bis zum Ablauf in der Sperrliste bleiben
        bad("Nur abgelaufene Zertifikate können gelöscht werden" if c.revoked_at else
            "Nur abgelaufene Zertifikate können gelöscht werden. Gültige Zertifikate stattdessen widerrufen.")
    db.delete(c)
    db.commit()
    return {"ok": True}


def _fname(c: Certificate) -> str:
    return (re.sub(r"[^A-Za-z0-9._-]+", "_", c.common_name.replace("*", "wildcard")).strip("_") or f"cert-{c.id}")


@router.get("/certs/{cid}/download")
def cert_download(cid: int, fmt: str = "crt", db: Session = Depends(get_db), _=Depends(editor)):
    c = db.get(Certificate, cid) or bad("Zertifikat nicht gefunden", 404)
    ca = need_ca(db)
    fn = _fname(c)
    if fmt == "crt":
        data, name = c.cert_pem, f"{fn}.crt"
    elif fmt == "chain":
        data, name = c.cert_pem.strip() + "\n" + ca.cert_pem.strip() + "\n", f"{fn}.fullchain.pem"
    elif fmt == "key":
        if not c.key_pem:
            bad("Für dieses Zertifikat liegt kein Schlüssel im IPAM (aus CSR erstellt)")
        data, name = c.key_pem, f"{fn}.key"
    elif fmt == "bundle":
        if not c.key_pem:
            bad("Für dieses Zertifikat liegt kein Schlüssel im IPAM (aus CSR erstellt)")
        data, name = c.key_pem.strip() + "\n" + c.cert_pem.strip() + "\n" + ca.cert_pem.strip() + "\n", f"{fn}.pem"
    else:
        bad("Unbekanntes Format")
    return Response(data, media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


def p12_response(cn: str, fname: str, key_pem: str, cert_pem: str, ca_pems: list[str], body: P12In) -> Response:
    key = serialization.load_pem_private_key(key_pem.encode(), None)
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    cas = [x509.load_pem_x509_certificate(p.encode()) for p in ca_pems]
    pw = body.password.encode()
    if body.legacy:
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(50000)
               .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1()).build(pw))
    else:
        enc = serialization.BestAvailableEncryption(pw)
    data = pkcs12.serialize_key_and_certificates(cn.encode()[:64], key, cert, cas, enc)
    return Response(data, media_type="application/x-pkcs12",
                    headers={"Content-Disposition": f'attachment; filename="{fname}.p12"', "Cache-Control": "no-store"})


@router.post("/certs/{cid}/p12")
def cert_p12(cid: int, body: P12In, db: Session = Depends(get_db), _=Depends(editor)):
    c = db.get(Certificate, cid) or bad("Zertifikat nicht gefunden", 404)
    if not c.key_pem:
        bad("Für dieses Zertifikat liegt kein Schlüssel im IPAM (aus CSR erstellt)")
    ca = need_ca(db)
    return p12_response(c.common_name, _fname(c), c.key_pem, c.cert_pem, [ca.cert_pem], body)


# ------------------------------------------------------------------ oeffentlich (HTTP, ohne Anmeldung)
_crl_cache: dict = {}


def current_crl(db: Session) -> Optional[bytes]:
    ca = get_ca(db)
    if not ca:
        return None
    revoked = db.query(Certificate).filter(Certificate.revoked_at.isnot(None)).all()
    key = (ca.id, tuple(sorted((r.serial, str(r.revoked_at)) for r in revoked)))
    hit = _crl_cache.get("crl")
    if hit and hit[0] == key and time.time() - hit[1] < 86400:
        return hit[2]
    data = build_crl(ca, revoked).public_bytes(serialization.Encoding.DER)
    _crl_cache["crl"] = (key, time.time(), data)
    return data


@public.get("/crl.der", include_in_schema=False)
def crl_der(db: Session = Depends(get_db)):
    data = current_crl(db) or bad("Keine CA eingerichtet", 404)
    return Response(data, media_type="application/pkix-crl", headers={"Cache-Control": "max-age=3600"})


@public.get("/crl.pem", include_in_schema=False)
def crl_pem(db: Session = Depends(get_db)):
    data = current_crl(db) or bad("Keine CA eingerichtet", 404)
    crl = x509.load_der_x509_crl(data)
    return Response(crl.public_bytes(serialization.Encoding.PEM), media_type="application/x-pem-file")


@public.get("/ca.crt", include_in_schema=False)
def ca_public(db: Session = Depends(get_db)):
    ca = get_ca(db) or bad("Keine CA eingerichtet", 404)
    c = x509.load_pem_x509_certificate(ca.cert_pem.encode())
    return Response(c.public_bytes(serialization.Encoding.DER), media_type="application/pkix-cert",
                    headers={"Content-Disposition": 'attachment; filename="ca.crt"'})

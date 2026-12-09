"""Eigenes HTTPS-Zertifikat fuer Caddy: Pruefen (per openssl) und Installation ueber ipam-helper."""
import os
import re
import subprocess
from datetime import datetime, timezone

from . import config
from .util import bad

CERT_PATH = "/etc/caddy/tls/cert.pem"
_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
_KEY_RE = re.compile(r"-----BEGIN ((?:RSA |EC |ENCRYPTED )?PRIVATE KEY)-----.+?-----END \1-----", re.S)


def _ossl(*args: str, data: str = "", env: dict | None = None) -> str:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True, text=True, timeout=20,
                       env={**os.environ, **(env or {})})
    if r.returncode:
        raise ValueError((r.stderr.strip().splitlines() or ["openssl-Fehler"])[-1])
    return r.stdout


def _date(s: str) -> str:
    return datetime.strptime(s.strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).isoformat()


def cert_info(pem: str) -> dict:
    out = _ossl("x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate", "-fingerprint", "-sha256",
                "-nameopt", "utf8,sep_comma_plus_space", "-ext", "subjectAltName", data=pem)
    f = {}
    for line in out.splitlines():
        if "=" in line and not line.startswith(" "):
            k, v = line.split("=", 1)
            f[k.strip()] = v.strip()
    sans = re.findall(r"(?:DNS|IP Address):([^,\s]+)", out)
    cn = re.search(r"CN\s*=\s*([^,]+)", f.get("subject", ""))
    not_after = _date(f["notAfter"])
    days = (datetime.fromisoformat(not_after) - datetime.now(timezone.utc)).days
    return {"subject": f.get("subject", ""), "issuer": f.get("issuer", ""), "common_name": cn.group(1).strip() if cn else "",
            "names": sans or ([cn.group(1).strip()] if cn else []), "not_before": _date(f["notBefore"]),
            "not_after": not_after, "days_left": days, "self_signed": f.get("subject") == f.get("issuer"),
            "fingerprint": f.get("sha256 Fingerprint", f.get("SHA256 Fingerprint", ""))}


def prepare(cert_text: str, key_text: str, passphrase: str = "") -> tuple[str, str, dict]:
    """Zerlegt die Eingaben (PEM, auch kombiniert in einem Feld), entschluesselt den Schluessel,
    sortiert die Kette (Serverzertifikat zuerst) und prueft alles. Liefert (chain_pem, key_pem, info)."""
    text = (cert_text or "") + "\n" + (key_text or "")
    if len(text) > 200_000:
        bad("Eingabe zu gross")
    certs = _CERT_RE.findall(text)
    keys = [m.group(0) for m in _KEY_RE.finditer(text)]
    if not certs:
        bad("Kein Zertifikat gefunden. Erwartet wird PEM (-----BEGIN CERTIFICATE-----).")
    if not keys:
        bad("Kein privater Schlüssel gefunden. Erwartet wird PEM (-----BEGIN PRIVATE KEY-----).")
    if len(keys) > 1:
        bad("Mehr als ein privater Schlüssel gefunden")
    key = keys[0]
    try:
        key = _ossl("pkey", "-passin", "env:IPAM_TLS_PW", data=key, env={"IPAM_TLS_PW": passphrase})
    except ValueError:
        if "ENCRYPTED" in keys[0] and not passphrase:
            bad("Der private Schlüssel ist verschlüsselt. Bitte Passphrase angeben.")
        bad("Privater Schlüssel kann nicht gelesen werden" + (" (falsche Passphrase?)" if passphrase or "ENCRYPTED" in keys[0] else ""))
    pub = _ossl("pkey", "-pubout", data=key)
    leaf = None
    for c in certs:
        try:
            if _ossl("x509", "-noout", "-pubkey", data=c) == pub:
                leaf = c
                break
        except ValueError:
            bad("Ein Zertifikat in der Eingabe ist beschädigt")
    if not leaf:
        bad("Der private Schlüssel passt zu keinem der Zertifikate")
    chain = [leaf] + [c for c in certs if c != leaf]
    info = cert_info(leaf)
    now = datetime.now(timezone.utc)
    if datetime.fromisoformat(info["not_after"]) < now:
        bad(f"Das Zertifikat ist abgelaufen (gültig bis {info['not_after'][:10]})")
    if datetime.fromisoformat(info["not_before"]) > now:
        bad(f"Das Zertifikat ist noch nicht gültig (ab {info['not_before'][:10]})")
    if not info["names"]:
        bad("Das Zertifikat enthält keine Namen (SAN/CN)")
    info["chain_length"] = len(chain)
    warnings = []
    if info["self_signed"]:
        warnings.append("Das Zertifikat ist selbstsigniert. Browser zeigen eine Warnung, solange es nicht als vertrauenswürdig importiert ist.")
    elif len(chain) == 1:
        warnings.append("Es wurden keine Zwischenzertifikate mitgeliefert. Manche Clients können die Kette dann nicht prüfen.")
    if info["days_left"] < 14:
        warnings.append(f"Das Zertifikat läuft in {info['days_left']} Tagen ab.")
    info["warnings"] = warnings
    return "\n".join(c.strip() for c in chain) + "\n", key, info


def current() -> dict:
    return _current() | {"ca_available": os.path.exists(os.path.join(config.DATA_DIR, "ca.crt"))}


def _current() -> dict:
    if os.path.exists(CERT_PATH):
        try:
            return {"mode": "custom", "cert": cert_info(open(CERT_PATH).read())}
        except (OSError, ValueError, KeyError) as e:
            return {"mode": "custom", "cert": None, "error": str(e)}
    return {"mode": "internal", "cert": None}

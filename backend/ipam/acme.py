"""Minimaler ACME-Client (RFC 8555) fuer Let's Encrypt mit DNS-01-Challenge.

Der DNS-Anbieter wird ueber PROVIDERS angesprochen. Zugangsdaten (Token) duerfen weder in Fehlermeldungen
noch in Logs auftauchen - die do.de-API erwartet den Token in der URL."""
import base64
import hashlib
import json
import logging
import time
from typing import Callable, Optional

import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# httpx protokolliert auf INFO jede URL inklusive Query-String (= API-Token)
logging.getLogger("httpx").setLevel(logging.WARNING)

DIRECTORIES = {"production": "https://acme-v02.api.letsencrypt.org/directory",
               "staging": "https://acme-staging-v02.api.letsencrypt.org/directory"}
# Oeffentliche Resolver: der eigene BIND ist fuer die Domain evtl. selbst (intern) autoritativ
PUBLIC_RESOLVERS = ["1.1.1.1", "9.9.9.9", "8.8.8.8"]
PROPAGATION_TIMEOUT = 600   # Sekunden, bis der TXT-Eintrag auf allen Nameservern sichtbar sein muss
POLL = 5
SAME_NAME_WAIT = 70         # zweite Pruefung desselben Namens: Let's Encrypt speichert DNS-Antworten bis zu 60 s


class AcmeError(Exception):
    pass


# ------------------------------------------------------------------ DNS-Anbieter
class DomainOffensive:
    """do.de: ein GET-Aufruf setzt bzw. loescht den TXT-Eintrag. Nicht dokumentiert ist, ob mehrere Werte je Name
    moeglich sind; deshalb werden die Namen eines Zertifikats nacheinander geprueft."""
    label = "Domain Offensive (do.de)"
    url = "https://my.do.de/api/letsencrypt"

    def __init__(self, token: str):
        self.token = token

    def _call(self, what: str, **params):
        try:
            r = httpx.get(self.url, params={"token": self.token, **params}, timeout=30)
        except httpx.HTTPError as e:
            raise AcmeError(f"do.de-API nicht erreichbar ({type(e).__name__})") from None
        try:
            d = r.json()
        except ValueError:
            raise AcmeError(f"do.de-API: unerwartete Antwort (HTTP {r.status_code})") from None
        if not isinstance(d, dict) or d.get("success") is not True:
            detail = str(d.get("error") or d.get("message") or "") if isinstance(d, dict) else ""
            detail = detail.replace(self.token, "***")[:200]
            raise AcmeError(f"do.de hat das {what} des TXT-Eintrags {params['domain']} abgelehnt"
                            + (f": {detail}" if detail else "") + ". Stimmt der Token und liegt die Domain in diesem Kundenkonto?")

    def set_txt(self, name: str, value: str):
        self._call("Anlegen", domain=name, value=value)

    def delete_txt(self, name: str):
        self._call("Löschen", domain=name, action="delete")


PROVIDERS = {"dode": DomainOffensive}


# ------------------------------------------------------------------ DNS-Pruefung
def _public_resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = PUBLIC_RESOLVERS
    r.timeout, r.lifetime = 4, 12
    return r


def authoritative_servers(name: str) -> list[str]:
    """IP-Adressen der oeffentlichen Nameserver der Zone, in der name liegt."""
    r = _public_resolver()
    try:
        zone = dns.resolver.zone_for_name(dns.name.from_text(name), resolver=r)
        ips = []
        for ns in r.resolve(zone, "NS"):
            try:
                ips.append(next(iter(r.resolve(ns.target, "A"))).address)
            except dns.exception.DNSException:
                continue
        return ips
    except dns.exception.DNSException as e:
        raise AcmeError(f"Öffentliche Nameserver für {name} nicht ermittelbar ({type(e).__name__})") from None


def txt_values(server: str, name: str) -> Optional[set[str]]:
    """TXT-Werte direkt vom Nameserver; None = keine Antwort."""
    q = dns.message.make_query(name, "TXT")
    try:
        a = dns.query.udp_with_fallback(q, server, timeout=4)[0]
    except (dns.exception.DNSException, OSError):
        return None
    if a.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        return None
    return {b"".join(rd.strings).decode("ascii", "replace")
            for rrset in a.answer if rrset.rdtype == dns.rdatatype.TXT for rd in rrset}


def wait_for_txt(name: str, value: str):
    servers = authoritative_servers(name)
    if not servers:
        raise AcmeError(f"Keine öffentlichen Nameserver für {name} gefunden")
    end = time.monotonic() + PROPAGATION_TIMEOUT
    while True:
        res = [txt_values(s, name) for s in servers]
        answered = [v for v in res if v is not None]
        if answered and all(value in v for v in answered):
            return
        if time.monotonic() > end:
            raise AcmeError(f"Der TXT-Eintrag {name} ist nach {PROPAGATION_TIMEOUT // 60} Minuten nicht auf allen "
                            "Nameservern sichtbar" if answered else
                            f"Die öffentlichen Nameserver für {name} antworten nicht (ist ausgehendes DNS gesperrt?)")
        time.sleep(POLL)


# ------------------------------------------------------------------ ACME
def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def new_account_key() -> str:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _problem(r: httpx.Response) -> dict:
    try:
        d = r.json()
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def explain(p: dict, status: int = 0) -> str:
    kind = str(p.get("type", "")).rsplit(":", 1)[-1]
    text = {"rateLimited": "Limit von Let's Encrypt erreicht", "caa": "Ein CAA-Eintrag verbietet Let's Encrypt die Ausstellung",
            "rejectedIdentifier": "Let's Encrypt stellt für diesen Namen nicht aus",
            "dns": "Let's Encrypt konnte den TXT-Eintrag nicht abfragen",
            "unauthorized": "Let's Encrypt hat die DNS-Prüfung abgelehnt"}.get(kind, "Let's Encrypt meldet einen Fehler")
    details = [str(p.get("detail", ""))] + [str(s.get("detail", "")) for s in p.get("subproblems") or [] if isinstance(s, dict)]
    detail = " / ".join(d for d in details if d)[:600]
    return f"{text}: {detail or kind or f'HTTP {status}'}"


class Client:
    def __init__(self, directory_url: str, account_key_pem: str, verify=True):
        self.key = serialization.load_pem_private_key(account_key_pem.encode(), None)
        self.http = httpx.Client(timeout=30, verify=verify)
        self.nonce = self.kid = None
        self.dir = self._raw("GET", directory_url).json()
        n = self.key.public_key().public_numbers()
        self.jwk = {"crv": "P-256", "kty": "EC", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}
        self.thumbprint = b64(hashlib.sha256(json.dumps(self.jwk, sort_keys=True, separators=(",", ":")).encode()).digest())

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.http.close()

    def _raw(self, method: str, url: str, **kw) -> httpx.Response:
        try:
            r = self.http.request(method, url, **kw)
        except httpx.HTTPError as e:
            raise AcmeError(f"Let's Encrypt nicht erreichbar ({type(e).__name__})") from None
        self.nonce = r.headers.get("replay-nonce")
        if method != "POST" and r.status_code >= 400:
            raise AcmeError(f"Let's Encrypt antwortet mit HTTP {r.status_code}")
        return r

    def post(self, url: str, payload: Optional[dict]) -> httpx.Response:
        """Signierte Anfrage; payload None = POST-as-GET."""
        for attempt in range(4):
            if not self.nonce:
                self._raw("HEAD", self.dir["newNonce"])
            head = {"alg": "ES256", "nonce": self.nonce, "url": url}
            head |= {"kid": self.kid} if self.kid else {"jwk": self.jwk}
            p = b64(json.dumps(head).encode())
            d = "" if payload is None else b64(json.dumps(payload).encode())
            r_, s_ = decode_dss_signature(self.key.sign(f"{p}.{d}".encode(), ec.ECDSA(hashes.SHA256())))
            body = {"protected": p, "payload": d, "signature": b64(r_.to_bytes(32, "big") + s_.to_bytes(32, "big"))}
            r = self._raw("POST", url, content=json.dumps(body), headers={"Content-Type": "application/jose+json"})
            if r.status_code < 400:
                return r
            prob = _problem(r)
            if not str(prob.get("type", "")).endswith(":badNonce") or attempt == 3:
                raise AcmeError(explain(prob, r.status_code))

    def login(self):
        """Konto anlegen; bei bekanntem Schluessel liefert der Server das vorhandene Konto."""
        r = self.post(self.dir["newAccount"], {"termsOfServiceAgreed": True})
        self.kid = r.headers["location"]

    def poll(self, url: str, done: tuple, timeout: int = 180) -> dict:
        end = time.monotonic() + timeout
        while True:
            r = self.post(url, None)
            d = r.json()
            if d.get("status") in done:
                return d
            if time.monotonic() > end:
                raise AcmeError("Let's Encrypt hat nicht rechtzeitig geantwortet")
            ra = r.headers.get("retry-after", "")
            time.sleep(min(max(int(ra), 1), 30) if ra.isdigit() else 3)

    def order(self, names: list[str], cert_key, provider, step: Callable[[str], None]) -> str:
        """Bestellt ein Zertifikat und liefert die Kette als PEM (Serverzertifikat zuerst)."""
        self.login()
        step("Bestellung wird angelegt")
        r = self.post(self.dir["newOrder"], {"identifiers": [{"type": "dns", "value": n} for n in names]})
        order_url, order = r.headers["location"], r.json()
        validated: dict[str, float] = {}
        for url in order["authorizations"]:
            self._authorize(url, provider, step, validated)
        step("Zertifikat wird ausgestellt")
        order = self.poll(order_url, ("ready", "valid", "invalid"))
        if order["status"] == "ready":
            csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False).sign(cert_key, hashes.SHA256())
            self.post(order["finalize"], {"csr": b64(csr.public_bytes(serialization.Encoding.DER))})
            order = self.poll(order_url, ("valid", "invalid"))
        if order["status"] != "valid":
            raise AcmeError(explain(order.get("error") or {}))
        return self.post(order["certificate"], None).text

    def _authorize(self, url: str, provider, step, validated: dict[str, float]):
        az = self.post(url, None).json()
        if az["status"] == "valid":     # kuerzlich bereits geprueft
            return
        base = az["identifier"]["value"]
        shown = ("*." if az.get("wildcard") else "") + base
        ch = next((c for c in az["challenges"] if c["type"] == "dns-01"), None)
        if az["status"] != "pending" or not ch:
            raise AcmeError(f"DNS-Prüfung für {shown} nicht möglich (Status {az['status']})")
        rec = f"_acme-challenge.{base}"
        value = b64(hashlib.sha256(f"{ch['token']}.{self.thumbprint}".encode()).digest())
        step(f"TXT-Eintrag für {shown} wird gesetzt")
        try:
            provider.set_txt(rec, value)
            step(f"Warten, bis {rec} auf den Nameservern sichtbar ist")
            wait_for_txt(rec, value)
            if rec in validated:
                rest = SAME_NAME_WAIT - (time.monotonic() - validated[rec])
                if rest > 0:
                    step(f"Wartezeit vor der Prüfung von {shown} (DNS-Zwischenspeicher)")
                    time.sleep(rest)
            step(f"Let's Encrypt prüft {shown}")
            self.post(ch["url"], {})
            az = self.poll(url, ("valid", "invalid", "deactivated", "expired", "revoked"))
            validated[rec] = time.monotonic()
        finally:
            try:
                provider.delete_txt(rec)
            except AcmeError as e:   # ein uebrig gebliebener Eintrag schadet nicht
                logging.getLogger("ipam.acme").warning("Aufräumen: %s", e)
        if az["status"] != "valid":
            err = next((c.get("error") for c in az["challenges"] if c.get("error")), {}) or {}
            raise AcmeError(f"{shown}: {explain(err)}")

    def revoke(self, cert_pem: str, reason: int):
        self.login()
        der = x509.load_pem_x509_certificate(cert_pem.encode()).public_bytes(serialization.Encoding.DER)
        self.post(self.dir["revokeCert"], {"certificate": b64(der), "reason": reason})


def terms_url(env: str) -> str:
    try:
        r = httpx.get(DIRECTORIES[env], timeout=10)
        return str(r.json()["meta"]["termsOfService"])
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return "https://letsencrypt.org/repository/"

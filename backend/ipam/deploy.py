"""Deployment: schreibt/prueft/aktiviert die Konfiguration von BIND, dnsdist, Kea und Firewall.

Jede Aenderung im Frontend ruft trigger() auf; der Deploy laeuft entprellt im Hintergrund.
"""
import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timezone

from . import bind, config, kea
from .db import session_scope
from .models import Forwarder, Zone
from .util import get_setting, get_settings, set_setting, valid_doh_path, valid_tls_name

log = logging.getLogger("ipam.deploy")
_lock = threading.Lock()
_event: asyncio.Event | None = None
STATUS: dict = {"running": False, "last": None, "components": {}, "pending": False}


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _read(path: str) -> str:
    try:
        return open(path).read()
    except OSError:
        return ""


def helper(*args: str, stdin: str | None = None) -> str:
    r = subprocess.run(config.HELPER + list(args), input=stdin, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or "ipam-helper fehlgeschlagen")
    return r.stdout.strip()


def build_dnsdist(db) -> str:
    """Erzeugt Lua-Code. Alle Werte werden hier noch einmal geprueft (auch Altdaten aus der Datenbank):
    die Datei wird von dnsdist ausgefuehrt, ein eingeschleuster Wert waere Codeausfuehrung."""
    lines = ["-- generiert durch IPAM - nicht manuell bearbeiten",
             f'setLocal("127.0.0.1:{config.DNSDIST_BASE_PORT}")']
    for f in db.query(Forwarder).filter(Forwarder.protocol == "doh").order_by(Forwarder.id).all():
        port = config.DNSDIST_BASE_PORT + int(f.id)
        pool = f"fwd{int(f.id)}"
        fport = int(f.port or 443)
        doh_path = f.doh_path or "/dns-query"
        if not valid_doh_path(doh_path):
            raise ValueError(f"Forwarder {f.id}: ungueltiger DoH-Pfad")
        lines.append("-- " + re.sub(r"[\x00-\x1f\x7f]", " ", f.name or ""))
        lines.append(f'addLocal("127.0.0.1:{port}")')
        for ip in f.servers:
            ip = str(ipaddress.ip_address(ip))
            addr = f"[{ip}]:{fport}" if ":" in ip else f"{ip}:{fport}"
            sni = (f.tls_name or ip).lower()
            if not valid_tls_name(sni):
                raise ValueError(f"Forwarder {f.id}: ungueltiger Zertifikatsname")
            lines.append(
                f'newServer({{address="{addr}", tls="openssl", subjectName="{sni}", dohPath="{doh_path}", '
                f'validateCertificates=true, pool="{pool}", name="{pool}-{ip}"}})')
        lines.append(f'addAction(DSTPortRule({port}), PoolAction("{pool}"))')
    lines.append('setServFailWhenNoServer(true)')
    return "\n".join(lines) + "\n"


def _set(name, ok, msg=""):
    STATUS["components"][name] = {"ok": ok, "message": msg[:2000],
                                  "ts": datetime.now(timezone.utc).isoformat()}


def deploy_now(force: bool = False) -> dict:
    """Synchroner, vollstaendiger Deploy. Thread-sicher."""
    with _lock:
        STATUS["running"] = True
        STATUS["pending"] = False
        t0 = time.time()
        try:
            with session_scope() as db:
                hashes = dict(get_setting(db, "_deploy_hashes", {}) or {})
                s = get_settings(db)

                # 1) Firewall (zusaetzliche Client-Netze, geschuetzte Ports) und Weboberflaeche (Caddy)
                try:
                    extra = sorted(s.get("dns_allowed_extra") or [])
                    web = {"http_port": int(s.get("web_http_port") or 80), "https_port": int(s.get("web_https_port") or 443),
                           "local_only": bool(s.get("web_local_only"))}
                    ports = sorted({53, 853, *(() if web["local_only"] else (web["http_port"], web["https_port"])),
                                    *[int(p) for p in s.get("guard_extra_ports") or []]})
                    if force or hashes.get("nft") != _h(json.dumps([extra, ports])):
                        helper("nft-extra", *extra)
                        helper("nft-ports", *[str(p) for p in ports])
                        hashes["nft"] = _h(json.dumps([extra, ports]))
                    _set("firewall", True, "Freigegebene Netze: intern" + (", " + ", ".join(extra) if extra else "")
                         + "; geschützte Ports: " + ", ".join(map(str, ports)))
                except Exception as e:
                    _set("firewall", False, str(e))
                try:
                    if force or hashes.get("web") != _h(json.dumps(web)):
                        helper("web-config", stdin=json.dumps(web))
                        hashes["web"] = _h(json.dumps(web))
                    where = "nur lokal (Reverse-Proxy)" if web["local_only"] else "alle Adressen"
                    _set("web", True, f"Weboberfläche: Ports {web['http_port']}/{web['https_port']}, {where}")
                except Exception as e:
                    _set("web", False, str(e))

                # 2) dnsdist (DoH-Forwarder) - vor BIND, damit Forwarder bereitstehen
                try:
                    conf = build_dnsdist(db)
                    path = f"{config.DNSDIST_CONF_DIR}/00-ipam.conf"
                    if force or _read(path) != conf:
                        bind.write_file(path, conf, mode=0o640)
                        helper("restart", "dnsdist")
                    _set("dnsdist", True, "Konfiguration aktiv")
                except Exception as e:
                    _set("dnsdist", False, str(e))

                # 3) BIND
                try:
                    created = bind.ensure_zone_files(db)
                    opts, zones = bind.build_options(db), bind.build_zones(db)
                    if s.get("rpz_enabled"):
                        rpz = bind.build_rpz(db)
                        rpz_path = bind.zone_file(config.RPZ_ZONE)
                        old = _read(rpz_path)
                        # Serial-Zeile beim Vergleich ignorieren
                        strip = lambda t: "\n".join(l for l in t.splitlines() if "SOA" not in l)
                        rpz_changed = strip(old) != strip(rpz)
                        if rpz_changed:
                            bind.write_file(rpz_path, rpz, mode=0o664)
                    else:
                        rpz_changed = False
                    o_path, z_path = f"{config.BIND_CONF_DIR}/options.conf", f"{config.BIND_CONF_DIR}/zones.conf"
                    conf_changed = _read(o_path) != opts or _read(z_path) != zones
                    if conf_changed or force:
                        bind.check_config(opts, zones)
                        bind.write_file(o_path, opts)
                        bind.write_file(z_path, zones)
                        bind.rndc("reconfig")
                        time.sleep(0.5)
                    # querylog wird von "rndc reconfig" nicht uebernommen -> Zustand angleichen
                    want_ql = bool(s.get("query_logging"))
                    is_on = "query logging is ON" in bind.rndc("status")
                    if want_ql != is_on:
                        bind.rndc("querylog", "on" if want_ql else "off")
                    if rpz_changed:
                        try:
                            bind.rndc("reload", config.RPZ_ZONE)
                        except Exception:
                            pass
                    # entfernte Zonen aufraeumen
                    known = {f"db.{z.name}" for z in db.query(Zone).filter(Zone.type == "primary")} | {f"db.{config.RPZ_ZONE}"}
                    for fn in os.listdir(config.BIND_ZONE_DIR):
                        base = fn[:-4] if fn.endswith(".jnl") else fn
                        if base.startswith("db.") and base not in known:
                            try:
                                os.unlink(os.path.join(config.BIND_ZONE_DIR, fn))
                            except OSError:
                                pass
                    _set("bind", True, "Konfiguration aktiv" + (f"; neue Zonen: {', '.join(created)}" if created else ""))
                except Exception as e:
                    _set("bind", False, str(e))

                # 4) Records synchronisieren
                try:
                    desired = bind.desired_records(db)
                    total, errors = 0, []
                    for zname, recs in desired.items():
                        for attempt in range(3):
                            try:
                                total += bind.sync_zone(db, zname, recs)["changes"]
                                break
                            except Exception as e:
                                if attempt == 2:
                                    errors.append(f"{zname}: {e}")
                                else:
                                    time.sleep(1)
                    # Veroeffentlichungen geloeschter Zonen vergessen
                    from .models import PublishedRR
                    db.query(PublishedRR).filter(PublishedRR.zone_name.notin_(list(desired) or [""])).delete(
                        synchronize_session=False)
                    if errors:
                        _set("dns_records", False, "; ".join(errors))
                    else:
                        _set("dns_records", True, f"{len(desired)} Zonen synchron, {total} Aenderungen")
                except Exception as e:
                    _set("dns_records", False, str(e))

                # 5) Kea
                for svc, builder, label in (("dhcp4", kea.build_dhcp4, "kea_dhcp4"),
                                            ("dhcp6", kea.build_dhcp6, "kea_dhcp6"),
                                            ("d2", kea.build_d2, "kea_ddns")):
                    try:
                        cfg = builder(db)
                        h = _h(json.dumps(cfg, sort_keys=True))
                        if force or hashes.get(svc) != h:
                            kea.push(svc, cfg)
                            hashes[svc] = h
                        key = "subnet4" if svc == "dhcp4" else "subnet6" if svc == "dhcp6" else None
                        msg = f"{len(cfg[next(iter(cfg))][key])} Subnetze aktiv" if key else "Konfiguration aktiv"
                        _set(label, True, msg)
                    except Exception as e:
                        hashes.pop(svc, None)
                        _set(label, False, str(e))

                set_setting(db, "_deploy_hashes", hashes)
        except Exception as e:
            log.exception("Deploy fehlgeschlagen")
            _set("deploy", False, str(e))
        finally:
            STATUS["running"] = False
            STATUS["last"] = datetime.now(timezone.utc).isoformat()
            STATUS["duration"] = round(time.time() - t0, 2)
        return STATUS


def trigger():
    """Fordert einen Deploy an (entprellt)."""
    STATUS["pending"] = True
    if _event is not None:
        _event.set()


async def worker():
    global _event
    _event = asyncio.Event()
    await asyncio.to_thread(deploy_now, True)   # beim Start alles einmal sicherstellen
    while True:
        try:
            await asyncio.wait_for(_event.wait(), timeout=60)
        except asyncio.TimeoutError:
            # Selbstheilung: fehlgeschlagene Komponenten (z.B. Dienst beim Booten noch nicht bereit) erneut ausrollen
            if not any(not c.get("ok") for c in STATUS["components"].values()):
                continue
            log.info("Wiederhole Deploy wegen fehlerhafter Komponenten")
            try:
                await asyncio.to_thread(deploy_now, True)
            except Exception:
                log.exception("Deploy-Worker")
            continue
        await asyncio.sleep(1.0)
        _event.clear()
        try:
            await asyncio.to_thread(deploy_now)
        except Exception:
            log.exception("Deploy-Worker")

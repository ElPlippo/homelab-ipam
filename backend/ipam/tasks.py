"""Hintergrundaufgaben: Query-Log einlesen, Discovery, Blocklisten-Refresh, Backups."""
import asyncio
import gzip
import ipaddress
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timedelta, timezone

from . import config, deploy
from .db import session_scope
from .models import Discovered, Network, QueryLog, RpzHit, RpzList
from .util import get_settings

log = logging.getLogger("ipam.tasks")

# 2026-11-23T12:00:00.123+01:00 client @0x7f.. 192.168.1.5#5353 (example.com): query: example.com IN A +E(0)K (192.0.2.53)
Q_RE = re.compile(r"^(\S+) client @\S+ ([0-9a-fA-F:.]+)#\d+ \(([^)]*)\): (?:view \S+: )?query: (\S+) IN (\S+) ")
R_RE = re.compile(r"^(\S+) client @\S+ ([0-9a-fA-F:.]+)#\d+ \(([^)]*)\): (?:view \S+: )?rpz (\S+) (\S+) rewrite (\S+?)/")


def _ts(iso: str) -> float:
    try:
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return time.time()


class Tailer:
    def __init__(self, path):
        self.path, self.inode, self.pos = path, None, 0

    def read(self) -> list[str]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []
        if st.st_ino != self.inode or st.st_size < self.pos:
            first = self.inode is None
            self.inode = st.st_ino
            # beim allerersten Start nur das Ende lesen
            self.pos = max(0, st.st_size - 2_000_000) if first else 0
        if st.st_size == self.pos:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.pos)
            data = f.read(20_000_000)
        last_nl = data.rfind(b"\n")
        if last_nl < 0:
            return []
        self.pos += last_nl + 1
        return data[: last_nl + 1].decode("utf-8", errors="replace").splitlines()


async def querylog_loop():
    qt, rt = Tailer(config.QUERY_LOG), Tailer(config.RPZ_LOG)
    last_cleanup = 0.0
    while True:
        try:
            def work():
                nonlocal last_cleanup
                q_rows, r_rows = [], []
                for line in qt.read():
                    m = Q_RE.match(line)
                    if m:
                        q_rows.append({"ts": _ts(m.group(1)), "client": m.group(2), "qname": m.group(4).lower().rstrip("."),
                                       "qtype": m.group(5)})
                for line in rt.read():
                    m = R_RE.match(line)
                    if m:
                        r_rows.append({"ts": _ts(m.group(1)), "client": m.group(2), "qname": m.group(3).lower().rstrip("."),
                                       "policy": m.group(5)})
                with session_scope() as db:
                    if q_rows:
                        db.bulk_insert_mappings(QueryLog, q_rows)
                    if r_rows:
                        db.bulk_insert_mappings(RpzHit, r_rows)
                    if time.time() - last_cleanup > 3600:
                        days = int(get_settings(db).get("querylog_retention_days") or 7)
                        cut = time.time() - days * 86400
                        db.query(QueryLog).filter(QueryLog.ts < cut).delete()
                        db.query(RpzHit).filter(RpzHit.ts < cut).delete()
                        last_cleanup = time.time()
            await asyncio.to_thread(work)
        except Exception:
            log.exception("Query-Log")
        await asyncio.sleep(5)


# ------------------------------------------------------------------ Discovery
def neighbours() -> dict[str, str]:
    out = {}
    try:
        res = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return out
    for line in res.splitlines():
        p = line.split()
        if "lladdr" in p and p[-1] not in ("FAILED", "INCOMPLETE"):
            out[p[0]] = p[p.index("lladdr") + 1].lower()
    return out


def discover_network(net_id: int) -> dict:
    with session_scope() as db:
        net = db.get(Network, net_id)
        if not net:
            return {"found": 0}
        n = ipaddress.ip_network(net.cidr)
        alive: set[str] = set()
        if n.version == 4:
            if n.prefixlen < 20:
                raise ValueError("Discovery ist nur fuer Netze bis /20 moeglich")
            r = subprocess.run(["fping", "-a", "-q", "-r", "1", "-t", "250", "-i", "5", "-g", net.cidr],
                               capture_output=True, text=True, timeout=600)
            alive |= {l.strip() for l in r.stdout.splitlines() if l.strip()}
        else:
            # IPv6: alle Knoten per Multicast anpingen (nur direkt angeschlossene Netze)
            for iface in os.listdir("/sys/class/net"):
                if iface == "lo":
                    continue
                subprocess.run(["ping", "-6", "-c", "2", "-w", "3", f"ff02::1%{iface}"], capture_output=True, timeout=10)
        neigh = neighbours()
        for ip, mac in neigh.items():
            try:
                if ipaddress.ip_address(ip.split("%")[0]) in n:
                    alive.add(ip.split("%")[0])
            except ValueError:
                pass
        now = datetime.now(timezone.utc)
        for ip in alive:
            d = db.query(Discovered).filter(Discovered.ip == ip).first()
            if d:
                d.last_seen = now
                d.network_id = net.id
                d.mac = neigh.get(ip) or d.mac
            else:
                db.add(Discovered(network_id=net.id, ip=ip, mac=neigh.get(ip), first_seen=now, last_seen=now))
        net.last_discovery = now
        return {"found": len(alive)}


async def discovery_loop():
    await asyncio.sleep(30)
    while True:
        try:
            with session_scope() as db:
                interval = int(get_settings(db).get("discovery_interval_min") or 60)
                due = []
                for n in db.query(Network).filter(Network.discovery_enabled.is_(True)).all():
                    last = n.last_discovery
                    if last and last.tzinfo is None:
                        last = last.replace(tzinfo=timezone.utc)
                    if not last or datetime.now(timezone.utc) - last > timedelta(minutes=interval):
                        due.append(n.id)
            for nid in due:
                try:
                    await asyncio.to_thread(discover_network, nid)
                except Exception as e:
                    log.warning("Discovery %s: %s", nid, e)
        except Exception:
            log.exception("Discovery-Loop")
        await asyncio.sleep(60)


# ------------------------------------------------------------------ Blocklisten
async def rpz_loop():
    from .rpz import refresh_list
    await asyncio.sleep(20)
    while True:
        try:
            changed = False
            with session_scope() as db:
                for lst in db.query(RpzList).filter(RpzList.enabled.is_(True)).all():
                    last = lst.last_update
                    if last and last.tzinfo is None:
                        last = last.replace(tzinfo=timezone.utc)
                    if not last or datetime.now(timezone.utc) - last > timedelta(hours=lst.refresh_hours or 24) \
                            or not os.path.exists(f"{config.RPZ_CACHE_DIR}/list-{lst.id}.txt"):
                        await asyncio.to_thread(refresh_list, db, lst)
                        changed = True
            if changed:
                deploy.trigger()
        except Exception:
            log.exception("RPZ-Loop")
        await asyncio.sleep(600)


# ------------------------------------------------------------------ Backups
def create_backup(tag: str = "auto") -> str:
    os.makedirs(config.BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    tmp = f"{config.BACKUP_DIR}/.tmp-{stamp}.db"
    src = sqlite3.connect(config.DB_PATH)
    dst = sqlite3.connect(tmp)
    with dst:
        src.backup(dst)
    src.close()
    dst.close()
    out = f"{config.BACKUP_DIR}/ipam-{stamp}-{tag}.db.gz"
    with open(tmp, "rb") as fi, gzip.open(out, "wb") as fo:
        shutil.copyfileobj(fi, fo)
    os.unlink(tmp)
    return os.path.basename(out)


def prune_backups(keep: int):
    files = sorted(f for f in os.listdir(config.BACKUP_DIR) if f.endswith("-auto.db.gz"))
    for f in files[:-keep] if keep > 0 else []:
        os.unlink(os.path.join(config.BACKUP_DIR, f))


async def backup_loop():
    while True:
        try:
            with session_scope() as db:
                s = get_settings(db)
            hour, keep = int(s.get("backup_hour", 3)), int(s.get("backup_keep", 14))
            today = datetime.now().strftime("%Y%m%d")
            have = any(f.startswith(f"ipam-{today}") and f.endswith("-auto.db.gz")
                       for f in os.listdir(config.BACKUP_DIR)) if os.path.isdir(config.BACKUP_DIR) else False
            if not have and datetime.now().hour >= hour:
                await asyncio.to_thread(create_backup, "auto")
                await asyncio.to_thread(prune_backups, keep)
        except Exception:
            log.exception("Backup-Loop")
        await asyncio.sleep(900)

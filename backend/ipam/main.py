"""FastAPI-Anwendung: API + Auslieferung des Vue-Frontends + Hintergrundaufgaben."""
import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import config, deploy, tasks
from .api_dhcp import router as dhcp_router
from .api_dns import router as dns_router
from .api_ipam import router as ipam_router
from .api_le import renew_loop, reset_running, router as le_router
from .api_pki import public as pki_public, router as pki_router
from .api_system import router as system_router
from .db import init_db

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")


def first_run_defaults():
    """Beim allerersten Start: Hauptinterface und dessen IPv4 aus der Standardroute uebernehmen."""
    import json
    import subprocess
    from .db import session_scope
    from .models import Setting
    from .util import set_setting
    with session_scope() as db:
        if db.get(Setting, "dns_listen_v4") is not None:
            return
        try:
            r = json.loads(subprocess.run(["ip", "-j", "-4", "route", "get", "1.1.1.1"], capture_output=True,
                                          text=True, timeout=5).stdout)[0]
            dev, src = r.get("dev"), r.get("prefsrc")
        except Exception:
            dev = src = None
        set_setting(db, "dns_listen_v4", ["127.0.0.1"] + ([src] if src else []))
        if dev:
            set_setting(db, "dhcp_interfaces4", [dev])
            set_setting(db, "dhcp_interfaces6", [dev])
        try:   # Ports der Weboberflaeche aus der Installation (install.sh / Docker-Umgebung)
            web = json.load(open("/etc/caddy/ipam-web.json"))
            set_setting(db, "web_http_port", int(web.get("http_port", 80)))
            set_setting(db, "web_https_port", int(web.get("https_port", 443)))
            set_setting(db, "web_local_only", bool(web.get("local_only", False)))
        except (OSError, ValueError):
            pass
        logging.getLogger("ipam").info("Erststart: Interface %s, Adresse %s", dev, src)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    first_run_defaults()
    reset_running()
    bg = [asyncio.create_task(c()) for c in (deploy.worker, tasks.querylog_loop, tasks.discovery_loop,
                                             tasks.rpz_loop, tasks.backup_loop, renew_loop)]
    yield
    for t in bg:
        t.cancel()


app = FastAPI(title="Homelab IPAM", version="1.0.0", lifespan=lifespan,
              docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json",
              description="REST-API des Homelab-DDI. Authentifizierung per `Authorization: Bearer <token>`.")
for r in (ipam_router, dns_router, dhcp_router, system_router, le_router, pki_router, pki_public):
    app.include_router(r)


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    logging.getLogger("ipam").exception("Unbehandelter Fehler")
    return JSONResponse({"detail": f"Interner Fehler: {exc}"}, status_code=500)


if os.path.isdir(config.FRONTEND_DIST):
    app.mount("/assets", StaticFiles(directory=f"{config.FRONTEND_DIST}/assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        if path.startswith("api/"):
            return JSONResponse({"detail": "Nicht gefunden"}, status_code=404)
        f = os.path.join(config.FRONTEND_DIST, path)
        if path and os.path.isfile(f) and os.path.realpath(f).startswith(config.FRONTEND_DIST):
            return FileResponse(f)
        return FileResponse(f"{config.FRONTEND_DIST}/index.html", headers={"Cache-Control": "no-cache"})

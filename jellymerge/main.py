"""FastAPI application factory, security headers, lifespan, and static SPA mount."""

from __future__ import annotations

import asyncio
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from jellymerge import __version__
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.routes import auth, jellyfin, jobs, peer, seerr, settings as settings_route, storage, swarm, sync
from jellymerge.security import NodeIdentity, NonceCache, SecretBox, SlidingWindowRateLimiter
from jellymerge.services.health import health_loop
from jellymerge.services.jobs import JobStore

STATIC_DIR = Path(__file__).parent / "static"


def _ensure_local_node(db: Database, settings: Settings, identity: NodeIdentity) -> str:
    local_id = db.get_meta("local_node_id")
    now = int(time.time())
    if not local_id:
        local_id = str(uuid.uuid4())
        db.set_meta("local_node_id", local_id)
        db.execute(
            """INSERT INTO nodes
               (id, name, url, public_key_b64, cert_fingerprint, role, jellyfin_mode,
                network_mode, is_local, can_admin_swarm, can_write_default, can_see_origin_default,
                status, last_seen, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, 'admin', 'standalone', 'overlay', 1, 1, 1, 1, 'online', ?, ?, ?)""",
            (local_id, settings.node_name, settings.public_url, identity.public_key_b64,
             identity.fingerprint, now, now, now),
        )
    return local_id


def create_app(settings: Settings | None = None, enable_background_health: bool = True) -> FastAPI:
    cfg = settings or Settings()
    cfg.ensure_dirs()
    db = Database(cfg.db_path)
    secret_box = SecretBox.load_or_create(cfg.master_key, cfg.master_key_path)
    identity = NodeIdentity.load_or_create(cfg.node_key_path)
    _ensure_local_node(db, cfg, identity)
    settings_route.apply_persisted_settings(db, cfg)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop_ev = asyncio.Event()
        task = None
        if enable_background_health:
            task = asyncio.create_task(
                health_loop(db, cfg, stop_ev, identity=identity, secret_box=secret_box, jobs=app.state.jobs)
            )
        try:
            yield
        finally:
            stop_ev.set()
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            db.close()

    app = FastAPI(
        title="Jellymerge",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.secret_box = secret_box
    app.state.identity = identity
    app.state.nonce_cache = NonceCache()
    app.state.jobs = JobStore()
    app.state.login_limiter = SlidingWindowRateLimiter(
        max_attempts=cfg.login_rate_limit_max,
        window_seconds=cfg.login_rate_limit_window,
    )

    if cfg.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )
        return resp

    def _build_id() -> str:
        import os
        build = os.getenv("JELLYMERGE_BUILD", "local")
        if build.startswith("edge-") and len(build) > 12:
            build = build[:12]
        return build

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "build": _build_id(), "node": cfg.node_name}

    app.include_router(auth.router)
    app.include_router(swarm.router)
    app.include_router(storage.router)
    app.include_router(jellyfin.router)
    app.include_router(seerr.router)
    app.include_router(sync.router)
    app.include_router(peer.router)
    app.include_router(jobs.router)
    app.include_router(settings_route.router)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.middleware("http")
        async def static_no_cache(request: Request, call_next):
            resp = await call_next(request)
            if request.url.path == "/" or request.url.path.startswith("/static/"):
                resp.headers["Cache-Control"] = "no-store, must-revalidate"
            return resp

        def _render_index() -> HTMLResponse:
            bid = _build_id()
            html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
            html = html.replace('href="/static/styles.css"', f'href="/static/styles.css?v={bid}"')
            html = html.replace('src="/static/app.js"', f'src="/static/app.js?v={bid}"')
            return HTMLResponse(html, headers={"Cache-Control": "no-store, must-revalidate"})

        @app.get("/")
        def index():
            return _render_index()

    @app.exception_handler(404)
    async def not_found_handler(request: Request, exc):
        if request.url.path.startswith(("/api/", "/webdav/")):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        index_file = STATIC_DIR / "index.html"
        if index_file.is_file():
            return _render_index()
        return JSONResponse({"detail": "Not found"}, status_code=404)

    return app

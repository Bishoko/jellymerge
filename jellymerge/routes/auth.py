"""First-boot setup, login/logout, session info, and local Web UI user management."""

from __future__ import annotations

import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import CreateUserRequest, LoginRequest, SetupRequest
from jellymerge.permissions import get_current_session, get_db, require_role
from jellymerge.security import (
    SlidingWindowRateLimiter,
    generate_token,
    hash_password,
    hash_token,
    validate_http_url,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        key="jm_session",
        value=token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )


@router.get("/status")
def auth_status(request: Request, db: Database = Depends(get_db)) -> dict:
    has_admin = db.fetchone("SELECT 1 FROM users LIMIT 1") is not None
    authenticated = False
    user = None
    csrf = None
    tok = request.cookies.get("jm_session")
    if tok:
        row = db.fetchone(
            """SELECT s.csrf_token, s.expires_at, u.id, u.username, u.role, u.disabled
               FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash=?""",
            (hash_token(tok),),
        )
        if row and not row["disabled"] and row["expires_at"] >= int(time.time()):
            authenticated = True
            csrf = row["csrf_token"]
            user = {"id": row["id"], "username": row["username"], "role": row["role"]}
    import os
    from jellymerge import __version__
    build = os.getenv("JELLYMERGE_BUILD", "local")
    if build.startswith("edge-") and len(build) > 12:
        build = build[:12]
    return {
        "initialized": has_admin,
        "authenticated": authenticated,
        "user": user,
        "csrf_token": csrf,
        "node_name": request.app.state.settings.node_name,
        "node_id": db.get_meta("local_node_id"),
        "version": __version__,
        "build": build,
    }


@router.post("/setup")
def first_boot_setup(payload: SetupRequest, request: Request, response: Response, db: Database = Depends(get_db)) -> dict:
    if db.fetchone("SELECT 1 FROM users LIMIT 1") is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Instance already initialized")

    settings: Settings = request.app.state.settings
    now = int(time.time())
    uid = str(uuid.uuid4())
    pub_url = settings.public_url
    if payload.public_url:
        try:
            pub_url = validate_http_url(payload.public_url, allow_private=settings.allow_private_peer_urls)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    db.execute(
        "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, 'admin', ?)",
        (uid, payload.username.strip(), hash_password(payload.password), now),
    )

    local_node_id = db.get_meta("local_node_id")
    if local_node_id:
        db.execute(
            "UPDATE nodes SET name=?, url=?, role='admin', can_admin_swarm=1, updated_at=? WHERE id=?",
            (payload.node_name.strip(), pub_url, now, local_node_id),
        )
        settings.node_name = payload.node_name.strip()
        settings.public_url = pub_url

    token = generate_token(32)
    csrf = generate_token(24)
    db.execute(
        """INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at, ip, user_agent)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (hash_token(token), uid, csrf, now, now + settings.session_ttl_seconds,
         _client_ip(request), (request.headers.get("user-agent") or "")[:200]),
    )
    _set_session_cookie(response, token, settings)
    log_event(db, "user", uid, "auth.setup", local_node_id, _client_ip(request), True, {"username": payload.username})
    return {
        "user": {"id": uid, "username": payload.username.strip(), "role": "admin"},
        "csrf_token": csrf,
        "node_id": local_node_id,
    }


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Database = Depends(get_db)) -> dict:
    ip = _client_ip(request)
    limiter: SlidingWindowRateLimiter = request.app.state.login_limiter
    key_ip = f"ip:{ip}"
    key_user = f"user:{payload.username.strip().lower()}"
    for k in (key_ip, key_user):
        ok, retry = limiter.allow(k)
        if not ok:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts",
                headers={"Retry-After": str(retry)},
            )

    row = db.fetchone(
        "SELECT * FROM users WHERE LOWER(username)=LOWER(?)",
        (payload.username.strip(),),
    )
    if not row or row["disabled"] or not verify_password(payload.password, row["password_hash"]):
        limiter.record_failure(key_ip)
        limiter.record_failure(key_user)
        log_event(db, "user", None, "auth.login_failed", payload.username, ip, False)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    limiter.reset(key_ip)
    limiter.reset(key_user)
    settings: Settings = request.app.state.settings
    now = int(time.time())
    token = generate_token(32)
    csrf = generate_token(24)
    db.execute(
        """INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at, ip, user_agent)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (hash_token(token), row["id"], csrf, now, now + settings.session_ttl_seconds,
         ip, (request.headers.get("user-agent") or "")[:200]),
    )
    _set_session_cookie(response, token, settings)
    log_event(db, "user", row["id"], "auth.login", row["username"], ip, True)
    return {
        "user": {"id": row["id"], "username": row["username"], "role": row["role"]},
        "csrf_token": csrf,
    }


@router.post("/logout")
def logout(request: Request, response: Response, sess: dict = Depends(get_current_session), db: Database = Depends(get_db)) -> dict:
    db.execute("DELETE FROM sessions WHERE token_hash=?", (sess["token_hash"],))
    response.delete_cookie("jm_session", path="/")
    log_event(db, "user", sess["user_id"], "auth.logout", sess["username"], _client_ip(request), True)
    return {"ok": True}


@router.get("/users")
def list_users(sess: dict = Depends(require_role("admin")), db: Database = Depends(get_db)) -> list[dict]:
    rows = db.fetchall("SELECT id, username, role, created_at, disabled FROM users ORDER BY created_at")
    return [dict(r) for r in rows]


@router.post("/users")
def create_user(
    payload: CreateUserRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    if db.fetchone("SELECT 1 FROM users WHERE LOWER(username)=LOWER(?)", (payload.username.strip(),)):
        raise HTTPException(status_code=409, detail="Username already exists")
    uid = str(uuid.uuid4())
    now = int(time.time())
    db.execute(
        "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
        (uid, payload.username.strip(), hash_password(payload.password), payload.role, now),
    )
    log_event(db, "user", sess["user_id"], "user.create", payload.username, _client_ip(request), True, {"role": payload.role})
    return {"id": uid, "username": payload.username.strip(), "role": payload.role}

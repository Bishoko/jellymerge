"""Seerr (Jellyseerr/Overseerr/Seerr) bridge routes."""

from __future__ import annotations

import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import IntegrationRequest, SeerrForwardRequest
from jellymerge.permissions import get_current_session, get_db, require_role
from jellymerge.security import SecretBox, validate_http_url
from jellymerge.services.seerr_client import seerr_create_request, seerr_health, seerr_search

router = APIRouter(prefix="/api/seerr", tags=["seerr"])


@router.get("")
def get_seerr(sess: dict = Depends(get_current_session), db: Database = Depends(get_db)) -> dict:
    row = db.fetchone("SELECT kind, url, enabled, status, last_checked, last_error, updated_at FROM integrations WHERE kind='seerr'")
    if not row:
        return {"configured": False}
    d = dict(row)
    d["configured"] = True
    d["api_key_set"] = True
    return d


@router.put("")
async def configure_seerr(
    payload: IntegrationRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    settings: Settings = request.app.state.settings
    box: SecretBox = request.app.state.secret_box
    try:
        url = validate_http_url(payload.url, allow_private=settings.allow_private_peer_urls)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    now = int(time.time())
    status = "unknown"
    last_error = None
    info = None
    try:
        info = await seerr_health(url, payload.api_key)
        status = "online"
    except Exception as exc:
        status = "offline"
        last_error = str(exc)[:200]

    db.execute(
        """INSERT INTO integrations (kind, url, api_key_enc, enabled, status, last_checked, last_error, updated_at)
           VALUES ('seerr', ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(kind) DO UPDATE SET
             url=excluded.url, api_key_enc=excluded.api_key_enc, enabled=excluded.enabled,
             status=excluded.status, last_checked=excluded.last_checked, last_error=excluded.last_error,
             updated_at=excluded.updated_at""",
        (url, box.encrypt(payload.api_key), int(payload.enabled), status, now, last_error, now),
    )
    log_event(db, "user", sess["user_id"], "seerr.configure", url,
              request.client.host if request.client else None, True, {"status": status})
    return {"configured": True, "url": url, "status": status, "info": info, "last_error": last_error}


@router.get("/search")
async def search_seerr(
    q: str = Query(..., min_length=1, max_length=120),
    request: Request = None,
    sess: dict = Depends(get_current_session),
    db: Database = Depends(get_db),
) -> list[dict]:
    row = db.fetchone("SELECT * FROM integrations WHERE kind='seerr' AND enabled=1")
    if not row:
        raise HTTPException(status_code=404, detail="Seerr is not configured on this node")
    box: SecretBox = request.app.state.secret_box
    try:
        return await seerr_search(row["url"], box.decrypt(row["api_key_enc"]), q)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Seerr unavailable: {exc}")


@router.get("/requests")
def list_requests(sess: dict = Depends(get_current_session), db: Database = Depends(get_db)) -> list[dict]:
    return [dict(r) for r in db.fetchall("SELECT * FROM seerr_requests ORDER BY created_at DESC LIMIT 100")]


@router.post("/requests")
async def submit_request(
    payload: SeerrForwardRequest,
    request: Request,
    sess: dict = Depends(require_role("operator")),
    db: Database = Depends(get_db),
) -> dict:
    rid = str(uuid.uuid4())
    now = int(time.time())
    local = db.fetchone("SELECT id FROM nodes WHERE is_local=1")
    row = db.fetchone("SELECT * FROM integrations WHERE kind='seerr' AND enabled=1")
    status = "pending"
    ext_id = None
    last_err = None
    if row:
        box: SecretBox = request.app.state.secret_box
        try:
            res = await seerr_create_request(row["url"], box.decrypt(row["api_key_enc"]), payload.media_type, payload.tmdb_id)
            status = "forwarded"
            ext_id = str(res.get("id", ""))
        except Exception as exc:
            status = "failed"
            last_err = str(exc)[:200]
    db.execute(
        """INSERT INTO seerr_requests
           (id, requested_by_node_id, requested_by_user, media_type, tmdb_id, title,
            target_node_id, status, external_id, last_error, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (rid, local["id"], payload.requested_by_user or sess["username"], payload.media_type,
         payload.tmdb_id, payload.title, payload.target_node_id, status, ext_id, last_err, now, now),
    )
    log_event(db, "user", sess["user_id"], "seerr.request", f"{payload.media_type}:{payload.tmdb_id}",
              request.client.host if request.client else None, status != "failed", {"title": payload.title, "status": status})
    return {"id": rid, "status": status, "external_id": ext_id, "last_error": last_err}

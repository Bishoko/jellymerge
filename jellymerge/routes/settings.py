"""Node settings management, redacted config export, password change, and guarded resets."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import ChangePasswordRequest, ResetRequest, UpdateSettingsRequest
from jellymerge.permissions import get_current_session, get_db, require_role
from jellymerge.security import hash_password, validate_http_url, verify_password

router = APIRouter(prefix="/api/settings", tags=["settings"])

PERSISTED_META_KEY = "runtime_settings_json"
EDITABLE_KEYS = (
    "node_name",
    "public_url",
    "cookie_secure",
    "allow_private_peer_urls",
    "session_ttl_seconds",
    "stream_token_ttl_seconds",
    "strm_auto_refresh_enabled",
    "strm_refresh_interval_hours",
    "strm_token_ttl_seconds",
    "invite_ttl_seconds",
    "health_interval_seconds",
    "auto_sync_enabled",
    "auto_sync_interval_seconds",
    "peer_clock_skew_seconds",
)


def apply_persisted_settings(db: Database, settings: Settings) -> None:
    """Apply saved UI settings from SQLite meta table onto runtime Settings on startup."""
    raw = db.get_meta(PERSISTED_META_KEY)
    if not raw:
        return
    try:
        data = json.loads(raw)
    except Exception:
        return
    for key in EDITABLE_KEYS:
        if key in data and data[key] is not None:
            setattr(settings, key, data[key])


def _serialize_settings(db: Database, settings: Settings) -> dict:
    return {
        "node_name": settings.node_name,
        "public_url": settings.public_url,
        "port": settings.port,
        "cookie_secure": settings.cookie_secure,
        "allow_private_peer_urls": settings.allow_private_peer_urls,
        "session_ttl_seconds": settings.session_ttl_seconds,
        "stream_token_ttl_seconds": settings.stream_token_ttl_seconds,
        "strm_auto_refresh_enabled": settings.strm_auto_refresh_enabled,
        "strm_refresh_interval_hours": settings.strm_refresh_interval_hours,
        "strm_token_ttl_seconds": settings.strm_token_ttl_seconds,
        "last_strm_refresh_ts": int(db.get_meta("last_strm_refresh_ts") or "0") or None,
        "invite_ttl_seconds": settings.invite_ttl_seconds,
        "health_interval_seconds": settings.health_interval_seconds,
        "auto_sync_enabled": settings.auto_sync_enabled,
        "auto_sync_interval_seconds": settings.auto_sync_interval_seconds,
        "last_auto_sync_ts": int(db.get_meta("last_auto_sync_ts") or "0") or None,
        "last_auto_sync_summary": db.get_meta("last_auto_sync_summary") or None,
        "peer_clock_skew_seconds": settings.peer_clock_skew_seconds,
        "strm_dir": str(settings.strm_dir),
        "data_dir": str(settings.data_dir),
        "tls_enabled": bool(settings.tls_cert and settings.tls_key),
        "mtls_enabled": bool(settings.tls_cert and settings.tls_key and settings.tls_ca),
        "node_id": db.get_meta("local_node_id"),
    }


def _backup_control_db(db: Database, backup_dir: Path, label: str) -> str:
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    dest = backup_dir / f"{label}-{ts}.db"
    src = sqlite3.connect(str(db.path))
    out = sqlite3.connect(str(dest))
    try:
        src.backup(out)
    finally:
        out.close()
        src.close()
    return str(dest)


@router.get("")
def get_settings(
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    return _serialize_settings(db, request.app.state.settings)


@router.put("")
def update_settings(
    payload: UpdateSettingsRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    settings: Settings = request.app.state.settings
    changes = payload.model_dump(exclude_none=True)
    if "public_url" in changes:
        try:
            allow_priv = changes.get("allow_private_peer_urls", settings.allow_private_peer_urls)
            changes["public_url"] = validate_http_url(changes["public_url"], allow_private=allow_priv)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    if "node_name" in changes:
        changes["node_name"] = changes["node_name"].strip()

    for key, val in changes.items():
        setattr(settings, key, val)

    persisted = {k: getattr(settings, k) for k in EDITABLE_KEYS}
    db.set_meta(PERSISTED_META_KEY, json.dumps(persisted))

    local_id = db.get_meta("local_node_id")
    if local_id and ("node_name" in changes or "public_url" in changes):
        db.execute(
            "UPDATE nodes SET name=?, url=?, updated_at=? WHERE id=?",
            (settings.node_name, settings.public_url, int(time.time()), local_id),
        )

    log_event(
        db, "user", sess["user_id"], "settings.update", local_id,
        request.client.host if request.client else None, True, changes,
    )
    return _serialize_settings(db, settings)


@router.get("/export")
def export_config(
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    """Export non-secret node configuration snapshot (no passwords, keys, or API tokens)."""
    settings: Settings = request.app.state.settings
    nodes = [
        {
            "id": r["id"],
            "name": r["name"],
            "url": r["url"],
            "role": r["role"],
            "jellyfin_mode": r["jellyfin_mode"],
            "network_mode": r["network_mode"],
            "is_local": bool(r["is_local"]),
            "can_admin_swarm": bool(r["can_admin_swarm"]),
            "can_write_default": bool(r["can_write_default"]),
            "can_see_origin_default": bool(r["can_see_origin_default"]),
            "fingerprint": r["cert_fingerprint"],
        }
        for r in db.fetchall("SELECT * FROM nodes ORDER BY is_local DESC, created_at ASC")
    ]
    shares = [
        {
            "name": r["name"],
            "virtual_root": r["virtual_root"],
            "media_type": r["media_type"],
            "read_only_default": bool(r["read_only_default"]),
            "hide_origin_default": bool(r["hide_origin_default"]),
            "quota_bytes": r["quota_bytes"],
            "enabled": bool(r["enabled"]),
        }
        for r in db.fetchall("SELECT * FROM shares ORDER BY created_at ASC")
    ]
    integrations = [
        {"kind": r["kind"], "url": r["url"], "enabled": bool(r["enabled"])}
        for r in db.fetchall("SELECT kind, url, enabled FROM integrations")
    ]
    log_event(db, "user", sess["user_id"], "settings.export", None,
              request.client.host if request.client else None, True)
    return {
        "exported_at": int(time.time()),
        "settings": _serialize_settings(db, settings),
        "nodes": nodes,
        "shares": shares,
        "integrations": integrations,
    }


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    sess: dict = Depends(get_current_session),
    db: Database = Depends(get_db),
) -> dict:
    user = db.fetchone("SELECT * FROM users WHERE id=?", (sess["user_id"],))
    if not user or not verify_password(payload.current_password, user["password_hash"]):
        log_event(db, "user", sess["user_id"], "auth.password_change_failed", sess["username"],
                  request.client.host if request.client else None, False)
        raise HTTPException(status_code=403, detail="Current password is incorrect")

    db.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(payload.new_password), sess["user_id"]))
    revoked = 0
    if payload.revoke_other_sessions:
        cur = db.execute(
            "DELETE FROM sessions WHERE user_id=? AND token_hash != ?",
            (sess["user_id"], sess["token_hash"]),
        )
        revoked = cur.rowcount
    log_event(db, "user", sess["user_id"], "auth.password_changed", sess["username"],
              request.client.host if request.client else None, True, {"revoked_sessions": revoked})
    return {"ok": True, "revoked_other_sessions": revoked}


@router.post("/reset")
def reset_node(
    payload: ResetRequest,
    request: Request,
    response: Response,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    if payload.confirm != "RESET":
        raise HTTPException(status_code=400, detail='Confirmation string must equal "RESET"')

    settings: Settings = request.app.state.settings
    ip = request.client.host if request.client else None
    result: dict = {"scope": payload.scope, "backup": None}

    if payload.scope == "config":
        defaults = Settings()
        db.execute("DELETE FROM meta WHERE key=?", (PERSISTED_META_KEY,))
        for k in EDITABLE_KEYS:
            setattr(settings, k, getattr(defaults, k))
        local_id = db.get_meta("local_node_id")
        if local_id:
            db.execute(
                "UPDATE nodes SET name=?, url=?, updated_at=? WHERE id=?",
                (settings.node_name, settings.public_url, int(time.time()), local_id),
            )
        result["settings"] = _serialize_settings(db, settings)

    elif payload.scope == "sessions":
        cur = db.execute("DELETE FROM sessions WHERE token_hash != ?", (sess["token_hash"],))
        result["revoked_sessions"] = cur.rowcount

    elif payload.scope == "strm":
        removed = 0
        base = os.path.realpath(str(settings.strm_dir))
        if os.path.isdir(base):
            for root, dirs, files in os.walk(base, topdown=False):
                for fn in files:
                    if fn.endswith(".strm"):
                        fp = os.path.join(root, fn)
                        if os.path.commonpath([base, os.path.realpath(fp)]) == base:
                            os.unlink(fp)
                            removed += 1
                for dn in dirs:
                    dp = os.path.join(root, dn)
                    try:
                        os.rmdir(dp)
                    except OSError:
                        pass
        result["removed_strm_files"] = removed

    elif payload.scope == "integrations":
        result["backup"] = _backup_control_db(db, settings.backup_dir, "jellymerge-pre-reset-integrations")
        db.execute("DELETE FROM integrations")
        db.execute("DELETE FROM seerr_requests")

    elif payload.scope == "full":
        result["backup"] = _backup_control_db(db, settings.backup_dir, "jellymerge-pre-full-reset")
        defaults = Settings()
        db.execute("DELETE FROM meta WHERE key=?", (PERSISTED_META_KEY,))
        for k in EDITABLE_KEYS:
            setattr(settings, k, getattr(defaults, k))
        db.execute("DELETE FROM share_acls")
        db.execute("DELETE FROM catalog_items")
        db.execute("DELETE FROM shares")
        db.execute("DELETE FROM sync_rules")
        db.execute("DELETE FROM seerr_requests")
        db.execute("DELETE FROM invites")
        db.execute("DELETE FROM integrations")
        db.execute("DELETE FROM nodes WHERE is_local=0")
        local_id = db.get_meta("local_node_id")
        if local_id:
            db.execute(
                "UPDATE nodes SET name=?, url=?, updated_at=? WHERE id=?",
                (settings.node_name, settings.public_url, int(time.time()), local_id),
            )
        if payload.delete_users:
            db.execute("DELETE FROM sessions")
            db.execute("DELETE FROM users")
            response.delete_cookie("jm_session", path="/")
            result["reinit_required"] = True

    log_event(db, "user", sess["user_id"], f"settings.reset_{payload.scope}", None, ip, True,
              {"backup": result["backup"], "delete_users": payload.delete_users})
    return result

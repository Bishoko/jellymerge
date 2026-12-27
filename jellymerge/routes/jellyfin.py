"""Jellyfin local connector & offline DB merge routes."""

from __future__ import annotations

import os
import time

from fastapi import APIRouter, Depends, HTTPException, Request

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import BackupNodeDbRequest, IntegrationRequest, MergeLocalUsersRequest, OfflineMergeRequest
from jellymerge.permissions import get_current_session, get_db, require_role
from jellymerge.security import NodeIdentity, SecretBox, safe_resolve_under, validate_http_url
from jellymerge.services.health import _signer_node_id
from jellymerge.services.jf_merge import _backup_sqlite, merge_jellyfin_dbs, merge_same_db_users
from jellymerge.services.jf_sync import jf_health

router = APIRouter(prefix="/api/jellyfin", tags=["jellyfin"])


@router.get("")
def get_jellyfin(sess: dict = Depends(get_current_session), db: Database = Depends(get_db)) -> dict:
    row = db.fetchone("SELECT kind, url, db_path, playback_db_path, avatars_path, enabled, status, last_checked, last_error, updated_at FROM integrations WHERE kind='jellyfin'")
    if not row:
        return {"configured": False}
    d = dict(row)
    d["configured"] = True
    # API key is intentionally NEVER returned
    d["api_key_set"] = True
    return d


@router.put("")
async def configure_jellyfin(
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
        info = await jf_health(url, payload.api_key)
        status = "online"
    except Exception as exc:
        status = "offline"
        last_error = str(exc)[:200]

    db.execute(
        """INSERT INTO integrations (kind, url, api_key_enc, db_path, playback_db_path, avatars_path,
                                     enabled, status, last_checked, last_error, updated_at)
           VALUES ('jellyfin', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(kind) DO UPDATE SET
             url=excluded.url, api_key_enc=excluded.api_key_enc, db_path=excluded.db_path,
             playback_db_path=excluded.playback_db_path, avatars_path=excluded.avatars_path,
             enabled=excluded.enabled, status=excluded.status, last_checked=excluded.last_checked,
             last_error=excluded.last_error, updated_at=excluded.updated_at""",
        (url, box.encrypt(payload.api_key), payload.db_path, payload.playback_db_path,
         payload.avatars_path, int(payload.enabled), status, now, last_error, now),
    )
    log_event(db, "user", sess["user_id"], "jellyfin.configure", url,
              request.client.host if request.client else None, True, {"status": status})
    return {"configured": True, "url": url, "status": status, "info": info, "last_error": last_error}


@router.post("/merge")
def run_offline_merge(
    payload: OfflineMergeRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    """Offline Jellyfin DB merger: always supports dry-run and takes an automatic backup before apply."""
    if not os.path.isfile(payload.src_db):
        raise HTTPException(status_code=400, detail="src_db does not exist")
    if not os.path.isfile(payload.dst_db):
        raise HTTPException(status_code=400, detail="dst_db does not exist")

    pmaps = []
    for pm in payload.path_maps:
        if "=" not in pm:
            raise HTTPException(status_code=400, detail=f"Invalid path_map '{pm}', expected OLD=NEW")
        old, new = pm.split("=", 1)
        pmaps.append((old, new))

    settings: Settings = request.app.state.settings
    try:
        report = merge_jellyfin_dbs(
            src_db=payload.src_db,
            dst_db=payload.dst_db,
            backup_dir=settings.backup_dir,
            src_playback_db=payload.src_playback_db,
            dst_playback_db=payload.dst_playback_db,
            src_avatars=payload.src_avatars,
            dst_avatars=payload.dst_avatars,
            path_maps=pmaps,
            user_map=payload.user_map,
            ignore_accents=payload.ignore_accents,
            apply=payload.apply,
        )
    except ValueError as exc:
        log_event(db, "user", sess["user_id"], "jellyfin.merge_aborted", payload.dst_db,
                  request.client.host if request.client else None, False, str(exc))
        raise HTTPException(status_code=409, detail=str(exc))

    log_event(db, "user", sess["user_id"], "jellyfin.merge_apply" if payload.apply else "jellyfin.merge_dry_run",
              payload.dst_db, request.client.host if request.client else None, True,
              {"new_users": len(report["users"]["new"]), "userdata": report["userdata"]})
    return report


@router.post("/merge-users")
def run_same_db_user_merge(
    payload: MergeLocalUsersRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    """Merge two user accounts inside the same Jellyfin DB (with backup & dry-run)."""
    if not os.path.isfile(payload.db_path):
        raise HTTPException(status_code=400, detail="db_path does not exist")
    settings: Settings = request.app.state.settings
    try:
        report = merge_same_db_users(
            db_path=payload.db_path,
            src_username=payload.src_username,
            dst_username=payload.dst_username,
            backup_dir=settings.backup_dir,
            playback_db_path=payload.playback_db_path,
            delete_source=payload.delete_source,
            ignore_accents=payload.ignore_accents,
            apply=payload.apply,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    log_event(
        db, "user", sess["user_id"],
        "jellyfin.user_merge_apply" if payload.apply else "jellyfin.user_merge_dry_run",
        f"{payload.src_username}->{payload.dst_username}",
        request.client.host if request.client else None, True,
        {"userdata": report["userdata"], "activity_logs": report["activity_logs_moved"]},
    )
    return report


@router.post("/backup")
async def backup_node_jellyfin_db(
    payload: BackupNodeDbRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    """Back up a node's Jellyfin DB (+ optional playback_reporting.db) into /data/backups/."""
    import httpx

    settings: Settings = request.app.state.settings
    jobs = request.app.state.jobs
    node = (
        db.fetchone("SELECT * FROM nodes WHERE id=? AND revoked=0", (payload.node_id,))
        if payload.node_id
        else db.fetchone("SELECT * FROM nodes WHERE is_local=1")
    )
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")

    safe_name = "".join(c if c.isalnum() or c in "-_" else "-" for c in node["name"].lower()).strip("-") or node["id"][:8]
    ts = time.strftime("%Y%m%d-%H%M%S")
    job = jobs.create("backup", f"Backing up Jellyfin DB ({node['name']})", total=2 if payload.include_playback else 1, message="Starting backup...")

    try:
        if node["is_local"]:
            integ = db.fetchone("SELECT * FROM integrations WHERE kind='jellyfin'")
            if not integ or not integ["db_path"] or not os.path.isfile(integ["db_path"]):
                raise HTTPException(
                    status_code=400,
                    detail="Configure local Jellyfin DB Path first (and mount it into the container, e.g. /jf-data/jellyfin.db)",
                )
            jobs.update(job.id, current=0, message="Snapshotting local jellyfin.db...")
            out_db = _backup_sqlite(integ["db_path"], settings.backup_dir, f"jellyfin-{safe_name}")
            out_pb = None
            if payload.include_playback and integ["playback_db_path"] and os.path.isfile(integ["playback_db_path"]):
                jobs.update(job.id, current=1, message="Snapshotting local playback_reporting.db...")
                out_pb = _backup_sqlite(integ["playback_db_path"], settings.backup_dir, f"playback-{safe_name}")
        else:
            identity: NodeIdentity = request.app.state.identity
            my_id = _signer_node_id(db, node["id"])
            peer_path = "/api/peer/jellyfin-backup"
            settings.backup_dir.mkdir(parents=True, exist_ok=True)
            out_db = str(safe_resolve_under(settings.backup_dir, f"jellyfin-{safe_name}-{ts}.db"))
            out_pb = None

            async with httpx.AsyncClient(timeout=httpx.Timeout(connect=10.0, read=180.0, write=10.0, pool=10.0)) as client:
                jobs.update(job.id, current=0, message=f"Pulling jellyfin.db from {node['name']}...")
                hdrs = identity.sign_request("GET", peer_path, b"", my_id)
                async with client.stream("GET", f"{node['url'].rstrip('/')}{peer_path}?kind=jellyfin", headers=hdrs) as resp:
                    if resp.status_code != 200:
                        detail = (await resp.aread()).decode("utf-8", "ignore")[:240]
                        raise HTTPException(status_code=502 if resp.status_code >= 500 else resp.status_code,
                                            detail=f"Peer backup failed: {detail}")
                    with open(out_db, "wb") as f:
                        async for chunk in resp.aiter_bytes(1024 * 256):
                            f.write(chunk)

                if payload.include_playback:
                    jobs.update(job.id, current=1, message=f"Pulling playback_reporting.db from {node['name']}...")
                    hdrs2 = identity.sign_request("GET", peer_path, b"", my_id)
                    async with client.stream("GET", f"{node['url'].rstrip('/')}{peer_path}?kind=playback", headers=hdrs2) as resp2:
                        if resp2.status_code == 200:
                            out_pb = str(safe_resolve_under(settings.backup_dir, f"playback-{safe_name}-{ts}.db"))
                            with open(out_pb, "wb") as f:
                                async for chunk in resp2.aiter_bytes(1024 * 256):
                                    f.write(chunk)

        size_bytes = os.path.getsize(out_db)
        res = {
            "node_id": node["id"],
            "node_name": node["name"],
            "db_path": out_db,
            "playback_db_path": out_pb,
            "size_bytes": size_bytes,
            "job_id": job.id,
        }
        jobs.finish(job.id, res, f"Backed up {node['name']} ({round(size_bytes / 1048576, 1)} MB)")
        log_event(db, "user", sess["user_id"], "jellyfin.backup_node", node["id"],
                  request.client.host if request.client else None, True,
                  {"db_path": out_db, "size_bytes": size_bytes})
        return res
    except Exception as exc:
        jobs.fail(job.id, str(exc))
        raise

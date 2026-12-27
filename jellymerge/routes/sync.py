""".strm materialization and API-based watch-state sync routes."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import StrmSyncRequest
from jellymerge.permissions import get_db, require_role
from jellymerge.security import SecretBox
from jellymerge.services.jf_sync import jf_export_watch_states, jf_import_watch_states
from jellymerge.services.strm import materialize_strm_files

router = APIRouter(prefix="/api/sync", tags=["sync"])


@router.post("/strm")
def generate_strm(
    payload: StrmSyncRequest,
    request: Request,
    sess: dict = Depends(require_role("operator")),
    db: Database = Depends(get_db),
) -> dict:
    settings: Settings = request.app.state.settings
    box: SecretBox = request.app.state.secret_box
    jobs = request.app.state.jobs
    target = Path(payload.target_dir) if payload.target_dir else settings.strm_dir
    job = jobs.create("strm", "Generating .strm files", total=1, message="Preparing catalog...")
    try:
        res = materialize_strm_files(
            db=db,
            secret_box=box,
            public_base_url=settings.public_url,
            target_dir=target,
            share_id=payload.share_id,
            stream_mode=payload.stream_mode,
            token_ttl_seconds=payload.token_ttl_seconds,
            progress_cb=jobs.progress_cb(job.id),
        )
        jobs.finish(job.id, res, f"Wrote {res['written']} .strm files ({res.get('failed', 0)} failed)")
    except Exception as exc:
        jobs.fail(job.id, str(exc))
        raise
    log_event(db, "user", sess["user_id"], "sync.strm", str(target),
              request.client.host if request.client else None, True, res)
    return {**res, "job_id": job.id}


@router.post("/watch-state/export")
async def export_watch_state(
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    jf = db.fetchone("SELECT * FROM integrations WHERE kind='jellyfin' AND enabled=1")
    if not jf:
        raise HTTPException(status_code=404, detail="Local Jellyfin not configured")
    box: SecretBox = request.app.state.secret_box
    try:
        recs = await jf_export_watch_states(jf["url"], box.decrypt(jf["api_key_enc"]))
        return {"count": len(recs), "records": recs}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Jellyfin export failed: {exc}")


@router.post("/watch-state/import")
async def import_watch_state(
    records: list[dict],
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    jf = db.fetchone("SELECT * FROM integrations WHERE kind='jellyfin' AND enabled=1")
    if not jf:
        raise HTTPException(status_code=404, detail="Local Jellyfin not configured")
    box: SecretBox = request.app.state.secret_box
    try:
        res = await jf_import_watch_states(jf["url"], box.decrypt(jf["api_key_enc"]), records)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Jellyfin import failed: {exc}")
    log_event(db, "user", sess["user_id"], "sync.watch_state_import", None,
              request.client.host if request.client else None, True, res)
    return res

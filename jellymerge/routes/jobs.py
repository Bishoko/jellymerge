"""Routes for polling active and recent background jobs (progress bars)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request

from jellymerge.permissions import get_current_session

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


@router.get("")
def list_jobs(
    request: Request,
    limit: int = 15,
    sess: dict = Depends(get_current_session),
) -> list[dict]:
    lim = max(1, min(limit, 50))
    return request.app.state.jobs.list(lim)


@router.get("/{job_id}")
def get_job(
    job_id: str,
    request: Request,
    sess: dict = Depends(get_current_session),
) -> dict:
    job = request.app.state.jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return job

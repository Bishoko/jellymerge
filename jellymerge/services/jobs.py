"""Lightweight in-memory background job tracker for live Web UI progress bars."""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Callable


@dataclass
class Job:
    id: str
    kind: str
    label: str
    status: str = "running"  # running | done | error
    current: int = 0
    total: int = 0
    message: str = "Starting..."
    result: dict | None = None
    error: str | None = None
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["percent"] = int(round((self.current / self.total) * 100)) if self.total > 0 else (100 if self.status == "done" else 0)
        return d


class JobStore:
    """Thread-safe bounded store of running and recent background jobs."""

    def __init__(self, max_history: int = 25) -> None:
        self._lock = threading.RLock()
        self._jobs: dict[str, Job] = {}
        self._order: list[str] = []
        self._max = max_history

    def create(self, kind: str, label: str, total: int = 0, message: str = "Starting...") -> Job:
        job = Job(id=str(uuid.uuid4()), kind=kind, label=label, total=total, message=message)
        with self._lock:
            self._jobs[job.id] = job
            self._order.append(job.id)
            while len(self._order) > self._max:
                old_id = self._order.pop(0)
                if self._jobs.get(old_id) and self._jobs[old_id].status == "running":
                    self._order.append(old_id)
                    break
                self._jobs.pop(old_id, None)
        return job

    def update(
        self,
        job_id: str,
        *,
        current: int | None = None,
        total: int | None = None,
        message: str | None = None,
    ) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            if current is not None:
                job.current = current
            if total is not None:
                job.total = total
            if message is not None:
                job.message = message

    def finish(self, job_id: str, result: dict | None = None, message: str | None = None) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job.status = "done"
            job.finished_at = time.time()
            if job.total > 0:
                job.current = job.total
            job.result = result
            if message is not None:
                job.message = message

    def fail(self, job_id: str, error: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job.status = "error"
            job.finished_at = time.time()
            job.error = error[:300]
            job.message = f"Failed: {error[:120]}"

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            j = self._jobs.get(job_id)
            return j.to_dict() if j else None

    def list(self, limit: int = 15) -> list[dict]:
        with self._lock:
            ids = list(reversed(self._order[-limit:]))
            return [self._jobs[i].to_dict() for i in ids if i in self._jobs]

    def progress_cb(self, job_id: str) -> Callable[[int, int, str], None]:
        def _cb(current: int, total: int, message: str) -> None:
            self.update(job_id, current=current, total=total, message=message)
        return _cb

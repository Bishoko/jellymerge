"""Structured security audit logger."""

from __future__ import annotations

import json
import time

from jellymerge.db import Database


def log_event(
    db: Database,
    actor_type: str,
    actor_id: str | None,
    action: str,
    target: str | None = None,
    ip: str | None = None,
    ok: bool = True,
    detail: dict | str | None = None,
) -> None:
    detail_str = json.dumps(detail) if isinstance(detail, dict) else (detail or None)
    db.execute(
        """INSERT INTO audit_log (ts, actor_type, actor_id, action, target, ip, ok, detail)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (int(time.time()), actor_type, actor_id, action, target, ip, 1 if ok else 0, detail_str),
    )

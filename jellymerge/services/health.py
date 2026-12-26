"""Background peer health monitor with circuit-breaker tolerance.

If a peer node disconnects or crashes, only its shares are flagged degraded/offline —
the rest of the swarm, local Jellyfin, Web UI, and Seerr stay 100% online.
"""

from __future__ import annotations

import asyncio
import logging
import time

import httpx

from jellymerge.config import Settings
from jellymerge.db import Database

log = logging.getLogger("jellymerge.health")


async def check_peer_once(db: Database, node_row, timeout_s: float = 5.0) -> str:
    url = node_row["url"].rstrip("/") + "/api/health"
    now = int(time.time())
    try:
        async with httpx.AsyncClient(timeout=timeout_s, verify=True) as client:
            resp = await client.get(url)
        if resp.status_code == 200:
            db.execute(
                "UPDATE nodes SET status='online', last_seen=?, last_error=NULL, updated_at=? WHERE id=?",
                (now, now, node_row["id"]),
            )
            return "online"
        db.execute(
            "UPDATE nodes SET status='degraded', last_error=?, updated_at=? WHERE id=?",
            (f"HTTP {resp.status_code}", now, node_row["id"]),
        )
        return "degraded"
    except Exception as exc:
        db.execute(
            "UPDATE nodes SET status='offline', last_error=?, updated_at=? WHERE id=?",
            (str(exc)[:200], now, node_row["id"]),
        )
        # Mark catalog items from offline node unavailable (do NOT delete them or their .strm!)
        db.execute(
            "UPDATE catalog_items SET available=0 WHERE node_id=?",
            (node_row["id"],),
        )
        return "offline"


async def health_loop(db: Database, settings: Settings, stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        peers = db.fetchall("SELECT * FROM nodes WHERE is_local=0 AND revoked=0")
        if peers:
            await asyncio.gather(*(check_peer_once(db, p) for p in peers), return_exceptions=True)
        # Also mark local node online and purge expired sessions
        now = int(time.time())
        db.execute("UPDATE nodes SET status='online', last_seen=?, updated_at=? WHERE is_local=1 AND revoked=0", (now, now))
        db.purge_expired_sessions()
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(5, settings.health_interval_seconds))
        except asyncio.TimeoutError:
            continue

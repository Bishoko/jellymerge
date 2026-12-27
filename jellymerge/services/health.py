"""Background peer health monitor and catalog sync with circuit-breaker tolerance.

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
from jellymerge.security import NodeIdentity

log = logging.getLogger("jellymerge.health")


def _signer_node_id(db: Database, peer_id: str) -> str:
    """Use the ID assigned to us by the peer during join, or fall back to our local_node_id."""
    return db.get_meta(f"my_id_at_{peer_id}") or db.get_meta("local_node_id") or ""


async def check_peer_once(db: Database, node_row, timeout_s: float = 5.0) -> str:
    url = node_row["url"].rstrip("/") + "/api/health"
    now = int(time.time())
    was_offline = node_row["status"] in ("offline", "degraded")
    try:
        async with httpx.AsyncClient(timeout=timeout_s, verify=True) as client:
            resp = await client.get(url)
        if resp.status_code == 200:
            remote_name = None
            try:
                body = resp.json()
                if isinstance(body, dict) and body.get("node"):
                    remote_name = str(body["node"]).strip()[:80]
            except Exception:
                remote_name = None
            if remote_name and remote_name != node_row["name"]:
                db.execute(
                    "UPDATE nodes SET name=?, status='online', last_seen=?, last_error=NULL, updated_at=? WHERE id=?",
                    (remote_name, now, now, node_row["id"]),
                )
            else:
                db.execute(
                    "UPDATE nodes SET status='online', last_seen=?, last_error=NULL, updated_at=? WHERE id=?",
                    (now, now, node_row["id"]),
                )
            # Recover catalog availability immediately when a peer comes back online
            if was_offline:
                db.execute(
                    "UPDATE catalog_items SET available=1 WHERE node_id=?",
                    (node_row["id"],),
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


def apply_remote_catalog(db: Database, peer_id: str, payload: dict) -> dict:
    """Upsert shares and catalog items received from a peer without destroying local shares."""
    now = int(time.time())
    shares = payload.get("shares") or []
    items = payload.get("items") or []
    seen_share_ids = set()
    synced_shares = 0

    for s in shares:
        sid = s.get("id")
        if not sid:
            continue
        seen_share_ids.add(sid)
        # Ensure unique share name if colliding with another node's share
        base_name = s.get("name") or f"remote-{sid[:6]}"
        conflict = db.fetchone("SELECT id FROM shares WHERE name=? AND id!=?", (base_name, sid))
        share_name = f"{base_name}-{peer_id[:6]}" if conflict else base_name
        existing = db.fetchone("SELECT id, node_id FROM shares WHERE id=?", (sid,))
        if existing and existing["node_id"] != peer_id:
            continue
        if existing:
            db.execute(
                """UPDATE shares SET name=?, virtual_root=?, media_type=?, read_only_default=?,
                          hide_origin_default=?, quota_bytes=?, enabled=1, updated_at=?
                   WHERE id=? AND node_id=?""",
                (
                    share_name,
                    s.get("virtual_root") or base_name,
                    s.get("media_type") or "mixed",
                    int(bool(s.get("read_only_default", True))),
                    int(bool(s.get("hide_origin_default", True))),
                    s.get("quota_bytes"),
                    now,
                    sid,
                    peer_id,
                ),
            )
        else:
            db.execute(
                """INSERT INTO shares
                   (id, node_id, name, virtual_root, media_type, local_path, read_only_default,
                    hide_origin_default, quota_bytes, enabled, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, 1, ?, ?)""",
                (
                    sid,
                    peer_id,
                    share_name,
                    s.get("virtual_root") or base_name,
                    s.get("media_type") or "mixed",
                    int(bool(s.get("read_only_default", True))),
                    int(bool(s.get("hide_origin_default", True))),
                    s.get("quota_bytes"),
                    now,
                    now,
                ),
            )
        synced_shares += 1

    # Track brand-new items so we can materialize .strm files for them immediately
    new_item_ids: list[str] = []
    # Batch all item upserts inside one transaction for huge speed on 5k+ catalogs
    seen_item_ids = set()
    synced_items = 0
    with db._lock:
        existing_map = {
            (r["share_id"], r["rel_path"]): r["id"]
            for r in db._con.execute("SELECT id, share_id, rel_path FROM catalog_items WHERE node_id=?", (peer_id,))
        }
        to_update = []
        to_insert = []
        for it in items:
            iid = it.get("id")
            sid = it.get("share_id")
            if not iid or not sid or sid not in seen_share_ids:
                continue
            rel_path = it.get("rel_path") or it.get("virtual_path") or iid
            vpath = it.get("virtual_path") or rel_path
            key = (sid, rel_path)
            if key in existing_map:
                ex_id = existing_map[key]
                seen_item_ids.add(ex_id)
                to_update.append((vpath, it.get("media_type") or "mixed", int(it.get("size_bytes") or 0),
                                  int(it.get("mtime") or 0), int(bool(it.get("available", True))), now, ex_id))
            else:
                seen_item_ids.add(iid)
                new_item_ids.append(iid)
                to_insert.append((iid, sid, peer_id, vpath, rel_path, it.get("media_type") or "mixed",
                                  int(it.get("size_bytes") or 0), int(it.get("mtime") or 0),
                                  int(bool(it.get("available", True))), now))
            synced_items += 1
        if to_update:
            db._con.executemany(
                """UPDATE catalog_items
                   SET virtual_path=?, media_type=?, size_bytes=?, mtime=?, available=?, last_indexed_at=?
                   WHERE id=?""",
                to_update,
            )
        if to_insert:
            db._con.executemany(
                """INSERT INTO catalog_items
                   (id, share_id, node_id, virtual_path, rel_path, media_type, size_bytes, mtime, available, last_indexed_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                to_insert,
            )
        stale_ids = [(r_id,) for r_id in existing_map.values() if r_id not in seen_item_ids]
        if stale_ids:
            db._con.executemany("UPDATE catalog_items SET available=0 WHERE id=?", stale_ids)
        db._con.commit()
    # If the peer just responded with items, ensure it's marked online
    if synced_shares > 0:
        db.execute("UPDATE nodes SET status='online', last_seen=?, last_error=NULL WHERE id=?", (now, peer_id))

    return {"shares": synced_shares, "items": synced_items, "new_items": len(new_item_ids), "new_item_ids": new_item_ids}


async def sync_peer_catalog_once(
    db: Database,
    identity: NodeIdentity,
    node_row,
    timeout_s: float = 15.0,
    request_remote_reindex: bool = False,
    secret_box=None,
    settings: Settings | None = None,
) -> dict:
    my_id = _signer_node_id(db, node_row["id"])
    try:
        async with httpx.AsyncClient(timeout=timeout_s, verify=True) as client:
            # Optionally ask the origin peer to re-index its local shares first (best-effort)
            if request_remote_reindex:
                rpath = "/api/peer/reindex"
                rhdrs = identity.sign_request("POST", rpath, b"", my_id)
                try:
                    await client.post(node_row["url"].rstrip("/") + rpath, headers=rhdrs, timeout=30.0)
                except Exception:
                    pass
            path = "/api/peer/catalog"
            headers = identity.sign_request("GET", path, b"", my_id)
            resp = await client.get(node_row["url"].rstrip("/") + path, headers=headers)
        if resp.status_code != 200:
            return {"status": "error", "error": f"HTTP {resp.status_code}: {resp.text[:160]}"}
        res = apply_remote_catalog(db, node_row["id"], resp.json())
        # Immediately generate .strm files for newly discovered items if .strm library is active
        if res.get("new_item_ids") and secret_box is not None and settings is not None:
            if db.get_meta("last_strm_refresh_ts"):
                from jellymerge.services.strm import materialize_new_strm_items
                written = materialize_new_strm_items(
                    db, secret_box, settings.public_url, settings.strm_dir,
                    res["new_item_ids"], token_ttl_seconds=settings.strm_token_ttl_seconds,
                )
                res["strm_added"] = written
        res.pop("new_item_ids", None)
        return {"status": "ok", **res}
    except Exception as exc:
        return {"status": "offline", "error": str(exc)[:200]}


def _reindex_all_local_shares(db: Database) -> dict:
    from jellymerge.services.strm import index_local_share
    shares = db.fetchall(
        "SELECT s.* FROM shares s JOIN nodes n ON n.id=s.node_id WHERE s.enabled=1 AND n.is_local=1"
    )
    out = {}
    for s in shares:
        out[s["name"]] = index_local_share(db, s)
    return out


async def run_auto_sync_cycle(
    db: Database,
    settings: Settings,
    identity: NodeIdentity | None = None,
    secret_box=None,
    jobs=None,
    statuses: list | None = None,
    peers: list | None = None,
) -> dict:
    """One full automated cycle: local re-index -> peer pull -> new .strm -> Jellyfin scan."""
    local_res = await asyncio.to_thread(_reindex_all_local_shares, db)
    local_added = sum(int(v.get("added", 0)) for v in local_res.values() if isinstance(v, dict))

    peer_new = 0
    strm_added = 0
    if identity is not None:
        all_peers = peers if peers is not None else db.fetchall("SELECT * FROM nodes WHERE is_local=0 AND revoked=0")
        if statuses is not None:
            online_peers = [p for p, st in zip(all_peers, statuses) if st == "online"]
        else:
            online_peers = [p for p in all_peers if p["status"] == "online"]
        if online_peers:
            results = await asyncio.gather(
                *(
                    sync_peer_catalog_once(
                        db, identity, p, secret_box=secret_box, settings=settings
                    )
                    for p in online_peers
                ),
                return_exceptions=True,
            )
            for r in results:
                if isinstance(r, dict):
                    peer_new += int(r.get("new_items", 0))
                    strm_added += int(r.get("strm_added", 0))

    jf_refreshed = False
    if (local_added > 0 or strm_added > 0) and secret_box is not None:
        jf = db.fetchone("SELECT * FROM integrations WHERE kind='jellyfin' AND enabled=1")
        if jf:
            from jellymerge.services.jf_sync import jf_trigger_library_refresh
            try:
                api_key = secret_box.decrypt(jf["api_key_enc"])
                jf_refreshed = await jf_trigger_library_refresh(jf["url"], api_key)
            except Exception as exc:
                log.warning("Auto Jellyfin refresh failed: %s", exc)

    now = int(time.time())
    summary = f"local +{local_added}, peers +{peer_new}, .strm +{strm_added}" + (", JF refreshed" if jf_refreshed else "")
    db.set_meta("last_auto_sync_ts", str(now))
    db.set_meta("last_auto_sync_summary", summary)
    if jobs is not None and (local_added > 0 or peer_new > 0 or strm_added > 0):
        j = jobs.create("sync_peers", "Auto-sync detected new media", total=1, message=summary)
        jobs.finish(j.id, {"local_added": local_added, "peer_new": peer_new, "strm_added": strm_added, "jf_refreshed": jf_refreshed}, summary)
    return {"local_added": local_added, "peer_new": peer_new, "strm_added": strm_added, "jf_refreshed": jf_refreshed, "summary": summary}


async def health_loop(
    db: Database,
    settings: Settings,
    stop_event: asyncio.Event,
    identity: NodeIdentity | None = None,
    secret_box=None,
    jobs=None,
) -> None:
    tick = 0
    last_sync_mono = 0.0
    while not stop_event.is_set():
        peers = db.fetchall("SELECT * FROM nodes WHERE is_local=0 AND revoked=0")
        statuses = None
        if peers:
            statuses = await asyncio.gather(*(check_peer_once(db, p) for p in peers), return_exceptions=True)

        mono_now = time.monotonic()
        if settings.auto_sync_enabled and (mono_now - last_sync_mono) >= max(15, settings.auto_sync_interval_seconds):
            try:
                await run_auto_sync_cycle(
                    db, settings, identity=identity, secret_box=secret_box, jobs=jobs,
                    statuses=statuses, peers=peers,
                )
            except Exception as exc:
                log.warning("Auto-sync cycle failed: %s", exc)
            last_sync_mono = mono_now

        # Rotate .strm HMAC tokens automatically well before they expire
        if secret_box is not None and tick % 10 == 0:
            from jellymerge.services.strm import maybe_auto_refresh_strm
            try:
                await asyncio.to_thread(
                    maybe_auto_refresh_strm,
                    db,
                    secret_box,
                    settings.public_url,
                    settings.strm_dir,
                    enabled=settings.strm_auto_refresh_enabled,
                    interval_hours=settings.strm_refresh_interval_hours,
                    token_ttl_seconds=settings.strm_token_ttl_seconds,
                    jobs=jobs,
                )
            except Exception as exc:
                log.warning("Auto .strm refresh failed: %s", exc)
        tick += 1
        now = int(time.time())
        db.execute("UPDATE nodes SET status='online', last_seen=?, updated_at=? WHERE is_local=1 AND revoked=0", (now, now))
        db.purge_expired_sessions()
        try:
            wait_s = max(5, min(settings.health_interval_seconds, settings.auto_sync_interval_seconds if settings.auto_sync_enabled else settings.health_interval_seconds))
            await asyncio.wait_for(stop_event.wait(), timeout=wait_s)
        except asyncio.TimeoutError:
            continue

"""Swarm node management, topology visualizer data, invites, pairing, and audit log."""

from __future__ import annotations

import time
import uuid

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import CreateInviteRequest, JoinSwarmRequest, UpdateNodeRequest
from jellymerge.permissions import get_current_session, get_db, require_role
from jellymerge.security import NodeIdentity, generate_token, hash_token, validate_http_url
from jellymerge.services.health import check_peer_once, sync_peer_catalog_once

router = APIRouter(prefix="/api/swarm", tags=["swarm"])


def _pub_node(row) -> dict:
    return {
        "id": row["id"],
        "name": row["name"],
        "url": row["url"],
        "public_key_b64": row["public_key_b64"],
        "fingerprint": row["cert_fingerprint"],
        "role": row["role"],
        "jellyfin_mode": row["jellyfin_mode"],
        "network_mode": row["network_mode"],
        "is_local": bool(row["is_local"]),
        "can_admin_swarm": bool(row["can_admin_swarm"]),
        "can_write_default": bool(row["can_write_default"]),
        "can_see_origin_default": bool(row["can_see_origin_default"]),
        "bandwidth_hint_mbps": row["bandwidth_hint_mbps"],
        "status": row["status"],
        "last_seen": row["last_seen"],
        "last_error": row["last_error"],
        "revoked": bool(row["revoked"]),
    }


@router.get("/nodes")
def list_nodes(sess: dict = Depends(get_current_session), db: Database = Depends(get_db)) -> list[dict]:
    rows = db.fetchall("SELECT * FROM nodes ORDER BY is_local DESC, created_at ASC")
    return [_pub_node(r) for r in rows]


@router.get("/topology")
def get_topology(sess: dict = Depends(get_current_session), db: Database = Depends(get_db)) -> dict:
    """Graph data for the interactive Web UI Node Visualizer."""
    nodes = [_pub_node(r) for r in db.fetchall("SELECT * FROM nodes WHERE revoked=0 ORDER BY is_local DESC, created_at ASC")]
    shares = db.fetchall("SELECT id, node_id, name, virtual_root, media_type, read_only_default, hide_origin_default, enabled FROM shares")
    acls = db.fetchall("SELECT * FROM share_acls")
    syncs = db.fetchall("SELECT * FROM sync_rules")
    item_counts = {
        r["node_id"]: {"items": r["cnt"], "available": r["avail"], "bytes": r["sz"]}
        for r in db.fetchall(
            """SELECT node_id, COUNT(*) AS cnt, SUM(CASE WHEN available=1 THEN 1 ELSE 0 END) AS avail,
                      COALESCE(SUM(size_bytes), 0) AS sz
               FROM catalog_items GROUP BY node_id"""
        )
    }
    share_by_node: dict[str, list[dict]] = {}
    for s in shares:
        share_by_node.setdefault(s["node_id"], []).append(dict(s))

    for n in nodes:
        stats = item_counts.get(n["id"], {"items": 0, "available": 0, "bytes": 0})
        n["catalog_items"] = stats["items"]
        n["available_items"] = stats["available"]
        n["total_bytes"] = stats["bytes"]
        n["shares"] = share_by_node.get(n["id"], [])

    edges = []
    # Explicit sync edges
    for sr in syncs:
        edges.append({
            "id": sr["id"],
            "source": sr["src_node_id"],
            "target": sr["dst_node_id"],
            "kind": sr["kind"],
            "enabled": bool(sr["enabled"]),
            "status": sr["last_status"] or "active",
        })
    # Share ACL edges (storage flow)
    share_owner = {s["id"]: s["node_id"] for s in shares}
    for a in acls:
        owner = share_owner.get(a["share_id"])
        if owner and owner != a["node_id"] and a["can_read"]:
            edges.append({
                "id": f"acl-{a['share_id']}-{a['node_id']}",
                "source": owner,
                "target": a["node_id"],
                "kind": "storage_rw" if a["can_write"] else "storage_ro",
                "stream_mode": a["stream_mode"],
                "enabled": True,
                "status": "active",
            })
    # Default mesh edges from local node to every paired peer if no explicit edge
    local = next((n for n in nodes if n["is_local"]), None)
    if local:
        existing_pairs = {(e["source"], e["target"]) for e in edges} | {(e["target"], e["source"]) for e in edges}
        for n in nodes:
            if not n["is_local"] and (local["id"], n["id"]) not in existing_pairs:
                edges.append({
                    "id": f"peer-{n['id']}",
                    "source": local["id"],
                    "target": n["id"],
                    "kind": f"peer_{n['jellyfin_mode']}",
                    "enabled": True,
                    "status": n["status"],
                })
    return {
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "total_nodes": len(nodes),
            "online_nodes": sum(1 for n in nodes if n["status"] == "online"),
            "offline_nodes": sum(1 for n in nodes if n["status"] == "offline"),
            "total_shares": len(shares),
            "total_items": sum(n["catalog_items"] for n in nodes),
            "available_items": sum(n["available_items"] for n in nodes),
        },
    }


@router.patch("/nodes/{node_id}")
def update_node(
    node_id: str,
    payload: UpdateNodeRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    row = db.fetchone("SELECT * FROM nodes WHERE id=?", (node_id,))
    if not row:
        raise HTTPException(status_code=404, detail="Node not found")
    settings: Settings = request.app.state.settings
    fields = payload.model_dump(exclude_none=True)
    if "url" in fields:
        try:
            fields["url"] = validate_http_url(fields["url"], allow_private=settings.allow_private_peer_urls)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    if not fields:
        return _pub_node(row)
    fields["updated_at"] = int(time.time())
    cols = ", ".join(f"{k}=?" for k in fields)
    db.execute(f"UPDATE nodes SET {cols} WHERE id=?", (*fields.values(), node_id))
    log_event(db, "user", sess["user_id"], "node.update", node_id, request.client.host if request.client else None, True, fields)
    return _pub_node(db.fetchone("SELECT * FROM nodes WHERE id=?", (node_id,)))


@router.post("/nodes/{node_id}/check")
async def check_node(
    node_id: str,
    sess: dict = Depends(require_role("operator")),
    db: Database = Depends(get_db),
) -> dict:
    row = db.fetchone("SELECT * FROM nodes WHERE id=?", (node_id,))
    if not row:
        raise HTTPException(status_code=404, detail="Node not found")
    if row["is_local"]:
        return {"status": "online"}
    st = await check_peer_once(db, row)
    return {"status": st}


@router.post("/nodes/{node_id}/revoke")
def revoke_node(
    node_id: str,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    row = db.fetchone("SELECT * FROM nodes WHERE id=?", (node_id,))
    if not row:
        raise HTTPException(status_code=404, detail="Node not found")
    if row["is_local"]:
        raise HTTPException(status_code=400, detail="Cannot revoke the local node")
    db.execute("UPDATE nodes SET revoked=1, status='revoked', updated_at=? WHERE id=?", (int(time.time()), node_id))
    log_event(db, "user", sess["user_id"], "node.revoke", node_id, request.client.host if request.client else None, True)
    return {"ok": True, "node_id": node_id}


@router.get("/invites")
def list_invites(sess: dict = Depends(require_role("admin")), db: Database = Depends(get_db)) -> list[dict]:
    rows = db.fetchall(
        """SELECT id, target_role, target_jellyfin_mode, can_admin_swarm, can_read_default,
                  can_write_default, can_see_origin_default, note, expires_at, used_at,
                  used_by_node_id, created_at
           FROM invites ORDER BY created_at DESC LIMIT 50"""
    )
    return [dict(r) for r in rows]


@router.post("/invites")
def create_invite(
    payload: CreateInviteRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    invite_id = str(uuid.uuid4())
    raw_token = f"jm_{generate_token(28)}"
    now = int(time.time())
    expires_at = now + payload.ttl_seconds
    db.execute(
        """INSERT INTO invites
           (id, token_hash, created_by, target_role, target_jellyfin_mode, can_admin_swarm,
            can_read_default, can_write_default, can_see_origin_default, note, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            invite_id, hash_token(raw_token), sess["user_id"],
            payload.target_role, payload.target_jellyfin_mode,
            int(payload.can_admin_swarm), int(payload.can_read_default),
            int(payload.can_write_default), int(payload.can_see_origin_default),
            payload.note, expires_at, now,
        ),
    )
    log_event(
        db, "user", sess["user_id"], "invite.create", invite_id,
        request.client.host if request.client else None, True,
        {"target_role": payload.target_role, "ttl_seconds": payload.ttl_seconds},
    )
    # Token is shown ONCE on creation; only its SHA-256 hash is stored.
    return {
        "id": invite_id,
        "invite_token": raw_token,
        "expires_at": expires_at,
        "hub_url": request.app.state.settings.public_url,
        "target_role": payload.target_role,
        "target_jellyfin_mode": payload.target_jellyfin_mode,
    }


@router.post("/join")
async def join_swarm(
    payload: JoinSwarmRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    """Redeem an invite token on a remote hub node to pair this node into its swarm."""
    settings: Settings = request.app.state.settings
    identity: NodeIdentity = request.app.state.identity
    try:
        hub_url = validate_http_url(payload.hub_url, allow_private=settings.allow_private_peer_urls)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    local = db.fetchone("SELECT * FROM nodes WHERE is_local=1")
    req_body = {
        "invite_token": payload.invite_token,
        "node_name": local["name"],
        "url": local["url"],
        "public_key_b64": identity.public_key_b64,
        "cert_fingerprint": identity.fingerprint,
        "network_mode": payload.network_mode,
        "bandwidth_hint_mbps": payload.bandwidth_hint_mbps,
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(f"{hub_url}/api/peer/pair", json=req_body)
            r.raise_for_status()
            hub_info = r.json()
    except Exception as exc:
        log_event(db, "user", sess["user_id"], "swarm.join_failed", hub_url, None, False, str(exc))
        raise HTTPException(status_code=502, detail=f"Failed to pair with hub: {exc}")

    now = int(time.time())
    hub = hub_info["hub"]
    existing = db.fetchone("SELECT id FROM nodes WHERE id=? OR url=?", (hub["id"], hub_url))
    if not existing:
        db.execute(
            """INSERT INTO nodes
               (id, name, url, public_key_b64, cert_fingerprint, role, jellyfin_mode, network_mode,
                is_local, can_admin_swarm, status, last_seen, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, 'admin', ?, ?, 0, 1, 'online', ?, ?, ?)""",
            (hub["id"], hub["name"], hub_url, hub["public_key_b64"], hub.get("fingerprint"),
             hub.get("jellyfin_mode", "standalone"), payload.network_mode, now, now, now),
        )
    log_event(db, "user", sess["user_id"], "swarm.joined", hub["id"], None, True, {"hub_url": hub_url})
    if hub_info.get("assigned_node_id"):
        db.set_meta(f"my_id_at_{hub['id']}", hub_info["assigned_node_id"])
    return {"ok": True, "hub": hub, "assigned_node_id": hub_info.get("assigned_node_id")}


@router.post("/sync-catalogs")
async def sync_all_peer_catalogs(
    request: Request,
    sess: dict = Depends(require_role("operator")),
    db: Database = Depends(get_db),
) -> dict:
    """Pull shares & virtual catalog items from all online peers."""
    identity: NodeIdentity = request.app.state.identity
    jobs = request.app.state.jobs
    peers = db.fetchall("SELECT * FROM nodes WHERE is_local=0 AND revoked=0")
    job = jobs.create("sync_peers", "Syncing peer drives", total=max(1, len(peers)), message="Starting peer sync...")
    results = {}
    try:
        for idx, p in enumerate(peers, 1):
            jobs.update(job.id, current=idx - 1, total=max(1, len(peers)), message=f"Re-indexing & pulling from {p['name']}...")
            results[p["name"] + f" ({p['id'][:6]})"] = await sync_peer_catalog_once(
                db, identity, p, request_remote_reindex=True,
                secret_box=request.app.state.secret_box, settings=request.app.state.settings,
            )
            jobs.update(job.id, current=idx, total=max(1, len(peers)), message=f"Synced {p['name']}")
        total_items = sum(v.get("items", 0) for v in results.values() if isinstance(v, dict))
        jobs.finish(job.id, results, f"Synced {total_items} items across {len(peers)} peer(s)")
    except Exception as exc:
        jobs.fail(job.id, str(exc))
        raise
    log_event(db, "user", sess["user_id"], "swarm.sync_catalogs", None,
              request.client.host if request.client else None, True, {"peers": len(peers)})
    return {"peers": results, "job_id": job.id}


@router.get("/audit")
def list_audit(limit: int = 100, sess: dict = Depends(require_role("admin")), db: Database = Depends(get_db)) -> list[dict]:
    lim = max(1, min(limit, 500))
    return [dict(r) for r in db.fetchall("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (lim,))]

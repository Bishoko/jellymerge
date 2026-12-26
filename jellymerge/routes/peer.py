"""Zero-trust node-to-node API (single-use invite pairing + Ed25519 signed requests with replay protection)."""

from __future__ import annotations

import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import PairRequest
from jellymerge.permissions import get_db
from jellymerge.security import (
    NodeIdentity,
    NonceCache,
    canonical_request_message,
    hash_token,
    validate_http_url,
    verify_ed25519_signature,
)

router = APIRouter(prefix="/api/peer", tags=["peer"])


async def verify_peer_signature(request: Request, db: Database = Depends(get_db)) -> dict:
    """Verify Ed25519 request signature, clock skew window, nonce uniqueness, and non-revoked node."""
    node_id = request.headers.get("X-JM-Node-Id", "")
    ts_str = request.headers.get("X-JM-Timestamp", "")
    nonce = request.headers.get("X-JM-Nonce", "")
    sig_b64 = request.headers.get("X-JM-Signature", "")
    if not (node_id and ts_str and nonce and sig_b64):
        raise HTTPException(status_code=401, detail="Missing peer signature headers")

    try:
        ts = int(ts_str)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid timestamp header")

    settings: Settings = request.app.state.settings
    if abs(int(time.time()) - ts) > settings.peer_clock_skew_seconds:
        raise HTTPException(status_code=401, detail="Timestamp outside allowed clock-skew window")

    node = db.fetchone("SELECT * FROM nodes WHERE id=? AND revoked=0", (node_id,))
    if not node:
        raise HTTPException(status_code=403, detail="Unknown or revoked peer node")

    body = await request.body()
    msg = canonical_request_message(request.method, request.url.path, ts_str, nonce, body)
    if not verify_ed25519_signature(node["public_key_b64"], sig_b64, msg):
        log_event(db, "peer", node_id, "peer.bad_signature", request.url.path,
                  request.client.host if request.client else None, False)
        raise HTTPException(status_code=401, detail="Invalid peer signature")

    nonce_cache: NonceCache = request.app.state.nonce_cache
    if not nonce_cache.check_and_add(f"{node_id}:{nonce}"):
        log_event(db, "peer", node_id, "peer.replay_detected", request.url.path,
                  request.client.host if request.client else None, False)
        raise HTTPException(status_code=401, detail="Replay detected (duplicate nonce)")

    db.execute("UPDATE nodes SET status='online', last_seen=? WHERE id=?", (int(time.time()), node_id))
    return dict(node)


@router.post("/pair")
def pair_peer(payload: PairRequest, request: Request, db: Database = Depends(get_db)) -> dict:
    """Redeem a single-use expiring invite token to join the swarm."""
    settings: Settings = request.app.state.settings
    ip = request.client.host if request.client else None
    try:
        peer_url = validate_http_url(payload.url, allow_private=settings.allow_private_peer_urls)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    tok_hash = hash_token(payload.invite_token)
    inv = db.fetchone("SELECT * FROM invites WHERE token_hash=?", (tok_hash,))
    now = int(time.time())
    if not inv:
        log_event(db, "peer", None, "peer.pair_invalid", None, ip, False)
        raise HTTPException(status_code=403, detail="Invalid invite token")
    if inv["used_at"] is not None:
        log_event(db, "peer", None, "peer.pair_reused", inv["id"], ip, False)
        raise HTTPException(status_code=403, detail="Invite token already used")
    if inv["expires_at"] < now:
        log_event(db, "peer", None, "peer.pair_expired", inv["id"], ip, False)
        raise HTTPException(status_code=403, detail="Invite token expired")

    new_node_id = str(uuid.uuid4())
    db.execute(
        """INSERT INTO nodes
           (id, name, url, public_key_b64, cert_fingerprint, role, jellyfin_mode, network_mode,
            is_local, can_admin_swarm, can_write_default, can_see_origin_default,
            bandwidth_hint_mbps, status, last_seen, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 'online', ?, ?, ?)""",
        (
            new_node_id, payload.node_name.strip(), peer_url, payload.public_key_b64,
            payload.cert_fingerprint, inv["target_role"], inv["target_jellyfin_mode"],
            payload.network_mode, inv["can_admin_swarm"], inv["can_write_default"],
            inv["can_see_origin_default"], payload.bandwidth_hint_mbps, now, now, now,
        ),
    )
    db.execute(
        "UPDATE invites SET used_at=?, used_by_node_id=? WHERE id=?",
        (now, new_node_id, inv["id"]),
    )

    local = db.fetchone("SELECT * FROM nodes WHERE is_local=1")
    identity: NodeIdentity = request.app.state.identity
    log_event(db, "peer", new_node_id, "peer.paired", inv["id"], ip, True, {"name": payload.node_name})
    return {
        "ok": True,
        "assigned_node_id": new_node_id,
        "hub": {
            "id": local["id"],
            "name": local["name"],
            "public_key_b64": identity.public_key_b64,
            "fingerprint": identity.fingerprint,
            "jellyfin_mode": local["jellyfin_mode"],
        },
    }


@router.get("/catalog")
def peer_catalog(peer: dict = Depends(verify_peer_signature), db: Database = Depends(get_db)) -> dict:
    """Return catalog items the calling peer has ACL read permission for."""
    rows = db.fetchall(
        """SELECT c.id, c.share_id, c.virtual_path, c.rel_path, c.media_type, c.size_bytes,
                  c.available, s.name AS share_name, s.hide_origin_default, n.name AS origin_name
           FROM catalog_items c
           JOIN shares s ON s.id=c.share_id
           JOIN nodes n ON n.id=c.node_id
           WHERE s.enabled=1"""
    )
    items = []
    for r in rows:
        acl = db.fetchone("SELECT * FROM share_acls WHERE share_id=? AND node_id=?", (r["share_id"], peer["id"]))
        if acl and not acl["can_read"]:
            continue
        hide = bool(r["hide_origin_default"]) if not acl else (not bool(acl["can_see_origin"]))
        items.append({
            "id": r["id"],
            "share_name": r["share_name"],
            "virtual_path": r["virtual_path"],
            "media_type": r["media_type"],
            "size_bytes": r["size_bytes"],
            "available": bool(r["available"]),
            "origin": "virtual" if hide else r["origin_name"],
        })
    return {"peer_id": peer["id"], "items": items}


@router.post("/heartbeat")
def peer_heartbeat(peer: dict = Depends(verify_peer_signature)) -> dict:
    return {"ok": True, "ts": int(time.time()), "peer_id": peer["id"]}

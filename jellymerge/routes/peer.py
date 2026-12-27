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
    """Return shares and catalog items the calling peer has ACL read permission for."""
    share_rows = db.fetchall(
        """SELECT s.*, n.name AS origin_name
           FROM shares s JOIN nodes n ON n.id=s.node_id
           WHERE s.enabled=1 AND n.is_local=1"""
    )
    allowed_shares = []
    allowed_map = {}
    for s in share_rows:
        acl = db.fetchone("SELECT * FROM share_acls WHERE share_id=? AND node_id=?", (s["id"], peer["id"]))
        if acl and not acl["can_read"]:
            continue
        hide = bool(s["hide_origin_default"]) if not acl else (not bool(acl["can_see_origin"]))
        allowed_map[s["id"]] = (s, hide)
        allowed_shares.append({
            "id": s["id"],
            "name": s["name"],
            "virtual_root": s["virtual_root"],
            "media_type": s["media_type"],
            "read_only_default": bool(s["read_only_default"]) if not acl else (not bool(acl["can_write"])),
            "hide_origin_default": hide,
            "quota_bytes": acl["quota_bytes"] if (acl and acl["quota_bytes"] is not None) else s["quota_bytes"],
            "enabled": True,
        })

    items = []
    if allowed_map:
        placeholders = ",".join("?" for _ in allowed_map)
        rows = db.fetchall(
            f"""SELECT id, share_id, virtual_path, rel_path, media_type, size_bytes, mtime, available
                FROM catalog_items WHERE share_id IN ({placeholders})""",
            tuple(allowed_map.keys()),
        )
        for r in rows:
            s, hide = allowed_map[r["share_id"]]
            items.append({
                "id": r["id"],
                "share_id": r["share_id"],
                "share_name": s["name"],
                "virtual_path": r["virtual_path"],
                "rel_path": r["rel_path"],
                "media_type": r["media_type"],
                "size_bytes": r["size_bytes"],
                "mtime": r["mtime"],
                "available": bool(r["available"]),
                "origin": "virtual" if hide else s["origin_name"],
            })
    return {"peer_id": peer["id"], "shares": allowed_shares, "items": items}


@router.post("/heartbeat")
def peer_heartbeat(peer: dict = Depends(verify_peer_signature)) -> dict:
    return {"ok": True, "ts": int(time.time()), "peer_id": peer["id"]}


@router.post("/reindex")
def peer_reindex(
    request: Request,
    peer: dict = Depends(verify_peer_signature),
    db: Database = Depends(get_db),
) -> dict:
    """Allow an authorized peer to request a re-index of readable local shares."""
    from jellymerge.permissions import effective_share_acl
    from jellymerge.services.strm import index_local_share

    local_shares = db.fetchall(
        """SELECT s.* FROM shares s JOIN nodes n ON n.id=s.node_id
           WHERE s.enabled=1 AND n.is_local=1"""
    )
    results = {}
    for s in local_shares:
        acl = effective_share_acl(db, s, peer["id"])
        if not acl["can_read"]:
            continue
        results[s["name"]] = index_local_share(db, s)
    return {"ok": True, "shares": results}


@router.get("/jellyfin-backup")
def peer_jellyfin_backup(
    request: Request,
    kind: str = "jellyfin",
    peer: dict = Depends(verify_peer_signature),
    db: Database = Depends(get_db),
):
    """Stream a consistent SQLite .backup() of local Jellyfin/playback DB to a swarm-admin peer."""
    import os
    import sqlite3
    import tempfile
    from fastapi.responses import FileResponse
    from starlette.background import BackgroundTask

    if not peer.get("can_admin_swarm"):
        log_event(db, "peer", peer["id"], "peer.jf_backup_denied", kind,
                  request.client.host if request.client else None, False)
        raise HTTPException(status_code=403, detail="Peer lacks can_admin_swarm permission for DB backup")

    if kind not in ("jellyfin", "playback"):
        raise HTTPException(status_code=400, detail="kind must be 'jellyfin' or 'playback'")

    integ = db.fetchone("SELECT * FROM integrations WHERE kind='jellyfin'")
    if not integ:
        raise HTTPException(status_code=404, detail="Local Jellyfin integration not configured on peer")

    src_path = integ["db_path"] if kind == "jellyfin" else integ["playback_db_path"]
    if not src_path or not os.path.isfile(src_path):
        raise HTTPException(status_code=404, detail=f"Configured {kind} db_path not found on peer")

    fd, tmp_path = tempfile.mkstemp(prefix=f"jm-peer-{kind}-", suffix=".db")
    os.close(fd)
    src = sqlite3.connect(f"file:{os.path.abspath(src_path)}?mode=ro", uri=True)
    out = sqlite3.connect(tmp_path)
    try:
        src.backup(out)
    finally:
        out.close()
        src.close()

    log_event(db, "peer", peer["id"], "peer.jf_backup_served", kind,
              request.client.host if request.client else None, True)
    return FileResponse(
        tmp_path,
        media_type="application/x-sqlite3",
        filename=f"{kind}.db",
        background=BackgroundTask(lambda p=tmp_path: os.path.exists(p) and os.unlink(p)),
    )


@router.api_route("/stream", methods=["GET", "HEAD"])
async def peer_stream_file(
    request: Request,
    share_id: str,
    rel_path: str,
    peer: dict = Depends(verify_peer_signature),
    db: Database = Depends(get_db),
):
    """Ed25519-authenticated peer-to-peer HTTP Range (206) media stream endpoint."""
    import mimetypes
    import aiofiles
    from fastapi import Query
    from fastapi.responses import Response, StreamingResponse
    from jellymerge.permissions import effective_share_acl
    from jellymerge.security import safe_resolve_under
    from jellymerge.routes.storage import CHUNK_SIZE, _parse_range

    share = db.fetchone("SELECT * FROM shares WHERE id=? AND enabled=1", (share_id,))
    if not share or not share["local_path"]:
        raise HTTPException(status_code=404, detail="Share not available on this node")

    acl = effective_share_acl(db, share, peer["id"])
    if not acl["can_read"]:
        raise HTTPException(status_code=403, detail="Peer lacks read permission for this share")

    try:
        path = safe_resolve_under(share["local_path"], rel_path, must_exist=True)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid path")
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found")

    if not path.is_file():
        raise HTTPException(status_code=404, detail="Not a file")

    file_size = path.stat().st_size
    ctype = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    rng = _parse_range(request.headers.get("range"), file_size)

    if rng is None:
        headers = {
            "Accept-Ranges": "bytes",
            "Content-Length": str(file_size),
            "Content-Type": ctype,
        }
        if request.method == "HEAD":
            return Response(status_code=200, headers=headers)

        async def _iter_full():
            async with aiofiles.open(path, "rb") as f:
                while chunk := await f.read(CHUNK_SIZE):
                    yield chunk

        return StreamingResponse(_iter_full(), status_code=200, headers=headers)

    start, end = rng
    length = end - start + 1
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Range": f"bytes {start}-{end}/{file_size}",
        "Content-Length": str(length),
        "Content-Type": ctype,
    }
    if request.method == "HEAD":
        return Response(status_code=206, headers=headers)

    async def _iter_range():
        remaining = length
        async with aiofiles.open(path, "rb") as f:
            await f.seek(start)
            while remaining > 0:
                chunk = await f.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    return StreamingResponse(_iter_range(), status_code=206, headers=headers)

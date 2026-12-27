"""Storage shares, per-node ACLs, virtual drive catalog, HMAC-signed HTTP Range streaming, and scoped WebDAV."""

from __future__ import annotations

import mimetypes
import os
import time
import uuid

import aiofiles
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from jellymerge.audit import log_event
from jellymerge.config import Settings
from jellymerge.db import Database
from jellymerge.models import CreateShareRequest, ShareAclRequest
from jellymerge.permissions import effective_share_acl, get_current_session, get_db, require_role
from jellymerge.security import SecretBox, safe_resolve_under, safe_share_name
from jellymerge.services.strm import index_local_share
from jellymerge.services.webdav import build_propfind_xml

router = APIRouter(tags=["storage"])

CHUNK_SIZE = 1024 * 256  # 256 KiB


@router.get("/api/storage/shares")
def list_shares(sess: dict = Depends(get_current_session), db: Database = Depends(get_db)) -> list[dict]:
    rows = db.fetchall(
        """SELECT s.*, n.name AS node_name, n.status AS node_status,
                  (SELECT COUNT(*) FROM catalog_items c WHERE c.share_id=s.id) AS item_count,
                  (SELECT COALESCE(SUM(size_bytes),0) FROM catalog_items c WHERE c.share_id=s.id) AS total_bytes
           FROM shares s JOIN nodes n ON n.id=s.node_id
           ORDER BY s.created_at DESC"""
    )
    out = []
    for r in rows:
        d = dict(r)
        # Never expose host filesystem paths to viewers
        if sess["role"] != "admin":
            d["local_path"] = None
        d["acls"] = [dict(a) for a in db.fetchall("SELECT * FROM share_acls WHERE share_id=?", (r["id"],))]
        out.append(d)
    return out


@router.post("/api/storage/shares")
def create_share(
    payload: CreateShareRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    try:
        name = safe_share_name(payload.name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if db.fetchone("SELECT 1 FROM shares WHERE name=?", (name,)):
        raise HTTPException(status_code=409, detail="Share name already exists")
    if not os.path.isdir(payload.local_path):
        raise HTTPException(status_code=400, detail="local_path does not exist or is not a directory")

    local_node = db.fetchone("SELECT id, name FROM nodes WHERE is_local=1")
    sid = str(uuid.uuid4())
    now = int(time.time())
    # Keep `downloads` shares unmerged / namespaced per node (for co-seeding without conflicts)
    if payload.media_type == "downloads":
        safe_owner = "".join(c if c.isalnum() or c in "-_" else "-" for c in local_node["name"].lower()).strip("-") or local_node["id"][:8]
        vroot = (payload.virtual_root or f"downloads/{safe_owner}").strip("/")
    else:
        vroot = (payload.virtual_root or name).strip("/")
    db.execute(
        """INSERT INTO shares
           (id, node_id, name, virtual_root, media_type, local_path, read_only_default,
            hide_origin_default, quota_bytes, enabled, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""",
        (sid, local_node["id"], name, vroot, payload.media_type, os.path.realpath(payload.local_path),
         int(payload.read_only_default), int(payload.hide_origin_default), payload.quota_bytes, now, now),
    )
    share_row = db.fetchone("SELECT * FROM shares WHERE id=?", (sid,))
    jobs = request.app.state.jobs
    job = jobs.create("index", f"Indexing '{name}'", total=1, message="Scanning folders...")
    try:
        idx_res = index_local_share(db, share_row, progress_cb=jobs.progress_cb(job.id))
        jobs.finish(job.id, idx_res, f"Indexed {idx_res.get('indexed', 0)} items")
    except Exception as exc:
        jobs.fail(job.id, str(exc))
        raise
    log_event(db, "user", sess["user_id"], "share.create", sid, request.client.host if request.client else None, True,
              {"name": name, "media_type": payload.media_type, "indexed": idx_res.get("indexed", 0)})
    return {"id": sid, "name": name, "virtual_root": vroot, "index": idx_res, "job_id": job.id}


@router.post("/api/storage/shares/{share_id}/index")
async def reindex_share(
    share_id: str,
    request: Request,
    sess: dict = Depends(require_role("operator")),
    db: Database = Depends(get_db),
) -> dict:
    row = db.fetchone("SELECT * FROM shares WHERE id=?", (share_id,))
    if not row:
        raise HTTPException(status_code=404, detail="Share not found")
    jobs = request.app.state.jobs
    # Remote share: pull fresh catalog from owning peer instead of failing on NULL local_path
    if not row["local_path"]:
        from jellymerge.security import NodeIdentity
        from jellymerge.services.health import sync_peer_catalog_once
        peer = db.fetchone("SELECT * FROM nodes WHERE id=? AND revoked=0", (row["node_id"],))
        if not peer:
            raise HTTPException(status_code=404, detail="Origin peer not found")
        job = jobs.create("sync_peers", f"Syncing remote share '{row['name']}'", total=1, message=f"Contacting {peer['name']}...")
        try:
            identity: NodeIdentity = request.app.state.identity
            res = await sync_peer_catalog_once(
                db, identity, peer, request_remote_reindex=True,
                secret_box=request.app.state.secret_box, settings=request.app.state.settings,
            )
            jobs.finish(job.id, res, f"Synced {res.get('items', 0)} items from {peer['name']} (+{res.get('strm_added', 0)} new .strm)")
            return {**res, "job_id": job.id, "indexed": res.get("items", 0)}
        except Exception as exc:
            jobs.fail(job.id, str(exc))
            raise
    job = jobs.create("index", f"Indexing '{row['name']}'", total=1, message="Scanning folders...")
    try:
        res = index_local_share(db, row, progress_cb=jobs.progress_cb(job.id))
        jobs.finish(job.id, res, f"Indexed {res.get('indexed', 0)} items")
        return {**res, "job_id": job.id}
    except Exception as exc:
        jobs.fail(job.id, str(exc))
        raise


@router.put("/api/storage/shares/{share_id}/acls")
def set_share_acl(
    share_id: str,
    payload: ShareAclRequest,
    request: Request,
    sess: dict = Depends(require_role("admin")),
    db: Database = Depends(get_db),
) -> dict:
    if not db.fetchone("SELECT 1 FROM shares WHERE id=?", (share_id,)):
        raise HTTPException(status_code=404, detail="Share not found")
    if not db.fetchone("SELECT 1 FROM nodes WHERE id=?", (payload.node_id,)):
        raise HTTPException(status_code=404, detail="Node not found")
    now = int(time.time())
    db.execute(
        """INSERT INTO share_acls (share_id, node_id, can_read, can_write, can_see_origin, stream_mode, quota_bytes, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(share_id, node_id) DO UPDATE SET
             can_read=excluded.can_read, can_write=excluded.can_write,
             can_see_origin=excluded.can_see_origin, stream_mode=excluded.stream_mode,
             quota_bytes=excluded.quota_bytes, updated_at=excluded.updated_at""",
        (share_id, payload.node_id, int(payload.can_read), int(payload.can_write),
         int(payload.can_see_origin), payload.stream_mode, payload.quota_bytes, now),
    )
    log_event(db, "user", sess["user_id"], "share.acl_update", share_id,
              request.client.host if request.client else None, True, payload.model_dump())
    return {"ok": True}


@router.get("/api/storage/catalog")
def virtual_catalog(
    q: str = Query(default="", max_length=120),
    available_only: bool = False,
    limit: int = 200,
    sess: dict = Depends(get_current_session),
    db: Database = Depends(get_db),
) -> list[dict]:
    """Unified virtual drive catalog. Respects origin-hiding privacy settings."""
    lim = max(1, min(limit, 1000))
    params: list = []
    where = ["s.enabled=1"]
    if available_only:
        where.append("c.available=1 AND n.status != 'offline'")
    if q.strip():
        where.append("c.virtual_path LIKE ?")
        params.append(f"%{q.strip()}%")
    params.append(lim)
    rows = db.fetchall(
        f"""SELECT c.id, c.share_id, c.virtual_path, c.rel_path, c.media_type, c.size_bytes,
                   c.available, c.node_id, s.hide_origin_default, n.name AS node_name, n.status AS node_status
            FROM catalog_items c
            JOIN shares s ON s.id=c.share_id
            JOIN nodes n ON n.id=c.node_id
            WHERE {' AND '.join(where)}
            ORDER BY c.virtual_path LIMIT ?""",
        tuple(params),
    )
    out = []
    for r in rows:
        hide = bool(r["hide_origin_default"]) and sess["role"] != "admin"
        out.append({
            "id": r["id"],
            "share_id": r["share_id"],
            "virtual_path": r["virtual_path"],
            "media_type": r["media_type"],
            "size_bytes": r["size_bytes"],
            "available": bool(r["available"]) and r["node_status"] != "offline",
            "node_status": r["node_status"],
            "origin": "virtual" if hide else r["node_name"],
        })
    return out


@router.post("/api/storage/sign/{item_id}")
def sign_item_stream(
    item_id: str,
    request: Request,
    ttl_seconds: int = Query(default=3600, ge=60, le=86400),
    sess: dict = Depends(get_current_session),
    db: Database = Depends(get_db),
) -> dict:
    it = db.fetchone("SELECT * FROM catalog_items WHERE id=?", (item_id,))
    if not it:
        raise HTTPException(status_code=404, detail="Item not found")
    box: SecretBox = request.app.state.secret_box
    settings: Settings = request.app.state.settings
    tok = box.sign_stream_token(share_id=it["share_id"], rel_path=it["rel_path"], ttl_seconds=ttl_seconds, perm="r")
    return {
        "stream_url": f"{settings.public_url}/api/storage/stream?token={tok}",
        "expires_in": ttl_seconds,
    }


def _parse_range(range_hdr: str | None, file_size: int) -> tuple[int, int] | None:
    if not range_hdr or not range_hdr.startswith("bytes="):
        return None
    spec = range_hdr[6:].split(",")[0].strip()
    if "-" not in spec:
        return None
    start_s, end_s = spec.split("-", 1)
    if start_s == "" and end_s == "":
        return None
    if start_s == "":
        length = int(end_s)
        return max(0, file_size - length), file_size - 1
    start = int(start_s)
    end = int(end_s) if end_s else file_size - 1
    if start >= file_size or end < start:
        raise HTTPException(status_code=416, detail="Range not satisfiable", headers={"Content-Range": f"bytes */{file_size}"})
    return start, min(end, file_size - 1)


@router.api_route("/api/storage/stream", methods=["GET", "HEAD"])
async def stream_file(
    request: Request,
    token: str = Query(..., min_length=10, max_length=4096),
    db: Database = Depends(get_db),
):
    """Serve a file using a short-lived HMAC-signed token with full HTTP Range (206) support."""
    box: SecretBox = request.app.state.secret_box
    try:
        claims = box.verify_stream_token(token, required_perm="r")
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    share = db.fetchone("SELECT * FROM shares WHERE id=? AND enabled=1", (claims["s"],))
    if not share:
        raise HTTPException(status_code=404, detail="Share not available on this node")

    # Enforce viewer node ACL if token is bound to a node
    if claims.get("n"):
        acl = effective_share_acl(db, share, claims["n"])
        if not acl["can_read"]:
            raise HTTPException(status_code=403, detail="Node lacks read permission for this share")

    # Remote share: transparently proxy/relay HTTP Range request to origin peer with Ed25519 signature
    if not share["local_path"]:
        import httpx
        from urllib.parse import urlencode
        from jellymerge.security import NodeIdentity
        from jellymerge.services.health import _signer_node_id

        peer = db.fetchone("SELECT * FROM nodes WHERE id=? AND revoked=0", (share["node_id"],))
        if not peer or peer["status"] == "offline":
            raise HTTPException(status_code=502, detail="Origin peer node is offline")
        identity: NodeIdentity = request.app.state.identity
        peer_path = "/api/peer/stream"
        query = urlencode({"share_id": share["id"], "rel_path": claims["p"]})
        url = f"{peer['url'].rstrip('/')}{peer_path}?{query}"
        my_id = _signer_node_id(db, peer["id"])
        sig_headers = identity.sign_request(request.method, peer_path, b"", my_id)
        if request.headers.get("range"):
            sig_headers["Range"] = request.headers["range"]

        client = httpx.AsyncClient(timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0))
        req = client.build_request(request.method, url, headers=sig_headers)
        try:
            upstream = await client.send(req, stream=True)
        except Exception as exc:
            await client.aclose()
            raise HTTPException(status_code=502, detail=f"Origin peer unreachable: {exc}")

        if upstream.status_code >= 400:
            body = await upstream.aread()
            await upstream.aclose()
            await client.aclose()
            raise HTTPException(status_code=upstream.status_code, detail=body.decode("utf-8", "ignore")[:200])

        fwd_headers = {}
        for h in ("accept-ranges", "content-range", "content-length", "content-type"):
            if h in upstream.headers:
                fwd_headers[h] = upstream.headers[h]
        fwd_headers["Cache-Control"] = "private, max-age=300"

        if request.method == "HEAD":
            await upstream.aclose()
            await client.aclose()
            return Response(status_code=upstream.status_code, headers=fwd_headers)

        async def _proxy_iter():
            try:
                async for chunk in upstream.aiter_bytes(CHUNK_SIZE):
                    yield chunk
            finally:
                await upstream.aclose()
                await client.aclose()

        return StreamingResponse(_proxy_iter(), status_code=upstream.status_code, headers=fwd_headers)

    try:
        path = safe_resolve_under(share["local_path"], claims["p"], must_exist=True)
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
            "Cache-Control": "private, max-age=300",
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
        "Cache-Control": "private, max-age=300",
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


# ---------------------------------------------------------------------------
# Scoped WebDAV endpoint (optional Option-C mount/upload path)
# ---------------------------------------------------------------------------


def _authorize_webdav(request: Request, db: Database, share_row, need_write: bool) -> tuple[str, dict]:
    """Authorize WebDAV via either signed session cookie (admin/operator) or HMAC stream token (Bearer/query)."""
    box: SecretBox = request.app.state.secret_box
    tok = request.query_params.get("token")
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
    if tok:
        try:
            claims = box.verify_stream_token(tok, required_perm="w" if need_write else "r")
        except ValueError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        if claims.get("s") != share_row["id"]:
            raise HTTPException(status_code=403, detail="Token not scoped to this share")
        acl = effective_share_acl(db, share_row, claims.get("n") or None)
        if need_write and not acl["can_write"]:
            raise HTTPException(status_code=403, detail="Write denied by share ACL")
        return f"token:{claims.get('n') or 'anon'}", acl

    # Fallback: authenticated admin/operator session cookie (GET/PROPFIND/HEAD or admin PUT/DELETE)
    from jellymerge.security import hash_token

    cookie_tok = request.cookies.get("jm_session")
    if not cookie_tok:
        raise HTTPException(status_code=401, detail="Authentication required")
    sess = db.fetchone(
        """SELECT s.expires_at, u.id, u.role, u.disabled
           FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?""",
        (hash_token(cookie_tok),),
    )
    if not sess or sess["disabled"] or sess["expires_at"] < int(time.time()):
        raise HTTPException(status_code=401, detail="Session expired")
    if need_write and sess["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin role required for WebDAV write")
    return f"user:{sess['id']}", {
        "can_read": True,
        "can_write": not bool(share_row["read_only_default"]) or sess["role"] == "admin",
        "quota_bytes": share_row["quota_bytes"],
    }


def _dir_size(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


@router.api_route(
    "/webdav/{share_name}/{rel_path:path}",
    methods=["OPTIONS", "PROPFIND", "GET", "HEAD", "PUT", "MKCOL", "DELETE"],
)
@router.api_route(
    "/webdav/{share_name}",
    methods=["OPTIONS", "PROPFIND", "GET", "HEAD"],
)
async def webdav_handler(
    share_name: str,
    request: Request,
    rel_path: str = "",
    db: Database = Depends(get_db),
):
    method = request.method.upper()
    if method == "OPTIONS":
        return Response(
            status_code=200,
            headers={
                "DAV": "1",
                "Allow": "OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, DELETE",
            },
        )

    share = db.fetchone("SELECT * FROM shares WHERE name=? AND enabled=1", (share_name,))
    if not share or not share["local_path"]:
        raise HTTPException(status_code=404, detail="Share not found")

    need_write = method in {"PUT", "MKCOL", "DELETE"}
    actor, acl = _authorize_webdav(request, db, share, need_write=need_write)
    if need_write and not acl["can_write"]:
        raise HTTPException(status_code=403, detail="Share is read-only")

    try:
        target = safe_resolve_under(share["local_path"], rel_path, must_exist=False)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid path")

    if method == "PROPFIND":
        if not target.exists():
            raise HTTPException(status_code=404, detail="Not found")
        depth = request.headers.get("depth", "1")
        xml = build_propfind_xml(request.url.path, target, depth="0" if depth == "0" else "1")
        return Response(content=xml, status_code=207, media_type="application/xml; charset=utf-8")

    if method in {"GET", "HEAD"}:
        if not target.is_file():
            raise HTTPException(status_code=404, detail="File not found")
        size = target.stat().st_size
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        rng = _parse_range(request.headers.get("range"), size)
        if rng is None:
            hdrs = {"Accept-Ranges": "bytes", "Content-Length": str(size), "Content-Type": ctype}
            if method == "HEAD":
                return Response(status_code=200, headers=hdrs)

            async def _full():
                async with aiofiles.open(target, "rb") as f:
                    while chunk := await f.read(CHUNK_SIZE):
                        yield chunk

            return StreamingResponse(_full(), status_code=200, headers=hdrs)
        s, e = rng
        hdrs = {
            "Accept-Ranges": "bytes",
            "Content-Range": f"bytes {s}-{e}/{size}",
            "Content-Length": str(e - s + 1),
            "Content-Type": ctype,
        }
        if method == "HEAD":
            return Response(status_code=206, headers=hdrs)

        async def _rng():
            rem = e - s + 1
            async with aiofiles.open(target, "rb") as f:
                await f.seek(s)
                while rem > 0:
                    ch = await f.read(min(CHUNK_SIZE, rem))
                    if not ch:
                        break
                    rem -= len(ch)
                    yield ch

        return StreamingResponse(_rng(), status_code=206, headers=hdrs)

    if method == "MKCOL":
        if target.exists():
            raise HTTPException(status_code=405, detail="Already exists")
        target.mkdir(parents=True, exist_ok=False)
        log_event(db, "webdav", actor, "webdav.mkcol", f"{share_name}/{rel_path}",
                  request.client.host if request.client else None, True)
        return Response(status_code=201)

    if method == "PUT":
        settings: Settings = request.app.state.settings
        data = await request.body()
        if len(data) > settings.max_webdav_upload_bytes:
            raise HTTPException(status_code=413, detail="Upload exceeds max allowed size")
        quota = acl.get("quota_bytes")
        if quota is not None:
            current_bytes = _dir_size(share["local_path"])
            prev_size = target.stat().st_size if target.is_file() else 0
            if current_bytes - prev_size + len(data) > quota:
                raise HTTPException(status_code=507, detail="Share quota exceeded")
        target.parent.mkdir(parents=True, exist_ok=True)
        async with aiofiles.open(target, "wb") as f:
            await f.write(data)
        log_event(db, "webdav", actor, "webdav.put", f"{share_name}/{rel_path}",
                  request.client.host if request.client else None, True, {"bytes": len(data)})
        return Response(status_code=201)

    if method == "DELETE":
        if not target.exists():
            raise HTTPException(status_code=404, detail="Not found")
        if os.path.realpath(str(target)) == os.path.realpath(share["local_path"]):
            raise HTTPException(status_code=403, detail="Cannot delete share root")
        if target.is_dir():
            import shutil
            shutil.rmtree(target)
        else:
            target.unlink()
        log_event(db, "webdav", actor, "webdav.delete", f"{share_name}/{rel_path}",
                  request.client.host if request.client else None, True)
        return Response(status_code=204)

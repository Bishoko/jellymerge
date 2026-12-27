"""Safe .strm library materializer.

Design invariant: NEVER delete .strm files for an offline/unreachable peer node,
so Jellyfin doesn't wipe watch history during temporary disconnects.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from urllib.parse import urlencode

from jellymerge.db import Database
from jellymerge.security import SecretBox, safe_resolve_under

MEDIA_EXTS = {
    ".mkv", ".mp4", ".avi", ".mov", ".m4v", ".ts", ".m2ts", ".webm", ".wmv",
    ".flac", ".mp3", ".m4a", ".opus", ".ogg", ".wav",
}


def index_local_share(db: Database, share_row, progress_cb=None) -> dict:
    """Walk a local share path (if present) and upsert media items into catalog_items."""
    import time
    import uuid

    local_path = share_row["local_path"]
    if not local_path or not os.path.isdir(local_path):
        return {"indexed": 0, "error": f"Share path not accessible: {local_path}"}

    now = int(time.time())
    vroot = share_row["virtual_root"].strip("/")
    base = os.path.realpath(local_path)

    # First collect candidate files so progress bar shows exact X / total
    candidates: list[tuple[str, str]] = []
    for root, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for fname in files:
            if fname.startswith("."):
                continue
            if os.path.splitext(fname)[1].lower() not in MEDIA_EXTS:
                continue
            full = os.path.join(root, fname)
            if os.path.islink(full):
                if os.path.commonpath([base, os.path.realpath(full)]) != base:
                    continue
            candidates.append((full, fname))

    total = len(candidates)
    if progress_cb:
        progress_cb(0, max(1, total), f"Found {total} media files in {share_row['name']}")

    seen_rel = set()
    indexed = 0
    added = 0
    for idx, (full, fname) in enumerate(candidates, 1):
        try:
            st = os.stat(full)
        except OSError:
            continue
        rel = os.path.relpath(full, base).replace(os.sep, "/")
        vpath = f"{vroot}/{rel}" if vroot else rel
        seen_rel.add(rel)
        existing = db.fetchone(
            "SELECT id FROM catalog_items WHERE share_id=? AND rel_path=?",
            (share_row["id"], rel),
        )
        if existing:
            db.execute(
                """UPDATE catalog_items
                   SET virtual_path=?, size_bytes=?, mtime=?, available=1, last_indexed_at=?
                   WHERE id=?""",
                (vpath, st.st_size, int(st.st_mtime), now, existing["id"]),
            )
        else:
            db.execute(
                """INSERT INTO catalog_items
                   (id, share_id, node_id, virtual_path, rel_path, media_type, size_bytes, mtime, available, last_indexed_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                (str(uuid.uuid4()), share_row["id"], share_row["node_id"], vpath, rel,
                 share_row["media_type"], st.st_size, int(st.st_mtime), now),
            )
            added += 1
        indexed += 1
        if progress_cb and (idx % 25 == 0 or idx == total):
            progress_cb(idx, max(1, total), f"Indexing {fname[:60]}")

    # Mark locally disappeared files unavailable (never hard-delete automatically)
    for row in db.fetchall("SELECT id, rel_path FROM catalog_items WHERE share_id=?", (share_row["id"],)):
        if row["rel_path"] not in seen_rel:
            db.execute("UPDATE catalog_items SET available=0 WHERE id=?", (row["id"],))

    return {"indexed": indexed, "added": added, "share": share_row["name"]}


def _safe_strm_relpath(virtual_path: str, max_name_bytes: int = 220) -> str:
    """Convert virtual media path to a .strm path with UTF-8 byte-length <= max_name_bytes."""
    stem_full = os.path.splitext(virtual_path)[0]
    parent, base = os.path.split(stem_full)
    suffix = ".strm"
    if len((base + suffix).encode("utf-8")) > max_name_bytes:
        digest = hashlib.sha256(virtual_path.encode("utf-8")).hexdigest()[:8]
        tail = f"-{digest}{suffix}"
        budget = max_name_bytes - len(tail.encode("utf-8"))
        # Truncate cleanly on UTF-8 character boundary
        encoded = base.encode("utf-8")[:budget]
        short = encoded.decode("utf-8", "ignore").rstrip(" .")
        new_base = f"{short}{tail}"
    else:
        new_base = f"{base}{suffix}"
    return f"{parent}/{new_base}" if parent else new_base


def materialize_strm_files(
    db: Database,
    secret_box: SecretBox,
    public_base_url: str,
    target_dir: Path,
    share_id: str | None = None,
    stream_mode: str = "auto",
    token_ttl_seconds: int = 86400,
    viewer_node_id: str | None = None,
    progress_cb=None,
) -> dict:
    """Write .strm files pointing to short-lived HMAC-signed stream URLs.

    Never removes .strm files belonging to offline nodes.
    """
    target_dir.mkdir(parents=True, exist_ok=True)
    if share_id:
        items = db.fetchall(
            """SELECT c.*, s.name AS share_name, s.hide_origin_default, n.url AS node_url, n.status AS node_status
               FROM catalog_items c
               JOIN shares s ON s.id = c.share_id
               JOIN nodes n ON n.id = c.node_id
               WHERE c.share_id=? AND s.enabled=1""",
            (share_id,),
        )
    else:
        items = db.fetchall(
            """SELECT c.*, s.name AS share_name, s.hide_origin_default, n.url AS node_url, n.status AS node_status
               FROM catalog_items c
               JOIN shares s ON s.id = c.share_id
               JOIN nodes n ON n.id = c.node_id
               WHERE s.enabled=1 AND c.available=1 AND s.media_type != 'downloads'"""
        )

    written = skipped_offline = failed = 0
    errors: list[str] = []
    total_items = len(items)
    if progress_cb:
        progress_cb(0, max(1, total_items), f"Preparing {total_items} .strm files...")
    for idx, it in enumerate(items, 1):
        if it["node_status"] == "offline":
            skipped_offline += 1
            continue
        # Respect origin hiding / relay mode
        acl = db.fetchone(
            "SELECT * FROM share_acls WHERE share_id=? AND node_id=?",
            (it["share_id"], viewer_node_id or ""),
        ) if viewer_node_id else None
        if acl and not acl["can_read"]:
            continue

        # Always route .strm URLs through this node so tokens signed by our SecretBox
        # validate locally; remote shares are transparently relayed over Ed25519 mTLS/signed HTTP.
        base_url = public_base_url.rstrip("/")
        tok = secret_box.sign_stream_token(
            share_id=it["share_id"],
            rel_path=it["rel_path"],
            ttl_seconds=token_ttl_seconds,
            perm="r",
            viewer_node_id=viewer_node_id,
        )
        stream_url = f"{base_url}/api/storage/stream?{urlencode({'token': tok})}"
        stem = _safe_strm_relpath(it["virtual_path"])
        try:
            dest = safe_resolve_under(target_dir, stem)
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.parent / (dest.name + ".tmp")
            tmp.write_text(stream_url + "\n", encoding="utf-8")
            os.replace(tmp, dest)
            written += 1
        except (OSError, ValueError) as exc:
            failed += 1
            if len(errors) < 5:
                errors.append(f"{it['virtual_path'][:80]}: {exc}")
        if progress_cb and (idx % 50 == 0 or idx == total_items):
            progress_cb(idx, max(1, total_items), f"Writing .strm ({idx}/{total_items})")

    import time
    db.set_meta("last_strm_refresh_ts", str(int(time.time())))
    return {
        "written": written,
        "skipped_offline_kept": skipped_offline,
        "failed": failed,
        "sample_errors": errors,
        "target_dir": str(target_dir),
    }


def materialize_new_strm_items(
    db: Database,
    secret_box: SecretBox,
    public_base_url: str,
    target_dir: Path,
    item_ids: list[str],
    token_ttl_seconds: int = 604800,
) -> int:
    """Write .strm files only for newly discovered non-download items (fast incremental sync)."""
    if not item_ids:
        return 0
    target_dir.mkdir(parents=True, exist_ok=True)
    placeholders = ",".join("?" for _ in item_ids)
    items = db.fetchall(
        f"""SELECT c.*, s.media_type AS share_media_type
            FROM catalog_items c JOIN shares s ON s.id=c.share_id
            WHERE c.id IN ({placeholders}) AND s.enabled=1 AND c.available=1 AND s.media_type != 'downloads'""",
        tuple(item_ids),
    )
    written = 0
    base_url = public_base_url.rstrip("/")
    for it in items:
        tok = secret_box.sign_stream_token(
            share_id=it["share_id"], rel_path=it["rel_path"], ttl_seconds=token_ttl_seconds, perm="r",
        )
        stream_url = f"{base_url}/api/storage/stream?{urlencode({'token': tok})}"
        stem = _safe_strm_relpath(it["virtual_path"])
        try:
            dest = safe_resolve_under(target_dir, stem)
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.parent / (dest.name + ".tmp")
            tmp.write_text(stream_url + "\n", encoding="utf-8")
            os.replace(tmp, dest)
            written += 1
        except (OSError, ValueError):
            continue
    return written


def maybe_auto_refresh_strm(
    db: Database,
    secret_box: SecretBox,
    public_base_url: str,
    target_dir: Path,
    *,
    enabled: bool,
    interval_hours: int,
    token_ttl_seconds: int,
    jobs=None,
) -> dict | None:
    """Rotate .strm HMAC tokens automatically before they expire."""
    import time

    if not enabled:
        return None
    # Only auto-refresh once at least one .strm sync has already been run (or catalog has items)
    last_ts = int(db.get_meta("last_strm_refresh_ts") or "0")
    if last_ts == 0:
        return None
    # Always refresh before half the token TTL elapses
    max_age = min(interval_hours * 3600, max(3600, token_ttl_seconds // 2))
    if (time.time() - last_ts) < max_age:
        return None
    job = jobs.create("strm", "Auto-rotating .strm tokens", total=1, message="Refreshing signed URLs...") if jobs else None
    try:
        res = materialize_strm_files(
            db=db,
            secret_box=secret_box,
            public_base_url=public_base_url,
            target_dir=target_dir,
            stream_mode="relay",
            token_ttl_seconds=token_ttl_seconds,
            progress_cb=jobs.progress_cb(job.id) if job else None,
        )
        if job:
            jobs.finish(job.id, res, f"Auto-rotated {res['written']} .strm tokens")
        return res
    except Exception as exc:
        if job:
            jobs.fail(job.id, str(exc))
        raise

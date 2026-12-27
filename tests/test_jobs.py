"""Tests for background JobStore progress tracking and offline->online catalog recovery."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from jellymerge.config import Settings
from jellymerge.main import create_app


def test_jobs_api_tracks_index_and_strm_progress(tmp_path: Path):
    media = tmp_path / "movies"
    media.mkdir()
    for i in range(5):
        (media / f"film_{i}.mkv").write_bytes(b"data")

    cfg = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm", node_name="hub", public_url="http://hub:1816")
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "StrongPassword!123", "node_name": "hub"},
    ).json()["csrf_token"]

    share = client.post(
        "/api/storage/shares",
        headers={"X-CSRF-Token": csrf},
        json={"name": "movies", "local_path": str(media), "media_type": "movies"},
    ).json()

    idx = client.post(f"/api/storage/shares/{share['id']}/index", headers={"X-CSRF-Token": csrf}).json()
    assert idx["indexed"] == 5
    job = client.get(f"/api/jobs/{idx['job_id']}").json()
    assert job["status"] == "done"
    assert job["percent"] == 100
    assert job["total"] == 5

    st = client.post("/api/sync/strm", headers={"X-CSRF-Token": csrf}, json={}).json()
    assert st["written"] == 5
    jobs_list = client.get("/api/jobs").json()
    assert len(jobs_list) >= 2


def test_catalog_recovers_available_when_peer_comes_back_online(tmp_path: Path):
    import asyncio
    from jellymerge.services.health import check_peer_once

    cfg = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm", node_name="hub", public_url="http://hub:1816")
    app = create_app(cfg, enable_background_health=False)
    db = app.state.db
    now = int(time.time())
    db.execute(
        """INSERT INTO nodes (id, name, url, public_key_b64, role, is_local, status, created_at, updated_at)
           VALUES ('peer-1', 'p1', 'http://127.0.0.1:1', 'k', 'storage', 0, 'offline', ?, ?)""",
        (now, now),
    )
    db.execute(
        """INSERT INTO shares (id, node_id, name, virtual_root, media_type, local_path, enabled, created_at, updated_at)
           VALUES ('s1', 'peer-1', 'movies', 'movies', 'movies', NULL, 1, ?, ?)""",
        (now, now),
    )
    db.execute(
        """INSERT INTO catalog_items (id, share_id, node_id, virtual_path, rel_path, media_type, size_bytes, mtime, available, last_indexed_at)
           VALUES ('i1', 's1', 'peer-1', 'movies/a.mkv', 'a.mkv', 'movies', 100, ?, 0, ?)""",
        (now, now),
    )
    # Simulate peer responding 200 by patching httpx.AsyncClient.get
    import httpx
    orig_get = httpx.AsyncClient.get

    async def fake_get(self, url, *a, **kw):
        return httpx.Response(200, json={"status": "ok", "node": "truenas-toulouse"})

    httpx.AsyncClient.get = fake_get
    try:
        peer = db.fetchone("SELECT * FROM nodes WHERE id='peer-1'")
        st = asyncio.run(check_peer_once(db, peer))
        assert st == "online"
        assert db.fetchone("SELECT name FROM nodes WHERE id='peer-1'")["name"] == "truenas-toulouse"
        assert db.fetchone("SELECT available FROM catalog_items WHERE id='i1'")["available"] == 1
    finally:
        httpx.AsyncClient.get = orig_get


def test_strm_auto_refresh_skips_fresh_and_rotates_stale(tmp_path: Path):
    from jellymerge.services.strm import maybe_auto_refresh_strm

    media = tmp_path / "movies"
    media.mkdir()
    (media / "m.mkv").write_bytes(b"video")

    cfg = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm", node_name="hub", public_url="http://hub:1816")
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "StrongPassword!123", "node_name": "hub"},
    ).json()["csrf_token"]
    client.post("/api/storage/shares", headers={"X-CSRF-Token": csrf},
                json={"name": "movies", "local_path": str(media), "media_type": "movies"})

    # Never synced manually -> does not auto-run yet
    assert maybe_auto_refresh_strm(
        app.state.db, app.state.secret_box, cfg.public_url, cfg.strm_dir,
        enabled=True, interval_hours=24, token_ttl_seconds=604800,
    ) is None

    # Initial manual sync sets last_strm_refresh_ts
    client.post("/api/sync/strm", headers={"X-CSRF-Token": csrf}, json={"token_ttl_seconds": 3600})
    strm_file = cfg.strm_dir / "movies" / "m.strm"
    old_url = strm_file.read_text()

    # Fresh -> skipped
    assert maybe_auto_refresh_strm(
        app.state.db, app.state.secret_box, cfg.public_url, cfg.strm_dir,
        enabled=True, interval_hours=24, token_ttl_seconds=604800,
    ) is None

    # Simulate stale timestamp (> interval) -> rotates cleanly & atomically (no .tmp left)
    app.state.db.set_meta("last_strm_refresh_ts", str(int(time.time()) - 90000))
    res = maybe_auto_refresh_strm(
        app.state.db, app.state.secret_box, cfg.public_url, cfg.strm_dir,
        enabled=True, interval_hours=24, token_ttl_seconds=604800, jobs=app.state.jobs,
    )
    assert res and res["written"] == 1
    assert strm_file.read_text() != old_url
    assert not list(cfg.strm_dir.rglob("*.tmp"))


def test_auto_sync_cycle_detects_new_file_and_triggers_jellyfin(tmp_path: Path):
    import asyncio
    import httpx
    from jellymerge.services.health import run_auto_sync_cycle

    media = tmp_path / "movies"
    media.mkdir()
    cfg = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm", node_name="hub", public_url="http://hub:1816")
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "StrongPassword!123", "node_name": "hub"},
    ).json()["csrf_token"]
    client.post("/api/storage/shares", headers={"X-CSRF-Token": csrf},
                json={"name": "movies", "local_path": str(media), "media_type": "movies"})
    client.put("/api/jellyfin", headers={"X-CSRF-Token": csrf},
               json={"url": "http://127.0.0.1:8096", "api_key": "tok-test"})

    calls = []
    orig_post = httpx.AsyncClient.post

    async def fake_post(self, url, *a, **kw):
        calls.append(str(url))
        return httpx.Response(204, request=httpx.Request("POST", str(url)))

    httpx.AsyncClient.post = fake_post
    try:
        # Cycle with NO new files -> does NOT spam Jellyfin refresh
        r1 = asyncio.run(run_auto_sync_cycle(app.state.db, cfg, identity=app.state.identity, secret_box=app.state.secret_box, jobs=app.state.jobs))
        assert r1["local_added"] == 0 and r1["jf_refreshed"] is False
        assert calls == []

        # Drop a new movie -> cycle detects +1 and triggers POST /Library/Refresh
        (media / "new_movie.mkv").write_bytes(b"new-movie")
        r2 = asyncio.run(run_auto_sync_cycle(app.state.db, cfg, identity=app.state.identity, secret_box=app.state.secret_box, jobs=app.state.jobs))
        assert r2["local_added"] == 1 and r2["jf_refreshed"] is True
        assert any("/Library/Refresh" in u for u in calls)
        assert app.state.db.get_meta("last_auto_sync_ts") is not None
    finally:
        httpx.AsyncClient.post = orig_post

"""Storage HTTP Range streaming, virtual drive privacy, and scoped WebDAV tests."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from jellymerge.config import Settings
from jellymerge.main import create_app


def _setup(tmp_path: Path):
    media = tmp_path / "media" / "movies"
    media.mkdir(parents=True)
    (media / "sample.mkv").write_bytes(b"0123456789ABCDEF" * 16)  # 256 bytes
    cfg = Settings(
        data_dir=tmp_path / "data",
        strm_dir=tmp_path / "strm",
        node_name="hub",
        public_url="http://testserver",
    )
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "StrongPassword!123", "node_name": "hub"},
    ).json()["csrf_token"]
    return client, app, csrf, media


def test_http_range_streaming_and_strm(tmp_path: Path):
    client, app, csrf, media = _setup(tmp_path)
    sr = client.post(
        "/api/storage/shares",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "movies",
            "local_path": str(media),
            "media_type": "movies",
            "read_only_default": True,
            "hide_origin_default": True,
        },
    )
    assert sr.status_code == 200, sr.text
    assert sr.json()["index"]["indexed"] == 1

    cat = client.get("/api/storage/catalog").json()
    assert len(cat) == 1
    item_id = cat[0]["id"]

    # Sign stream URL & test HTTP Range 206
    sig = client.post(f"/api/storage/sign/{item_id}", headers={"X-CSRF-Token": csrf}).json()
    token = sig["stream_url"].split("token=")[1]
    r = client.get(f"/api/storage/stream?token={token}", headers={"Range": "bytes=0-15"})
    assert r.status_code == 206
    assert r.headers["content-range"] == "bytes 0-15/256"
    assert r.content == b"0123456789ABCDEF"

    # HEAD works without body
    hr = client.head(f"/api/storage/stream?token={token}", headers={"Range": "bytes=0-9"})
    assert hr.status_code == 206
    assert hr.headers["content-length"] == "10"

    # Generate .strm
    st = client.post("/api/sync/strm", headers={"X-CSRF-Token": csrf}, json={"stream_mode": "relay"}).json()
    assert st["written"] == 1
    strm_file = tmp_path / "strm" / "movies" / "sample.strm"
    assert strm_file.is_file()
    assert "/api/storage/stream?token=" in strm_file.read_text()


def test_webdav_read_only_vs_write_and_quota(tmp_path: Path):
    client, app, csrf, media = _setup(tmp_path)
    sr = client.post(
        "/api/storage/shares",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "vault",
            "local_path": str(media),
            "media_type": "movies",
            "read_only_default": True,
            "quota_bytes": 300,  # existing file is 256 bytes, only 44 bytes left
        },
    ).json()
    share_id = sr["id"]
    box = app.state.secret_box

    # Read-only token can PROPFIND & GET, cannot PUT
    ro_tok = box.sign_stream_token(share_id, "", ttl_seconds=60, perm="r")
    assert client.request("PROPFIND", "/webdav/vault/", headers={"Authorization": f"Bearer {ro_tok}"}).status_code == 207
    assert client.get("/webdav/vault/sample.mkv", headers={"Authorization": f"Bearer {ro_tok}"}).status_code == 200
    assert client.put("/webdav/vault/new.txt", headers={"Authorization": f"Bearer {ro_tok}"}, content=b"hi").status_code == 403

    # Write token with quota enforced (no ACL write = still denied)
    rw_tok = box.sign_stream_token(share_id, "", ttl_seconds=60, perm="rw", viewer_node_id="peer-x")
    assert client.put("/webdav/vault/new.txt", headers={"Authorization": f"Bearer {rw_tok}"}, content=b"hi").status_code == 403

    # Traversal attempt rejected
    assert client.get("/webdav/vault/../secret.txt", headers={"Authorization": f"Bearer {ro_tok}"}).status_code in (400, 404)


def test_strm_long_anime_filename_truncated_safely(tmp_path: Path):
    from jellymerge.services.strm import _safe_strm_relpath
    long_name = "series/Saiki K/Season 2/" + ("Super Long Anime Episode Title " * 12) + "Bluray-1080p.mkv"
    safe = _safe_strm_relpath(long_name)
    fname = safe.split("/")[-1]
    assert fname.endswith(".strm")
    assert len(fname.encode("utf-8")) <= 220
    # Deterministic and collision-resistant
    assert safe == _safe_strm_relpath(long_name)
    assert safe != _safe_strm_relpath(long_name.replace("1080p", "2160p"))


def test_downloads_share_is_unmerged_and_excluded_from_strm(tmp_path: Path):
    client, app, csrf, media = _setup(tmp_path)
    sr = client.post(
        "/api/storage/shares",
        headers={"X-CSRF-Token": csrf},
        json={"name": "torrents", "local_path": str(media), "media_type": "downloads"},
    )
    assert sr.status_code == 200, sr.text
    assert sr.json()["virtual_root"] == "downloads/hub"
    # Excluded from automatic .strm generation so Jellyfin doesn't scan raw torrents
    st = client.post("/api/sync/strm", headers={"X-CSRF-Token": csrf}, json={}).json()
    assert st["written"] == 0

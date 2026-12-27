"""Security test suite for Jellymerge."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from jellymerge.config import Settings
from jellymerge.main import create_app
from jellymerge.security import (
    NodeIdentity,
    SecretBox,
    safe_resolve_under,
    validate_http_url,
)


def _make_client(tmp_path: Path) -> tuple[TestClient, Settings]:
    cfg = Settings(
        data_dir=tmp_path / "data",
        strm_dir=tmp_path / "strm",
        node_name="hub-mac",
        public_url="http://hub.local:1816",
        login_rate_limit_max=3,
        login_rate_limit_window=60,
    )
    app = create_app(cfg, enable_background_health=False)
    return TestClient(app), cfg


def _setup_admin(client: TestClient) -> str:
    r = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "SuperStrongPassword!123", "node_name": "hub-mac"},
    )
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


def test_security_headers_and_setup_locks(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    ui = client.get("/")
    assert ui.status_code == 200
    assert "text/html" in ui.headers["content-type"]
    assert "no-store" in ui.headers.get("cache-control", "")
    assert "/static/app.js?v=" in ui.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    r = client.get("/api/health")
    assert r.status_code == 200
    assert "version" in r.json() and "build" in r.json()
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]

    csrf = _setup_admin(client)
    assert csrf

    # Re-running setup MUST be forbidden
    r2 = client.post(
        "/api/auth/setup",
        json={"username": "evil", "password": "SuperStrongPassword!123"},
    )
    assert r2.status_code == 403


def test_csrf_and_rbac_enforced(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    csrf = _setup_admin(client)

    # State-changing request without CSRF MUST fail 403
    r = client.post("/api/swarm/invites", json={"target_role": "member"})
    assert r.status_code == 403

    # With valid CSRF, admin creates a viewer user
    r = client.post(
        "/api/auth/users",
        headers={"X-CSRF-Token": csrf},
        json={"username": "viewer1", "password": "ViewerPassword!123", "role": "viewer"},
    )
    assert r.status_code == 200

    # Log out & log in as viewer1
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    lr = client.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPassword!123"})
    assert lr.status_code == 200
    v_csrf = lr.json()["csrf_token"]

    # Viewer MUST NOT be allowed to create invites, view audit log, or add shares
    assert client.post("/api/swarm/invites", headers={"X-CSRF-Token": v_csrf}, json={}).status_code == 403
    assert client.get("/api/swarm/audit").status_code == 403
    assert client.post("/api/storage/shares", headers={"X-CSRF-Token": v_csrf}, json={"name": "x", "local_path": str(tmp_path)}).status_code == 403


def test_login_rate_limiter(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    _setup_admin(client)
    client.cookies.clear()
    for _ in range(3):
        r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 429
    assert "retry-after" in r.headers


def test_path_jail_blocks_traversal_and_symlink_escape(tmp_path: Path):
    root = tmp_path / "share"
    root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("topsecret")
    link = root / "escape.txt"
    os.symlink(outside, link)

    for bad in ("../secret.txt", "a/../../secret.txt", "%2e%2e/secret.txt", "/etc/passwd", "a\\..\\b", "file\x00.mkv", "escape.txt"):
        with pytest.raises(ValueError):
            safe_resolve_under(root, bad)


def test_hmac_stream_token_tamper_and_expiry(tmp_path: Path):
    box = SecretBox.load_or_create(None, tmp_path / ".master.key")
    tok = box.sign_stream_token("share-1", "movies/film.mkv", ttl_seconds=60, perm="r")
    claims = box.verify_stream_token(tok, required_perm="r")
    assert claims["s"] == "share-1"

    # Missing write perm MUST fail
    with pytest.raises(ValueError):
        box.verify_stream_token(tok, required_perm="w")

    # Tampered token MUST fail
    with pytest.raises(ValueError):
        box.verify_stream_token(tok[:-2] + "AA", required_perm="r")

    # Expired token MUST fail
    exp = box.sign_stream_token("share-1", "movies/film.mkv", ttl_seconds=-5, perm="r")
    with pytest.raises(ValueError):
        box.verify_stream_token(exp, required_perm="r")


def test_ssrf_blocks_metadata_and_bad_schemes():
    for bad in ("file:///etc/passwd", "gopher://127.0.0.1", "http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/"):
        with pytest.raises(ValueError):
            validate_http_url(bad, allow_private=True)
    assert validate_http_url("http://100.104.187.92:8096/", allow_private=True) == "http://100.104.187.92:8096"


def test_api_key_never_returned_in_get(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    csrf = _setup_admin(client)
    secret = "super-secret-jf-api-key-xyz"
    r = client.put(
        "/api/jellyfin",
        headers={"X-CSRF-Token": csrf},
        json={"url": "http://127.0.0.1:9999", "api_key": secret},
    )
    assert r.status_code == 200
    assert secret not in r.text
    g = client.get("/api/jellyfin")
    assert g.status_code == 200
    assert secret not in g.text
    assert g.json()["api_key_set"] is True


def test_ed25519_peer_signature_and_replay_blocked(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    csrf = _setup_admin(client)

    inv = client.post("/api/swarm/invites", headers={"X-CSRF-Token": csrf}, json={"target_role": "storage"}).json()
    peer_id_key = NodeIdentity.load_or_create(tmp_path / "peer_ed25519.pem")

    pair = client.post(
        "/api/peer/pair",
        json={
            "invite_token": inv["invite_token"],
            "node_name": "friend-10tb",
            "url": "http://100.64.0.9:1816",
            "public_key_b64": peer_id_key.public_key_b64,
            "cert_fingerprint": peer_id_key.fingerprint,
        },
    )
    assert pair.status_code == 200
    assigned = pair.json()["assigned_node_id"]

    # Reusing the same invite MUST fail 403
    pair2 = client.post(
        "/api/peer/pair",
        json={
            "invite_token": inv["invite_token"],
            "node_name": "attacker",
            "url": "http://100.64.0.10:1816",
            "public_key_b64": peer_id_key.public_key_b64,
        },
    )
    assert pair2.status_code == 403

    # Signed heartbeat succeeds once
    hdrs = peer_id_key.sign_request("POST", "/api/peer/heartbeat", b"", assigned)
    assert client.post("/api/peer/heartbeat", headers=hdrs).status_code == 200

    # Exact replay MUST fail 401
    assert client.post("/api/peer/heartbeat", headers=hdrs).status_code == 401

    # Revoked peer MUST fail 403
    client.post(f"/api/swarm/nodes/{assigned}/revoke", headers={"X-CSRF-Token": csrf})
    hdrs2 = peer_id_key.sign_request("POST", "/api/peer/heartbeat", b"", assigned)
    assert client.post("/api/peer/heartbeat", headers=hdrs2).status_code == 403

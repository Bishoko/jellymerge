"""Tests for the Settings tab API (persistence, export redaction, password change, guarded resets)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from jellymerge.config import Settings
from jellymerge.main import create_app


def _make(tmp_path: Path):
    cfg = Settings(
        data_dir=tmp_path / "data",
        strm_dir=tmp_path / "strm",
        node_name="mac-node",
        public_url="http://localhost:1816",
    )
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "InitialPassword!123", "node_name": "mac-node"},
    ).json()["csrf_token"]
    return client, cfg, csrf


def test_settings_update_persists_across_restart(tmp_path: Path):
    client, cfg, csrf = _make(tmp_path)
    r = client.put(
        "/api/settings",
        headers={"X-CSRF-Token": csrf},
        json={
            "node_name": "mac-paris-primary",
            "public_url": "http://100.107.22.71:1816",
            "stream_token_ttl_seconds": 7200,
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["node_name"] == "mac-paris-primary"

    # SSRF metadata URL blocked
    bad = client.put(
        "/api/settings",
        headers={"X-CSRF-Token": csrf},
        json={"public_url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert bad.status_code == 400

    # Reload a fresh app against the same data_dir and verify persistence
    cfg2 = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm")
    app2 = create_app(cfg2, enable_background_health=False)
    assert app2.state.settings.node_name == "mac-paris-primary"
    assert app2.state.settings.stream_token_ttl_seconds == 7200


def test_export_redacts_secrets_and_viewer_denied(tmp_path: Path):
    client, _, csrf = _make(tmp_path)
    secret = "jf-super-secret-token-999"
    client.put(
        "/api/jellyfin",
        headers={"X-CSRF-Token": csrf},
        json={"url": "http://127.0.0.1:9999", "api_key": secret},
    )
    exp = client.get("/api/settings/export")
    assert exp.status_code == 200
    assert secret not in exp.text
    assert "password_hash" not in exp.text

    # Viewer denied
    cu = client.post(
        "/api/auth/users",
        headers={"X-CSRF-Token": csrf},
        json={"username": "viewer1", "password": "ViewerPassword!123", "role": "viewer"},
    )
    assert cu.status_code == 200, cu.text
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    vcsrf = client.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPassword!123"}).json()["csrf_token"]
    assert client.get("/api/settings").status_code == 403
    assert client.post("/api/settings/reset", headers={"X-CSRF-Token": vcsrf}, json={"scope": "config", "confirm": "RESET"}).status_code == 403


def test_change_password_and_guarded_resets(tmp_path: Path):
    client, cfg, csrf = _make(tmp_path)

    # Wrong current password rejected
    assert client.post(
        "/api/settings/change-password",
        headers={"X-CSRF-Token": csrf},
        json={"current_password": "wrong", "new_password": "NewStrongPassword!123"},
    ).status_code == 403

    # Valid change works
    assert client.post(
        "/api/settings/change-password",
        headers={"X-CSRF-Token": csrf},
        json={"current_password": "InitialPassword!123", "new_password": "NewStrongPassword!123"},
    ).status_code == 200

    # Reset without RESET confirm rejected
    assert client.post(
        "/api/settings/reset",
        headers={"X-CSRF-Token": csrf},
        json={"scope": "config", "confirm": "nope"},
    ).status_code == 400

    # Reset config restores defaults
    client.put("/api/settings", headers={"X-CSRF-Token": csrf}, json={"node_name": "custom-name"})
    rc = client.post("/api/settings/reset", headers={"X-CSRF-Token": csrf}, json={"scope": "config", "confirm": "RESET"})
    assert rc.status_code == 200
    assert rc.json()["settings"]["node_name"] == "jellymerge-node"

    # Full reset creates backup and leaves admin when delete_users=False
    rf = client.post("/api/settings/reset", headers={"X-CSRF-Token": csrf}, json={"scope": "full", "confirm": "RESET"})
    assert rf.status_code == 200
    assert Path(rf.json()["backup"]).is_file()
    assert client.get("/api/auth/status").json()["initialized"] is True

    # Reset strm removes only .strm files
    (cfg.strm_dir / "a.strm").write_text("http://x")
    (cfg.strm_dir / "keep.txt").write_text("keep")
    rs = client.post("/api/settings/reset", headers={"X-CSRF-Token": csrf}, json={"scope": "strm", "confirm": "RESET"})
    assert rs.json()["removed_strm_files"] == 1
    assert (cfg.strm_dir / "keep.txt").is_file()

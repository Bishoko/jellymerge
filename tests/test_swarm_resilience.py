"""Swarm offline-resilience & topology visualizer tests."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from jellymerge.config import Settings
from jellymerge.main import create_app


def test_offline_node_preserves_swarm_and_strm(tmp_path: Path):
    media = tmp_path / "media"
    media.mkdir()
    (media / "local_movie.mkv").write_bytes(b"movie")

    cfg = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm", node_name="mac-hub", public_url="http://hub:1816")
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "StrongPassword!123", "node_name": "mac-hub"},
    ).json()["csrf_token"]

    # Create local share and .strm
    client.post(
        "/api/storage/shares",
        headers={"X-CSRF-Token": csrf},
        json={"name": "local", "local_path": str(media), "media_type": "movies"},
    )
    client.post("/api/sync/strm", headers={"X-CSRF-Token": csrf}, json={})

    # Add a peer node that goes offline with an existing catalog item + .strm
    inv = client.post("/api/swarm/invites", headers={"X-CSRF-Token": csrf}, json={"target_role": "storage"}).json()
    from jellymerge.security import NodeIdentity
    pk = NodeIdentity.load_or_create(tmp_path / "p3.pem")
    pair = client.post(
        "/api/peer/pair",
        json={"invite_token": inv["invite_token"], "node_name": "friend-10tb", "url": "http://127.0.0.1:1", "public_key_b64": pk.public_key_b64},
    ).json()
    p3_id = pair["assigned_node_id"]

    # Simulate peer going offline
    chk = client.post(f"/api/swarm/nodes/{p3_id}/check", headers={"X-CSRF-Token": csrf}).json()
    assert chk["status"] == "offline"

    # Topology & local catalog still work 100% and report offline node isolated
    topo = client.get("/api/swarm/topology").json()
    assert topo["summary"]["online_nodes"] == 1
    assert topo["summary"]["offline_nodes"] == 1
    assert (tmp_path / "strm" / "local" / "local_movie.strm").is_file()

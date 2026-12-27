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


def test_peer_catalog_export_and_acl_filtering(tmp_path: Path):
    from jellymerge.security import NodeIdentity
    from jellymerge.services.health import apply_remote_catalog

    media_pub = tmp_path / "pub"
    media_priv = tmp_path / "priv"
    media_pub.mkdir()
    media_priv.mkdir()
    (media_pub / "public_film.mkv").write_bytes(b"pub")
    (media_priv / "private_film.mkv").write_bytes(b"priv")

    cfg = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm", node_name="node-a", public_url="http://a:1816")
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "StrongPassword!123", "node_name": "node-a"},
    ).json()["csrf_token"]

    pub_s = client.post("/api/storage/shares", headers={"X-CSRF-Token": csrf},
                        json={"name": "pub", "local_path": str(media_pub), "media_type": "movies"}).json()
    priv_s = client.post("/api/storage/shares", headers={"X-CSRF-Token": csrf},
                         json={"name": "priv", "local_path": str(media_priv), "media_type": "movies"}).json()

    inv = client.post("/api/swarm/invites", headers={"X-CSRF-Token": csrf}, json={"target_role": "member"}).json()
    pk = NodeIdentity.load_or_create(tmp_path / "peer_b.pem")
    pid = client.post(
        "/api/peer/pair",
        json={"invite_token": inv["invite_token"], "node_name": "node-b", "url": "http://b:1816", "public_key_b64": pk.public_key_b64},
    ).json()["assigned_node_id"]

    # Deny read on priv share for node-b
    client.put(
        f"/api/storage/shares/{priv_s['id']}/acls",
        headers={"X-CSRF-Token": csrf},
        json={"node_id": pid, "can_read": False, "can_write": False, "can_see_origin": False},
    )

    hdrs = pk.sign_request("GET", "/api/peer/catalog", b"", pid)
    cat = client.get("/api/peer/catalog", headers=hdrs)
    assert cat.status_code == 200
    body = cat.json()
    assert [s["name"] for s in body["shares"]] == ["pub"]
    assert [i["virtual_path"] for i in body["items"]] == ["pub/public_film.mkv"]
    assert body["items"][0]["origin"] == "virtual"

    # Simulate node-b importing the remote catalog into its own DB
    cfg_b = Settings(data_dir=tmp_path / "data_b", strm_dir=tmp_path / "strm_b", node_name="node-b", public_url="http://b:1816")
    app_b = create_app(cfg_b, enable_background_health=False)
    db_b = app_b.state.db
    import time
    now = int(time.time())
    db_b.execute(
        """INSERT INTO nodes (id, name, url, public_key_b64, role, is_local, status, created_at, updated_at)
           VALUES ('node-a-id', 'node-a', 'http://a:1816', 'k', 'admin', 0, 'online', ?, ?)""",
        (now, now),
    )
    res = apply_remote_catalog(db_b, "node-a-id", body)
    assert res["shares"] == 1 and res["items"] == 1 and res["new_items"] == 1
    assert db_b.fetchone("SELECT name, local_path FROM shares WHERE id=?", (pub_s["id"],))["local_path"] is None

    # Ed25519-signed POST /api/peer/reindex works; unsigned fails 401
    rh = pk.sign_request("POST", "/api/peer/reindex", b"", pid)
    assert client.post("/api/peer/reindex", headers=rh).status_code == 200
    assert client.post("/api/peer/reindex").status_code == 401

    # Ed25519-signed peer HTTP Range stream works for pub share
    sh = pk.sign_request("GET", "/api/peer/stream", b"", pid)
    sr = client.get(
        f"/api/peer/stream?share_id={pub_s['id']}&rel_path=public_film.mkv",
        headers={**sh, "Range": "bytes=0-1"},
    )
    assert sr.status_code == 206
    assert sr.content == b"pu"

    # Denied for priv share (ACL can_read=False)
    sh2 = pk.sign_request("GET", "/api/peer/stream", b"", pid)
    assert client.get(f"/api/peer/stream?share_id={priv_s['id']}&rel_path=private_film.mkv", headers=sh2).status_code == 403

    # Traversal rejected
    sh3 = pk.sign_request("GET", "/api/peer/stream", b"", pid)
    assert client.get(f"/api/peer/stream?share_id={pub_s['id']}&rel_path=../priv/private_film.mkv", headers=sh3).status_code == 400

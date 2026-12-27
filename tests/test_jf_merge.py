"""End-to-end tests for reusable Jellyfin 12.x offline DB merger."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from jellymerge.services.jf_merge import merge_jellyfin_dbs

SCHEMA = """
CREATE TABLE __EFMigrationsHistory (MigrationId TEXT PRIMARY KEY, ProductVersion TEXT);
CREATE TABLE Users (
    Id TEXT PRIMARY KEY, InternalId INTEGER, Username TEXT UNIQUE, NormalizedUsername TEXT UNIQUE,
    Password TEXT
);
CREATE TABLE Permissions (Id INTEGER PRIMARY KEY AUTOINCREMENT, UserId TEXT, Kind INTEGER, Value INTEGER);
CREATE TABLE Preferences (Id INTEGER PRIMARY KEY AUTOINCREMENT, UserId TEXT, Kind INTEGER, Value TEXT);
CREATE TABLE BaseItems (Id TEXT PRIMARY KEY, Type TEXT, Name TEXT, ProductionYear INTEGER, Path TEXT);
CREATE TABLE BaseItemProviders (ItemId TEXT, ProviderId TEXT, ProviderValue TEXT);
CREATE TABLE UserData (
    ItemId TEXT, UserId TEXT, CustomDataKey TEXT, AudioStreamIndex INTEGER, IsFavorite INTEGER,
    LastPlayedDate TEXT, Likes INTEGER, PlayCount INTEGER, PlaybackPositionTicks INTEGER,
    Played INTEGER, Rating REAL, SubtitleStreamIndex INTEGER, RetentionDate TEXT,
    PRIMARY KEY (ItemId, UserId, CustomDataKey)
);
CREATE TABLE PlaybackActivity (
    DateCreated TEXT, UserId TEXT, ItemId TEXT, ItemType TEXT, ItemName TEXT,
    PlaybackMethod TEXT, ClientName TEXT, DeviceName TEXT, PlayDuration INTEGER
);
"""


def _init_db(path: Path, mig: str = "20261002210711_MakeOwnerIdIndexesPartial"):
    con = sqlite3.connect(str(path))
    con.executescript(SCHEMA)
    con.execute("INSERT INTO __EFMigrationsHistory VALUES (?, '10.0.11')", (mig,))
    con.commit()
    return con


def test_merge_users_kind5_userdata_and_idempotency(tmp_path: Path):
    src_db = tmp_path / "src.db"
    dst_db = tmp_path / "dst.db"
    src_pb = tmp_path / "src_pb.db"
    dst_pb = tmp_path / "dst_pb.db"

    s = _init_db(src_db)
    s.execute("INSERT INTO Users VALUES ('U-A', 1, 'alice', 'ALICE', 'hash-alice')")
    s.execute("INSERT INTO Permissions (UserId, Kind, Value) VALUES ('U-A', 0, 0)")
    s.execute("INSERT INTO BaseItems VALUES ('LIB-A', 'CollectionFolder', 'Films', NULL, '/config/root/Films')")
    s.execute("INSERT INTO Preferences (UserId, Kind, Value) VALUES ('U-A', 5, 'lib-a')")
    s.execute("INSERT INTO BaseItems VALUES ('MOV-A', 'Movie', 'Inception', 2010, '/media/movies/Inception.mkv')")
    s.execute("INSERT INTO BaseItemProviders VALUES ('MOV-A', 'Tmdb', '27205')")
    s.execute("INSERT INTO UserData VALUES ('MOV-A', 'U-A', 'k1', NULL, 1, '2026-12-01', 1, 2, 0, 1, 9.0, NULL, NULL)")
    s.commit(); s.close()

    d = _init_db(dst_db)
    d.execute("INSERT INTO Users VALUES ('U-B', 1, 'bob', 'BOB', 'hash-bob')")
    d.execute("INSERT INTO BaseItems VALUES ('LIB-B', 'CollectionFolder', 'Films', NULL, '/jf/root/Films')")
    d.execute("INSERT INTO BaseItems VALUES ('MOV-B', 'Movie', 'Inception', 2010, '/nas/movies/Inception.mkv')")
    d.execute("INSERT INTO BaseItemProviders VALUES ('MOV-B', 'Tmdb', '27205')")
    d.commit(); d.close()

    for p in (src_pb, dst_pb):
        c = sqlite3.connect(str(p))
        c.execute("CREATE TABLE PlaybackActivity (DateCreated TEXT, UserId TEXT, ItemId TEXT, ItemType TEXT, ItemName TEXT, PlaybackMethod TEXT, ClientName TEXT, DeviceName TEXT, PlayDuration INTEGER)")
        c.commit(); c.close()
    sp = sqlite3.connect(str(src_pb))
    sp.execute("INSERT INTO PlaybackActivity VALUES ('2026-12-01 20:00:00', 'U-A', 'MOV-A', 'Movie', 'Inception', 'DirectPlay', 'Web', 'Chrome', 600)")
    sp.commit(); sp.close()

    # Dry-run modifies nothing
    dry = merge_jellyfin_dbs(str(src_db), str(dst_db), src_playback_db=str(src_pb), dst_playback_db=str(dst_pb), apply=False)
    assert dry["users"]["new"] == ["alice"]
    assert sqlite3.connect(str(dst_db)).execute("SELECT count(*) FROM Users").fetchone()[0] == 1

    # Apply creates backup & merges cleanly
    rep = merge_jellyfin_dbs(
        str(src_db), str(dst_db), backup_dir=tmp_path / "bk",
        src_playback_db=str(src_pb), dst_playback_db=str(dst_pb), apply=True,
    )
    assert len(rep["backups"]) == 2
    assert rep["integrity_check"] == "ok"
    assert rep["foreign_key_issues"] == 0

    dc = sqlite3.connect(str(dst_db))
    assert dc.execute("SELECT Password FROM Users WHERE Id='U-A'").fetchone()[0] == "hash-alice"
    # EnabledFolders Kind=5 remapped LIB-A -> LIB-B!
    assert dc.execute("SELECT Value FROM Preferences WHERE UserId='U-A' AND Kind=5").fetchone()[0] == "lib-b"
    assert dc.execute("SELECT ItemId, Played, IsFavorite FROM UserData WHERE UserId='U-A'").fetchone() == ("MOV-B", 1, 1)

    # Second run is idempotent
    rep2 = merge_jellyfin_dbs(str(src_db), str(dst_db), src_playback_db=str(src_pb), dst_playback_db=str(dst_pb), apply=True)
    assert rep2["users"]["new"] == []
    assert rep2["playback_activity"]["inserted"] == 0
    assert rep2["playback_activity"]["skipped_duplicate"] == 1


def test_merge_aborts_on_migration_mismatch(tmp_path: Path):
    src_db = tmp_path / "s.db"
    dst_db = tmp_path / "d.db"
    _init_db(src_db, "20261002210711_MakeOwnerIdIndexesPartial").close()
    _init_db(dst_db, "20260524120336_AddUniqueNormalizedUsernameIndex").close()
    with pytest.raises(ValueError, match="mismatch"):
        merge_jellyfin_dbs(str(src_db), str(dst_db), apply=False)


def test_merge_users_ignores_accents_and_supports_user_map(tmp_path: Path):
    src_db = tmp_path / "src_acc.db"
    dst_db = tmp_path / "dst_acc.db"
    s = _init_db(src_db)
    s.execute("INSERT INTO Users VALUES ('U-ACC', 1, 'pépito', 'PÉPITO', 'h1')")
    s.execute("INSERT INTO Users VALUES ('U-NICK', 2, 'old_nick', 'OLD_NICK', 'h2')")
    s.commit(); s.close()
    d = _init_db(dst_db)
    d.execute("INSERT INTO Users VALUES ('U-PEP', 1, 'pepito', 'PEPITO', 'h-pep')")
    d.execute("INSERT INTO Users VALUES ('U-NEW', 2, 'new_nick', 'NEW_NICK', 'h-new')")
    d.commit(); d.close()

    rep = merge_jellyfin_dbs(
        str(src_db), str(dst_db), user_map={"old_nick": "new_nick"}, ignore_accents=True, apply=False
    )
    assert rep["users"]["new"] == []
    assert sorted(rep["users"]["matched_existing"]) == ["old_nick", "pépito"]


def test_merge_same_db_users_combines_history_and_deletes_source(tmp_path: Path):
    from jellymerge.services.jf_merge import merge_same_db_users

    db = tmp_path / "jf.db"
    pb = tmp_path / "pb.db"
    c = _init_db(db)
    c.execute("CREATE TABLE ActivityLogs (Id INTEGER PRIMARY KEY AUTOINCREMENT, UserId TEXT, Name TEXT)")
    c.execute("INSERT INTO Users VALUES ('U1', 1, 'pepito', 'PEPITO', 'h1')")
    c.execute("INSERT INTO Users VALUES ('U2', 2, 'pepito2', 'PEPITO2', 'h2')")
    c.execute("INSERT INTO UserData VALUES ('M1', 'U1', 'k1', NULL, 0, '2026-11-01', NULL, 1, 0, 1, NULL, NULL, NULL)")
    c.execute("INSERT INTO UserData VALUES ('M1', 'U2', 'k1', NULL, 1, '2026-12-01', 1, 2, 0, 1, 8.5, NULL, NULL)")
    c.execute("INSERT INTO UserData VALUES ('M2', 'U2', 'k2', NULL, 0, '2026-12-02', NULL, 1, 500, 0, NULL, NULL, NULL)")
    c.execute("INSERT INTO ActivityLogs (UserId, Name) VALUES ('U1', 'log1')")
    c.execute("INSERT INTO ActivityLogs (UserId, Name) VALUES ('U2', 'log2')")
    c.commit(); c.close()

    pc = sqlite3.connect(str(pb))
    pc.execute("CREATE TABLE PlaybackActivity (DateCreated TEXT, UserId TEXT, ItemId TEXT, ItemType TEXT, ItemName TEXT, PlaybackMethod TEXT, ClientName TEXT, DeviceName TEXT, PlayDuration INTEGER)")
    pc.execute("INSERT INTO PlaybackActivity VALUES ('2026-12-01', 'U2', 'M1', 'Movie', 'Film', 'DirectPlay', 'Web', 'Chrome', 300)")
    pc.commit(); pc.close()

    dry = merge_same_db_users(str(db), "pepito2", "pepito", playback_db_path=str(pb), apply=False)
    assert dry["userdata"] == {"merged": 1, "moved": 1}
    assert dry["activity_logs_moved"] == 1
    assert dry["playback_activity_moved"] == 1

    rep = merge_same_db_users(str(db), "pepito2", "pepito", backup_dir=tmp_path / "bk", playback_db_path=str(pb), apply=True)
    assert rep["deleted_source"] is True
    assert rep["integrity_check"] == "ok"
    assert len(rep["backups"]) == 2
    cc = sqlite3.connect(str(db))
    assert cc.execute("SELECT Username FROM Users").fetchall() == [("pepito",)]
    assert cc.execute("SELECT PlayCount, IsFavorite, Rating FROM UserData WHERE UserId='U1' AND ItemId='M1'").fetchone() == (3, 1, 8.5)
    assert cc.execute("SELECT COUNT(*) FROM ActivityLogs WHERE UserId='U1'").fetchone()[0] == 2
    assert sqlite3.connect(str(pb)).execute("SELECT UserId FROM PlaybackActivity").fetchone()[0] == "U1"


def test_backup_node_db_local_and_peer_admin_gate(tmp_path: Path):
    from fastapi.testclient import TestClient
    from jellymerge.config import Settings
    from jellymerge.main import create_app
    from jellymerge.security import NodeIdentity

    jf_db = tmp_path / "jellyfin.db"
    pb_db = tmp_path / "playback_reporting.db"
    _init_db(jf_db).close()
    sqlite3.connect(str(pb_db)).execute("CREATE TABLE PlaybackActivity (DateCreated TEXT)").close()

    cfg = Settings(data_dir=tmp_path / "data", strm_dir=tmp_path / "strm", node_name="hub", public_url="http://hub:1816")
    app = create_app(cfg, enable_background_health=False)
    client = TestClient(app)
    csrf = client.post(
        "/api/auth/setup",
        json={"username": "admin", "password": "StrongPassword!123", "node_name": "hub"},
    ).json()["csrf_token"]
    client.put(
        "/api/jellyfin",
        headers={"X-CSRF-Token": csrf},
        json={"url": "http://127.0.0.1:8096", "api_key": "tok", "db_path": str(jf_db), "playback_db_path": str(pb_db)},
    )

    # Local backup works & returns both paths
    bk = client.post("/api/jellyfin/backup", headers={"X-CSRF-Token": csrf}, json={"include_playback": True})
    assert bk.status_code == 200, bk.text
    assert Path(bk.json()["db_path"]).is_file()
    assert Path(bk.json()["playback_db_path"]).is_file()

    # Non-admin peer MUST be denied 403
    inv_m = client.post("/api/swarm/invites", headers={"X-CSRF-Token": csrf}, json={"target_role": "member", "can_admin_swarm": False}).json()
    km = NodeIdentity.load_or_create(tmp_path / "pm.pem")
    mid = client.post("/api/peer/pair", json={"invite_token": inv_m["invite_token"], "node_name": "friend", "url": "http://f:1816", "public_key_b64": km.public_key_b64}).json()["assigned_node_id"]
    hm = km.sign_request("GET", "/api/peer/jellyfin-backup", b"", mid)
    assert client.get("/api/peer/jellyfin-backup?kind=jellyfin", headers=hm).status_code == 403

    # Admin peer succeeds & receives valid SQLite bytes
    inv_a = client.post("/api/swarm/invites", headers={"X-CSRF-Token": csrf}, json={"target_role": "admin", "can_admin_swarm": True}).json()
    ka = NodeIdentity.load_or_create(tmp_path / "pa.pem")
    aid = client.post("/api/peer/pair", json={"invite_token": inv_a["invite_token"], "node_name": "admin2", "url": "http://a2:1816", "public_key_b64": ka.public_key_b64}).json()["assigned_node_id"]
    ha = ka.sign_request("GET", "/api/peer/jellyfin-backup", b"", aid)
    resp = client.get("/api/peer/jellyfin-backup?kind=jellyfin", headers=ha)
    assert resp.status_code == 200
    assert resp.content.startswith(b"SQLite format 3\x00")

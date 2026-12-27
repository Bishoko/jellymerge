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

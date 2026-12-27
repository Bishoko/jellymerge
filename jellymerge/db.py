"""Control-plane SQLite database (WAL mode, explicit schema)."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    created_at INTEGER NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ip TEXT,
    user_agent TEXT
);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    cert_fingerprint TEXT,
    role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'storage')),
    jellyfin_mode TEXT NOT NULL DEFAULT 'standalone' CHECK (jellyfin_mode IN ('merged', 'synced', 'standalone')),
    network_mode TEXT NOT NULL DEFAULT 'overlay' CHECK (network_mode IN ('overlay', 'direct_mtls', 'relay')),
    is_local INTEGER NOT NULL DEFAULT 0,
    can_admin_swarm INTEGER NOT NULL DEFAULT 0,
    can_write_default INTEGER NOT NULL DEFAULT 0,
    can_see_origin_default INTEGER NOT NULL DEFAULT 0,
    bandwidth_hint_mbps INTEGER,
    status TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('online', 'degraded', 'offline', 'unknown', 'revoked')),
    last_seen INTEGER,
    last_error TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS invites (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    target_role TEXT NOT NULL DEFAULT 'member' CHECK (target_role IN ('admin', 'member', 'storage')),
    target_jellyfin_mode TEXT NOT NULL DEFAULT 'standalone' CHECK (target_jellyfin_mode IN ('merged', 'synced', 'standalone')),
    can_admin_swarm INTEGER NOT NULL DEFAULT 0,
    can_read_default INTEGER NOT NULL DEFAULT 1,
    can_write_default INTEGER NOT NULL DEFAULT 0,
    can_see_origin_default INTEGER NOT NULL DEFAULT 0,
    note TEXT,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    used_by_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS shares (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL UNIQUE,
    virtual_root TEXT NOT NULL,
    media_type TEXT NOT NULL DEFAULT 'mixed' CHECK (media_type IN ('movies', 'series', 'music', 'books', 'downloads', 'mixed')),
    local_path TEXT,
    read_only_default INTEGER NOT NULL DEFAULT 1,
    hide_origin_default INTEGER NOT NULL DEFAULT 1,
    quota_bytes INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS share_acls (
    share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    can_read INTEGER NOT NULL DEFAULT 1,
    can_write INTEGER NOT NULL DEFAULT 0,
    can_see_origin INTEGER NOT NULL DEFAULT 0,
    stream_mode TEXT NOT NULL DEFAULT 'auto' CHECK (stream_mode IN ('auto', 'direct', 'relay')),
    quota_bytes INTEGER,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (share_id, node_id)
);

CREATE TABLE IF NOT EXISTS catalog_items (
    id TEXT PRIMARY KEY,
    share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    virtual_path TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    media_type TEXT NOT NULL DEFAULT 'mixed',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    mtime INTEGER NOT NULL DEFAULT 0,
    provider_imdb TEXT,
    provider_tmdb TEXT,
    provider_tvdb TEXT,
    available INTEGER NOT NULL DEFAULT 1,
    last_indexed_at INTEGER NOT NULL,
    UNIQUE (share_id, rel_path)
);

CREATE TABLE IF NOT EXISTS integrations (
    kind TEXT PRIMARY KEY CHECK (kind IN ('jellyfin', 'seerr')),
    url TEXT NOT NULL,
    api_key_enc TEXT NOT NULL,
    db_path TEXT,
    playback_db_path TEXT,
    avatars_path TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'unknown',
    last_checked INTEGER,
    last_error TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_rules (
    id TEXT PRIMARY KEY,
    src_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    dst_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('strm', 'watch_state', 'seerr')),
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at INTEGER,
    last_status TEXT,
    last_summary TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS seerr_requests (
    id TEXT PRIMARY KEY,
    requested_by_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
    requested_by_user TEXT,
    media_type TEXT NOT NULL CHECK (media_type IN ('movie', 'tv')),
    tmdb_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    target_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'forwarded', 'available', 'failed')),
    external_id TEXT,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT,
    action TEXT NOT NULL,
    target TEXT,
    ip TEXT,
    ok INTEGER NOT NULL DEFAULT 1,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_catalog_share ON catalog_items(share_id);
CREATE INDEX IF NOT EXISTS idx_catalog_vpath ON catalog_items(virtual_path);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);
"""


class Database:
    """Thread-safe SQLite wrapper with WAL enabled."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._con = sqlite3.connect(str(self.path), check_same_thread=False)
        self._con.row_factory = sqlite3.Row
        self._con.executescript(SCHEMA)
        self._con.commit()
        self._migrate_shares_downloads()

    def _migrate_shares_downloads(self) -> None:
        """Upgrade existing shares table CHECK constraint to allow media_type='downloads'."""
        row = self._con.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='shares'"
        ).fetchone()
        if not row or "'downloads'" in (row[0] or ""):
            return
        with self._lock:
            self._con.execute("PRAGMA foreign_keys = OFF")
            try:
                self._con.executescript("""
                    CREATE TABLE shares_new (
                        id TEXT PRIMARY KEY,
                        node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                        name TEXT NOT NULL UNIQUE,
                        virtual_root TEXT NOT NULL,
                        media_type TEXT NOT NULL DEFAULT 'mixed' CHECK (media_type IN ('movies', 'series', 'music', 'books', 'downloads', 'mixed')),
                        local_path TEXT,
                        read_only_default INTEGER NOT NULL DEFAULT 1,
                        hide_origin_default INTEGER NOT NULL DEFAULT 1,
                        quota_bytes INTEGER,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    );
                    INSERT INTO shares_new SELECT * FROM shares;
                    DROP TABLE shares;
                    ALTER TABLE shares_new RENAME TO shares;
                """)
                self._con.commit()
            finally:
                self._con.execute("PRAGMA foreign_keys = ON")

    def close(self) -> None:
        with self._lock:
            self._con.close()

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._con.execute(sql, params)
            self._con.commit()
            return cur

    def executemany(self, sql: str, seq) -> sqlite3.Cursor:
        with self._lock:
            cur = self._con.executemany(sql, seq)
            self._con.commit()
            return cur

    def fetchone(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._con.execute(sql, params).fetchone()

    def fetchall(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._con.execute(sql, params).fetchall()

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.fetchone("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        self.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def purge_expired_sessions(self) -> None:
        self.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))

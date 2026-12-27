"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("JELLYMERGE_DATA_DIR", "/data")))
    strm_dir: Path = field(default_factory=lambda: Path(os.getenv("JELLYMERGE_STRM_DIR", "/strm")))
    port: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_PORT", "1816")))
    node_name: str = field(default_factory=lambda: os.getenv("JELLYMERGE_NODE_NAME", "jellymerge-node"))
    public_url: str = field(default_factory=lambda: os.getenv("JELLYMERGE_PUBLIC_URL", "http://localhost:1816").rstrip("/"))
    master_key: str | None = field(default_factory=lambda: os.getenv("JELLYMERGE_MASTER_KEY") or None)
    cookie_secure: bool = field(default_factory=lambda: _bool_env("JELLYMERGE_COOKIE_SECURE", False))
    session_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_SESSION_TTL", str(60 * 60 * 24 * 7))))
    stream_token_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_STREAM_TOKEN_TTL", "3600")))
    strm_auto_refresh_enabled: bool = field(default_factory=lambda: _bool_env("JELLYMERGE_STRM_AUTO_REFRESH", True))
    strm_refresh_interval_hours: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_STRM_REFRESH_HOURS", "24")))
    strm_token_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_STRM_TOKEN_TTL", "604800")))
    invite_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_INVITE_TTL", "900")))
    peer_clock_skew_seconds: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_PEER_CLOCK_SKEW", "60")))
    health_interval_seconds: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_HEALTH_INTERVAL", "30")))
    auto_sync_enabled: bool = field(default_factory=lambda: _bool_env("JELLYMERGE_AUTO_SYNC", True))
    auto_sync_interval_seconds: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_AUTO_SYNC_INTERVAL", "60")))
    login_rate_limit_max: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_LOGIN_RATE_MAX", "8")))
    login_rate_limit_window: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_LOGIN_RATE_WINDOW", "300")))
    allowed_origins: list[str] = field(
        default_factory=lambda: [o.strip() for o in os.getenv("JELLYMERGE_ALLOWED_ORIGINS", "").split(",") if o.strip()]
    )
    tls_cert: str | None = field(default_factory=lambda: os.getenv("JELLYMERGE_TLS_CERT") or None)
    tls_key: str | None = field(default_factory=lambda: os.getenv("JELLYMERGE_TLS_KEY") or None)
    tls_ca: str | None = field(default_factory=lambda: os.getenv("JELLYMERGE_TLS_CA") or None)
    allow_private_peer_urls: bool = field(default_factory=lambda: _bool_env("JELLYMERGE_ALLOW_PRIVATE_PEERS", True))
    max_webdav_upload_bytes: int = field(default_factory=lambda: int(os.getenv("JELLYMERGE_MAX_UPLOAD_BYTES", str(50 * 1024**3))))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "jellymerge.db"

    @property
    def master_key_path(self) -> Path:
        return self.data_dir / ".master.key"

    @property
    def node_key_path(self) -> Path:
        return self.data_dir / "node_ed25519.pem"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.strm_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

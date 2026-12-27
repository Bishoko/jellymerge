"""Pydantic request/response models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class SetupRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=10, max_length=256)
    node_name: str = Field(default="jellymerge-node", min_length=1, max_length=80)
    public_url: str | None = Field(default=None, max_length=256)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=10, max_length=256)
    role: Literal["admin", "operator", "viewer"] = "viewer"


class CreateInviteRequest(BaseModel):
    target_role: Literal["admin", "member", "storage"] = "member"
    target_jellyfin_mode: Literal["merged", "synced", "standalone"] = "standalone"
    can_admin_swarm: bool = False
    can_read_default: bool = True
    can_write_default: bool = False
    can_see_origin_default: bool = False
    ttl_seconds: int = Field(default=900, ge=60, le=86400)
    note: str | None = Field(default=None, max_length=200)


class PairRequest(BaseModel):
    invite_token: str = Field(min_length=16, max_length=256)
    node_name: str = Field(min_length=1, max_length=80)
    url: str = Field(min_length=8, max_length=256)
    public_key_b64: str = Field(min_length=32, max_length=128)
    cert_fingerprint: str | None = Field(default=None, max_length=128)
    network_mode: Literal["overlay", "direct_mtls", "relay"] = "overlay"
    bandwidth_hint_mbps: int | None = Field(default=None, ge=1, le=100000)


class JoinSwarmRequest(BaseModel):
    hub_url: str = Field(min_length=8, max_length=256)
    invite_token: str = Field(min_length=16, max_length=256)
    network_mode: Literal["overlay", "direct_mtls", "relay"] = "overlay"
    bandwidth_hint_mbps: int | None = Field(default=None, ge=1, le=100000)


class UpdateNodeRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    url: str | None = Field(default=None, min_length=8, max_length=256)
    role: Literal["admin", "member", "storage"] | None = None
    jellyfin_mode: Literal["merged", "synced", "standalone"] | None = None
    network_mode: Literal["overlay", "direct_mtls", "relay"] | None = None
    can_admin_swarm: bool | None = None
    can_write_default: bool | None = None
    can_see_origin_default: bool | None = None
    bandwidth_hint_mbps: int | None = Field(default=None, ge=1, le=100000)


class CreateShareRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    local_path: str = Field(min_length=1, max_length=512)
    virtual_root: str | None = Field(default=None, max_length=128)
    media_type: Literal["movies", "series", "music", "books", "downloads", "mixed"] = "mixed"
    read_only_default: bool = True
    hide_origin_default: bool = True
    quota_bytes: int | None = Field(default=None, ge=1)


class ShareAclRequest(BaseModel):
    node_id: str
    can_read: bool = True
    can_write: bool = False
    can_see_origin: bool = False
    stream_mode: Literal["auto", "direct", "relay"] = "auto"
    quota_bytes: int | None = Field(default=None, ge=0)


class IntegrationRequest(BaseModel):
    url: str = Field(min_length=8, max_length=256)
    api_key: str = Field(min_length=1, max_length=512)
    db_path: str | None = Field(default=None, max_length=512)
    playback_db_path: str | None = Field(default=None, max_length=512)
    avatars_path: str | None = Field(default=None, max_length=512)
    enabled: bool = True


class OfflineMergeRequest(BaseModel):
    src_db: str = Field(min_length=1, max_length=512)
    dst_db: str = Field(min_length=1, max_length=512)
    src_playback_db: str | None = Field(default=None, max_length=512)
    dst_playback_db: str | None = Field(default=None, max_length=512)
    src_avatars: str | None = Field(default=None, max_length=512)
    dst_avatars: str | None = Field(default=None, max_length=512)
    path_maps: list[str] = Field(default_factory=list)
    user_map: dict[str, str] = Field(default_factory=dict)
    ignore_accents: bool = True
    apply: bool = False


class MergeLocalUsersRequest(BaseModel):
    db_path: str = Field(min_length=1, max_length=512)
    src_username: str = Field(min_length=1, max_length=80)
    dst_username: str = Field(min_length=1, max_length=80)
    playback_db_path: str | None = Field(default=None, max_length=512)
    delete_source: bool = True
    ignore_accents: bool = True
    apply: bool = False


class BackupNodeDbRequest(BaseModel):
    node_id: str | None = None
    include_playback: bool = True


class StrmSyncRequest(BaseModel):
    share_id: str | None = None
    target_dir: str | None = Field(default=None, max_length=512)
    stream_mode: Literal["auto", "direct", "relay"] = "auto"
    token_ttl_seconds: int = Field(default=86400, ge=60, le=604800)


class SeerrForwardRequest(BaseModel):
    media_type: Literal["movie", "tv"]
    tmdb_id: int = Field(ge=1)
    title: str = Field(min_length=1, max_length=200)
    target_node_id: str | None = None
    requested_by_user: str | None = Field(default=None, max_length=64)


class UpdateSettingsRequest(BaseModel):
    node_name: str | None = Field(default=None, min_length=1, max_length=80)
    public_url: str | None = Field(default=None, min_length=8, max_length=256)
    cookie_secure: bool | None = None
    allow_private_peer_urls: bool | None = None
    session_ttl_seconds: int | None = Field(default=None, ge=300, le=60 * 60 * 24 * 30)
    stream_token_ttl_seconds: int | None = Field(default=None, ge=60, le=60 * 60 * 24 * 7)
    strm_auto_refresh_enabled: bool | None = None
    strm_refresh_interval_hours: int | None = Field(default=None, ge=1, le=168)
    strm_token_ttl_seconds: int | None = Field(default=None, ge=3600, le=60 * 60 * 24 * 30)
    invite_ttl_seconds: int | None = Field(default=None, ge=60, le=60 * 60 * 24)
    health_interval_seconds: int | None = Field(default=None, ge=10, le=600)
    auto_sync_enabled: bool | None = None
    auto_sync_interval_seconds: int | None = Field(default=None, ge=15, le=3600)
    peer_clock_skew_seconds: int | None = Field(default=None, ge=10, le=300)


class ResetRequest(BaseModel):
    scope: Literal["config", "integrations", "strm", "sessions", "full"]
    confirm: str = Field(min_length=1, max_length=16)
    delete_users: bool = False


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=10, max_length=256)
    revoke_other_sessions: bool = True

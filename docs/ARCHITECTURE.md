# Jellymerge Architecture

## Design Principle: Never Share a Live SQLite DB Over the Network

Two running Jellyfin instances writing to the same `jellyfin.db` will corrupt it (SQLite WAL/locking + Jellyfin in-memory caches). Jellymerge instead supports three safe modes:

| Mode | Use Case | Mechanism |
|---|---|---|
| `merged` | Consolidate Node A into Node B (e.g. Mac + TrueNAS → Mac transcoding) | Offline `jf_merge`: read-only source, automatic SQLite `.backup()`, dry-run preview, atomic apply, FK + integrity verification |
| `synced` | Two independent Jellyfins sharing watch history | Official Jellyfin HTTP API export/import (provider-ID matched, `Played=OR`, `IsFavorite=OR`) |
| `standalone` | Friend keeps own Jellyfin + shares 10 TB HDD / Seerr | Shared `.strm` / WebDAV virtual drive + Seerr request bridge |

## Security Boundaries

1. **Web UI Control Plane (Port `1816`):**
   - No default password; one-time setup wizard locks once an admin exists.
   - Argon2id password hashes; SHA-256-hashed session cookies (`HttpOnly`, `SameSite=Lax`, optional `Secure`).
   - Mandatory `X-CSRF-Token` header on all `POST`/`PUT`/`PATCH`/`DELETE` calls.
   - Sliding-window per-IP & per-username login rate limiter (`429 Retry-After`).
   - Strict CSP (zero inline scripts, zero external CDNs), `X-Frame-Options: DENY`, `nosniff`, `no-referrer`.
2. **Local Secrets:**
   - Jellyfin & Seerr API keys are Fernet-encrypted at rest (`/data/.master.key`, `0600`).
   - Never returned in API responses or transmitted to peers.
3. **Node-to-Node Protocol (`/api/peer/*`):**
   - Ed25519 keypair generated per node (`0600`).
   - Single-use, expiring invite tokens stored as SHA-256 hashes.
   - Signed canonical requests (`METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY)`) with ±60s clock skew check and bounded replay nonce cache.
   - Instant revocation (`revoked=1`) immediately blocks peer access.
4. **Media Sharing (`/api/storage/stream` & `/webdav/{share}/...`):**
   - Path-jail confinement (`safe_resolve_under` via `os.path.realpath` + `os.path.commonpath`).
   - Short-lived HMAC-SHA256 signed URLs bound to `(share_id, rel_path, exp, perm, viewer_node_id)`.
   - Per-node ACLs: `can_read`, `can_write`, `can_see_origin`, `stream_mode` (`auto`/`direct`/`relay`), `quota_bytes`.
   - Origin hiding: when `can_see_origin=false`, peers only see virtual paths (`virtual://...`) and stream via relay.
5. **Failure Isolation:**
   - Background health monitor pings peers every 30s with a 5s timeout.
   - Offline peers mark their catalog items `available=0` without deleting them or their `.strm` files.

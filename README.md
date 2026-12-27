# Jellymerge

**Security-first, single-container Jellyfin swarm manager** by [Bishoko](https://github.com/Bishoko/jellymerge).

Deploy one Docker container per node to share storage, merge or sync Jellyfin libraries and users, bridge Seerr requests, and monitor your swarm from a modern dark-mode Web UI on port **`1816`**.

## Why Jellymerge?

- **One container per node** (non-root `10001:10001`, `read_only: true`, `cap_drop: ALL`, no Docker socket).
- **Web UI + Interactive Node Visualizer** on port **`1816`** showing live topology, node roles, shares, bandwidth/network mode, and offline isolation.
- **Fast & secure WAN media sharing (no NFS/SMB over the internet):**
  - **Option A — `.strm` + HMAC-signed HTTP/2 Range streaming** (zero FUSE mounts, works cleanly on macOS, Linux, TrueNAS, Windows).
  - **Option B — Scoped WebDAV** (`/webdav/{share}/...`) with per-node read/write ACLs and byte quotas.
  - **Both supported together.**
- **Flexible Jellyfin modes (no unsafe shared live SQLite DB!):**
  - `merged` — safe one-shot offline SQLite DB merge (preserves original GUIDs, passwords, permissions, `EnabledFolders` remapped by library name, `UserData`, avatars, `Playback Reporting` stats; always **backup → dry-run → apply**).
  - `synced` — independent live Jellyfin DBs kept in sync via the official Jellyfin API.
  - `standalone` — keep your own Jellyfin isolated while sharing storage and/or Seerr requests.
- **Flexible networking:** Tailscale/WireGuard overlay, direct HTTPS/mTLS, or hub relay (hiding origin IPs & filesystem paths behind a unified virtual drive).
- **Offline resilience:** if a friend's node disconnects or crashes, only its catalog entries flip to `offline` — `.strm` files are preserved so Jellyfin never wipes watch history, and the rest of the swarm keeps running normally.
- **Zero-trust security:**
  - First-boot admin setup wizard (locks permanently once initialized).
  - Argon2id passwords, hashed `HttpOnly` / `SameSite=Lax` sessions, CSRF tokens on every state-changing request, login rate limiting.
  - Fernet-encrypted API keys at rest (never returned to browsers or sent to peers).
  - Single-use, expiring, SHA-256-hashed invite tokens.
  - Ed25519 signed node-to-node API with timestamp skew window + replay-attack nonce cache.
  - Strict path-jail confinement (blocks `../`, symlink escapes, null bytes, backslashes) + SSRF protections + full security audit log.

## Quick Start

```bash
cp .env.example .env
# Edit .env with your node name, Tailscale/public URL, and media mount path
docker compose up -d
```

Prebuilt multi-arch images (`linux/amd64` & `linux/arm64`) are published to `ghcr.io/bishoko/jellymerge` on every GitHub Release (`docker compose pull && docker compose up -d` to use them without building locally).

Open **`http://localhost:1816`**, complete the first-time admin setup wizard, then:
1. **Publish a share** under *Storage & Virtual Drive* (e.g. `/media/movies`).
2. **Generate a single-use invite** under *Invites & Pairing* (choose role `admin`, `member`, or `storage`, Jellyfin mode, write/origin ACLs).
3. On your friend's node, paste your Hub URL + invite token under *Join Another Swarm*.
4. Click **Sync .strm Files** or use the **Jellyfin Merge & Sync** tab.

## MCP Server (AI Agent Integration)

Jellymerge includes an optional stdio MCP server that connects strictly through the authenticated REST API (respecting RBAC, CSRF, and audit logging):

```bash
pip install -e ".[mcp]"
JELLYMERGE_URL=http://localhost:1816 \
JELLYMERGE_USERNAME=admin \
JELLYMERGE_PASSWORD=your-password \
python -m jellymerge.mcp_server
```

## Development & Tests

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
uvicorn jellymerge.main:create_app --factory --reload --port 1816
```

## AI Disclosure
We do read and understand the code, but unfortunately yes, this project was made using AI tools. (And we hate it).

"""Jellymerge MCP Server (stdio transport).

Connects strictly via Jellymerge's authenticated REST API (with CSRF token),
so RBAC, audit logging, and secret encryption remain enforced.

Env vars:
  JELLYMERGE_URL       (default: http://localhost:1816)
  JELLYMERGE_USERNAME  (required)
  JELLYMERGE_PASSWORD  (required)

Run:
  pip install "jellymerge[mcp]"
  python -m jellymerge.mcp_server
"""

from __future__ import annotations

import os
from typing import Any

import httpx

try:
    from mcp.server.fastmcp import FastMCP
except ImportError as exc:  # pragma: no cover
    raise SystemExit('MCP SDK not installed. Run: pip install "jellymerge[mcp]"') from exc


class JellymergeClient:
    """Thin authenticated REST client managing session cookie + CSRF header."""

    def __init__(self, base_url: str, username: str, password: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self._csrf: str | None = None
        self._client = httpx.Client(base_url=self.base_url, timeout=30.0)

    def _login(self) -> None:
        r = self._client.post("/api/auth/login", json={"username": self.username, "password": self.password})
        r.raise_for_status()
        self._csrf = r.json().get("csrf_token")

    def request(self, method: str, path: str, **kwargs) -> Any:
        if not self._csrf and not path.startswith("/api/health"):
            self._login()
        headers = dict(kwargs.pop("headers", {}) or {})
        if method.upper() != "GET" and self._csrf:
            headers["X-CSRF-Token"] = self._csrf
        resp = self._client.request(method, path, headers=headers, **kwargs)
        if resp.status_code == 401 and path != "/api/auth/login":
            self._login()
            if method.upper() != "GET" and self._csrf:
                headers["X-CSRF-Token"] = self._csrf
            resp = self._client.request(method, path, headers=headers, **kwargs)
        resp.raise_for_status()
        return resp.json()


def _client() -> JellymergeClient:
    url = os.getenv("JELLYMERGE_URL", "http://localhost:1816")
    user = os.getenv("JELLYMERGE_USERNAME", "")
    pw = os.getenv("JELLYMERGE_PASSWORD", "")
    if not user or not pw:
        raise RuntimeError("Set JELLYMERGE_USERNAME and JELLYMERGE_PASSWORD environment variables.")
    return JellymergeClient(url, user, pw)


mcp = FastMCP("jellymerge")


@mcp.tool()
def get_health() -> dict:
    """Return Jellymerge node health, version, and build SHA."""
    return httpx.get(f"{os.getenv('JELLYMERGE_URL', 'http://localhost:1816').rstrip('/')}/api/health", timeout=5.0).json()


@mcp.tool()
def get_topology() -> dict:
    """Return swarm topology graph (nodes, edges, online/offline counts, shares, items)."""
    return _client().request("GET", "/api/swarm/topology")


@mcp.tool()
def list_nodes() -> list[dict]:
    """List all nodes in the swarm with status, role, network mode, and key fingerprint."""
    return _client().request("GET", "/api/swarm/nodes")


@mcp.tool()
def check_node(node_id: str) -> dict:
    """Run an immediate health check against a peer node."""
    return _client().request("POST", f"/api/swarm/nodes/{node_id}/check")


@mcp.tool()
def list_shares() -> list[dict]:
    """List local and synced remote storage shares."""
    return _client().request("GET", "/api/storage/shares")


@mcp.tool()
def reindex_share(share_id: str) -> dict:
    """Re-index a local share or re-sync a remote share from its owning peer."""
    return _client().request("POST", f"/api/storage/shares/{share_id}/index")


@mcp.tool()
def sync_peer_drives() -> dict:
    """Pull shares and virtual catalog items from all online peer nodes."""
    return _client().request("POST", "/api/swarm/sync-catalogs")


@mcp.tool()
def search_catalog(query: str = "", available_only: bool = False, limit: int = 50) -> list[dict]:
    """Search the unified virtual drive catalog."""
    return _client().request(
        "GET",
        "/api/storage/catalog",
        params={"q": query, "available_only": str(available_only).lower(), "limit": max(1, min(limit, 500))},
    )


@mcp.tool()
def generate_strm(stream_mode: str = "relay", token_ttl_seconds: int = 604800) -> dict:
    """Generate .strm library files with HMAC-signed URLs (preserves offline peers)."""
    return _client().request(
        "POST",
        "/api/sync/strm",
        json={"stream_mode": stream_mode, "token_ttl_seconds": token_ttl_seconds},
    )


@mcp.tool()
def list_jobs(limit: int = 15) -> list[dict]:
    """List active and recent background jobs (indexing, syncing, .strm generation)."""
    return _client().request("GET", "/api/jobs", params={"limit": limit})


@mcp.tool()
def create_invite(
    target_role: str = "member",
    target_jellyfin_mode: str = "standalone",
    note: str = "",
    ttl_seconds: int = 900,
) -> dict:
    """Generate a single-use, expiring invite token to pair a new node (admin only)."""
    return _client().request(
        "POST",
        "/api/swarm/invites",
        json={
            "target_role": target_role,
            "target_jellyfin_mode": target_jellyfin_mode,
            "note": note or None,
            "ttl_seconds": ttl_seconds,
        },
    )


@mcp.tool()
def seerr_search(query: str) -> list[dict]:
    """Search media via the connected Seerr instance."""
    return _client().request("GET", "/api/seerr/search", params={"q": query})


@mcp.tool()
def seerr_requests() -> list[dict]:
    """List recent swarm Seerr requests."""
    return _client().request("GET", "/api/seerr/requests")


if __name__ == "__main__":  # pragma: no cover
    mcp.run()

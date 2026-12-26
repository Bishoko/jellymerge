"""Async Seerr (Jellyseerr/Overseerr/Seerr) API bridge."""

from __future__ import annotations

import httpx


async def seerr_health(url: str, api_key: str) -> dict:
    base = url.rstrip("/")
    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{base}/api/v1/status", headers={"X-Api-Key": api_key})
        r.raise_for_status()
        data = r.json()
        return {"version": data.get("version"), "status": "ok"}


async def seerr_search(url: str, api_key: str, query: str) -> list[dict]:
    base = url.rstrip("/")
    async with httpx.AsyncClient(timeout=8.0) as client:
        r = await client.get(
            f"{base}/api/v1/search",
            params={"query": query, "page": 1},
            headers={"X-Api-Key": api_key},
        )
        r.raise_for_status()
        out = []
        for it in r.json().get("results", [])[:20]:
            out.append({
                "tmdb_id": it.get("id"),
                "media_type": it.get("mediaType"),
                "title": it.get("title") or it.get("name"),
                "year": (it.get("releaseDate") or it.get("firstAirDate") or "")[:4],
                "media_info": (it.get("mediaInfo") or {}).get("status"),
            })
        return out


async def seerr_create_request(url: str, api_key: str, media_type: str, tmdb_id: int) -> dict:
    base = url.rstrip("/")
    payload: dict = {"mediaType": media_type, "mediaId": tmdb_id}
    if media_type == "tv":
        payload["seasons"] = "all"
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.post(
            f"{base}/api/v1/request",
            json=payload,
            headers={"X-Api-Key": api_key},
        )
        r.raise_for_status()
        return r.json()

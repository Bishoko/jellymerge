"""Safe API-based Jellyfin watch-state & user sync (for independent live nodes).

Unlike sharing a live SQLite DB across two servers (which corrupts SQLite),
this talks exclusively to each Jellyfin's official HTTP API.
"""

from __future__ import annotations

import httpx


async def jf_trigger_library_refresh(url: str, api_key: str) -> bool:
    """Trigger Jellyfin to scan libraries for newly added .strm/media files."""
    base = url.rstrip("/")
    headers = {"Authorization": f'MediaBrowser Token="{api_key}"'}
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.post(f"{base}/Library/Refresh", headers=headers)
        r.raise_for_status()
        return True


async def jf_health(url: str, api_key: str) -> dict:
    base = url.rstrip("/")
    async with httpx.AsyncClient(timeout=5.0) as client:
        pub = await client.get(f"{base}/System/Info/Public")
        pub.raise_for_status()
        info = pub.json()
        users = await client.get(
            f"{base}/Users",
            headers={"Authorization": f'MediaBrowser Token="{api_key}"'},
        )
        users.raise_for_status()
        return {
            "server_name": info.get("ServerName"),
            "version": info.get("Version"),
            "server_id": info.get("Id"),
            "user_count": len(users.json()),
        }


async def jf_export_watch_states(url: str, api_key: str) -> list[dict]:
    """Export compact watch-state snapshot keyed by username + provider IDs (for peer sync)."""
    base = url.rstrip("/")
    headers = {"Authorization": f'MediaBrowser Token="{api_key}"'}
    records: list[dict] = []
    async with httpx.AsyncClient(timeout=15.0) as client:
        u_resp = await client.get(f"{base}/Users", headers=headers)
        u_resp.raise_for_status()
        for user in u_resp.json():
            uid = user["Id"]
            uname = user["Name"]
            items_resp = await client.get(
                f"{base}/Users/{uid}/Items",
                params={
                    "Recursive": "true",
                    "IncludeItemTypes": "Movie,Episode",
                    "Filters": "IsPlayed,IsResumable,IsFavorite",
                    "Fields": "ProviderIds",
                    "Limit": "5000",
                },
                headers=headers,
            )
            items_resp.raise_for_status()
            for it in items_resp.json().get("Items", []):
                ud = it.get("UserData") or {}
                provs = it.get("ProviderIds") or {}
                if not provs:
                    continue
                records.append({
                    "username": uname,
                    "type": it.get("Type"),
                    "providers": provs,
                    "played": bool(ud.get("Played")),
                    "play_count": int(ud.get("PlayCount") or 0),
                    "position_ticks": int(ud.get("PlaybackPositionTicks") or 0),
                    "is_favorite": bool(ud.get("IsFavorite")),
                    "last_played": ud.get("LastPlayedDate") or "",
                })
    return records


async def jf_import_watch_states(url: str, api_key: str, records: list[dict]) -> dict:
    """Apply watch states from a peer onto local Jellyfin (OR played/favorite, max timestamp)."""
    base = url.rstrip("/")
    headers = {"Authorization": f'MediaBrowser Token="{api_key}"'}
    updated = skipped = 0
    async with httpx.AsyncClient(timeout=15.0) as client:
        u_resp = await client.get(f"{base}/Users", headers=headers)
        u_resp.raise_for_status()
        users_by_name = {u["Name"].lower(): u["Id"] for u in u_resp.json()}
        # Cache provider lookup per type
        for rec in records:
            uid = users_by_name.get((rec.get("username") or "").lower())
            if not uid:
                skipped += 1
                continue
            provs = rec.get("providers") or {}
            # Prefer Tmdb / Imdb / Tvdb lookup
            matched_id = None
            for key in ("Imdb", "Tmdb", "Tvdb"):
                val = provs.get(key)
                if not val:
                    continue
                q = await client.get(
                    f"{base}/Users/{uid}/Items",
                    params={
                        "Recursive": "true",
                        "IncludeItemTypes": rec.get("type", "Movie,Episode"),
                        "AnyProviderIdEquals": f"{key.lower()}.{val}",
                        "Limit": "1",
                    },
                    headers=headers,
                )
                if q.status_code == 200:
                    hits = q.json().get("Items", [])
                    if hits:
                        matched_id = hits[0]["Id"]
                        break
            if not matched_id:
                skipped += 1
                continue
            if rec.get("played"):
                await client.post(f"{base}/Users/{uid}/PlayedItems/{matched_id}", headers=headers)
            if rec.get("is_favorite"):
                await client.post(f"{base}/Users/{uid}/FavoriteItems/{matched_id}", headers=headers)
            updated += 1
    return {"updated": updated, "skipped": skipped}

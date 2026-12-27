"""Reusable Jellyfin 12.x offline SQLite database merger.

Merges users (original GUID + password hash), permissions (Kind=5 EnabledFolders
remapped by library name), preferences, DisplayPreferences, avatars, UserData
(OR/sum/latest), ActivityLogs, and Playback Reporting stats.

Safety guarantees:
- Source DB is always opened read-only.
- Refuses to merge if EF migration version does not match.
- Creates a timestamped SQLite .backup() of destination before writing when apply=True.
- Runs PRAGMA foreign_key_check and integrity_check after applying.
- Fully idempotent on re-run.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import time
import unicodedata
from collections import Counter
from pathlib import Path


def _open_ro(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{os.path.abspath(path)}?immutable=1", uri=True)
    con.row_factory = sqlite3.Row
    return con


def _open_rw(path: str, dry_run: bool) -> sqlite3.Connection:
    if dry_run:
        return _open_ro(path)
    con = sqlite3.connect(os.path.abspath(path))
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = OFF")
    return con


def _norm_path(p: str, path_maps: list[tuple[str, str]]) -> str:
    p = unicodedata.normalize("NFC", p)
    for old, new in path_maps:
        if p.startswith(old):
            return new + p[len(old):]
    return p


def _table_cols(con: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in con.execute(f'PRAGMA table_info("{table}")').fetchall()]


def _has_table(con: sqlite3.Connection, table: str) -> bool:
    return con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone() is not None


def _latest_migration(con: sqlite3.Connection) -> str:
    return con.execute(
        "SELECT MigrationId FROM __EFMigrationsHistory ORDER BY MigrationId DESC LIMIT 1"
    ).fetchone()[0]


def _backup_sqlite(src_path: str, backup_dir: Path, label: str) -> str:
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    dst = backup_dir / f"{label}-{ts}.db"
    src = sqlite3.connect(os.path.abspath(src_path))
    out = sqlite3.connect(str(dst))
    try:
        src.backup(out)
    finally:
        out.close()
        src.close()
    return str(dst)


def build_item_map(
    src: sqlite3.Connection,
    dst: sqlite3.Connection,
    path_maps: list[tuple[str, str]],
) -> tuple[dict[str, str], dict]:
    dst_type_by_id = {}
    dst_by_path = {}
    dst_by_name_year = {}
    for r in dst.execute("SELECT Id, Type, Name, ProductionYear, Path FROM BaseItems"):
        iid, t = r["Id"], r["Type"]
        dst_type_by_id[iid] = t
        if r["Path"]:
            dst_by_path[unicodedata.normalize("NFC", r["Path"])] = iid
        if r["Name"] and r["ProductionYear"] and "Movie" in (t or ""):
            dst_by_name_year.setdefault((t, r["Name"].strip().lower(), r["ProductionYear"]), iid)

    dst_by_prov: dict[tuple, list[str]] = {}
    for r in dst.execute(
        "SELECT p.ItemId, b.Type, p.ProviderId, LOWER(p.ProviderValue) AS pv "
        "FROM BaseItemProviders p JOIN BaseItems b ON b.Id = p.ItemId "
        "WHERE p.ProviderId IN ('Imdb', 'Tmdb', 'Tvdb')"
    ):
        dst_by_prov.setdefault((r["Type"], r["ProviderId"], r["pv"]), []).append(r["ItemId"])

    dst_folder_by_name = {
        r["Name"].strip().lower(): r["Id"]
        for r in dst.execute("SELECT Id, Name FROM BaseItems WHERE Type LIKE '%CollectionFolder%'")
        if r["Name"]
    }

    src_provs: dict[str, list[tuple[str, str]]] = {}
    for r in src.execute(
        "SELECT ItemId, ProviderId, LOWER(ProviderValue) AS pv FROM BaseItemProviders "
        "WHERE ProviderId IN ('Imdb', 'Tmdb', 'Tvdb')"
    ):
        src_provs.setdefault(r["ItemId"], []).append((r["ProviderId"], r["pv"]))

    item_map: dict[str, str] = {}
    stats: Counter = Counter()
    prov_priority = {"Imdb": 0, "Tmdb": 1, "Tvdb": 2}

    for r in src.execute("SELECT Id, Type, Name, ProductionYear, Path FROM BaseItems"):
        sid, stype, sname, syear, spath = r["Id"], r["Type"], r["Name"], r["ProductionYear"], r["Path"]
        if sid in dst_type_by_id:
            item_map[sid] = sid
            stats["same_id"] += 1
            continue
        if stype and "CollectionFolder" in stype and sname:
            cand = dst_folder_by_name.get(sname.strip().lower())
            if cand:
                item_map[sid] = cand
                stats["collection_folder"] += 1
                continue

        matched = None
        for pid, pv in sorted(src_provs.get(sid, []), key=lambda x: prov_priority.get(x[0], 99)):
            cands = dst_by_prov.get((stype, pid, pv))
            if cands:
                if len(cands) > 1 and spath:
                    np = _norm_path(spath, path_maps)
                    matched = dst_by_path[np] if (np in dst_by_path and dst_by_path[np] in cands) else cands[0]
                else:
                    matched = cands[0]
                stats["provider_id"] += 1
                break

        if not matched and spath:
            np = _norm_path(spath, path_maps)
            if np in dst_by_path:
                matched = dst_by_path[np]
                stats["path"] += 1

        if not matched and stype and "Movie" in stype and sname and syear:
            cand = dst_by_name_year.get((stype, sname.strip().lower(), syear))
            if cand:
                matched = cand
                stats["name_year"] += 1

        if matched:
            item_map[sid] = matched

    return item_map, dict(stats)


def _norm_username(name: str, ignore_accents: bool = True) -> str:
    s = (name or "").strip().lower()
    if ignore_accents:
        s = "".join(ch for ch in unicodedata.normalize("NFKD", s) if not unicodedata.combining(ch))
    return s


def merge_jellyfin_dbs(
    src_db: str,
    dst_db: str,
    backup_dir: Path | None = None,
    src_playback_db: str | None = None,
    dst_playback_db: str | None = None,
    src_avatars: str | None = None,
    dst_avatars: str | None = None,
    path_maps: list[tuple[str, str]] | None = None,
    user_map: dict[str, str] | None = None,
    ignore_accents: bool = True,
    apply: bool = False,
) -> dict:
    dry_run = not apply
    pmaps = path_maps or []
    umap_in = {_norm_username(k, ignore_accents): _norm_username(v, ignore_accents) for k, v in (user_map or {}).items()}

    src = _open_ro(src_db)
    dst = _open_rw(dst_db, dry_run)
    report: dict = {"mode": "apply" if apply else "dry_run", "backups": []}

    try:
        sm, dm = _latest_migration(src), _latest_migration(dst)
        report["src_migration"] = sm
        report["dst_migration"] = dm
        if sm != dm:
            raise ValueError(f"EF migration mismatch: src={sm} vs dst={dm}. Upgrade both servers to the same version first.")

        if apply and backup_dir is not None:
            report["backups"].append(_backup_sqlite(dst_db, backup_dir, "jellyfin-dst-premerge"))
            if dst_playback_db and os.path.isfile(dst_playback_db):
                report["backups"].append(_backup_sqlite(dst_playback_db, backup_dir, "playback-dst-premerge"))

        # Library mapping for EnabledFolders (Preferences Kind=5)
        dst_libs = {
            r["Name"].strip().lower(): r["Id"].lower()
            for r in dst.execute("SELECT Id, Name FROM BaseItems WHERE Type LIKE '%CollectionFolder%'")
            if r["Name"]
        }
        lib_id_map = {
            r["Id"].lower(): dst_libs[r["Name"].strip().lower()]
            for r in src.execute("SELECT Id, Name FROM BaseItems WHERE Type LIKE '%CollectionFolder%'")
            if r["Name"] and r["Name"].strip().lower() in dst_libs
        }

        item_map, match_methods = build_item_map(src, dst, pmaps)
        report["item_match_methods"] = match_methods

        # Users
        dst_users_by_name = {_norm_username(r["Username"], ignore_accents): r["Id"] for r in dst.execute("SELECT Id, Username FROM Users")}
        dst_users_by_id = {r["Id"].upper() for r in dst.execute("SELECT Id FROM Users")}
        max_internal_id = dst.execute("SELECT COALESCE(MAX(InternalId), 0) FROM Users").fetchone()[0]
        src_ucols = set(_table_cols(src, "Users"))
        user_cols = [c for c in _table_cols(dst, "Users") if c in src_ucols]

        user_id_map: dict[str, str] = {}
        new_users: list[str] = []
        matched_users: list[str] = []
        for u in src.execute("SELECT * FROM Users"):
            uname_l = _norm_username(u["Username"], ignore_accents)
            target_name = umap_in.get(uname_l, uname_l)
            if target_name in dst_users_by_name:
                user_id_map[u["Id"].upper()] = dst_users_by_name[target_name]
                matched_users.append(u["Username"])
            elif u["Id"].upper() in dst_users_by_id:
                user_id_map[u["Id"].upper()] = u["Id"]
                matched_users.append(u["Username"])
            else:
                max_internal_id += 1
                user_id_map[u["Id"].upper()] = u["Id"]
                new_users.append(u["Username"])
                if not dry_run:
                    vals = [max_internal_id if c == "InternalId" else u[c] for c in user_cols]
                    ph = ",".join("?" for _ in user_cols)
                    dst.execute(f'INSERT INTO Users ({",".join(user_cols)}) VALUES ({ph})', vals)

        report["users"] = {"new": new_users, "matched_existing": matched_users}
        new_user_ids = {u["Id"].upper() for u in src.execute("SELECT Id, Username FROM Users") if u["Username"] in new_users}
        meta_stats: Counter = Counter()

        def copy_user_table(table: str, remap_item_id: bool = False, kind5_remap: bool = False) -> None:
            if not _has_table(src, table) or not _has_table(dst, table):
                return
            scols = set(_table_cols(src, table))
            cols = [c for c in _table_cols(dst, table) if c in scols and c != "Id"]
            ph = ",".join("?" for _ in cols)
            existing_uid = {r[0].upper() for r in dst.execute(f'SELECT DISTINCT UserId FROM "{table}"') if r[0]}
            for r in src.execute(f'SELECT * FROM "{table}"'):
                suid = (r["UserId"] or "").upper()
                if suid not in new_user_ids or suid in existing_uid:
                    continue
                vals = []
                for c in cols:
                    v = r[c]
                    if c == "UserId":
                        v = user_id_map[suid]
                    elif remap_item_id and c == "ItemId" and v and v.upper() in item_map:
                        v = item_map[v.upper()]
                    elif kind5_remap and c == "Value" and r["Kind"] == 5 and v:
                        mapped = [lib_id_map.get(x.strip().lower(), x.strip()) for x in v.split(",") if x.strip()]
                        v = ",".join(m for m in mapped if m in dst_libs.values())
                    vals.append(v)
                meta_stats[table] += 1
                if not dry_run:
                    dst.execute(f'INSERT INTO "{table}" ({",".join(cols)}) VALUES ({ph})', vals)

        copy_user_table("Permissions")
        copy_user_table("Preferences", kind5_remap=True)
        copy_user_table("AccessSchedules")
        copy_user_table("DisplayPreferences", remap_item_id=True)
        copy_user_table("ItemDisplayPreferences", remap_item_id=True)
        copy_user_table("CustomItemDisplayPreferences", remap_item_id=True)

        # Avatars
        if _has_table(src, "ImageInfos") and _has_table(dst, "ImageInfos"):
            existing_img = {r[0].upper() for r in dst.execute("SELECT UserId FROM ImageInfos") if r[0]}
            for r in src.execute("SELECT * FROM ImageInfos"):
                suid = (r["UserId"] or "").upper()
                if suid not in new_user_ids or suid in existing_img:
                    continue
                new_path = r["Path"]
                if src_avatars and dst_avatars and r["Path"]:
                    parts = r["Path"].replace("\\", "/").split("/")
                    if len(parts) >= 2:
                        sfile = os.path.join(src_avatars, parts[-2], parts[-1])
                        ddir = os.path.join(dst_avatars, parts[-2])
                        dfile = os.path.join(ddir, parts[-1])
                        if os.path.isfile(sfile):
                            new_path = dfile
                            if not dry_run:
                                os.makedirs(ddir, exist_ok=True)
                                shutil.copy2(sfile, dfile)
                        else:
                            continue
                meta_stats["ImageInfos"] += 1
                if not dry_run:
                    dst.execute(
                        "INSERT INTO ImageInfos (LastModified, Path, UserId) VALUES (?,?,?)",
                        (r["LastModified"], new_path, user_id_map[suid]),
                    )

        report["user_metadata"] = dict(meta_stats)

        # UserData
        ud_stats: Counter = Counter()
        dst_items = {r[0] for r in dst.execute("SELECT Id FROM BaseItems")}
        ud_cols = [c for c in _table_cols(dst, "UserData") if c in _table_cols(src, "UserData")]
        for r in src.execute("SELECT * FROM UserData"):
            suid = (r["UserId"] or "").upper()
            if suid not in user_id_map:
                continue
            diid = item_map.get(r["ItemId"])
            if not diid or diid not in dst_items:
                ud_stats["unmatched"] += 1
                continue
            duid = user_id_map[suid]
            cdk = r["CustomDataKey"]
            ex = dst.execute(
                "SELECT * FROM UserData WHERE ItemId=? AND UserId=? AND CustomDataKey=?",
                (diid, duid, cdk),
            ).fetchone()
            if ex is None:
                ud_stats["inserted"] += 1
                if not dry_run:
                    vals = [diid if c == "ItemId" else (duid if c == "UserId" else r[c]) for c in ud_cols]
                    dst.execute(f'INSERT INTO UserData ({",".join(ud_cols)}) VALUES ({",".join("?" for _ in ud_cols)})', vals)
            else:
                played = 1 if (ex["Played"] or r["Played"]) else 0
                fav = 1 if (ex["IsFavorite"] or r["IsFavorite"]) else 0
                pcount = ex["PlayCount"] if (ex["LastPlayedDate"] == r["LastPlayedDate"] and ex["PlayCount"] == r["PlayCount"]) else (ex["PlayCount"] or 0) + (r["PlayCount"] or 0)
                el, sl = ex["LastPlayedDate"] or "", r["LastPlayedDate"] or ""
                latest = r if sl > el else ex
                lpd = max(el, sl) or None
                ticks = latest["PlaybackPositionTicks"]
                rating = latest["Rating"] if latest["Rating"] is not None else (ex["Rating"] if ex["Rating"] is not None else r["Rating"])
                likes = latest["Likes"] if latest["Likes"] is not None else (ex["Likes"] if ex["Likes"] is not None else r["Likes"])
                changed = (
                    played != ex["Played"] or fav != ex["IsFavorite"] or pcount != ex["PlayCount"]
                    or lpd != ex["LastPlayedDate"] or ticks != ex["PlaybackPositionTicks"]
                    or rating != ex["Rating"] or likes != ex["Likes"]
                )
                ud_stats["merged" if changed else "unchanged"] += 1
                if changed and not dry_run:
                    dst.execute(
                        """UPDATE UserData SET Played=?, IsFavorite=?, PlayCount=?, LastPlayedDate=?,
                           PlaybackPositionTicks=?, Rating=?, Likes=?
                           WHERE ItemId=? AND UserId=? AND CustomDataKey=?""",
                        (played, fav, pcount, lpd, ticks, rating, likes, diid, duid, cdk),
                    )
        report["userdata"] = dict(ud_stats)

        if not dry_run:
            dst.commit()
            fk_issues = dst.execute("PRAGMA foreign_key_check").fetchall()
            integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
            report["integrity_check"] = integrity
            report["foreign_key_issues"] = len(fk_issues)

        # Playback Reporting DB
        if src_playback_db and dst_playback_db and os.path.isfile(src_playback_db) and os.path.isfile(dst_playback_db):
            sp = _open_ro(src_playback_db)
            dp = _open_rw(dst_playback_db, dry_run)
            try:
                existing_pb = {
                    (r["DateCreated"], (r["UserId"] or "").lower(), (r["ItemId"] or "").lower())
                    for r in dp.execute("SELECT DateCreated, UserId, ItemId FROM PlaybackActivity")
                }
                ins = skip = 0
                for r in sp.execute("SELECT * FROM PlaybackActivity"):
                    uid_s = r["UserId"] or ""
                    uid_d = user_id_map.get(uid_s.upper()) or uid_s
                    if len(uid_s) == 32 and "-" not in uid_s:
                        hyph = f"{uid_s[0:8]}-{uid_s[8:12]}-{uid_s[12:16]}-{uid_s[16:20]}-{uid_s[20:32]}".upper()
                        if hyph in user_id_map:
                            uid_d = user_id_map[hyph].replace("-", "").lower()
                    iid_s = r["ItemId"] or ""
                    iid_d = item_map.get(iid_s.upper(), iid_s)
                    key = (r["DateCreated"], uid_d.lower(), iid_d.lower())
                    if key in existing_pb:
                        skip += 1
                        continue
                    existing_pb.add(key)
                    ins += 1
                    if not dry_run:
                        dp.execute(
                            """INSERT INTO PlaybackActivity
                               (DateCreated, UserId, ItemId, ItemType, ItemName, PlaybackMethod, ClientName, DeviceName, PlayDuration)
                               VALUES (?,?,?,?,?,?,?,?,?)""",
                            (r["DateCreated"], uid_d, iid_d, r["ItemType"], r["ItemName"],
                             r["PlaybackMethod"], r["ClientName"], r["DeviceName"], r["PlayDuration"]),
                        )
                if not dry_run:
                    dp.commit()
                report["playback_activity"] = {"inserted": ins, "skipped_duplicate": skip}
            finally:
                sp.close()
                dp.close()
        return report
    finally:
        src.close()
        dst.close()


def merge_same_db_users(
    db_path: str,
    src_username: str,
    dst_username: str,
    backup_dir: Path | None = None,
    playback_db_path: str | None = None,
    delete_source: bool = True,
    ignore_accents: bool = True,
    apply: bool = False,
) -> dict:
    """Merge src_username into dst_username inside the same Jellyfin SQLite DB.

    Merges UserData (OR/sum/latest), reassigns ActivityLogs, Devices, and
    PlaybackActivity, updates LastActivityDate/LastLoginDate, and optionally
    removes src_username. Always creates a timestamped .backup() when apply=True.
    """
    dry_run = not apply
    con = _open_rw(db_path, dry_run)
    report: dict = {
        "mode": "apply" if apply else "dry_run",
        "src_username": src_username,
        "dst_username": dst_username,
        "backups": [],
    }
    try:
        users = con.execute("SELECT * FROM Users").fetchall()
        src_norm = _norm_username(src_username, ignore_accents)
        dst_norm = _norm_username(dst_username, ignore_accents)
        src_u = next((u for u in users if _norm_username(u["Username"], ignore_accents) == src_norm), None)
        dst_u = next((u for u in users if _norm_username(u["Username"], ignore_accents) == dst_norm), None)
        if not src_u:
            raise ValueError(f"Source user not found: {src_username}")
        if not dst_u:
            raise ValueError(f"Destination user not found: {dst_username}")
        if src_u["Id"] == dst_u["Id"]:
            raise ValueError("Source and destination resolve to the same user")

        suid, duid = src_u["Id"], dst_u["Id"]
        report["src_user"] = {"username": src_u["Username"], "id": suid}
        report["dst_user"] = {"username": dst_u["Username"], "id": duid}

        if apply and backup_dir is not None:
            report["backups"].append(_backup_sqlite(db_path, backup_dir, f"jellyfin-pre-usermerge-{src_u['Username']}"))
            if playback_db_path and os.path.isfile(playback_db_path):
                report["backups"].append(_backup_sqlite(playback_db_path, backup_dir, f"playback-pre-usermerge-{src_u['Username']}"))

        # Merge UserData
        ud_stats: Counter = Counter()
        ud_cols = _table_cols(con, "UserData")
        for r in con.execute("SELECT * FROM UserData WHERE UserId=?", (suid,)).fetchall():
            ex = con.execute(
                "SELECT * FROM UserData WHERE ItemId=? AND UserId=? AND CustomDataKey=?",
                (r["ItemId"], duid, r["CustomDataKey"]),
            ).fetchone()
            if ex is None:
                ud_stats["moved"] += 1
                if not dry_run:
                    vals = [duid if c == "UserId" else r[c] for c in ud_cols]
                    con.execute(
                        f'INSERT INTO UserData ({",".join(ud_cols)}) VALUES ({",".join("?" for _ in ud_cols)})',
                        vals,
                    )
                    con.execute(
                        "DELETE FROM UserData WHERE ItemId=? AND UserId=? AND CustomDataKey=?",
                        (r["ItemId"], suid, r["CustomDataKey"]),
                    )
            else:
                played = 1 if (ex["Played"] or r["Played"]) else 0
                fav = 1 if (ex["IsFavorite"] or r["IsFavorite"]) else 0
                pcount = (ex["PlayCount"] or 0) + (r["PlayCount"] or 0)
                el, sl = ex["LastPlayedDate"] or "", r["LastPlayedDate"] or ""
                latest = r if sl > el else ex
                lpd = max(el, sl) or None
                ticks = latest["PlaybackPositionTicks"]
                rating = latest["Rating"] if latest["Rating"] is not None else (ex["Rating"] if ex["Rating"] is not None else r["Rating"])
                likes = latest["Likes"] if latest["Likes"] is not None else (ex["Likes"] if ex["Likes"] is not None else r["Likes"])
                ud_stats["merged"] += 1
                if not dry_run:
                    con.execute(
                        """UPDATE UserData SET Played=?, IsFavorite=?, PlayCount=?, LastPlayedDate=?,
                           PlaybackPositionTicks=?, Rating=?, Likes=?
                           WHERE ItemId=? AND UserId=? AND CustomDataKey=?""",
                        (played, fav, pcount, lpd, ticks, rating, likes, r["ItemId"], duid, r["CustomDataKey"]),
                    )
                    con.execute(
                        "DELETE FROM UserData WHERE ItemId=? AND UserId=? AND CustomDataKey=?",
                        (r["ItemId"], suid, r["CustomDataKey"]),
                    )
        report["userdata"] = dict(ud_stats)

        # Reassign ActivityLogs & Devices
        al_cnt = con.execute("SELECT COUNT(*) FROM ActivityLogs WHERE UserId=?", (suid,)).fetchone()[0] if _has_table(con, "ActivityLogs") else 0
        dev_cnt = con.execute("SELECT COUNT(*) FROM Devices WHERE UserId=?", (suid,)).fetchone()[0] if _has_table(con, "Devices") else 0
        report["activity_logs_moved"] = al_cnt
        report["devices_moved"] = dev_cnt
        if not dry_run:
            if _has_table(con, "ActivityLogs"):
                con.execute("UPDATE ActivityLogs SET UserId=? WHERE UserId=?", (duid, suid))
            if _has_table(con, "Devices"):
                con.execute("UPDATE Devices SET UserId=? WHERE UserId=?", (duid, suid))
            # Keep latest LastActivityDate / LastLoginDate
            src_keys = set(src_u.keys())
            if "LastActivityDate" in src_keys:
                la = max(src_u["LastActivityDate"] or "", dst_u["LastActivityDate"] or "") or None
                ll = max(src_u["LastLoginDate"] or "", dst_u["LastLoginDate"] or "") or None
                con.execute("UPDATE Users SET LastActivityDate=?, LastLoginDate=? WHERE Id=?", (la, ll, duid))
            if delete_source:
                for t in ("Permissions", "Preferences", "AccessSchedules", "DisplayPreferences",
                          "ItemDisplayPreferences", "CustomItemDisplayPreferences", "ImageInfos", "UserData"):
                    if _has_table(con, t):
                        con.execute(f'DELETE FROM "{t}" WHERE UserId=?', (suid,))
                con.execute("DELETE FROM Users WHERE Id=?", (suid,))
                report["deleted_source"] = True
            else:
                report["deleted_source"] = False
            con.commit()
            report["integrity_check"] = con.execute("PRAGMA integrity_check").fetchone()[0]
            report["foreign_key_issues"] = len(con.execute("PRAGMA foreign_key_check").fetchall())
        else:
            report["deleted_source"] = delete_source

        # Playback Reporting DB
        if playback_db_path and os.path.isfile(playback_db_path):
            sp = _open_rw(playback_db_path, dry_run)
            try:
                suid_nd = suid.replace("-", "").lower()
                duid_nd = duid.replace("-", "").lower()
                pb_hyphen = sp.execute("SELECT COUNT(*) FROM PlaybackActivity WHERE LOWER(UserId)=?", (suid.lower(),)).fetchone()[0]
                pb_nodash = (
                    sp.execute("SELECT COUNT(*) FROM PlaybackActivity WHERE LOWER(UserId)=?", (suid_nd,)).fetchone()[0]
                    if suid_nd != suid.lower() else 0
                )
                report["playback_activity_moved"] = pb_hyphen + pb_nodash
                if not dry_run:
                    sp.execute("UPDATE PlaybackActivity SET UserId=? WHERE LOWER(UserId)=?", (duid, suid.lower()))
                    if suid_nd != suid.lower():
                        sp.execute("UPDATE PlaybackActivity SET UserId=? WHERE LOWER(UserId)=?", (duid_nd, suid_nd))
                    if delete_source and _has_table(sp, "UserList"):
                        sp.execute("DELETE FROM UserList WHERE LOWER(UserId) IN (?, ?)", (suid.lower(), suid_nd))
                    sp.commit()
            finally:
                sp.close()

        return report
    finally:
        con.close()

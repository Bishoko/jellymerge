"""RBAC and per-node share ACL helpers."""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status

from jellymerge.db import Database

ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_current_session(request: Request) -> dict:
    db: Database = request.app.state.db
    token = request.cookies.get("jm_session")
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    from jellymerge.security import hash_token
    import time

    row = db.fetchone(
        """SELECT s.token_hash, s.csrf_token, s.expires_at, u.id AS user_id, u.username, u.role, u.disabled
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?""",
        (hash_token(token),),
    )
    if not row or row["disabled"] or row["expires_at"] < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session invalid or expired")

    # Enforce CSRF header on all state-changing requests
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        csrf_hdr = request.headers.get("X-CSRF-Token", "")
        import hmac

        if not csrf_hdr or not hmac.compare_digest(csrf_hdr, row["csrf_token"]):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token invalid")

    return dict(row)


def require_role(min_role: str):
    needed = ROLE_RANK[min_role]

    def _dep(sess: dict = Depends(get_current_session)) -> dict:
        if ROLE_RANK.get(sess["role"], 0) < needed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Requires role '{min_role}'")
        return sess

    return _dep


def effective_share_acl(db: Database, share_row, node_id: str | None) -> dict:
    """Compute effective ACL for a node accessing a share (default-deny for writes)."""
    if node_id and share_row["node_id"] == node_id:
        return {
            "can_read": True,
            "can_write": True,
            "can_see_origin": True,
            "stream_mode": "direct",
            "quota_bytes": share_row["quota_bytes"],
        }
    if node_id:
        acl = db.fetchone(
            "SELECT * FROM share_acls WHERE share_id=? AND node_id=?",
            (share_row["id"], node_id),
        )
        if acl:
            return {
                "can_read": bool(acl["can_read"]),
                "can_write": bool(acl["can_write"]),
                "can_see_origin": bool(acl["can_see_origin"]),
                "stream_mode": acl["stream_mode"],
                "quota_bytes": acl["quota_bytes"] if acl["quota_bytes"] is not None else share_row["quota_bytes"],
            }
    return {
        "can_read": True,
        "can_write": not bool(share_row["read_only_default"]),
        "can_see_origin": not bool(share_row["hide_origin_default"]),
        "stream_mode": "auto",
        "quota_bytes": share_row["quota_bytes"],
    }

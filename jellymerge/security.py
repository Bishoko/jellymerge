"""Core security primitives for Jellymerge.

Includes:
- Argon2id password hashing
- Fernet secret encryption at rest (with 0600 auto-generated master key)
- Ed25519 node identity keypair + canonical request signing & verification
- Replay-attack protection (timestamp skew window + bounded nonce cache)
- HMAC-SHA256 short-lived signed streaming URLs
- Strict path-jail confinement (blocks traversal, symlink escape, null bytes, backslashes)
- Safe URL / SSRF validation
- Sliding-window login rate limiter
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


# ---------------------------------------------------------------------------
# Passwords & Tokens
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


# ---------------------------------------------------------------------------
# Encryption at rest (Fernet)
# ---------------------------------------------------------------------------


class SecretBox:
    def __init__(self, key_bytes: bytes) -> None:
        self._fernet = Fernet(key_bytes)
        self._hmac_key = hashlib.sha256(key_bytes + b"|stream-hmac-v1").digest()

    @classmethod
    def load_or_create(cls, env_key: str | None, key_path: Path) -> "SecretBox":
        if env_key:
            return cls(env_key.encode("utf-8"))
        if key_path.exists():
            return cls(key_path.read_bytes().strip())
        key = Fernet.generate_key()
        key_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key + b"\n")
        finally:
            os.close(fd)
        return cls(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError) as exc:
            raise ValueError("Failed to decrypt stored secret") from exc

    def sign_stream_token(
        self,
        share_id: str,
        rel_path: str,
        ttl_seconds: int = 3600,
        perm: str = "r",
        viewer_node_id: str | None = None,
    ) -> str:
        payload = {
            "s": share_id,
            "p": rel_path,
            "e": int(time.time()) + ttl_seconds,
            "m": perm,
            "n": viewer_node_id or "",
        }
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        sig = hmac.new(self._hmac_key, raw, hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig)
        return (raw + b"." + sig_b64).decode("ascii")

    def verify_stream_token(self, token: str, required_perm: str = "r") -> dict:
        if not token or "." not in token or len(token) > 4096:
            raise ValueError("Malformed stream token")
        raw_s, sig_s = token.rsplit(".", 1)
        raw = raw_s.encode("ascii")
        expected = base64.urlsafe_b64encode(hmac.new(self._hmac_key, raw, hashlib.sha256).digest())
        if not hmac.compare_digest(expected, sig_s.encode("ascii")):
            raise ValueError("Invalid stream token signature")
        payload = json.loads(base64.urlsafe_b64decode(raw).decode("utf-8"))
        if int(payload.get("e", 0)) < int(time.time()):
            raise ValueError("Stream token expired")
        if required_perm not in payload.get("m", ""):
            raise ValueError("Stream token lacks required permission")
        return payload


# ---------------------------------------------------------------------------
# Ed25519 Node Identity & Signed Peer Requests
# ---------------------------------------------------------------------------


class NodeIdentity:
    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._priv = private_key
        self._pub = private_key.public_key()

    @classmethod
    def load_or_create(cls, key_path: Path) -> "NodeIdentity":
        if key_path.exists():
            data = key_path.read_bytes()
            priv = serialization.load_pem_private_key(data, password=None)
            if not isinstance(priv, Ed25519PrivateKey):
                raise ValueError("Existing node key is not Ed25519")
            return cls(priv)
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, pem)
        finally:
            os.close(fd)
        return cls(priv)

    @property
    def public_key_b64(self) -> str:
        raw = self._pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    @property
    def fingerprint(self) -> str:
        raw = self._pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return hashlib.sha256(raw).hexdigest()[:32]

    def sign_request(self, method: str, path: str, body: bytes, node_id: str) -> dict[str, str]:
        ts = str(int(time.time()))
        nonce = secrets.token_urlsafe(16)
        msg = canonical_request_message(method, path, ts, nonce, body)
        sig = self._priv.sign(msg)
        return {
            "X-JM-Node-Id": node_id,
            "X-JM-Timestamp": ts,
            "X-JM-Nonce": nonce,
            "X-JM-Signature": base64.b64encode(sig).decode("ascii"),
        }


def canonical_request_message(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode("utf-8")


def verify_ed25519_signature(public_key_b64: str, signature_b64: str, message: bytes) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        pub.verify(base64.b64decode(signature_b64), message)
        return True
    except Exception:
        return False


class NonceCache:
    """Bounded replay-protection nonce store."""

    def __init__(self, ttl_seconds: int = 120, max_entries: int = 10000) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_add(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._seen) >= self._max:
                cutoff = now - self._ttl
                self._seen = {k: v for k, v in self._seen.items() if v > cutoff}
            if key in self._seen and (now - self._seen[key]) < self._ttl:
                return False
            self._seen[key] = now
            return True


# ---------------------------------------------------------------------------
# Path Jail Confinement
# ---------------------------------------------------------------------------


def validate_rel_path(rel_path: str) -> str:
    """Reject traversal, null bytes, absolute paths, and Windows separators."""
    if not isinstance(rel_path, str):
        raise ValueError("Invalid path")
    decoded = urllib.parse.unquote(rel_path)
    for candidate in (rel_path, decoded):
        if "\x00" in candidate:
            raise ValueError("Null byte in path")
        if "\\" in candidate:
            raise ValueError("Backslash not allowed in path")
        if candidate.startswith("/"):
            raise ValueError("Absolute path not allowed")
        parts = candidate.split("/")
        if any(p == ".." for p in parts):
            raise ValueError("Path traversal not allowed")
    cleaned = "/".join(p for p in decoded.split("/") if p and p != ".")
    return cleaned


def safe_resolve_under(base_dir: str | Path, rel_path: str, must_exist: bool = False) -> Path:
    """Resolve rel_path strictly inside base_dir (symlink-escape safe)."""
    base_real = os.path.realpath(str(base_dir))
    cleaned = validate_rel_path(rel_path)
    target = os.path.realpath(os.path.join(base_real, cleaned)) if cleaned else base_real
    if os.path.commonpath([base_real, target]) != base_real:
        raise ValueError("Path escapes share root")
    p = Path(target)
    if must_exist and not p.exists():
        raise FileNotFoundError(rel_path)
    return p


def safe_share_name(name: str) -> str:
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
    s = name.strip()
    if not s or len(s) > 64 or any(c not in allowed for c in s):
        raise ValueError("Share name must be 1-64 chars of [A-Za-z0-9-_]")
    return s


# ---------------------------------------------------------------------------
# SSRF / URL Validation
# ---------------------------------------------------------------------------


def validate_http_url(url: str, allow_private: bool = True) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("URL must use http or https")
    if not parsed.hostname:
        raise ValueError("URL missing hostname")
    host = parsed.hostname.lower()
    # Always block cloud metadata endpoints
    if host in {"169.254.169.254", "metadata.google.internal", "metadata.internal"}:
        raise ValueError("Cloud metadata URLs are blocked")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local:
            raise ValueError("Link-local URLs are blocked")
        if not allow_private and (ip.is_private or ip.is_loopback or ip.is_reserved):
            raise ValueError("Private/loopback URLs are not allowed")
    except ValueError as exc:
        if "blocked" in str(exc) or "not allowed" in str(exc):
            raise
        # Hostname (not literal IP) — ok
    return url.strip().rstrip("/")


# ---------------------------------------------------------------------------
# Login Rate Limiter
# ---------------------------------------------------------------------------


class SlidingWindowRateLimiter:
    def __init__(self, max_attempts: int = 8, window_seconds: int = 300) -> None:
        self._max = max_attempts
        self._window = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            q = self._events[key]
            cutoff = now - self._window
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self._max:
                retry_after = max(1, int(self._window - (now - q[0])))
                return False, retry_after
            return True, 0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._events[key].append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)

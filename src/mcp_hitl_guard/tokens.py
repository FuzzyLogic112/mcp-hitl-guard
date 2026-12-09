"""Stateless HMAC-SHA256 human-in-the-loop confirmation tokens bound to canonical tool payloads."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol


class ConfirmationError(Exception):
    """Base error raised when a human-in-the-loop confirmation token fails verification."""


class InvalidSignatureError(ConfirmationError):
    """Raised when a token is malformed or fails constant-time HMAC signature verification."""


class ExpiredTokenError(ConfirmationError):
    """Raised when a confirmation token has exceeded its expiration window."""


class PayloadMismatchError(ConfirmationError):
    """Raised when tool name, workspace, actor, or canonical arguments differ from the challenge."""


class ReplayDetectedError(ConfirmationError):
    """Raised when a single-use confirmation token nonce has already been redeemed."""


class ReplayStore(Protocol):
    """Pluggable single-use nonce store preventing confirmation token replay attacks."""

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        """Record `nonce` until `expires_at`; return True if fresh or False if replayed."""


class InMemoryReplayStore:
    """Thread-safe bounded in-memory replay store with lazy expiration pruning."""

    def __init__(
        self,
        *,
        max_entries: int = 10_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max_entries = max_entries
        self._clock = clock
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        now = self._clock()
        with self._lock:
            expired_keys = [k for k, exp in self._seen.items() if exp <= now]
            for k in expired_keys:
                del self._seen[k]
            if nonce in self._seen:
                return False
            if len(self._seen) >= self._max_entries:
                oldest_key = min(self._seen, key=lambda k: self._seen[k])
                del self._seen[oldest_key]
            self._seen[nonce] = expires_at
            return True


@dataclass(frozen=True)
class ConfirmationChallenge:
    """Issued human-in-the-loop challenge binding tool arguments, workspace, and actor."""

    token: str
    tool_name: str
    workspace_id: str
    actor_id: str
    args_sha256: str
    issued_at: float
    expires_at: float
    nonce: str

    def to_mcp_response(self, *, summary: str) -> dict[str, Any]:
        """Render a structured MCP tool response asking the caller to confirm the write."""
        return {
            "status": "confirmation_required",
            "tool": self.tool_name,
            "workspace_id": self.workspace_id,
            "actor_id": self.actor_id,
            "summary": summary,
            "confirmation_token": self.token,
            "expires_at": round(self.expires_at, 3),
        }


@dataclass(frozen=True)
class VerifiedConfirmation:
    """Verified, redeemed human-in-the-loop approval metadata."""

    tool_name: str
    workspace_id: str
    actor_id: str
    args_sha256: str
    issued_at: float
    expires_at: float
    nonce: str


def canonical_args_digest(arguments: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest over JSON-canonicalized tool arguments."""
    canonical = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise InvalidSignatureError("Malformed base64url confirmation token segment.") from exc


class SignedConfirmationManager:
    """Issue and verify short-lived HMAC-SHA256 confirmation tokens for mutating MCP tools."""

    def __init__(
        self,
        secret: str | bytes,
        *,
        fallback_secrets: Sequence[str | bytes] = (),
        ttl_seconds: float = 300.0,
        replay_store: ReplayStore | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        primary = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if len(primary) < 16:
            raise ValueError("Confirmation signing secret must be at least 16 bytes.")
        if ttl_seconds <= 0 or ttl_seconds > 3600:
            raise ValueError("ttl_seconds must be in (0, 3600].")

        self._primary_secret = primary
        self._verification_secrets: tuple[bytes, ...] = (
            primary,
            *(s.encode("utf-8") if isinstance(s, str) else bytes(s) for s in fallback_secrets),
        )
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._replay_store: ReplayStore = (
            replay_store if replay_store is not None else InMemoryReplayStore(clock=clock)
        )

    def _sign(self, payload_b64: str, key: bytes) -> str:
        digest = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def issue(
        self,
        *,
        tool_name: str,
        arguments: Mapping[str, Any],
        workspace_id: str,
        actor_id: str,
        ttl_seconds: float | None = None,
    ) -> ConfirmationChallenge:
        """Issue a signed token bound to exact tool name, arguments, workspace, and actor."""
        if not tool_name.strip():
            raise ValueError("tool_name must be non-empty.")
        if not workspace_id.strip():
            raise ValueError("workspace_id must be non-empty.")
        if not actor_id.strip():
            raise ValueError("actor_id must be non-empty.")

        ttl = self._ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0 or ttl > 3600:
            raise ValueError("ttl_seconds must be in (0, 3600].")

        now = self._clock()
        iat_ts = round(now, 3)
        exp_ts = round(now + ttl, 3)
        nonce = secrets.token_urlsafe(16)
        args_hash = canonical_args_digest(arguments)

        claims = {
            "v": 1,
            "tool": tool_name,
            "ws": workspace_id,
            "sub": actor_id,
            "sha": args_hash,
            "iat": iat_ts,
            "exp": exp_ts,
            "jti": nonce,
        }
        payload_bytes = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig_b64 = self._sign(payload_b64, self._primary_secret)

        return ConfirmationChallenge(
            token=f"hitl1.{payload_b64}.{sig_b64}",
            tool_name=tool_name,
            workspace_id=workspace_id,
            actor_id=actor_id,
            args_sha256=args_hash,
            issued_at=iat_ts,
            expires_at=exp_ts,
            nonce=nonce,
        )

    def verify_and_redeem(
        self,
        token: str,
        *,
        tool_name: str,
        arguments: Mapping[str, Any],
        workspace_id: str,
        actor_id: str,
    ) -> VerifiedConfirmation:
        """Verify signature, expiry, context binding, argument hash, and single-use replay."""
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "hitl1" or not parts[1] or not parts[2]:
            raise InvalidSignatureError("Token must follow 'hitl1.<payload>.<signature>' format.")

        _, payload_b64, provided_sig = parts
        matched_sig = any(
            hmac.compare_digest(self._sign(payload_b64, key), provided_sig)
            for key in self._verification_secrets
        )
        if not matched_sig:
            raise InvalidSignatureError("Confirmation token HMAC signature verification failed.")

        try:
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise InvalidSignatureError("Confirmation token payload is not valid JSON.") from exc

        if not isinstance(claims, dict) or claims.get("v") != 1:
            raise InvalidSignatureError("Unsupported confirmation token version.")

        exp = claims.get("exp")
        iat = claims.get("iat")
        nonce = claims.get("jti")
        if (
            not isinstance(exp, (int, float))
            or isinstance(exp, bool)
            or not isinstance(iat, (int, float))
            or isinstance(iat, bool)
            or not isinstance(nonce, str)
            or not nonce
        ):
            raise InvalidSignatureError(
                "Confirmation token is missing required timing/nonce claims."
            )

        now = self._clock()
        if now >= float(exp):
            raise ExpiredTokenError("Confirmation token has expired.")

        if claims.get("tool") != tool_name:
            raise PayloadMismatchError(
                f"Token bound to tool {claims.get('tool')!r}, not {tool_name!r}."
            )
        if claims.get("ws") != workspace_id:
            raise PayloadMismatchError(
                f"Token bound to workspace {claims.get('ws')!r}, not {workspace_id!r}."
            )
        if claims.get("sub") != actor_id:
            raise PayloadMismatchError(
                f"Token bound to actor {claims.get('sub')!r}, not {actor_id!r}."
            )

        expected_sha = canonical_args_digest(arguments)
        if claims.get("sha") != expected_sha:
            raise PayloadMismatchError(
                "Tool arguments were modified after human confirmation token was issued."
            )

        if not self._replay_store.mark_used(nonce, float(exp)):
            raise ReplayDetectedError("Confirmation token has already been redeemed.")

        return VerifiedConfirmation(
            tool_name=tool_name,
            workspace_id=workspace_id,
            actor_id=actor_id,
            args_sha256=expected_sha,
            issued_at=float(iat),
            expires_at=float(exp),
            nonce=nonce,
        )

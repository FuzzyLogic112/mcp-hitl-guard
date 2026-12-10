"""Redis-backed atomic SET NX PX ReplayStore adapter for multi-worker MCP servers."""

from __future__ import annotations

import importlib
import math
import time
from collections.abc import Callable
from typing import Any, Protocol, cast


class RedisSetClient(Protocol):
    """Minimal synchronous Redis client interface for atomic SET NX PX operations."""

    def set(
        self,
        name: str,
        value: str,
        *,
        px: int | None = None,
        nx: bool = False,
    ) -> object:
        """Set ``name`` to ``value`` with optional NX guard and PX millisecond TTL."""


class RedisReplayStore:
    """Shared single-use nonce replay store backed by atomic Redis ``SET key 1 NX PX ttl_ms``.

    Safe for multi-worker ASGI/WSGI MCP deployments where workers must share replay protection
    without relying on process-local memory.
    """

    def __init__(
        self,
        client: RedisSetClient,
        *,
        key_prefix: str = "mcp_hitl_guard:replay",
        min_ttl_ms: int = 1_000,
        ttl_margin_ms: int = 0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        normalized_prefix = key_prefix.strip().rstrip(":")
        if not normalized_prefix:
            raise ValueError("key_prefix must be non-empty.")
        if min_ttl_ms < 1:
            raise ValueError("min_ttl_ms must be >= 1.")
        if ttl_margin_ms < 0:
            raise ValueError("ttl_margin_ms must be >= 0.")

        self._client = client
        self._key_prefix = normalized_prefix
        self._min_ttl_ms = min_ttl_ms
        self._ttl_margin_ms = ttl_margin_ms
        self._clock = clock

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        key_prefix: str = "mcp_hitl_guard:replay",
        min_ttl_ms: int = 1_000,
        ttl_margin_ms: int = 0,
        clock: Callable[[], float] = time.time,
        **redis_kwargs: Any,
    ) -> RedisReplayStore:
        """Create a ``RedisReplayStore`` from a Redis connection URL.

        Requires the optional ``redis`` extra (``pip install 'mcp-hitl-guard[redis]'``).
        """
        try:
            redis_mod = importlib.import_module("redis")
        except ModuleNotFoundError as exc:
            raise ImportError(
                "redis is required for RedisReplayStore.from_url(); "
                "install it with `pip install 'mcp-hitl-guard[redis]'`."
            ) from exc

        client = cast(RedisSetClient, redis_mod.Redis.from_url(url, **redis_kwargs))
        return cls(
            client,
            key_prefix=key_prefix,
            min_ttl_ms=min_ttl_ms,
            ttl_margin_ms=ttl_margin_ms,
            clock=clock,
        )

    @property
    def key_prefix(self) -> str:
        """Normalized Redis key prefix without trailing colons."""
        return self._key_prefix

    def key_for(self, nonce: str) -> str:
        """Build the namespaced Redis key ``<prefix>:<nonce>``."""
        if not nonce or not nonce.strip():
            raise ValueError("nonce must be non-empty.")
        return f"{self._key_prefix}:{nonce}"

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        """Atomically record ``nonce`` until ``expires_at`` via ``SET <key> 1 NX PX <ttl_ms>``.

        Returns ``True`` if the nonce was newly recorded, or ``False`` if it was already redeemed.
        """
        key = self.key_for(nonce)
        remaining_ms = math.ceil(round((expires_at - self._clock()) * 1000.0, 3))
        ttl_ms = max(self._min_ttl_ms, remaining_ms + self._ttl_margin_ms)
        acquired = self._client.set(key, "1", nx=True, px=ttl_ms)
        return bool(acquired)

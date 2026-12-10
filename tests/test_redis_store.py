"""Offline unit and security regression tests for RedisReplayStore."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_hitl_guard import ReplayDetectedError, ReplayStore, SignedConfirmationManager
from mcp_hitl_guard.contrib.redis_store import RedisReplayStore

SECRET = "super-secret-hmac-signing-key-32b!"


class FakeClock:
    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass(frozen=True)
class SetCall:
    name: str
    value: str
    px: int | None
    nx: bool


class FakeRedisClient:
    """In-memory fake implementing atomic SET ... NX PX with deterministic clock expiry."""

    def __init__(self, clock: FakeClock) -> None:
        self._clock = clock
        self._entries: dict[str, tuple[str, float | None]] = {}
        self.calls: list[SetCall] = []

    def set(
        self,
        name: str,
        value: str,
        *,
        px: int | None = None,
        nx: bool = False,
    ) -> bool | None:
        self.calls.append(SetCall(name=name, value=value, px=px, nx=nx))
        if px is not None and px <= 0:
            raise ValueError("ERR invalid expire time in 'set' command")

        now = self._clock()
        existing = self._entries.get(name)
        if existing is not None:
            _, exp = existing
            if exp is not None and exp <= now:
                del self._entries[name]
            elif nx:
                return None

        expires_at = None if px is None else now + (px / 1000.0)
        self._entries[name] = (value, expires_at)
        return True


def test_redis_replay_store_atomic_set_nx_px_and_prefix_normalization() -> None:
    clock = FakeClock()
    fake_redis = FakeRedisClient(clock)
    store: ReplayStore = RedisReplayStore(
        fake_redis,
        key_prefix="custom:hitl::",
        clock=clock,
    )

    assert isinstance(store, RedisReplayStore)
    assert store.key_prefix == "custom:hitl"

    assert store.mark_used("nonce-1", clock() + 12.345) is True
    assert store.mark_used("nonce-1", clock() + 12.345) is False

    assert fake_redis.calls == [
        SetCall(name="custom:hitl:nonce-1", value="1", px=12_345, nx=True),
        SetCall(name="custom:hitl:nonce-1", value="1", px=12_345, nx=True),
    ]


def test_redis_replay_store_ttl_expiration_and_min_ttl_floor() -> None:
    clock = FakeClock()
    fake_redis = FakeRedisClient(clock)
    store = RedisReplayStore(fake_redis, min_ttl_ms=1_500, clock=clock)

    # Already-expired / tiny skew timestamps clamp to min_ttl_ms so Redis never rejects PX <= 0
    assert store.mark_used("skew-nonce", clock() - 5.0) is True
    assert fake_redis.calls[-1] == SetCall(
        name="mcp_hitl_guard:replay:skew-nonce",
        value="1",
        px=1_500,
        nx=True,
    )
    assert store.mark_used("skew-nonce", clock() - 5.0) is False

    # Once the TTL elapses, the key expires in Redis
    clock.advance(1.5)
    assert store.mark_used("skew-nonce", clock() + 10.0) is True


def test_redis_replay_store_blocks_cross_worker_replay() -> None:
    clock = FakeClock()
    shared_redis = FakeRedisClient(clock)

    worker_a_store = RedisReplayStore(shared_redis, clock=clock)
    worker_b_store = RedisReplayStore(shared_redis, clock=clock)

    worker_a = SignedConfirmationManager(
        SECRET, ttl_seconds=120.0, replay_store=worker_a_store, clock=clock
    )
    worker_b = SignedConfirmationManager(
        SECRET, ttl_seconds=120.0, replay_store=worker_b_store, clock=clock
    )

    args = {"vendor_id": "V-42", "amount_usd": 500.0}
    challenge = worker_a.issue(
        tool_name="approve_invoice",
        arguments=args,
        workspace_id="ws_prod",
        actor_id="alice",
    )

    verified = worker_a.verify_and_redeem(
        challenge.token,
        tool_name="approve_invoice",
        arguments=args,
        workspace_id="ws_prod",
        actor_id="alice",
    )
    assert verified.nonce == challenge.nonce

    # Replaying the redeemed token against a second ASGI worker must fail closed
    with pytest.raises(ReplayDetectedError):
        worker_b.verify_and_redeem(
            challenge.token,
            tool_name="approve_invoice",
            arguments=args,
            workspace_id="ws_prod",
            actor_id="alice",
        )


def test_redis_replay_store_validation_errors() -> None:
    clock = FakeClock()
    fake_redis = FakeRedisClient(clock)

    with pytest.raises(ValueError, match="key_prefix"):
        RedisReplayStore(fake_redis, key_prefix="   :::")

    with pytest.raises(ValueError, match="min_ttl_ms"):
        RedisReplayStore(fake_redis, min_ttl_ms=0)

    store = RedisReplayStore(fake_redis, clock=clock)
    with pytest.raises(ValueError, match="nonce"):
        store.mark_used("   ", clock() + 10.0)


def test_redis_replay_store_propagates_backend_errors() -> None:
    class BrokenRedisClient:
        def set(
            self,
            name: str,
            value: str,
            *,
            px: int | None = None,
            nx: bool = False,
        ) -> object:
            raise ConnectionError("redis unreachable")

    store = RedisReplayStore(BrokenRedisClient())
    with pytest.raises(ConnectionError, match="redis unreachable"):
        store.mark_used("nonce-err", 1_700_000_100.0)


def test_redis_replay_store_from_url_missing_dependency(monkeypatch: pytest.MonkeyPatch) -> None:
    def _missing_redis(name: str) -> Any:
        raise ModuleNotFoundError(f"No module named {name!r}")

    monkeypatch.setattr(importlib, "import_module", _missing_redis)

    with pytest.raises(ImportError, match=r"mcp-hitl-guard\[redis\]"):
        RedisReplayStore.from_url("redis://localhost:6379/0")


def test_redis_replay_store_from_url_builds_client(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    fake_redis = FakeRedisClient(clock)
    captured: dict[str, Any] = {}

    class FakeRedisClass:
        @staticmethod
        def from_url(url: str, **kwargs: Any) -> FakeRedisClient:
            captured["url"] = url
            captured["kwargs"] = kwargs
            return fake_redis

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: SimpleNamespace(Redis=FakeRedisClass) if name == "redis" else None,
    )

    store = RedisReplayStore.from_url(
        "redis://localhost:6379/1",
        key_prefix="hitl:prod",
        min_ttl_ms=500,
        clock=clock,
        socket_timeout=2.0,
    )
    assert captured == {
        "url": "redis://localhost:6379/1",
        "kwargs": {"socket_timeout": 2.0},
    }
    assert store.mark_used("n-from-url", clock() + 5.0) is True
    assert fake_redis.calls[-1] == SetCall(
        name="hitl:prod:n-from-url",
        value="1",
        px=5_000,
        nx=True,
    )


def test_redis_replay_store_adds_ttl_margin_ms() -> None:
    clock = FakeClock(1_000.0)
    fake = FakeRedisClient(clock)
    store = RedisReplayStore(
        fake,
        min_ttl_ms=1_000,
        ttl_margin_ms=5_000,
        clock=clock,
    )
    assert store.mark_used("nonce-margin", 1_010.0) is True
    assert fake.calls[-1].px == 15_000

    with pytest.raises(ValueError, match="ttl_margin_ms"):
        RedisReplayStore(fake, ttl_margin_ms=-1)

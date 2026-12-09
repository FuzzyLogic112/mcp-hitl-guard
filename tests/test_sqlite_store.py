"""Unit tests for SQLiteReplayStore persistent replay protection."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import pytest

from mcp_hitl_guard.contrib import SQLiteReplayStore
from mcp_hitl_guard.tokens import (
    ReplayDetectedError,
    ReplayStore,
    SignedConfirmationManager,
)


def test_sqlite_store_satisfies_protocol_and_rejects_replay(tmp_path: Path) -> None:
    db_file = tmp_path / "replay.db"
    now = 1_000.0
    with SQLiteReplayStore(db_file, clock=lambda: now) as raw_store:
        store: ReplayStore = raw_store
        assert store.mark_used("nonce-1", 1_300.0) is True
        assert store.mark_used("nonce-1", 1_300.0) is False
        assert store.mark_used("nonce-2", 1_300.0) is True


def test_sqlite_store_enables_wal_mode(tmp_path: Path) -> None:
    db_file = tmp_path / "wal.db"
    with SQLiteReplayStore(db_file), closing(sqlite3.connect(db_file)) as conn:
        row = conn.execute("PRAGMA journal_mode;").fetchone()
        assert row is not None
        assert str(row[0]).lower() == "wal"


def test_sqlite_store_persists_across_instances(tmp_path: Path) -> None:
    db_file = tmp_path / "nested" / "replay.db"
    now = 2_000.0

    with SQLiteReplayStore(db_file, clock=lambda: now) as store_a:
        assert store_a.mark_used("persisted-nonce", 2_300.0) is True

    with SQLiteReplayStore(db_file, clock=lambda: now + 10.0) as store_b:
        assert store_b.mark_used("persisted-nonce", 2_300.0) is False
        assert store_b.mark_used("fresh-after-restart", 2_300.0) is True


def test_sqlite_store_lazy_expiry_pruning(tmp_path: Path) -> None:
    db_file = tmp_path / "expiry.db"
    current_time = [1_000.0]

    with SQLiteReplayStore(db_file, clock=lambda: current_time[0]) as store:
        assert store.mark_used("expiring-nonce", 1_060.0) is True
        assert store.mark_used("active-nonce", 1_500.0) is True

        # Advance clock past expiring-nonce expiry and trigger lazy cleanup
        current_time[0] = 1_060.0
        assert store.mark_used("trigger-nonce", 1_500.0) is True

        with closing(sqlite3.connect(db_file)) as conn:
            rows = conn.execute("SELECT nonce FROM redeemed_nonces").fetchall()
            stored_nonces = {str(r[0]) for r in rows}

        assert "expiring-nonce" not in stored_nonces
        assert {"active-nonce", "trigger-nonce"} == stored_nonces


def test_sqlite_store_integration_with_signed_confirmation_manager(tmp_path: Path) -> None:
    db_file = tmp_path / "hitl.db"
    secret = "super-secret-signing-key-for-tests"
    now = 5_000.0

    with SQLiteReplayStore(db_file, clock=lambda: now) as store_1:
        mgr_1 = SignedConfirmationManager(secret, replay_store=store_1, clock=lambda: now)
        challenge = mgr_1.issue(
            tool_name="delete_records",
            arguments={"ids": [1, 2, 3]},
            workspace_id="ws-1",
            actor_id="user-1",
        )
        verified = mgr_1.verify_and_redeem(
            challenge.token,
            tool_name="delete_records",
            arguments={"ids": [1, 2, 3]},
            workspace_id="ws-1",
            actor_id="user-1",
        )
        assert verified.nonce == challenge.nonce

    # Simulate process restart with a fresh SQLiteReplayStore pointing to the same DB
    with SQLiteReplayStore(db_file, clock=lambda: now + 5.0) as store_2:
        mgr_2 = SignedConfirmationManager(secret, replay_store=store_2, clock=lambda: now + 5.0)
        with pytest.raises(ReplayDetectedError):
            mgr_2.verify_and_redeem(
                challenge.token,
                tool_name="delete_records",
                arguments={"ids": [1, 2, 3]},
                workspace_id="ws-1",
                actor_id="user-1",
            )


def test_sqlite_store_thread_safety(tmp_path: Path) -> None:
    db_file = tmp_path / "concurrent.db"
    results: list[bool] = []
    results_lock = threading.Lock()
    barrier = threading.Barrier(8)

    with SQLiteReplayStore(db_file, clock=lambda: 100.0) as store:

        def worker() -> None:
            barrier.wait()
            accepted = store.mark_used("contested-nonce", 500.0)
            with results_lock:
                results.append(accepted)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    assert results.count(True) == 1
    assert results.count(False) == 7


def test_sqlite_store_rejects_negative_busy_timeout(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="busy_timeout_ms"):
        SQLiteReplayStore(tmp_path / "invalid.db", busy_timeout_ms=-1)


def test_sqlite_store_mark_used_after_close_raises_programming_error(tmp_path: Path) -> None:
    store = SQLiteReplayStore(tmp_path / "closed.db")
    store.close()
    with pytest.raises(sqlite3.ProgrammingError):
        store.mark_used("after-close", 1_000.0)

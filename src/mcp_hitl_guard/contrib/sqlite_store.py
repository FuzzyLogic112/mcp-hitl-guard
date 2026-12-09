"""Zero-dependency SQLite WAL persistent replay store for local MCP servers."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import TracebackType


class SQLiteReplayStore:
    """Thread-safe SQLite WAL persistent replay store with lazy expiration pruning."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be >= 0")

        self._db_path: str = str(db_path)
        self._clock: Callable[[], float] = clock
        self._lock = threading.Lock()
        self._closed = False

        is_uri = self._db_path.startswith("file:")
        if self._db_path != ":memory:" and not is_uri:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        self._conn: sqlite3.Connection = sqlite3.connect(
            self._db_path,
            uri=is_uri,
            check_same_thread=False,
        )
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS redeemed_nonces (
                    nonce TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_redeemed_nonces_expires_at
                ON redeemed_nonces (expires_at)
                """
            )
            self._conn.commit()

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        """Record `nonce` until `expires_at`; return True if fresh or False if replayed."""
        now = self._clock()
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM redeemed_nonces WHERE expires_at <= ?",
                (now,),
            )
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO redeemed_nonces(nonce, expires_at) VALUES (?, ?)",
                (nonce, float(expires_at)),
            )
            return cursor.rowcount == 1

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> SQLiteReplayStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

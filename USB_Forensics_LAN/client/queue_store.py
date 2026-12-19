"""Persistent local SQLite event queue for temporary LAN disconnects."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from common.models import utc_now_iso


class LocalQueueStore:
    """Stores pending forensic events locally until accepted by the central server."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS queued_events (
                    event_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    next_retry_at TEXT NOT NULL,
                    last_error TEXT
                );
                """
            )

    def enqueue(self, event: dict[str, Any]) -> None:
        now = utc_now_iso()
        payload_json = json.dumps(event, ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO queued_events (
                    event_id, payload_json, created_at, attempt_count, next_retry_at
                ) VALUES (?, ?, ?, 0, ?)
                """,
                (event["event_id"], payload_json, now, now),
            )

    def count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM queued_events").fetchone()
            return int(row["cnt"]) if row else 0

    def fetch_ready(self, limit: int = 50) -> list[dict[str, Any]]:
        now = utc_now_iso()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT event_id, payload_json, attempt_count
                FROM queued_events
                WHERE next_retry_at <= ?
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (now, limit),
            ).fetchall()
            items: list[dict[str, Any]] = []
            for r in rows:
                items.append(
                    {
                        "event_id": r["event_id"],
                        "payload": json.loads(r["payload_json"]),
                        "attempt_count": int(r["attempt_count"]),
                    }
                )
            return items

    def mark_delivered(self, event_ids: list[str]) -> None:
        if not event_ids:
            return
        placeholders = ",".join("?" for _ in event_ids)
        with self._connect() as conn:
            conn.execute(
                f"DELETE FROM queued_events WHERE event_id IN ({placeholders})",
                event_ids,
            )

    def mark_failed(self, event_ids: list[str], error_message: str) -> None:
        if not event_ids:
            return
        now_dt = datetime.now(timezone.utc)
        with self._connect() as conn:
            for eid in event_ids:
                row = conn.execute(
                    "SELECT attempt_count FROM queued_events WHERE event_id = ?", (eid,)
                ).fetchone()
                attempts = (int(row["attempt_count"]) if row else 0) + 1
                backoff_seconds = min(300, 2 ** min(attempts, 8))
                next_retry = (now_dt + timedelta(seconds=backoff_seconds)).isoformat()
                conn.execute(
                    """
                    UPDATE queued_events
                    SET attempt_count = ?, next_retry_at = ?, last_error = ?
                    WHERE event_id = ?
                    """,
                    (attempts, next_retry, error_message[:500], eid),
                )

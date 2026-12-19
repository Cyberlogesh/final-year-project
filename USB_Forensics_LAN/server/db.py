"""SQLite persistence layer for clients, events, dashboard users, and audit logs."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from common.models import utc_now_iso
from common.security import hash_secret, verify_secret


class ForensicsDB:
    """Thread-safe SQLite store configured with WAL mode and foreign keys."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured SQLite connection that commits or rolls back cleanly."""
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create database tables and indexes if they do not already exist."""
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'investigator',
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );

                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    hostname TEXT,
                    token_hash TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
                    last_seen_at TEXT,
                    last_ip TEXT,
                    network_info_json TEXT,
                    agent_version TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    client_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    session_id TEXT,
                    event_type TEXT NOT NULL,
                    event_time TEXT NOT NULL,
                    collection_time TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    source_artifact TEXT NOT NULL,
                    source_location TEXT NOT NULL,
                    raw_observation_json TEXT NOT NULL,
                    parser_version TEXT NOT NULL,
                    sha256 TEXT,
                    confidence_level TEXT NOT NULL CHECK (
                        confidence_level IN ('observed', 'corroborated', 'suspected', 'inconclusive')
                    ),
                    explanation TEXT NOT NULL,
                    limitations TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (client_id) REFERENCES clients(client_id)
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    remote_addr TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_events_client_id ON events(client_id);
                CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);
                CREATE INDEX IF NOT EXISTS idx_events_event_time ON events(event_time DESC);
                CREATE INDEX IF NOT EXISTS idx_clients_last_seen ON clients(last_seen_at DESC);
                """
            )

    # --- Dashboard user management ---

    def count_users(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) if row else 0

    def upsert_user(self, username: str, password: str, role: str = "admin") -> None:
        clean_user = username.strip()
        if not clean_user:
            raise ValueError("Username must not be empty.")
        pw_hash = hash_secret(password)
        now = utc_now_iso()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (clean_user,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE users SET password_hash = ?, role = ? WHERE username = ?",
                    (pw_hash, role, clean_user),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO users (username, password_hash, role, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (clean_user, pw_hash, role, now),
                )

    def authenticate_user(self, username: str, password: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
            if not row or not verify_secret(password, row["password_hash"]):
                return None
            conn.execute(
                "UPDATE users SET last_login_at = ? WHERE id = ?",
                (utc_now_iso(), row["id"]),
            )
            return {
                "id": row["id"],
                "username": row["username"],
                "role": row["role"],
            }

    # --- Client provisioning & authentication ---

    def register_client(
        self,
        *,
        client_id: str,
        display_name: str,
        token_hash: str,
        token_prefix: str,
    ) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT client_id FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE clients
                    SET display_name = ?, token_hash = ?, token_prefix = ?, status = 'active'
                    WHERE client_id = ?
                    """,
                    (display_name, token_hash, token_prefix, client_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO clients (
                        client_id, display_name, token_hash, token_prefix, status, created_at
                    ) VALUES (?, ?, ?, ?, 'active', ?)
                    """,
                    (client_id, display_name, token_hash, token_prefix, now),
                )

    def revoke_client(self, client_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE clients SET status = 'revoked' WHERE client_id = ?",
                (client_id,),
            )
            return cur.rowcount > 0

    def authenticate_client(self, client_id: str, raw_token: str) -> dict[str, Any] | None:
        if not client_id or not raw_token:
            return None
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if not row or row["status"] != "active":
                return None
            if not verify_secret(raw_token, row["token_hash"]):
                return None
            return dict(row)

    def update_client_heartbeat(
        self,
        *,
        client_id: str,
        hostname: str,
        ip_address: str,
        network_info: dict[str, Any] | None,
        agent_version: str | None,
    ) -> str:
        now = utc_now_iso()
        net_json = json.dumps(network_info or {}, ensure_ascii=False)
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE clients
                SET hostname = ?, last_seen_at = ?, last_ip = ?, network_info_json = ?, agent_version = ?
                WHERE client_id = ?
                """,
                (hostname, now, ip_address, net_json, agent_version, client_id),
            )
        return now

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT client_id, display_name, hostname, token_prefix, status,
                       last_seen_at, last_ip, network_info_json, agent_version, created_at
                FROM clients
                WHERE client_id = ?
                """,
                (client_id,),
            ).fetchone()
            if not row:
                return None
            return self._format_client_row(row)

    def list_clients(self, online_window_seconds: int = 60) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT client_id, display_name, hostname, token_prefix, status,
                       last_seen_at, last_ip, network_info_json, agent_version, created_at
                FROM clients
                ORDER BY COALESCE(last_seen_at, '') DESC, client_id ASC
                """
            ).fetchall()
            return [self._format_client_row(r, online_window_seconds) for r in rows]

    @staticmethod
    def _format_client_row(
        row: sqlite3.Row,
        online_window_seconds: int = 60,
    ) -> dict[str, Any]:
        item = dict(row)
        raw_net = item.pop("network_info_json", None)
        try:
            item["network_info"] = json.loads(raw_net) if raw_net else {}
        except json.JSONDecodeError:
            item["network_info"] = {}

        is_online = False
        last_seen = item.get("last_seen_at")
        if last_seen and item.get("status") == "active":
            try:
                seen_dt = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
                cutoff = datetime.now(timezone.utc) - timedelta(seconds=online_window_seconds)
                is_online = seen_dt >= cutoff
            except ValueError:
                is_online = False
        item["is_online"] = is_online
        return item

    # --- Event persistence ---

    def insert_event(self, event: dict[str, Any]) -> bool:
        """Insert a validated event. Returns True if inserted, False if duplicate event_id."""
        now = utc_now_iso()
        raw_json = json.dumps(event["raw_observation"], ensure_ascii=False)
        with self.connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO events (
                        event_id, client_id, hostname, session_id, event_type,
                        event_time, collection_time, received_at, source_artifact,
                        source_location, raw_observation_json, parser_version, sha256,
                        confidence_level, explanation, limitations
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event["event_id"],
                        event["client_id"],
                        event["hostname"],
                        event.get("session_id"),
                        event["event_type"],
                        event["event_time"],
                        event["collection_time"],
                        now,
                        event["source_artifact"],
                        event["source_location"],
                        raw_json,
                        event["parser_version"],
                        event.get("sha256"),
                        event["confidence_level"],
                        event["explanation"],
                        event.get("limitations", ""),
                    ),
                )
                return True
            except sqlite3.IntegrityError as exc:
                # Duplicate event_id on retry should be handled idempotently.
                existing = conn.execute(
                    "SELECT 1 FROM events WHERE event_id = ?", (event["event_id"],)
                ).fetchone()
                if existing:
                    return False
                raise exc

    def list_events(
        self,
        *,
        client_id: str | None = None,
        event_type: str | None = None,
        confidence_level: str | None = None,
        session_id: str | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if client_id:
            clauses.append("client_id = ?")
            params.append(client_id)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if confidence_level:
            clauses.append("confidence_level = ?")
            params.append(confidence_level)
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if query:
            like_q = f"%{query.strip()}%"
            clauses.append(
                "("
                "hostname LIKE ? OR explanation LIKE ? OR source_artifact LIKE ? "
                "OR event_id LIKE ? OR COALESCE(session_id, '') LIKE ? OR raw_observation_json LIKE ?"
                ")"
            )
            params.extend([like_q, like_q, like_q, like_q, like_q, like_q])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT *
            FROM events
            {where_sql}
            ORDER BY event_time DESC, id DESC
            LIMIT ?
        """
        params.append(max(1, min(limit, 500)))

        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            results: list[dict[str, Any]] = []
            for row in rows:
                item = dict(row)
                try:
                    item["raw_observation"] = json.loads(item.pop("raw_observation_json"))
                except json.JSONDecodeError:
                    item["raw_observation"] = {}
                results.append(item)
            return results

    def get_distinct_event_types(self) -> list[str]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT event_type FROM events ORDER BY event_type ASC"
            ).fetchall()
            return [str(r["event_type"]) for r in rows]

    def list_usb_sessions(
        self,
        *,
        client_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Aggregate observed USB connection and disconnection events by session_id."""
        clauses = ["event_type IN ('usb_connected', 'usb_disconnected')"]
        params: list[Any] = []
        if client_id:
            clauses.append("client_id = ?")
            params.append(client_id)

        sql = f"""
            SELECT event_id, client_id, hostname, session_id, event_type,
                   event_time, collection_time, raw_observation_json, confidence_level
            FROM events
            WHERE {' AND '.join(clauses)}
            ORDER BY event_time ASC, id ASC
        """
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        sessions: dict[str, dict[str, Any]] = {}
        for row in rows:
            try:
                obs = json.loads(row["raw_observation_json"])
            except json.JSONDecodeError:
                obs = {}

            sess_key = row["session_id"] or f"event:{row['event_id']}"
            entry = sessions.get(sess_key)
            if entry is None:
                entry = {
                    "session_id": row["session_id"],
                    "client_id": row["client_id"],
                    "hostname": row["hostname"],
                    "device_name": obs.get("device_name") or "Unknown USB Storage Device",
                    "manufacturer": obs.get("manufacturer"),
                    "vid": obs.get("vid"),
                    "pid": obs.get("pid"),
                    "serial_number": obs.get("serial_number"),
                    "drive_letter": obs.get("drive_letter"),
                    "drive_letters": obs.get("drive_letters") or [],
                    "volume_info": obs.get("volume_info"),
                    "present_at_agent_start": bool(obs.get("present_at_agent_start", False)),
                    "physical_insertion_time_known": bool(
                        obs.get("physical_insertion_time_known", not obs.get("present_at_agent_start", False))
                    ),
                    "connected_at": obs.get("connected_at"),
                    "observed_start_at": obs.get("observed_start_at"),
                    "disconnected_at": obs.get("disconnected_at"),
                    "duration_seconds": obs.get("duration_seconds"),
                    "observed_duration_seconds": obs.get("observed_duration_seconds"),
                    "confidence_level": row["confidence_level"],
                    "status": "connected",
                    "last_event_time": row["event_time"],
                }
                sessions[sess_key] = entry
            else:
                for field in ("manufacturer", "vid", "pid", "serial_number", "drive_letter", "volume_info"):
                    if obs.get(field) and not entry.get(field):
                        entry[field] = obs[field]
                if obs.get("drive_letters") and not entry.get("drive_letters"):
                    entry["drive_letters"] = obs["drive_letters"]
                if obs.get("device_name") and entry.get("device_name") == "Unknown USB Storage Device":
                    entry["device_name"] = obs["device_name"]
                entry["last_event_time"] = row["event_time"]

            if row["event_type"] == "usb_connected":
                entry["observed_start_at"] = obs.get("observed_start_at") or row["event_time"]
                entry["connected_at"] = obs.get("connected_at")
                entry["present_at_agent_start"] = bool(obs.get("present_at_agent_start", False))
                entry["physical_insertion_time_known"] = bool(
                    obs.get("physical_insertion_time_known", not entry["present_at_agent_start"])
                )
            elif row["event_type"] == "usb_disconnected":
                entry["status"] = "disconnected"
                entry["disconnected_at"] = obs.get("disconnected_at") or row["event_time"]
                if obs.get("duration_seconds") is not None:
                    entry["duration_seconds"] = obs.get("duration_seconds")
                if obs.get("observed_duration_seconds") is not None:
                    entry["observed_duration_seconds"] = obs.get("observed_duration_seconds")

        ordered = sorted(
            sessions.values(),
            key=lambda item: item.get("last_event_time") or "",
            reverse=True,
        )
        return ordered[: max(1, min(limit, 500))]

    def get_summary_stats(self, online_window_seconds: int = 60) -> dict[str, int]:
        clients = self.list_clients(online_window_seconds=online_window_seconds)
        with self.connect() as conn:
            event_row = conn.execute("SELECT COUNT(*) AS cnt FROM events").fetchone()
            total_events = int(event_row["cnt"]) if event_row else 0
            usb_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM events WHERE event_type IN ('usb_connected', 'usb_disconnected')"
            ).fetchone()
            usb_events = int(usb_row["cnt"]) if usb_row else 0
        usb_sessions = self.list_usb_sessions(limit=500)
        return {
            "total_clients": len(clients),
            "online_clients": sum(1 for c in clients if c["is_online"]),
            "active_clients": sum(1 for c in clients if c["status"] == "active"),
            "revoked_clients": sum(1 for c in clients if c["status"] == "revoked"),
            "total_events": total_events,
            "usb_events": usb_events,
            "usb_sessions": len(usb_sessions),
            "active_usb_sessions": sum(1 for s in usb_sessions if s["status"] == "connected"),
        }

    # --- Audit trail ---

    def record_audit(
        self,
        *,
        actor_type: str,
        actor_id: str,
        action: str,
        details: dict[str, Any] | None = None,
        remote_addr: str | None = None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (timestamp, actor_type, actor_id, action, details_json, remote_addr)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now_iso(),
                    actor_type,
                    actor_id,
                    action,
                    json.dumps(details or {}, ensure_ascii=False),
                    remote_addr,
                ),
            )

    def list_audit_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, actor_type, actor_id, action, details_json, remote_addr
                FROM audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(limit, 200)),),
            ).fetchall()
            results: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                try:
                    item["details"] = json.loads(item.pop("details_json"))
                except json.JSONDecodeError:
                    item["details"] = {}
                results.append(item)
            return results

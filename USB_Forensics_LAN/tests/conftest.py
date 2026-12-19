"""Shared pytest fixtures for USB_Forensics_LAN."""

from __future__ import annotations

import socket
import threading
from pathlib import Path
from typing import Iterator

import pytest
from werkzeug.serving import make_server

from common.security import generate_api_token, hash_secret
from server.app import create_app


@pytest.fixture()
def app_and_db(tmp_path: Path):
    """Create an isolated Flask app and SQLite database per test."""
    db_path = tmp_path / "test_forensics.db"
    log_dir = tmp_path / "logs"
    secret_file = tmp_path / "flask_secret.key"

    app = create_app(
        {
            "DB_PATH": str(db_path),
            "LOG_DIR": str(log_dir),
            "SECRET_KEY_FILE": str(secret_file),
            "TESTING": True,
        }
    )
    db = app.extensions["forensics_db"]
    db.upsert_user("investigator1", "StrongPass!123", role="admin")

    tokens: dict[str, str] = {}
    for cid in ("laptop-2", "laptop-3"):
        raw = generate_api_token()
        db.register_client(
            client_id=cid,
            display_name=f"Test {cid}",
            token_hash=hash_secret(raw),
            token_prefix=raw[:8],
        )
        tokens[cid] = raw

    return app, db, tokens


@pytest.fixture()
def live_server(app_and_db) -> Iterator[tuple[str, object, dict[str, str]]]:
    """Start a real threaded HTTP server bound to an ephemeral localhost port."""
    app, db, tokens = app_and_db
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    srv = make_server("127.0.0.1", port, app, threaded=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", db, tokens
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3)

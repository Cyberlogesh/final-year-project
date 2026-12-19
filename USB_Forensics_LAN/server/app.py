"""Flask application factory for the central USB_Forensics_LAN server."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request

from common.config import load_dotenv_file
from common.logging_setup import setup_logging
from common.security import generate_secret_key
from server.api import api_bp
from server.dashboard import dashboard_bp
from server.db import ForensicsDB


def _load_or_create_secret_key(secret_file: Path) -> str:
    env_key = os.environ.get("FORENSICS_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.is_file():
        existing = secret_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    generated = generate_secret_key()
    secret_file.write_text(generated, encoding="utf-8")
    return generated


def create_app(config_overrides: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    load_dotenv_file()

    base_dir = Path(__file__).resolve().parent.parent
    overrides = config_overrides or {}

    db_path = Path(
        overrides.get("DB_PATH")
        or os.environ.get("FORENSICS_DB_PATH")
        or (base_dir / "instance" / "forensics.db")
    )
    log_dir = Path(
        overrides.get("LOG_DIR")
        or os.environ.get("FORENSICS_LOG_DIR")
        or (base_dir / "logs")
    )
    log_level = str(
        overrides.get("LOG_LEVEL")
        or os.environ.get("FORENSICS_LOG_LEVEL")
        or "INFO"
    )
    secret_file = Path(
        overrides.get("SECRET_KEY_FILE")
        or (db_path.parent / "flask_secret.key")
    )

    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    app.config["SECRET_KEY"] = overrides.get("SECRET_KEY") or _load_or_create_secret_key(
        secret_file
    )
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB request cap
    app.config["TESTING"] = bool(overrides.get("TESTING", False))

    logger = setup_logging("server", log_dir=log_dir, level=log_level)
    db = ForensicsDB(db_path)
    db.init_schema()

    app.extensions["forensics_db"] = db
    app.extensions["forensics_logger"] = logger

    app.register_blueprint(api_bp)
    app.register_blueprint(dashboard_bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(500)
    def handle_error(err):
        code = getattr(err, "code", 500)
        description = getattr(err, "description", "Unexpected server error.")
        if code >= 500:
            logger.exception("Unhandled server error on %s: %s", request.path, err)
        if request.path.startswith("/api/"):
            return jsonify({"error": description, "status": code}), code
        return (
            render_template(
                "error.html",
                status_code=code,
                description=description,
            ),
            code,
        )

    return app

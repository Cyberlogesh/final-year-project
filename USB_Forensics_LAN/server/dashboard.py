"""Access-controlled web dashboard blueprint for investigators."""

from __future__ import annotations

import hmac
import secrets
from functools import wraps
from typing import Any, Callable

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from common.models import CONFIDENCE_LEVELS
from server.db import ForensicsDB

dashboard_bp = Blueprint("dashboard", __name__)


def _get_db() -> ForensicsDB:
    return current_app.extensions["forensics_db"]


def _get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def _verify_csrf_token() -> bool:
    expected = session.get("_csrf_token", "")
    submitted = request.form.get("csrf_token", "")
    return bool(expected and submitted and hmac.compare_digest(expected, submitted))


def require_login(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated dashboard session."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not session.get("user"):
            return redirect(url_for("dashboard.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


@dashboard_bp.app_context_processor
def inject_template_globals() -> dict[str, Any]:
    return {
        "csrf_token": _get_csrf_token,
        "current_user": session.get("user"),
    }


@dashboard_bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    db = _get_db()
    logger = current_app.extensions["forensics_logger"]
    has_users = db.count_users() > 0

    if request.method == "POST":
        if not _verify_csrf_token():
            abort(400, description="Invalid or missing CSRF token.")

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.authenticate_user(username, password)
        if not user:
            logger.warning(
                "Failed dashboard login attempt for username=%r from %s",
                username,
                request.remote_addr,
            )
            db.record_audit(
                actor_type="dashboard_user",
                actor_id=username or "anonymous",
                action="dashboard_login_failed",
                remote_addr=request.remote_addr,
            )
            flash("Invalid username or password.", "error")
            return render_template("login.html", has_users=has_users), 401

        session.clear()
        session["user"] = user
        session["_csrf_token"] = secrets.token_hex(32)
        db.record_audit(
            actor_type="dashboard_user",
            actor_id=user["username"],
            action="dashboard_login_success",
            remote_addr=request.remote_addr,
        )
        logger.info("Dashboard login succeeded for %s", user["username"])
        next_url = request.args.get("next") or url_for("dashboard.index")
        if not next_url.startswith("/"):
            next_url = url_for("dashboard.index")
        return redirect(next_url)

    return render_template("login.html", has_users=has_users)


@dashboard_bp.post("/logout")
def logout() -> Any:
    if not _verify_csrf_token():
        abort(400, description="Invalid or missing CSRF token.")
    user = session.get("user")
    if user:
        _get_db().record_audit(
            actor_type="dashboard_user",
            actor_id=user["username"],
            action="dashboard_logout",
            remote_addr=request.remote_addr,
        )
    session.clear()
    return redirect(url_for("dashboard.login"))


@dashboard_bp.get("/")
@require_login
def index() -> Any:
    db = _get_db()
    stats = db.get_summary_stats()
    clients = db.list_clients()
    usb_sessions = db.list_usb_sessions(limit=20)
    recent_events = db.list_events(limit=20)
    audit_logs = db.list_audit_logs(limit=15)
    return render_template(
        "dashboard.html",
        stats=stats,
        clients=clients,
        usb_sessions=usb_sessions,
        recent_events=recent_events,
        audit_logs=audit_logs,
    )


@dashboard_bp.get("/events")
@require_login
def events_timeline() -> Any:
    db = _get_db()
    client_id = request.args.get("client_id", "").strip() or None
    event_type = request.args.get("event_type", "").strip() or None
    confidence_level = request.args.get("confidence_level", "").strip() or None
    session_id = request.args.get("session_id", "").strip() or None
    query = request.args.get("q", "").strip() or None

    events = db.list_events(
        client_id=client_id,
        event_type=event_type,
        confidence_level=confidence_level,
        session_id=session_id,
        query=query,
        limit=200,
    )
    clients = db.list_clients()
    event_types = db.get_distinct_event_types()
    return render_template(
        "events.html",
        events=events,
        clients=clients,
        event_types=event_types,
        confidence_levels=CONFIDENCE_LEVELS,
        filters={
            "client_id": client_id or "",
            "event_type": event_type or "",
            "confidence_level": confidence_level or "",
            "session_id": session_id or "",
            "q": query or "",
        },
    )


@dashboard_bp.get("/clients/<client_id>")
@require_login
def client_detail(client_id: str) -> Any:
    db = _get_db()
    client = db.get_client(client_id)
    if not client:
        abort(404, description=f"Client {client_id!r} not found.")
    usb_sessions = db.list_usb_sessions(client_id=client_id, limit=50)
    events = db.list_events(client_id=client_id, limit=100)
    return render_template(
        "client_detail.html",
        client=client,
        usb_sessions=usb_sessions,
        events=events,
    )


@dashboard_bp.get("/api/v1/dashboard/summary")
@require_login
def dashboard_summary_api() -> Any:
    db = _get_db()
    return jsonify(
        {
            "stats": db.get_summary_stats(),
            "clients": db.list_clients(),
        }
    )

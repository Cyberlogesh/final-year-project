"""Authenticated REST API blueprint for client connectivity and event ingestion."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import Blueprint, current_app, g, jsonify, request

from common import __version__
from common.models import utc_now_iso, validate_event_payload
from server.db import ForensicsDB

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


def _get_db() -> ForensicsDB:
    return current_app.extensions["forensics_db"]


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header[len("Bearer ") :].strip()
    return token or None


def require_client_auth(view: Callable[..., Any]) -> Callable[..., Any]:
    """Authenticate forensic client requests via X-Client-ID and Bearer token."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        db = _get_db()
        logger = current_app.extensions["forensics_logger"]
        client_id = request.headers.get("X-Client-ID", "").strip()
        token = _extract_bearer_token()

        if not client_id or not token:
            logger.warning(
                "Unauthorized API request from %s: missing client credentials",
                request.remote_addr,
            )
            return (
                jsonify({"error": "Missing X-Client-ID or Bearer authorization token."}),
                401,
            )

        client = db.authenticate_client(client_id, token)
        if not client:
            logger.warning(
                "Rejected API authentication for client_id=%r from %s",
                client_id,
                request.remote_addr,
            )
            db.record_audit(
                actor_type="client",
                actor_id=client_id,
                action="auth_failed",
                details={"path": request.path},
                remote_addr=request.remote_addr,
            )
            return jsonify({"error": "Invalid or revoked client credentials."}), 403

        g.authenticated_client = client
        g.authenticated_client_id = client["client_id"]
        return view(*args, **kwargs)

    return wrapped


@api_bp.get("/health")
def health_check() -> Any:
    """Public LAN health check endpoint for server reachability verification."""
    return (
        jsonify(
            {
                "status": "ok",
                "service": "USB_Forensics_LAN",
                "version": __version__,
                "server_time": utc_now_iso(),
            }
        ),
        200,
    )


@api_bp.post("/clients/heartbeat")
@require_client_auth
def client_heartbeat() -> Any:
    """Receive periodic client heartbeat and LAN interface metadata."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    hostname = data.get("hostname")
    if not isinstance(hostname, str) or not hostname.strip():
        return jsonify({"error": "Field 'hostname' is required."}), 400

    network_info = data.get("network_info")
    if network_info is not None and not isinstance(network_info, dict):
        return jsonify({"error": "Field 'network_info' must be a JSON object."}), 400

    agent_version = data.get("agent_version")
    if agent_version is not None and not isinstance(agent_version, str):
        return jsonify({"error": "Field 'agent_version' must be a string."}), 400

    db = _get_db()
    logger = current_app.extensions["forensics_logger"]
    observed_ip = request.remote_addr or "unknown"
    server_time = db.update_client_heartbeat(
        client_id=g.authenticated_client_id,
        hostname=hostname.strip(),
        ip_address=observed_ip,
        network_info=network_info,
        agent_version=agent_version.strip() if agent_version else None,
    )
    logger.info(
        "Heartbeat accepted: client=%s hostname=%s ip=%s",
        g.authenticated_client_id,
        hostname.strip(),
        observed_ip,
    )
    return (
        jsonify(
            {
                "status": "ok",
                "client_id": g.authenticated_client_id,
                "observed_ip": observed_ip,
                "server_time": server_time,
            }
        ),
        200,
    )


@api_bp.post("/events")
@require_client_auth
def ingest_events() -> Any:
    """Ingest one normalized event or a batch of events from an authenticated client."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    raw_events = data.get("events") if "events" in data else [data]
    if not isinstance(raw_events, list) or not raw_events:
        return jsonify({"error": "Field 'events' must be a non-empty list."}), 400
    if len(raw_events) > 100:
        return jsonify({"error": "Batch size exceeds maximum of 100 events."}), 400

    validated_events: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_events):
        try:
            normalized = validate_event_payload(item)
        except ValueError as exc:
            return jsonify({"error": f"Event at index {idx} invalid: {exc}"}), 400

        if normalized["client_id"] != g.authenticated_client_id:
            return (
                jsonify(
                    {
                        "error": (
                            f"Event at index {idx} client_id {normalized['client_id']!r} "
                            f"does not match authenticated client {g.authenticated_client_id!r}."
                        )
                    }
                ),
                403,
            )
        validated_events.append(normalized)

    db = _get_db()
    logger = current_app.extensions["forensics_logger"]

    accepted_ids: list[str] = []
    duplicate_ids: list[str] = []
    for event in validated_events:
        if db.insert_event(event):
            accepted_ids.append(event["event_id"])
        else:
            duplicate_ids.append(event["event_id"])

    db.record_audit(
        actor_type="client",
        actor_id=g.authenticated_client_id,
        action="events_ingested",
        details={
            "accepted": len(accepted_ids),
            "duplicates": len(duplicate_ids),
        },
        remote_addr=request.remote_addr,
    )
    logger.info(
        "Events processed: client=%s accepted=%d duplicates=%d",
        g.authenticated_client_id,
        len(accepted_ids),
        len(duplicate_ids),
    )

    status_code = 201 if accepted_ids else 200
    return (
        jsonify(
            {
                "status": "ok",
                "accepted": len(accepted_ids),
                "duplicates": len(duplicate_ids),
                "accepted_ids": accepted_ids,
                "duplicate_ids": duplicate_ids,
            }
        ),
        status_code,
    )

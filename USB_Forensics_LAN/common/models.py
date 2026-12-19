"""Normalized forensic event schema, validation, and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from common import __version__

CONFIDENCE_LEVELS = ("observed", "corroborated", "suspected", "inconclusive")

# Phase 1 focuses on client lifecycle, connectivity, and telemetry readiness.
# Phase 2 adds Windows USB storage connection/disconnection observation events.
KNOWN_EVENT_TYPES = (
    "client_startup",
    "heartbeat",
    "connectivity_test",
    "client_shutdown",
    "usb_connected",
    "usb_disconnected",
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with timezone offset."""
    return datetime.now(timezone.utc).isoformat()


def compute_canonical_sha256(data: Any) -> str:
    """Compute deterministic SHA-256 hex digest of JSON-serializable data."""
    serialized = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def is_valid_client_id(client_id: str) -> bool:
    """Validate client identifier format (2-64 safe identifier characters)."""
    return bool(isinstance(client_id, str) and _CLIENT_ID_RE.match(client_id))


def _parse_iso_timestamp(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 timestamp string.")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid ISO-8601 timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        raise ValueError(f"{field_name} must include timezone information.")
    return dt.isoformat()


def build_event(
    *,
    client_id: str,
    hostname: str,
    event_type: str,
    source_artifact: str,
    source_location: str,
    raw_observation: dict[str, Any],
    explanation: str,
    limitations: str = "Phase 1 connectivity/agent telemetry only; no USB artifact collection.",
    confidence_level: str = "observed",
    session_id: str | None = None,
    event_time: str | None = None,
    collection_time: str | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    """Build a normalized, SHA-256-fingerprinted event payload."""
    now = utc_now_iso()
    payload: dict[str, Any] = {
        "event_id": event_id or str(uuid.uuid4()),
        "client_id": client_id,
        "hostname": hostname,
        "session_id": session_id,
        "event_type": event_type,
        "event_time": event_time or now,
        "collection_time": collection_time or now,
        "source_artifact": source_artifact,
        "source_location": source_location,
        "raw_observation": raw_observation,
        "parser_version": __version__,
        "confidence_level": confidence_level,
        "explanation": explanation,
        "limitations": limitations,
    }
    payload["sha256"] = compute_canonical_sha256(
        {
            "event_id": payload["event_id"],
            "client_id": payload["client_id"],
            "hostname": payload["hostname"],
            "event_type": payload["event_type"],
            "event_time": payload["event_time"],
            "raw_observation": payload["raw_observation"],
        }
    )
    validate_event_payload(payload)
    return payload


def validate_event_payload(payload: Any) -> dict[str, Any]:
    """Validate and normalize an incoming event payload from a client."""
    if not isinstance(payload, dict):
        raise ValueError("Event payload must be a JSON object.")

    required_strings = (
        "event_id",
        "client_id",
        "hostname",
        "event_type",
        "source_artifact",
        "source_location",
        "parser_version",
        "explanation",
    )
    for field in required_strings:
        val = payload.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Field {field!r} must be a non-empty string.")

    if not is_valid_client_id(payload["client_id"]):
        raise ValueError("Field 'client_id' contains invalid characters or length.")

    confidence = payload.get("confidence_level", "observed")
    if confidence not in CONFIDENCE_LEVELS:
        raise ValueError(f"Invalid confidence_level {confidence!r}; expected one of {CONFIDENCE_LEVELS}.")

    event_time = _parse_iso_timestamp(payload.get("event_time", ""), "event_time")
    collection_time = _parse_iso_timestamp(payload.get("collection_time", ""), "collection_time")

    raw_obs = payload.get("raw_observation")
    if not isinstance(raw_obs, dict):
        raise ValueError("Field 'raw_observation' must be a JSON object.")

    sha256_val = payload.get("sha256")
    if sha256_val is not None and (not isinstance(sha256_val, str) or not _SHA256_RE.match(sha256_val)):
        raise ValueError("Field 'sha256' must be a 64-character hexadecimal digest when provided.")

    session_id = payload.get("session_id")
    if session_id is not None and not isinstance(session_id, str):
        raise ValueError("Field 'session_id' must be a string or null.")

    limitations = payload.get("limitations", "")
    if not isinstance(limitations, str):
        raise ValueError("Field 'limitations' must be a string.")

    return {
        "event_id": payload["event_id"].strip(),
        "client_id": payload["client_id"].strip(),
        "hostname": payload["hostname"].strip(),
        "session_id": session_id.strip() if session_id else None,
        "event_type": payload["event_type"].strip(),
        "event_time": event_time,
        "collection_time": collection_time,
        "source_artifact": payload["source_artifact"].strip(),
        "source_location": payload["source_location"].strip(),
        "raw_observation": raw_obs,
        "parser_version": payload["parser_version"].strip(),
        "sha256": sha256_val.lower() if sha256_val else None,
        "confidence_level": confidence,
        "explanation": payload["explanation"].strip(),
        "limitations": limitations.strip(),
    }

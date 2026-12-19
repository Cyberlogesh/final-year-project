"""Client configuration loader supporting JSON config, .env, env vars, and CLI overrides."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from common.config import get_env_bool, get_env_int, load_dotenv_file
from common.models import is_valid_client_id


@dataclass(frozen=True)
class ClientConfig:
    server_url: str
    client_id: str
    api_token: str
    heartbeat_interval_seconds: int = 15
    usb_poll_interval_seconds: int = 2
    enable_usb_monitor: bool = True
    request_timeout_seconds: int = 10
    tls_verify: bool = True
    tls_ca_cert: str | None = None
    queue_db_path: Path = Path("instance/client_queue.db")
    log_dir: Path = Path("logs")
    log_level: str = "INFO"


def _normalize_server_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            f"Invalid server_url {url!r}: must start with http:// or https:// and include host."
        )
    return cleaned


def load_client_config(
    *,
    config_path: str | Path | None = None,
    server_url_override: str | None = None,
    client_id_override: str | None = None,
    api_token_override: str | None = None,
    interval_override: int | None = None,
    usb_poll_interval_override: int | None = None,
    enable_usb_monitor_override: bool | None = None,
    tls_verify_override: bool | None = None,
    ca_cert_override: str | None = None,
    queue_db_override: str | None = None,
) -> ClientConfig:
    """Load and validate client configuration without hardcoded credentials."""
    load_dotenv_file()

    file_data: dict[str, Any] = {}
    if config_path:
        path = Path(config_path)
        if not path.is_file():
            raise FileNotFoundError(f"Client configuration file not found: {path}")
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("Client configuration JSON must be an object.")
        file_data = loaded

    raw_url = (
        server_url_override
        or os.environ.get("FORENSICS_SERVER_URL")
        or file_data.get("server_url")
        or ""
    )
    if not raw_url:
        raise ValueError(
            "Server URL is required. Set --server-url, FORENSICS_SERVER_URL, or 'server_url' in config JSON."
        )
    server_url = _normalize_server_url(str(raw_url))

    client_id = str(
        client_id_override
        or os.environ.get("FORENSICS_CLIENT_ID")
        or file_data.get("client_id")
        or ""
    ).strip()
    if not is_valid_client_id(client_id):
        raise ValueError(
            "Valid client_id is required. Set --client-id, FORENSICS_CLIENT_ID, or 'client_id' in config JSON."
        )

    api_token = str(
        api_token_override
        or os.environ.get("FORENSICS_API_TOKEN")
        or file_data.get("api_token")
        or ""
    ).strip()
    if not api_token:
        raise ValueError(
            "API token is required. Set FORENSICS_API_TOKEN or 'api_token' in config JSON."
        )

    if interval_override is not None:
        heartbeat_interval = interval_override
    elif os.environ.get("FORENSICS_HEARTBEAT_INTERVAL"):
        heartbeat_interval = get_env_int("FORENSICS_HEARTBEAT_INTERVAL", 15)
    else:
        heartbeat_interval = int(file_data.get("heartbeat_interval_seconds", 15))
    if heartbeat_interval < 2:
        raise ValueError("heartbeat_interval_seconds must be at least 2 seconds.")

    if usb_poll_interval_override is not None:
        usb_poll_interval = usb_poll_interval_override
    elif os.environ.get("FORENSICS_USB_POLL_INTERVAL"):
        usb_poll_interval = get_env_int("FORENSICS_USB_POLL_INTERVAL", 2)
    else:
        usb_poll_interval = int(file_data.get("usb_poll_interval_seconds", 2))
    if usb_poll_interval < 1:
        raise ValueError("usb_poll_interval_seconds must be at least 1 second.")

    if enable_usb_monitor_override is not None:
        enable_usb_monitor = enable_usb_monitor_override
    elif os.environ.get("FORENSICS_ENABLE_USB_MONITOR"):
        enable_usb_monitor = get_env_bool("FORENSICS_ENABLE_USB_MONITOR", True)
    else:
        enable_usb_monitor = bool(file_data.get("enable_usb_monitor", True))

    if tls_verify_override is not None:
        tls_verify = tls_verify_override
    elif os.environ.get("FORENSICS_TLS_VERIFY"):
        tls_verify = get_env_bool("FORENSICS_TLS_VERIFY", True)
    else:
        tls_verify = bool(file_data.get("tls_verify", True))

    raw_ca = (
        ca_cert_override
        if ca_cert_override is not None
        else os.environ.get("FORENSICS_TLS_CA_CERT") or file_data.get("tls_ca_cert") or ""
    ).strip()
    tls_ca_cert = raw_ca or None

    queue_db = Path(
        queue_db_override
        or os.environ.get("FORENSICS_QUEUE_DB")
        or file_data.get("queue_db_path")
        or f"instance/queue_{client_id}.db"
    )
    log_dir = Path(os.environ.get("FORENSICS_LOG_DIR") or file_data.get("log_dir") or "logs")
    log_level = str(os.environ.get("FORENSICS_LOG_LEVEL") or file_data.get("log_level") or "INFO")

    return ClientConfig(
        server_url=server_url,
        client_id=client_id,
        api_token=api_token,
        heartbeat_interval_seconds=heartbeat_interval,
        usb_poll_interval_seconds=usb_poll_interval,
        enable_usb_monitor=enable_usb_monitor,
        tls_verify=tls_verify,
        tls_ca_cert=tls_ca_cert,
        queue_db_path=queue_db,
        log_dir=log_dir,
        log_level=log_level,
    )

"""Authenticated HTTP/HTTPS transport for client-to-server communication."""

from __future__ import annotations

from typing import Any

import requests

from client.config import ClientConfig


class TransportError(RuntimeError):
    """Raised when the central server cannot be reached or rejects a request."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ServerTransport:
    """Thin authenticated requests wrapper supporting TLS pinning and timeouts."""

    def __init__(self, config: ClientConfig) -> None:
        self.config = config
        self.session = requests.Session()
        self.session.headers.update(
            {
                "X-Client-ID": config.client_id,
                "Authorization": f"Bearer {config.api_token}",
                "Content-Type": "application/json",
            }
        )
        if config.tls_ca_cert:
            self.verify: bool | str = config.tls_ca_cert
        else:
            self.verify = config.tls_verify

    def check_health(self) -> dict[str, Any]:
        url = f"{self.config.server_url}/api/v1/health"
        try:
            resp = self.session.get(
                url,
                timeout=self.config.request_timeout_seconds,
                verify=self.verify,
            )
        except requests.RequestException as exc:
            raise TransportError(f"Health check failed for {url}: {exc}") from exc

        if resp.status_code != 200:
            raise TransportError(
                f"Health check returned HTTP {resp.status_code}: {resp.text}",
                status_code=resp.status_code,
            )
        return resp.json()

    def send_heartbeat(
        self,
        *,
        hostname: str,
        network_info: dict[str, Any],
        agent_version: str,
    ) -> dict[str, Any]:
        url = f"{self.config.server_url}/api/v1/clients/heartbeat"
        body = {
            "hostname": hostname,
            "network_info": network_info,
            "agent_version": agent_version,
        }
        try:
            resp = self.session.post(
                url,
                json=body,
                timeout=self.config.request_timeout_seconds,
                verify=self.verify,
            )
        except requests.RequestException as exc:
            raise TransportError(f"Heartbeat request failed: {exc}") from exc

        if resp.status_code not in (200, 201):
            raise TransportError(
                f"Heartbeat rejected (HTTP {resp.status_code}): {resp.text}",
                status_code=resp.status_code,
            )
        return resp.json()

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        url = f"{self.config.server_url}/api/v1/events"
        try:
            resp = self.session.post(
                url,
                json={"events": events},
                timeout=self.config.request_timeout_seconds,
                verify=self.verify,
            )
        except requests.RequestException as exc:
            raise TransportError(f"Event submission failed: {exc}") from exc

        if resp.status_code not in (200, 201):
            raise TransportError(
                f"Event submission rejected (HTTP {resp.status_code}): {resp.text}",
                status_code=resp.status_code,
            )
        return resp.json()

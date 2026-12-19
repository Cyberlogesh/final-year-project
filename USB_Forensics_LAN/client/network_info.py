"""Dynamic host and LAN adapter discovery (Ethernet and Wi-Fi compatible)."""

from __future__ import annotations

import platform
import re
import socket
import subprocess
from typing import Any
from urllib.parse import urlparse


def detect_outbound_ip(server_url: str) -> str | None:
    """Determine the local IPv4 address used to reach the configured server URL."""
    parsed = urlparse(server_url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.connect((host, port))
            return sock.getsockname()[0]
    except OSError:
        return None


def _parse_windows_ipconfig(output: str) -> list[dict[str, str]]:
    """Extract connected Ethernet/Wi-Fi adapter names and IPv4 addresses from ipconfig."""
    adapters: list[dict[str, str]] = []
    current_name: str | None = None
    current_type = "unknown"

    for line in output.splitlines():
        header_match = re.match(r"^([^\s].*?):\s*$", line)
        if header_match:
            current_name = header_match.group(1).strip()
            lowered = current_name.lower()
            if "wi-fi" in lowered or "wireless" in lowered or "wlan" in lowered:
                current_type = "wifi"
            elif "ethernet" in lowered:
                current_type = "ethernet"
            elif "loopback" in lowered:
                current_type = "loopback"
            else:
                current_type = "other"
            continue

        if current_name and "IPv4 Address" in line and ":" in line:
            ip_val = line.split(":", 1)[1].strip()
            ip_val = re.sub(r"\(.*?\)", "", ip_val).strip()
            if ip_val:
                adapters.append(
                    {
                        "adapter": current_name,
                        "medium": current_type,
                        "ipv4": ip_val,
                    }
                )
    return adapters


def collect_network_info(server_url: str) -> dict[str, Any]:
    """Collect current hostname, OS info, active outbound IP, and LAN adapters."""
    hostname = socket.gethostname()
    outbound_ip = detect_outbound_ip(server_url)
    adapters: list[dict[str, str]] = []

    if platform.system() == "Windows":
        try:
            proc = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                adapters = _parse_windows_ipconfig(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            adapters = []

    active_medium = "unknown"
    if outbound_ip and adapters:
        for item in adapters:
            if item.get("ipv4") == outbound_ip:
                active_medium = item.get("medium", "unknown")
                break
    elif outbound_ip == "127.0.0.1":
        active_medium = "loopback"

    return {
        "hostname": hostname,
        "os": platform.platform(),
        "outbound_ip": outbound_ip,
        "active_medium": active_medium,
        "adapters": adapters,
    }

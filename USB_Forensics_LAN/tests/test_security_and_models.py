"""Unit tests for password/token hashing, event schema validation, and adapter parsing."""

from __future__ import annotations

import pytest

from client.network_info import _parse_windows_ipconfig
from common.models import build_event, compute_canonical_sha256, validate_event_payload
from common.security import generate_api_token, hash_secret, verify_secret


def test_secret_hashing_and_verification() -> None:
    token = generate_api_token()
    hashed = hash_secret(token)
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_secret(token, hashed) is True
    assert verify_secret(token + "x", hashed) is False
    assert verify_secret("", hashed) is False


def test_build_and_validate_event_sha256() -> None:
    ev = build_event(
        client_id="laptop-2",
        hostname="LAB-PC-02",
        event_type="connectivity_test",
        source_artifact="client_agent",
        source_location="agent_runtime",
        raw_observation={"medium": "wifi", "ip": "192.168.1.22"},
        explanation="Verified connectivity.",
    )
    validated = validate_event_payload(ev)
    assert validated["confidence_level"] == "observed"
    expected_sha = compute_canonical_sha256(
        {
            "event_id": ev["event_id"],
            "client_id": ev["client_id"],
            "hostname": ev["hostname"],
            "event_type": ev["event_type"],
            "event_time": ev["event_time"],
            "raw_observation": ev["raw_observation"],
        }
    )
    assert validated["sha256"] == expected_sha


def test_validate_event_rejects_invalid_confidence_and_missing_tz() -> None:
    ev = build_event(
        client_id="laptop-2",
        hostname="LAB-PC-02",
        event_type="connectivity_test",
        source_artifact="client_agent",
        source_location="agent_runtime",
        raw_observation={},
        explanation="Test",
    )
    ev["confidence_level"] = "guaranteed"
    with pytest.raises(ValueError, match="confidence_level"):
        validate_event_payload(ev)

    ev["confidence_level"] = "observed"
    ev["event_time"] = "2026-12-01T12:00:00"  # naive timestamp without timezone
    with pytest.raises(ValueError, match="timezone"):
        validate_event_payload(ev)


def test_parse_windows_ipconfig_ethernet_and_wifi() -> None:
    sample = """
Windows IP Configuration

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : local
   IPv4 Address. . . . . . . . . . . : 192.168.10.15(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 192.168.43.88(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
"""
    parsed = _parse_windows_ipconfig(sample)
    assert parsed == [
        {"adapter": "Ethernet adapter Ethernet", "medium": "ethernet", "ipv4": "192.168.10.15"},
        {"adapter": "Wireless LAN adapter Wi-Fi", "medium": "wifi", "ipv4": "192.168.43.88"},
    ]

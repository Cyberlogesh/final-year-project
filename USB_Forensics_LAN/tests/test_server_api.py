"""API authentication, heartbeat, event ingestion, and deduplication tests."""

from __future__ import annotations

from common.models import build_event


def test_health_endpoint(app_and_db) -> None:
    app, _, _ = app_and_db
    client = app.test_client()
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "ok"
    assert body["service"] == "USB_Forensics_LAN"


def test_api_rejects_missing_or_invalid_credentials(app_and_db) -> None:
    app, db, tokens = app_and_db
    client = app.test_client()

    # Missing headers -> 401
    r1 = client.post("/api/v1/clients/heartbeat", json={"hostname": "PC2"})
    assert r1.status_code == 401

    # Wrong token -> 403
    r2 = client.post(
        "/api/v1/clients/heartbeat",
        headers={"X-Client-ID": "laptop-2", "Authorization": "Bearer wrong-token"},
        json={"hostname": "PC2"},
    )
    assert r2.status_code == 403

    # Revoked client -> 403
    assert db.revoke_client("laptop-2") is True
    r3 = client.post(
        "/api/v1/clients/heartbeat",
        headers={"X-Client-ID": "laptop-2", "Authorization": f"Bearer {tokens['laptop-2']}"},
        json={"hostname": "PC2"},
    )
    assert r3.status_code == 403


def test_event_ingestion_deduplication_and_impersonation_block(app_and_db) -> None:
    app, db, tokens = app_and_db
    client = app.test_client()
    headers = {"X-Client-ID": "laptop-2", "Authorization": f"Bearer {tokens['laptop-2']}"}

    ev = build_event(
        client_id="laptop-2",
        hostname="LAB-PC-02",
        event_type="connectivity_test",
        source_artifact="client_agent",
        source_location="agent_runtime",
        raw_observation={"test": True},
        explanation="First submission.",
    )

    # First submit -> 201 accepted=1
    r1 = client.post("/api/v1/events", headers=headers, json={"events": [ev]})
    assert r1.status_code == 201
    assert r1.get_json()["accepted"] == 1
    assert r1.get_json()["duplicates"] == 0

    # Retry duplicate -> 200 duplicates=1
    r2 = client.post("/api/v1/events", headers=headers, json={"events": [ev]})
    assert r2.status_code == 200
    assert r2.get_json()["accepted"] == 0
    assert r2.get_json()["duplicates"] == 1
    assert len(db.list_events(client_id="laptop-2")) == 1

    # Spoofed client_id in payload -> 403
    spoofed = dict(ev)
    spoofed["event_id"] = "00000000-0000-0000-0000-000000000999"
    spoofed["client_id"] = "laptop-3"
    r3 = client.post("/api/v1/events", headers=headers, json={"events": [spoofed]})
    assert r3.status_code == 403

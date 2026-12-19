"""Dashboard authentication, timeline filtering, and client view tests."""

from __future__ import annotations

import re

from common.models import build_event


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF token not found in form HTML"
    return match.group(1)


def test_dashboard_requires_login_and_displays_events(app_and_db) -> None:
    app, db, _ = app_and_db
    db.update_client_heartbeat(
        client_id="laptop-2",
        hostname="WIN-LAPTOP-2",
        ip_address="192.168.1.25",
        network_info={"active_medium": "wifi", "adapters": []},
        agent_version="0.1.0-phase1",
    )
    db.insert_event(
        build_event(
            client_id="laptop-2",
            hostname="WIN-LAPTOP-2",
            event_type="connectivity_test",
            source_artifact="client_agent",
            source_location="agent_runtime",
            raw_observation={"medium": "wifi"},
            explanation="Wi-Fi connectivity verified.",
        )
    )

    client = app.test_client()

    # Unauthenticated redirect to /login
    r_anon = client.get("/")
    assert r_anon.status_code == 302
    assert "/login" in r_anon.headers["Location"]

    # Fetch login page & submit valid credentials with CSRF token
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.get_data(as_text=True))
    r_login = client.post(
        "/login",
        data={"username": "investigator1", "password": "StrongPass!123", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert r_login.status_code == 200
    body = r_login.get_data(as_text=True)
    assert "WIN-LAPTOP-2" in body
    assert "Wi-Fi connectivity verified." in body

    # Filter timeline
    r_events = client.get("/events?client_id=laptop-2&q=Wi-Fi")
    assert r_events.status_code == 200
    assert "Wi-Fi connectivity verified." in r_events.get_data(as_text=True)

    # Client detail page
    r_detail = client.get("/clients/laptop-2")
    assert r_detail.status_code == 200
    assert "192.168.1.25" in r_detail.get_data(as_text=True)

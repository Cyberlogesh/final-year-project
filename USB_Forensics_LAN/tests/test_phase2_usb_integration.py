"""End-to-end Phase 2 tests: mocked USB events -> queue/retry -> server -> dashboard."""

from __future__ import annotations

import json
import re
from pathlib import Path

from client.agent import ForensicsClientAgent
from client.config import ClientConfig
from client.usb_monitor import USBStorageMonitor


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF token not found in login HTML"
    return match.group(1)


def test_usb_events_queue_offline_flush_and_render_on_dashboard(
    tmp_path: Path, live_server
) -> None:
    server_url, db, tokens = live_server

    usb_payload = json.dumps(
        [
            {
                "device_id": "\\\\.\\PHYSICALDRIVE2",
                "index": 2,
                "model": "Lexar JumpDrive S75",
                "pnp_manufacturer": "Lexar",
                "pnp_device_id": "USBSTOR\\DISK&VEN_LEXAR&PROD_JUMPDRIVE&REV_1100\\AA0011223344&0",
                "matched_usb_pnp_id": "USB\\VID_05DC&PID_A81D\\AA0011223344",
                "volumes": [
                    {
                        "drive_letter": "G:",
                        "volume_label": "PROJECT_USB",
                        "volume_serial_number": "DEADBEEF",
                        "file_system": "NTFS",
                        "total_size_bytes": 64000000000,
                        "free_space_bytes": 40000000000,
                        "drive_type": 2,
                    }
                ],
            }
        ]
    )
    snapshots = iter(["[]", usb_payload, "[]"])
    timestamps = iter(
        [
            "2026-12-01T11:00:00+00:00",
            "2026-12-01T11:00:10+00:00",
            "2026-12-01T11:02:10+00:00",
        ]
    )

    monitor = USBStorageMonitor(
        client_id="laptop-2",
        hostname="WIN11-CLIENT-2",
        poll_interval_seconds=2,
        query_runner=lambda: next(snapshots),
        clock_fn=lambda: next(timestamps),
    )

    # 1. Server temporarily unreachable -> USB events must queue locally without loss.
    offline_cfg = ClientConfig(
        server_url="http://127.0.0.1:1",
        client_id="laptop-2",
        api_token=tokens["laptop-2"],
        request_timeout_seconds=1,
        queue_db_path=tmp_path / "usb_q.db",
        log_dir=tmp_path / "logs",
    )
    offline_agent = ForensicsClientAgent(offline_cfg, usb_monitor=monitor)
    assert offline_agent.poll_usb_devices(flush_on_events=True) == []
    conn_events = offline_agent.poll_usb_devices(flush_on_events=True)
    assert len(conn_events) == 1
    disc_events = offline_agent.poll_usb_devices(flush_on_events=True)
    assert len(disc_events) == 1
    assert offline_agent.queue.count() == 2

    # Make queued retries immediately eligible and reconnect to live server.
    with offline_agent.queue._connect() as conn:
        conn.execute("UPDATE queued_events SET next_retry_at = '2000-01-01T00:00:00+00:00'")

    online_cfg = ClientConfig(
        server_url=server_url,
        client_id="laptop-2",
        api_token=tokens["laptop-2"],
        queue_db_path=tmp_path / "usb_q.db",
        log_dir=tmp_path / "logs",
    )
    online_agent = ForensicsClientAgent(online_cfg, usb_monitor=monitor)
    assert online_agent.run_cycle() is True
    assert online_agent.queue.count() == 0

    # 2. Verify SQLite USB session pairing & duration without schema changes.
    sessions = db.list_usb_sessions(client_id="laptop-2")
    assert len(sessions) == 1
    sess = sessions[0]
    assert sess["device_name"] == "Lexar JumpDrive S75"
    assert sess["manufacturer"] == "Lexar"
    assert sess["vid"] == "05DC"
    assert sess["pid"] == "A81D"
    assert sess["serial_number"] == "AA0011223344"
    assert sess["drive_letter"] == "G:"
    assert sess["duration_seconds"] == 120.0
    assert sess["status"] == "disconnected"

    # 3. Verify dashboard, timeline search, and client detail pages display USB evidence.
    import requests

    http = requests.Session()
    login_html = http.get(f"{server_url}/login", timeout=5).text
    csrf = _extract_csrf(login_html)
    login_resp = http.post(
        f"{server_url}/login",
        data={"username": "investigator1", "password": "StrongPass!123", "csrf_token": csrf},
        timeout=5,
    )
    assert login_resp.status_code == 200
    dash_html = login_resp.text
    assert "Lexar JumpDrive S75" in dash_html
    assert "05DC" in dash_html
    assert "AA0011223344" in dash_html
    assert "120.0s" in dash_html
    assert "does <strong>not</strong> prove file copying" in dash_html

    timeline_resp = http.get(
        f"{server_url}/events",
        params={"q": "AA0011223344", "session_id": sess["session_id"]},
        timeout=5,
    )
    assert timeline_resp.status_code == 200
    assert "usb_connected" in timeline_resp.text
    assert "usb_disconnected" in timeline_resp.text
    assert "PROJECT_USB" in timeline_resp.text

    detail_resp = http.get(f"{server_url}/clients/laptop-2", timeout=5)
    assert detail_resp.status_code == 200
    assert "Observed USB Storage Sessions" in detail_resp.text
    assert "Lexar JumpDrive S75" in detail_resp.text

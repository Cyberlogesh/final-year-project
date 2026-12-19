"""Tests for client offline queuing, retry delivery, and multi-client LAN operation."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from client.agent import ForensicsClientAgent
from client.config import ClientConfig


def test_offline_queue_persists_and_flushes_when_server_available(
    tmp_path: Path, live_server
) -> None:
    server_url, db, tokens = live_server

    # Step 1: Point client at unreachable closed port to simulate LAN drop
    offline_cfg = ClientConfig(
        server_url="http://127.0.0.1:1",
        client_id="laptop-2",
        api_token=tokens["laptop-2"],
        request_timeout_seconds=1,
        queue_db_path=tmp_path / "q_laptop2.db",
        log_dir=tmp_path / "logs",
    )
    offline_agent = ForensicsClientAgent(offline_cfg)
    ev = offline_agent.enqueue_event(
        event_type="connectivity_test",
        explanation="Queued while server unreachable.",
    )
    assert offline_agent.run_cycle() is False
    assert offline_agent.queue.count() == 1

    # Force retry timer ready immediately for test determinism and reconnect to live server
    with offline_agent.queue._connect() as conn:
        conn.execute("UPDATE queued_events SET next_retry_at = '2000-01-01T00:00:00+00:00'")

    online_cfg = ClientConfig(
        server_url=server_url,
        client_id="laptop-2",
        api_token=tokens["laptop-2"],
        queue_db_path=tmp_path / "q_laptop2.db",
        log_dir=tmp_path / "logs",
    )
    online_agent = ForensicsClientAgent(online_cfg)
    assert online_agent.run_cycle() is True
    assert online_agent.queue.count() == 0

    stored = db.list_events(client_id="laptop-2")
    assert len(stored) == 1
    assert stored[0]["event_id"] == ev["event_id"]


def test_two_clients_concurrent_submission_over_http(tmp_path: Path, live_server) -> None:
    server_url, db, tokens = live_server

    def _run_client(cid: str) -> tuple[bool, int]:
        cfg = ClientConfig(
            server_url=server_url,
            client_id=cid,
            api_token=tokens[cid],
            queue_db_path=tmp_path / f"q_{cid}.db",
            log_dir=tmp_path / "logs",
        )
        agent = ForensicsClientAgent(cfg)
        agent.enqueue_event(
            event_type="connectivity_test",
            explanation=f"Concurrent test from {cid}.",
        )
        ok = agent.run_cycle()
        return ok, agent.queue.count()

    with ThreadPoolExecutor(max_workers=2) as pool:
        res2, res3 = list(pool.map(_run_client, ["laptop-2", "laptop-3"]))

    assert res2 == (True, 0)
    assert res3 == (True, 0)

    clients = {c["client_id"]: c for c in db.list_clients()}
    assert clients["laptop-2"]["is_online"] is True
    assert clients["laptop-3"]["is_online"] is True
    assert len(db.list_events()) == 2

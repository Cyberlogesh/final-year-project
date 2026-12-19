"""Forensic client agent entrypoint (Phase 1 & 2: auth, heartbeat, queue, USB detection)."""

from __future__ import annotations

import argparse
import signal
import socket
import sys
import time
from typing import Any

from client.config import ClientConfig, load_client_config
from client.network_info import collect_network_info
from client.queue_store import LocalQueueStore
from client.transport import ServerTransport, TransportError
from client.usb_monitor import USBStorageMonitor
from common import __version__
from common.logging_setup import setup_logging
from common.models import build_event


class ForensicsClientAgent:
    """Coordinates periodic heartbeats, USB device detection, queuing, and delivery."""

    def __init__(
        self,
        config: ClientConfig,
        *,
        transport: ServerTransport | None = None,
        queue_store: LocalQueueStore | None = None,
        usb_monitor: USBStorageMonitor | None = None,
    ) -> None:
        self.config = config
        self.logger = setup_logging(
            f"client_{config.client_id}",
            log_dir=config.log_dir,
            level=config.log_level,
        )
        self.transport = transport or ServerTransport(config)
        self.queue = queue_store or LocalQueueStore(config.queue_db_path)
        if usb_monitor is not None:
            self.usb_monitor: USBStorageMonitor | None = usb_monitor
        elif config.enable_usb_monitor:
            self.usb_monitor = USBStorageMonitor(
                client_id=config.client_id,
                hostname=socket.gethostname(),
                poll_interval_seconds=config.usb_poll_interval_seconds,
                logger=self.logger,
            )
        else:
            self.usb_monitor = None
        self._stop_requested = False

    def request_stop(self) -> None:
        self._stop_requested = True

    def enqueue_event(
        self,
        *,
        event_type: str,
        explanation: str,
        raw_observation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        net_info = collect_network_info(self.config.server_url)
        event = build_event(
            client_id=self.config.client_id,
            hostname=net_info["hostname"],
            event_type=event_type,
            source_artifact="client_agent",
            source_location="agent_runtime",
            raw_observation=raw_observation if raw_observation is not None else net_info,
            explanation=explanation,
        )
        self.queue.enqueue(event)
        return event

    def flush_queue(self, batch_size: int = 50) -> int:
        """Attempt to deliver queued events to the central server. Returns delivered count."""
        delivered_total = 0
        while True:
            batch = self.queue.fetch_ready(limit=batch_size)
            if not batch:
                break
            event_ids = [item["event_id"] for item in batch]
            payloads = [item["payload"] for item in batch]
            try:
                result = self.transport.send_events(payloads)
                self.queue.mark_delivered(event_ids)
                delivered_total += len(event_ids)
                self.logger.info(
                    "Flushed %d queued event(s) (accepted=%s, duplicates=%s)",
                    len(event_ids),
                    result.get("accepted"),
                    result.get("duplicates"),
                )
            except TransportError as exc:
                self.queue.mark_failed(event_ids, str(exc))
                self.logger.warning(
                    "Unable to flush %d queued event(s); retaining locally: %s",
                    len(event_ids),
                    exc,
                )
                break
        return delivered_total

    def run_cycle(self) -> bool:
        """Execute one heartbeat + queue flush cycle. Returns True if server responded."""
        net_info = collect_network_info(self.config.server_url)
        heartbeat_ok = False
        try:
            resp = self.transport.send_heartbeat(
                hostname=net_info["hostname"],
                network_info=net_info,
                agent_version=__version__,
            )
            heartbeat_ok = True
            self.logger.info(
                "Heartbeat OK (server=%s observed_ip=%s medium=%s queued=%d)",
                self.config.server_url,
                resp.get("observed_ip"),
                net_info.get("active_medium"),
                self.queue.count(),
            )
        except TransportError as exc:
            self.logger.warning(
                "Heartbeat failed (queued=%d): %s",
                self.queue.count(),
                exc,
            )

        self.flush_queue()
        return heartbeat_ok

    def poll_usb_devices(self, *, flush_on_events: bool = False) -> list[dict[str, Any]]:
        """Poll attached USB storage devices, enqueue observed events, and optionally flush."""
        if self.usb_monitor is None:
            return []
        events = self.usb_monitor.poll_once()
        for event in events:
            self.queue.enqueue(event)
            obs = event.get("raw_observation", {})
            self.logger.info(
                "USB event queued: type=%s session=%s device=%s vid=%s pid=%s serial=%s drive=%s",
                event["event_type"],
                event.get("session_id"),
                obs.get("device_name"),
                obs.get("vid"),
                obs.get("pid"),
                obs.get("serial_number"),
                obs.get("drive_letter"),
            )
        if events and flush_on_events:
            self.flush_queue()
        return events

    def run_forever(self) -> None:
        self.logger.info(
            "Starting USB_Forensics_LAN client agent (client_id=%s server=%s heartbeat=%ds usb_poll=%ds usb_enabled=%s)",
            self.config.client_id,
            self.config.server_url,
            self.config.heartbeat_interval_seconds,
            self.config.usb_poll_interval_seconds,
            self.usb_monitor is not None,
        )
        self.enqueue_event(
            event_type="client_startup",
            explanation=f"Client agent {self.config.client_id} started on {collect_network_info(self.config.server_url)['hostname']}.",
        )
        self.poll_usb_devices(flush_on_events=False)

        last_heartbeat = 0.0
        last_usb_poll = time.monotonic()

        while not self._stop_requested:
            now = time.monotonic()
            if now - last_heartbeat >= self.config.heartbeat_interval_seconds or last_heartbeat == 0.0:
                self.run_cycle()
                last_heartbeat = time.monotonic()

            if self.usb_monitor is not None and (
                now - last_usb_poll >= self.config.usb_poll_interval_seconds
            ):
                self.poll_usb_devices(flush_on_events=True)
                last_usb_poll = time.monotonic()

            time.sleep(0.5)

        self.logger.info("Client agent %s stopped.", self.config.client_id)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run USB_Forensics_LAN client agent")
    parser.add_argument("--config", help="Path to client JSON configuration file")
    parser.add_argument("--server-url", help="Override server URL (e.g. http://192.168.1.10:5443)")
    parser.add_argument("--client-id", help="Override client ID")
    parser.add_argument("--interval", type=int, help="Heartbeat interval in seconds")
    parser.add_argument(
        "--usb-poll-interval",
        type=int,
        help="USB storage polling interval in seconds (default: 2)",
    )
    parser.add_argument(
        "--disable-usb-monitor",
        action="store_true",
        help="Disable USB storage detection module",
    )
    parser.add_argument("--ca-cert", help="Path to self-signed server certificate (.crt)")
    parser.add_argument(
        "--insecure-tls",
        action="store_true",
        help="Disable TLS certificate verification (lab testing only)",
    )
    parser.add_argument("--queue-db", help="Override local SQLite queue DB path")
    parser.add_argument(
        "--check-health",
        action="store_true",
        help="Check server /api/v1/health reachability and exit",
    )
    parser.add_argument(
        "--send-test-event",
        action="store_true",
        help="Queue and submit a connectivity_test event",
    )
    parser.add_argument(
        "--scan-usb",
        action="store_true",
        help="Scan currently attached USB storage devices, queue initial observations, and flush once",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single heartbeat + queue flush cycle and exit",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        config = load_client_config(
            config_path=args.config,
            server_url_override=args.server_url,
            client_id_override=args.client_id,
            interval_override=args.interval,
            usb_poll_interval_override=args.usb_poll_interval,
            enable_usb_monitor_override=False if args.disable_usb_monitor else None,
            tls_verify_override=False if args.insecure_tls else None,
            ca_cert_override=args.ca_cert,
            queue_db_override=args.queue_db,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    agent = ForensicsClientAgent(config)

    if args.check_health:
        try:
            health = agent.transport.check_health()
            print(f"Server reachable: {health}")
            return 0
        except TransportError as exc:
            print(f"Health check failed: {exc}", file=sys.stderr)
            return 1

    if args.send_test_event:
        event = agent.enqueue_event(
            event_type="connectivity_test",
            explanation=f"Manual connectivity verification event from {config.client_id}.",
        )
        print(f"Queued connectivity_test event {event['event_id']} (sha256={event['sha256']})")

    if args.scan_usb:
        if agent.usb_monitor is None:
            print("USB monitoring is disabled.", file=sys.stderr)
            return 2
        usb_events = agent.poll_usb_devices(flush_on_events=False)
        print(f"Observed {len(usb_events)} USB storage device(s) on initial scan.")
        for ev in usb_events:
            obs = ev["raw_observation"]
            print(
                f"  - {obs.get('device_name')} | VID={obs.get('vid') or '-'} "
                f"PID={obs.get('pid') or '-'} | Serial={obs.get('serial_number') or '-'} "
                f"| Drive={obs.get('drive_letter') or '-'}"
            )
        ok = agent.run_cycle()
        return 0 if ok else 1

    if args.once or args.send_test_event:
        ok = agent.run_cycle()
        return 0 if ok else 1

    def _handle_signal(_signum: int, _frame: Any) -> None:
        agent.request_stop()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    agent.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

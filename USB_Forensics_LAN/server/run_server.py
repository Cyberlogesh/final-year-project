"""LAN server launcher supporting Waitress WSGI (HTTP) and TLS/HTTPS."""

from __future__ import annotations

import argparse
import os
import ssl
from pathlib import Path

from common.config import get_env_int, load_dotenv_file
from server.app import create_app


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the USB_Forensics_LAN central server")
    parser.add_argument(
        "--host",
        default=os.environ.get("FORENSICS_HOST", "0.0.0.0"),
        help="Interface IP to bind (default: 0.0.0.0 for LAN access)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=get_env_int("FORENSICS_PORT", 5443),
        help="TCP port to listen on (default: 5443)",
    )
    parser.add_argument("--db-path", default=os.environ.get("FORENSICS_DB_PATH"))
    parser.add_argument("--cert", default=os.environ.get("FORENSICS_SSL_CERT"))
    parser.add_argument("--key", default=os.environ.get("FORENSICS_SSL_KEY"))
    parser.add_argument(
        "--threads",
        type=int,
        default=8,
        help="Waitress worker threads for concurrent clients (HTTP mode)",
    )
    return parser


def main() -> int:
    load_dotenv_file()
    parser = build_parser()
    args = parser.parse_args()

    overrides = {}
    if args.db_path:
        overrides["DB_PATH"] = args.db_path
    app = create_app(overrides)
    logger = app.extensions["forensics_logger"]

    cert_path = Path(args.cert) if args.cert else None
    key_path = Path(args.key) if args.key else None

    if cert_path and key_path:
        if not cert_path.is_file() or not key_path.is_file():
            logger.error("TLS cert/key not found: cert=%s key=%s", cert_path, key_path)
            return 1
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        logger.info("Starting HTTPS server on https://%s:%d", args.host, args.port)
        # Werkzeug threaded WSGI with explicit TLS context (for Waitress, use reverse proxy or HTTP on isolated LAN)
        from werkzeug.serving import make_server

        server = make_server(args.host, args.port, app, threaded=True, ssl_context=ssl_ctx)
        server.serve_forever()
        return 0

    logger.warning(
        "Starting HTTP server WITHOUT TLS on http://%s:%d — use only on isolated lab LANs or configure --cert/--key.",
        args.host,
        args.port,
    )
    try:
        from waitress import serve

        logger.info("Serving with Waitress (%d threads) on %s:%d", args.threads, args.host, args.port)
        serve(app, host=args.host, port=args.port, threads=args.threads)
    except ImportError:
        logger.warning("Waitress not installed; falling back to Werkzeug threaded server.")
        from werkzeug.serving import make_server

        server = make_server(args.host, args.port, app, threaded=True)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

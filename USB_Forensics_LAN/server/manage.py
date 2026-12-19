"""Administrative CLI for database initialization, user/client provisioning, and lab TLS certs."""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from common.config import load_dotenv_file
from common.models import is_valid_client_id
from common.security import generate_api_token, hash_secret
from server.app import _load_or_create_secret_key
from server.db import ForensicsDB


def _default_db_path() -> Path:
    return Path(os.environ.get("FORENSICS_DB_PATH") or "instance/forensics.db")


def cmd_init_db(args: argparse.Namespace) -> int:
    db_path = Path(args.db_path)
    db = ForensicsDB(db_path)
    db.init_schema()
    _load_or_create_secret_key(db_path.parent / "flask_secret.key")
    print(f"Database initialized at: {db_path.resolve()}")
    return 0


def cmd_create_admin(args: argparse.Namespace) -> int:
    db = ForensicsDB(args.db_path)
    db.init_schema()

    password = None
    if args.password_env:
        password = os.environ.get(args.password_env, "")
        if not password:
            print(f"Error: environment variable {args.password_env} is empty or unset.")
            return 1
    else:
        pw1 = getpass.getpass(f"Password for dashboard user '{args.username}': ")
        pw2 = getpass.getpass("Confirm password: ")
        if pw1 != pw2:
            print("Error: passwords do not match.")
            return 1
        password = pw1

    if len(password) < 8:
        print("Error: password must be at least 8 characters long.")
        return 1

    db.upsert_user(args.username, password, role=args.role)
    db.record_audit(
        actor_type="cli",
        actor_id="manage.py",
        action="upsert_dashboard_user",
        details={"username": args.username, "role": args.role},
    )
    print(f"Dashboard user '{args.username}' (role={args.role}) created/updated.")
    return 0


def cmd_add_client(args: argparse.Namespace) -> int:
    if not is_valid_client_id(args.client_id):
        print(
            "Error: client_id must be 2-64 chars starting with alphanumeric, "
            "using only letters, digits, '.', '_', '-'."
        )
        return 1

    db = ForensicsDB(args.db_path)
    db.init_schema()

    raw_token = generate_api_token()
    token_hash = hash_secret(raw_token)
    token_prefix = raw_token[:8]
    display_name = args.display_name or args.client_id

    db.register_client(
        client_id=args.client_id,
        display_name=display_name,
        token_hash=token_hash,
        token_prefix=token_prefix,
    )
    db.record_audit(
        actor_type="cli",
        actor_id="manage.py",
        action="register_client",
        details={"client_id": args.client_id, "token_prefix": token_prefix},
    )

    print(f"Client registered: {args.client_id} ({display_name})")
    print(f"API Token (shown ONCE, store securely on client): {raw_token}")

    if args.out_config:
        out_path = Path(args.out_config)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        config_payload = {
            "server_url": args.server_url,
            "client_id": args.client_id,
            "api_token": raw_token,
            "heartbeat_interval_seconds": 15,
            "tls_verify": True,
            "tls_ca_cert": args.ca_cert or "",
            "queue_db_path": f"instance/queue_{args.client_id}.db",
        }
        out_path.write_text(json.dumps(config_payload, indent=2), encoding="utf-8")
        print(f"Wrote client config template to: {out_path.resolve()}")

    return 0


def cmd_list_clients(args: argparse.Namespace) -> int:
    db = ForensicsDB(args.db_path)
    db.init_schema()
    clients = db.list_clients()
    if not clients:
        print("No clients registered.")
        return 0
    for c in clients:
        state = "ONLINE" if c["is_online"] else "OFFLINE"
        print(
            f"- {c['client_id']} | status={c['status']} | {state} | "
            f"host={c['hostname'] or '-'} | ip={c['last_ip'] or '-'} | "
            f"prefix={c['token_prefix']} | last_seen={c['last_seen_at'] or '-'}"
        )
    return 0


def cmd_revoke_client(args: argparse.Namespace) -> int:
    db = ForensicsDB(args.db_path)
    db.init_schema()
    if not db.revoke_client(args.client_id):
        print(f"Client '{args.client_id}' not found.")
        return 1
    db.record_audit(
        actor_type="cli",
        actor_id="manage.py",
        action="revoke_client",
        details={"client_id": args.client_id},
    )
    print(f"Revoked client '{args.client_id}'.")
    return 0


def cmd_gen_cert(args: argparse.Namespace) -> int:
    cert_path = Path(args.cert_out)
    key_path = Path(args.key_out)
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "USB_Forensics_LAN Server"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "College Forensics Lab"),
        ]
    )

    san_entries: list[x509.GeneralName] = [x509.DNSName("localhost")]
    for raw_ip in args.san_ips.split(","):
        candidate = raw_ip.strip()
        if not candidate:
            continue
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(candidate)))
        except ValueError:
            san_entries.append(x509.DNSName(candidate))

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=args.days))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"Generated TLS certificate: {cert_path.resolve()}")
    print(f"Generated TLS private key: {key_path.resolve()}")
    print(f"Subject Alternative Names: {args.san_ips}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="USB_Forensics_LAN server management CLI")
    parser.add_argument("--db-path", default=str(_default_db_path()), help="Path to SQLite DB")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-db", help="Initialize SQLite schema and secret key")
    p_init.set_defaults(func=cmd_init_db)

    p_admin = sub.add_parser("create-admin", help="Create or update a dashboard user")
    p_admin.add_argument("--username", required=True)
    p_admin.add_argument("--role", default="admin", choices=["admin", "investigator"])
    p_admin.add_argument(
        "--password-env",
        help="Read password from this environment variable (useful for automation)",
    )
    p_admin.set_defaults(func=cmd_create_admin)

    p_add = sub.add_parser("add-client", help="Register a Windows client and generate its API token")
    p_add.add_argument("--client-id", required=True)
    p_add.add_argument("--display-name", default="")
    p_add.add_argument("--out-config", help="Optional path to write client JSON config")
    p_add.add_argument("--server-url", default="http://127.0.0.1:5443")
    p_add.add_argument("--ca-cert", default="")
    p_add.set_defaults(func=cmd_add_client)

    p_list = sub.add_parser("list-clients", help="List registered clients")
    p_list.set_defaults(func=cmd_list_clients)

    p_rev = sub.add_parser("revoke-client", help="Revoke a client's API token")
    p_rev.add_argument("--client-id", required=True)
    p_rev.set_defaults(func=cmd_revoke_client)

    p_cert = sub.add_parser("gen-cert", help="Generate a self-signed TLS cert for LAN testing")
    p_cert.add_argument("--cert-out", default="instance/certs/server.crt")
    p_cert.add_argument("--key-out", default="instance/certs/server.key")
    p_cert.add_argument(
        "--san-ips",
        default="127.0.0.1",
        help="Comma-separated IPs/DNS names (e.g. 127.0.0.1,192.168.1.10)",
    )
    p_cert.add_argument("--days", type=int, default=365)
    p_cert.set_defaults(func=cmd_gen_cert)

    return parser


def main() -> int:
    load_dotenv_file()
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

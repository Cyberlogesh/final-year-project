# USB_Forensics_LAN (Phase 1 & Phase 2)

Centralized LAN client-server foundation and Windows USB storage monitoring for the **Advanced Digital Forensic Investigation System for USB-Based Data Exfiltration**.

> **Current Scope (Phase 1 & Phase 2):** Authenticated multi-client communication, SQLite persistence, local offline queue with retry/deduplication, configurable IP/port/TLS for Ethernet & Wi-Fi LANs, Windows USB storage insertion/removal detection (`usb_connected` / `usb_disconnected`) with UTC timestamps and session duration, logging/error handling, and an access-controlled web dashboard. Registry, LNK, USN Journal, and process monitoring will be added in subsequent phases.
>
> **Forensic Caution:** Observing a USB storage connection or disconnection does **not** prove file copying, file access, or data exfiltration. Devices already attached when monitoring starts are recorded as initially observed with an unknown physical insertion time.

## Setup (Windows)

```powershell
cd "L:\New folder (2)\USB_Forensics_LAN"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 1. Initialize Server Database & Credentials (Laptop 1)

```powershell
# Initialize SQLite database and Flask secret key
python -m server.manage init-db

# Create an investigator dashboard user (prompts securely for password)
python -m server.manage create-admin --username admin

# Provision two Windows forensic clients and save their config templates
python -m server.manage add-client --client-id laptop-2 --display-name "Client Laptop 2" --server-url "http://<SERVER_LAN_IP>:5443" --out-config instance/laptop-2.json
python -m server.manage add-client --client-id laptop-3 --display-name "Client Laptop 3" --server-url "http://<SERVER_LAN_IP>:5443" --out-config instance/laptop-3.json
```

Optional self-signed TLS certificate for HTTPS on Ethernet/Wi-Fi LAN:

```powershell
python -m server.manage gen-cert --san-ips 127.0.0.1,<SERVER_LAN_IP>
```

## 2. Run Central Server (Laptop 1)

HTTP (isolated lab LAN):
```powershell
python -m server.run_server --host 0.0.0.0 --port 5443
```

HTTPS (with generated lab certificate):
```powershell
python -m server.run_server --host 0.0.0.0 --port 5443 --cert instance/certs/server.crt --key instance/certs/server.key
```

Open the dashboard at `http://127.0.0.1:5443` (or `https://<SERVER_LAN_IP>:5443`).

## 3. Run Client Agents (Laptop 2 & Laptop 3)

Copy the corresponding generated config JSON (e.g., `laptop-2.json`) and, if using TLS, `server.crt` onto the client laptop, then verify connectivity and start the agent:

```powershell
# Verify server reachability
python -m client.agent --config laptop-2.json --check-health

# Send one test event and heartbeat
python -m client.agent --config laptop-2.json --send-test-event

# Scan currently attached USB storage devices once, queue initial observations, and flush
python -m client.agent --config laptop-2.json --scan-usb

# Run continuous heartbeat, USB storage detection, and queue-flush loop
python -m client.agent --config laptop-2.json
```

### USB Monitoring Configuration Options
- `--usb-poll-interval <seconds>` (env `FORENSICS_USB_POLL_INTERVAL`, JSON `usb_poll_interval_seconds`, default `2`): Poll interval for Windows USB storage insertion/removal detection.
- `--disable-usb-monitor` (env `FORENSICS_ENABLE_USB_MONITOR=false`, JSON `enable_usb_monitor: false`): Disable USB storage polling while keeping heartbeat telemetry active.

## 4. Run Automated Tests

```powershell
pytest -v
```

Automated USB tests use mocked Windows PowerShell/CIM JSON output (`tests/test_usb_monitor.py`, `tests/test_phase2_usb_integration.py`) so the suite runs without physical USB hardware.

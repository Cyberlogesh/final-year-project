# Development Log

Use one dated section per work session.

## 2026-12-01 — Planning
- Confirmed dual network requirement: Ethernet LAN and Wi-Fi LAN.
- Confirmed multi-client demonstration with three laptops.
- Confirmed investigation scope: transfer activity in both directions and execution of programs from USB.
- Next: create project repository structure and implement a minimal authenticated LAN heartbeat/event flow.

## 2026-12-01 — Phase 1: Core LAN Client-Server Foundation
### Goal
Create the `USB_Forensics_LAN` application structure with an authenticated Flask central server, SQLite database, multi-client agent with offline queue, configurable IP/port/TLS for Ethernet and Wi-Fi LANs, logging/error handling, basic web dashboard, and local automated tests.

### Files changed
Created `L:\New folder (2)\USB_Forensics_LAN` (31 project files + `.venv`):
- Root: `README.md`, `requirements.txt`, `.env.example`, `.gitignore`
- `common/`: `__init__.py`, `config.py`, `logging_setup.py`, `models.py`, `security.py`
- `server/`: `__init__.py`, `app.py`, `db.py`, `api.py`, `dashboard.py`, `manage.py`, `run_server.py`, `static/style.css`, `templates/{base,login,dashboard,events,client_detail,error}.html`
- `client/`: `__init__.py`, `config.py`, `network_info.py`, `queue_store.py`, `transport.py`, `agent.py`
- `tests/`: `__init__.py`, `conftest.py`, `test_security_and_models.py`, `test_server_api.py`, `test_client_queue_and_transport.py`, `test_dashboard_and_connectivity.py`

### Commands run
- `python -m venv .venv` and `pip install -r requirements.txt` (installed Flask 3.1.3, waitress 3.0.2, requests 2.34.2, cryptography 46.0.7, pytest 8.4.2)
- `.\.venv\Scripts\python.exe -m pytest -v`
- `.\.venv\Scripts\python.exe -m server.manage init-db`
- Live server verification starting `python -m server.run_server` on `127.0.0.1:5543` and `127.0.0.1:5544`

### Tests performed
- Full local `pytest -v` run: **10 passed in 8.84s** (security/PBKDF2 hashing, event schema & SHA-256 validation, Windows `ipconfig` Ethernet/Wi-Fi parsing, API auth & impersonation rejection, event deduplication on retry, offline SQLite queue persistence & flush, concurrent 2-client HTTP submission, CSRF-protected dashboard login, timeline filtering, and client detail view).
- SQLite DB verification (`instance/forensics.db`): confirmed `WAL` journal mode and tables `users`, `clients`, `events`, `audit_log` plus 4 indexes.
- Live Waitress server verification: confirmed `/api/v1/health` (HTTP 200), `/login` (HTTP 200), unauthenticated `/` redirect (HTTP 302 to `/login?next=/`), and authenticated `/` dashboard & `/events` timeline (HTTP 200 on an isolated temp DB).

### Results
- Phase 1 implementation and local verification passed without errors.

### Errors and fixes
- Running live-socket tests inside the restricted IDE terminal sandbox initially failed with `[WinError 10013]` on `socket.connect` to `127.0.0.1`; running `pytest -v` and the live server outside the sandbox resolved the restriction and all 10 tests passed.

### Evidence/screenshots
- Terminal verification outputs recorded in session (`10 passed in 8.84s`, SQLite schema check, live Waitress HTTP checks).

### Next steps
- Provision admin user (`create-admin`) and client configs (`add-client`) for Laptop 2 and Laptop 3.
- Perform physical 3-laptop Ethernet and Wi-Fi LAN connectivity tests (with TLS via `gen-cert` when testing beyond isolated loopback).
- Begin Phase 2 upon approval (USB session detection, Registry, LNK, USN Journal, and process telemetry).

## 2026-12-01 — Phase 2: Windows USB Device Detection and Forensic Event Collection
### Goal
Implement Windows 11-compatible USB storage detection (`usb_connected` / `usb_disconnected`) with UTC timestamps, session duration calculation, offline queue persistence, authenticated LAN transport, dashboard/timeline integration, and mocked-output automated tests while preserving Phase 1 functionality and the existing SQLite schema.

### Files changed
New files in `L:\New folder (2)\USB_Forensics_LAN`:
- `client/usb_monitor.py`
- `tests/test_usb_monitor.py`
- `tests/test_phase2_usb_integration.py`

Modified files:
- `L:\New folder (2)\USB_Forensics_LAN\common\__init__.py`
- `L:\New folder (2)\USB_Forensics_LAN\common\models.py`
- `L:\New folder (2)\USB_Forensics_LAN\client\config.py`
- `L:\New folder (2)\USB_Forensics_LAN\client\agent.py`
- `L:\New folder (2)\USB_Forensics_LAN\server\db.py`
- `L:\New folder (2)\USB_Forensics_LAN\server\dashboard.py`
- `L:\New folder (2)\USB_Forensics_LAN\server\static\style.css`
- `L:\New folder (2)\USB_Forensics_LAN\server\templates\dashboard.html`
- `L:\New folder (2)\USB_Forensics_LAN\server\templates\events.html`
- `L:\New folder (2)\USB_Forensics_LAN\server\templates\client_detail.html`
- `L:\New folder (2)\USB_Forensics_LAN\README.md`
- `L:\New folder (2)\USB_Digital_Forensics_Vault\05_Development_Log\Development Log.md`

### Commands run
- `..\USB_Forensics_LAN\.venv\Scripts\python.exe -m pytest -v ..\USB_Forensics_LAN\tests` (outside restricted socket sandbox)
- `..\USB_Forensics_LAN\.venv\Scripts\python.exe -c "... query_windows_usb_storage_json() ..."`
- `..\USB_Forensics_LAN\.venv\Scripts\python.exe -c "... SELECT name FROM sqlite_master ..."`

### Tests performed
- Full `pytest -v` run: **15 passed in 12.86s, 0 failed** (all 10 Phase 1 tests + 5 new Phase 2 tests).
- Verified `client/usb_monitor.py` parsing against single-object and array PowerShell CIM JSON outputs, missing serial/manufacturer/drive-letter cases, synthetic Windows `&`-prefixed PnP IDs, initial-presence vs post-start insertion distinction, and disconnection duration calculation.
- Verified end-to-end offline queueing, authenticated server submission, SQLite session aggregation (`list_usb_sessions`), and dashboard/timeline/client-detail HTML rendering.
- Verified Windows PowerShell CIM query execution on host (`query_windows_usb_storage_json()` returned `[]` cleanly with no USB drive attached) and preserved SQLite tables (`audit_log`, `clients`, `events`, `sqlite_sequence`, `users`).

### Results
- Phase 2 implementation and automated verification passed with 0 failures and no SQLite schema migration required.

### Errors and fixes
- Running live-socket tests (`live_server` fixture) inside the restricted terminal sandbox hits `[WinError 10013]`; running `pytest -v` outside the sandbox passes all 15 tests.

### Evidence/screenshots
- Terminal pytest run output (`15 passed in 12.86s`), Windows CIM query check, and SQLite table check recorded in session.

### Next steps
- Perform physical USB flash drive insertion and removal testing on Windows 11 client laptops (including drives with/without hardware serials, multiple partitions, and offline LAN disconnect/reconnect recovery).
- Proceed to Phase 3 (Registry, LNK, USN Journal, or process telemetry) only after explicit approval.

## Session template
### Date
### Goal
### Files changed
### Commands run
### Tests performed
### Results
### Errors and fixes
### Evidence/screenshots
### Next steps

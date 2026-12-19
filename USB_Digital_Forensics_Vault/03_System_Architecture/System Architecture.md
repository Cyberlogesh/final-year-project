# System Architecture

## Components
- **Windows client agent:** observes USB sessions and collects configured evidence.
- **Forensic modules:** Registry, LNK, USN Journal, process telemetry, and file activity analysis.
- **Local queue:** temporarily stores events if the server cannot be reached.
- **Flask API server:** authenticates clients and receives event packages.
- **SQLite database:** stores normalized event and investigation metadata.
- **Web dashboard:** presents client status, USB sessions, timelines, and findings.
- **Report generator:** creates PDF reports with methods, timestamps, hashes, evidence references, and limitations.

## Data flow
1. A client observes a USB device connection.
2. The client records a session and gathers permitted artifacts.
3. Monitoring and artifact parsers produce timestamped observations.
4. A correlation engine links observations into candidate activity.
5. The client sends signed/authenticated event data to the server.
6. The server validates and stores records.
7. The dashboard and report generator present findings.

## Evidence model
Each finding should include:
- event identifier
- client identifier and hostname
- device/session identifier
- event time and collection time (with timezone)
- source artifact and source location
- raw observation or preserved reference
- parser/tool version
- SHA-256 hash where applicable
- confidence level: observed, corroborated, or suspected
- explanation and limitations

## Security
Use authenticated clients, HTTPS/TLS for deployments beyond isolated lab testing, access-controlled dashboard accounts, input validation, and restricted firewall rules. Do not store a single shared secret in source code. Do not expose Flask's development server to untrusted networks.

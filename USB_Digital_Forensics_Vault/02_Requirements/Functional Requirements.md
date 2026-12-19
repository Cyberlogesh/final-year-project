# Functional Requirements

## Core requirements
- [ ] Detect USB storage arrival and removal.
- [ ] Record client hostname, device identifiers, volume/drive letter, event time, and collection time.
- [ ] Collect Registry evidence relevant to USB device history.
- [ ] Parse LNK files and preserve source path and timestamps.
- [ ] Parse USN Journal records for create, delete, rename, and other supported reasons.
- [ ] Collect configured process-creation telemetry.
- [ ] Collect configured file-access telemetry where feasible.
- [ ] Correlate evidence for possible transfers in both directions.
- [ ] Identify processes launched from removable volumes.
- [ ] Calculate SHA-256 hashes for collected files or evidence exports where appropriate.
- [ ] Transmit client findings securely to a central server.
- [ ] Store events in SQLite.
- [ ] Display searchable timelines by client, device, session, and event type.
- [ ] Export a PDF investigation report.

## Network requirements
- Support wired Ethernet LAN and wireless Wi-Fi LAN.
- Use the same client-server application in both modes.
- Allow configurable server IP address and port.
- Support multiple clients concurrently.
- Handle temporary disconnects and retry queued submissions.
- Authenticate clients and prevent duplicate event submissions where possible.
- Do not assume an adapter has a fixed IP address.

## Non-functional requirements
- Clear logging and error handling.
- Evidence preservation and read-only acquisition where possible.
- Documented collection permissions and prerequisites.
- Audit trail for collection and analysis.
- No public exposure of the development server.

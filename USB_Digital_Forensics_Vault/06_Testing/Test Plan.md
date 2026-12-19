# Test Plan

Only test on computers and removable media you own or are explicitly authorized to examine. Use harmless sample files and executables in a controlled lab.

## Test cases
- [ ] USB connection is detected and attributed to the correct client.
- [ ] USB disconnection closes or updates the session.
- [ ] Two clients can submit events simultaneously.
- [ ] Ethernet deployment works.
- [ ] Wi-Fi router deployment works.
- [ ] Mobile hotspot deployment works when client isolation is disabled.
- [ ] Temporary network loss queues events and later retries.
- [ ] Registry collection records source key paths and collection time.
- [ ] LNK parser extracts supported fields from test shortcuts.
- [ ] USN parser reports supported change reasons without claiming reads.
- [ ] Process telemetry identifies a test executable launched from USB.
- [ ] Candidate transfer findings include evidence references and confidence labels.
- [ ] Report identifies missing telemetry and limitations.
- [ ] SHA-256 values can be independently recomputed.

## Safe sample scenario
1. Connect a test USB drive.
2. Copy a harmless text file from the laptop to the USB.
3. Copy a second harmless text file from the USB to the laptop.
4. Open a document from the USB.
5. If testing execution, use a benign test program created for the lab.
6. Disconnect the USB.
7. Compare observed events with the known test actions and document gaps.

## Acceptance criteria
A test passes only when the system records the observation accurately, identifies its source, timestamps it, and avoids overstating what the evidence proves.

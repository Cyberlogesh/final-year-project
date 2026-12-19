# Forensic Modules

## 1. USB session monitor
Detect storage device arrival/removal and record device identifiers, volume details, observation time, and client identity.

## 2. Registry analyzer
Read relevant USB device and volume history keys. Record the exact key path and values collected. Registry evidence can establish device history, but does not by itself prove a particular file was copied.

## 3. LNK analyzer
Parse shortcut files for target paths, volume information, and available timestamps. LNK presence can support an access hypothesis but is not a complete log of file opens.

## 4. USN Journal analyzer
Parse NTFS change records for supported file-system changes such as creation, deletion, and rename. Journal availability, retention, permissions, and volume format affect coverage. USN events do not record every read and do not alone prove a copy operation.

## 5. Process execution monitor
Use configured Windows process-creation telemetry to record executable path, process ID, parent process where available, timestamp, and user context. Flag image paths on removable volumes. Execution telemetry does not prove all file access performed by the process.

## 6. File access and transfer correlation
Correlate source and destination observations, timestamps, names, sizes, hashes, and volume identities. A matching hash on two volumes supports content equivalence but does not alone establish direction or method of transfer.

## 7. Evidence integrity
Preserve original artifacts where possible. Record acquisition method, time, operator, tool version, source path, and SHA-256 hashes for acquired evidence packages. Store analysis outputs separately from originals.

## Finding labels
- **Observed:** directly recorded by a configured sensor or artifact.
- **Corroborated:** supported by multiple independent observations.
- **Suspected:** plausible interpretation requiring further validation.
- **Inconclusive:** evidence is insufficient or conflicting.

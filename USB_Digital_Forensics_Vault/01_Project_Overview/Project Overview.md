# Project Overview

## Proposed title
**Advanced Digital Forensic Investigation System for USB-Based Data Exfiltration Using Windows Registry, LNK Files, and the USN Change Journal**

## Aim
Build a Windows forensic investigation application that records USB device sessions, gathers relevant forensic artifacts, correlates file and process activity, and presents findings in a central dashboard and report.

## Scope
- Detect USB storage connection and disconnection.
- Collect relevant Windows Registry evidence.
- Analyze available Windows shortcut (LNK) artifacts.
- Parse NTFS USN Change Journal records where available.
- Record file and process activity using configured Windows telemetry.
- Investigate possible transfers in both directions: computer-to-USB and USB-to-computer.
- Identify executable launches from removable drives.
- Send evidence and event metadata to a central server.
- Generate investigation reports with timelines and SHA-256 hashes where appropriate.

## Boundaries and limitations
- The system is an investigation and monitoring tool, not a guaranteed data-loss-prevention system.
- Windows does not always record a definitive “copied file X to USB” event.
- USN Journal records file-system changes, not every read or execution.
- LNK artifacts are incomplete indicators of access, not a comprehensive access log.
- Process creation telemetry can show a process image path, but does not prove every file it subsequently read.
- Conclusions must use confidence labels and explain supporting evidence.

## Demonstration
Three Windows laptops:
1. Laptop 1: central server and dashboard.
2. Laptop 2: forensic client.
3. Laptop 3: forensic client.

Connect all devices either to the same Ethernet LAN or to the same Wi-Fi router/mobile hotspot.

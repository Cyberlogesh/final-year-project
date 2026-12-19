# USB Digital Forensics — Obsidian Vault

Welcome! This vault is the documentation and planning workspace for the college project.

## Start here
- [[01_Project_Overview/Project Overview]]
- [[02_Requirements/Functional Requirements]]
- [[03_System_Architecture/System Architecture]]
- [[03_System_Architecture/Network Deployment]]
- [[04_Forensic_Modules/Forensic Modules]]
- [[05_Development_Log/Development Log]]
- [[06_Testing/Test Plan]]
- [[08_Viva_Preparation/Viva Questions]]

## Project at a glance
A Windows-based forensic investigation system that collects and correlates evidence about removable USB activity on authorized computers. Multiple client laptops report to a central Flask server over either wired Ethernet LAN or wireless Wi-Fi LAN.

> **Forensic caution:** A USB connection, file-system change, shortcut, or process event does not by itself prove a file transfer or data exfiltration. Reports must separate directly observed events from inferred or suspected activity.

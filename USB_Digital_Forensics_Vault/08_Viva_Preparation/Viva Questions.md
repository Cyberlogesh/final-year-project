# Viva Preparation

## Q1. What is the purpose of the project?
To investigate USB-related activity on authorized Windows systems by collecting and correlating device history, file-system changes, shortcut artifacts, and process telemetry.

## Q2. What is the difference between LAN and Wi-Fi?
LAN is a local network. Ethernet is a common wired way to connect to a LAN; Wi-Fi is a wireless way. Both can carry the same client-server application traffic.

## Q3. Does USN Journal prove a file was copied?
No. It records NTFS change information. It can show events such as file creation, deletion, or rename, but a copy conclusion requires correlation with other evidence.

## Q4. What can Registry analysis establish?
It can provide evidence of USB device history and identifiers. It does not by itself identify every file transferred.

## Q5. What is an LNK file?
A Windows shortcut artifact that may contain information about a target file or location and can support an access investigation.

## Q6. How can the system identify a program launched from USB?
By collecting process-creation telemetry and checking whether the executable image path is on a removable volume.

## Q7. How are both transfer directions investigated?
By correlating observations on the removable volume and internal volumes, including paths, timestamps, sizes, hashes, and file-system events. The conclusion must reflect the limits of available evidence.

## Q8. Why use a central server?
To collect events from multiple client computers and provide a unified dashboard, database, and report workflow.

## Q9. Why calculate SHA-256 hashes?
To help verify that acquired evidence or files have not changed and to compare content. A matching hash supports identical content but does not prove how or when it was transferred.

## Q10. What is the main limitation?
Windows artifacts and telemetry are incomplete and configuration-dependent. The system reports supported observations and carefully qualified inferences, not guaranteed proof of every USB action.

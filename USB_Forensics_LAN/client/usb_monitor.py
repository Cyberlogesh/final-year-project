"""Windows USB storage device detection and forensic session tracking (Phase 2)."""

from __future__ import annotations

import json
import logging
import platform
import re
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from common.models import build_event, utc_now_iso

_VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})")
_USBSTOR_VEN_PROD_RE = re.compile(
    r"USBSTOR\\[^\\]*VEN_([^&\\]+)&PROD_([^&\\]+)",
    re.IGNORECASE,
)
# Windows prefixes port-generated instance IDs with "<digit>&<hex>..." when no hardware serial exists.
_SYNTHETIC_INSTANCE_RE = re.compile(r"^\d+&[0-9A-Fa-f]+")

_GENERIC_MANUFACTURERS = {
    "(standard disk drives)",
    "(standard usb host controller)",
    "compatible usb storage device",
    "microsoft",
}

_POWERSHELL_USB_QUERY = r"""
$ErrorActionPreference = 'SilentlyContinue'
$usbPnp = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "DeviceID LIKE 'USB\\VID_%'")
$disks = @(Get-CimInstance -ClassName Win32_DiskDrive -Filter "InterfaceType='USB'")
$hasParentProp = [bool](Get-Command Get-PnpDeviceProperty -ErrorAction SilentlyContinue)
$results = @(foreach ($d in $disks) {
    $parentId = $null
    if ($hasParentProp -and $d.PNPDeviceID) {
        $prop = Get-PnpDeviceProperty -InstanceId $d.PNPDeviceID -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue
        if ($prop -and $prop.Data) { $parentId = [string]$prop.Data }
    }
    $matchedPnp = $null
    if ($parentId) {
        $matchedPnp = $usbPnp | Where-Object { $_.DeviceID -eq $parentId } | Select-Object -First 1
    }
    if (-not $matchedPnp -and $d.PNPDeviceID) {
        $parts = $d.PNPDeviceID -split '\\'
        if ($parts.Length -ge 3) {
            $inst = ($parts[2] -split '&')[0]
            if ($inst) {
                $matchedPnp = $usbPnp | Where-Object { $_.DeviceID -like "*\$inst" } | Select-Object -First 1
            }
        }
    }
    $volumes = @()
    $partitions = @(Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition)
    foreach ($p in $partitions) {
        $logicals = @(Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk)
        foreach ($l in $logicals) {
            $volumes += [PSCustomObject]@{
                drive_letter = $l.DeviceID
                volume_label = $l.VolumeName
                volume_serial_number = $l.VolumeSerialNumber
                file_system = $l.FileSystem
                total_size_bytes = $l.Size
                free_space_bytes = $l.FreeSpace
                drive_type = $l.DriveType
            }
        }
    }
    [PSCustomObject]@{
        device_id = $d.DeviceID
        index = $d.Index
        model = $d.Model
        caption = $d.Caption
        manufacturer = if ($matchedPnp -and $matchedPnp.Manufacturer) { $matchedPnp.Manufacturer } else { $d.Manufacturer }
        disk_manufacturer = $d.Manufacturer
        pnp_manufacturer = if ($matchedPnp) { $matchedPnp.Manufacturer } else { $null }
        pnp_name = if ($matchedPnp) { $matchedPnp.Name } else { $null }
        pnp_device_id = $d.PNPDeviceID
        parent_pnp_device_id = $parentId
        matched_usb_pnp_id = if ($matchedPnp) { $matchedPnp.DeviceID } else { $null }
        serial_number = $d.SerialNumber
        size_bytes = $d.Size
        media_type = $d.MediaType
        interface_type = $d.InterfaceType
        partitions = $d.Partitions
        volumes = @($volumes)
    }
})
ConvertTo-Json -InputObject $results -Depth 5 -Compress
""".strip()

QueryRunner = Callable[[], str]
ClockFn = Callable[[], str]


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _to_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_iso_utc(timestamp: str) -> datetime:
    normalized = timestamp.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def extract_vid_pid_serial(
    *,
    pnp_device_id: str | None = None,
    parent_pnp_device_id: str | None = None,
    matched_usb_pnp_id: str | None = None,
    raw_serial: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Extract USB VID, PID, and hardware serial number from Windows PnP identifiers."""
    vid: str | None = None
    pid: str | None = None
    for candidate in (matched_usb_pnp_id, parent_pnp_device_id, pnp_device_id):
        if not candidate:
            continue
        match = _VID_PID_RE.search(candidate)
        if match:
            vid = match.group(1).upper()
            pid = match.group(2).upper()
            break

    serial = _clean_str(raw_serial)
    if serial and _SYNTHETIC_INSTANCE_RE.match(serial):
        serial = None

    if not serial:
        for candidate in (matched_usb_pnp_id, parent_pnp_device_id, pnp_device_id):
            if not candidate:
                continue
            parts = candidate.split("\\")
            if len(parts) < 3:
                continue
            instance = parts[-1].strip()
            if not instance or _SYNTHETIC_INSTANCE_RE.match(instance):
                continue
            # USBSTOR appends "&<LUN>" such as "&0" to the device serial number.
            if "&" in instance:
                head, _, tail = instance.partition("&")
                if head and tail.isdigit() and not _SYNTHETIC_INSTANCE_RE.match(head):
                    serial = head
                    break
                continue
            serial = instance
            break

    return vid, pid, serial


def _resolve_manufacturer(raw: dict[str, Any], pnp_device_id: str | None) -> str | None:
    for key in ("pnp_manufacturer", "manufacturer", "disk_manufacturer"):
        candidate = _clean_str(raw.get(key))
        if candidate and candidate.lower() not in _GENERIC_MANUFACTURERS:
            return candidate
    if pnp_device_id:
        match = _USBSTOR_VEN_PROD_RE.search(pnp_device_id)
        if match:
            vendor = match.group(1).replace("_", " ").strip()
            if vendor:
                return vendor
    for key in ("manufacturer", "disk_manufacturer", "pnp_manufacturer"):
        candidate = _clean_str(raw.get(key))
        if candidate:
            return candidate
    return None


def _resolve_device_name(raw: dict[str, Any], pnp_device_id: str | None) -> str:
    for key in ("model", "caption", "pnp_name"):
        candidate = _clean_str(raw.get(key))
        if candidate:
            return candidate
    if pnp_device_id:
        match = _USBSTOR_VEN_PROD_RE.search(pnp_device_id)
        if match:
            prod = match.group(2).replace("_", " ").strip()
            if prod:
                return prod
    return "Unknown USB Storage Device"


def _normalize_volumes(raw_volumes: Any) -> list[dict[str, Any]]:
    if raw_volumes is None:
        return []
    if isinstance(raw_volumes, dict):
        items = [raw_volumes]
    elif isinstance(raw_volumes, list):
        items = raw_volumes
    else:
        return []

    volumes: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        drive_letter = _clean_str(item.get("drive_letter") or item.get("DeviceID"))
        if drive_letter and len(drive_letter) == 1 and drive_letter.isalpha():
            drive_letter = f"{drive_letter.upper()}:"
        elif drive_letter:
            drive_letter = drive_letter.rstrip("\\").upper()

        vol = {
            "drive_letter": drive_letter,
            "volume_label": _clean_str(item.get("volume_label") or item.get("VolumeName")),
            "volume_serial_number": _clean_str(
                item.get("volume_serial_number") or item.get("VolumeSerialNumber")
            ),
            "file_system": _clean_str(item.get("file_system") or item.get("FileSystem")),
            "total_size_bytes": _to_int(item.get("total_size_bytes") or item.get("Size")),
            "free_space_bytes": _to_int(item.get("free_space_bytes") or item.get("FreeSpace")),
            "drive_type": _to_int(item.get("drive_type") or item.get("DriveType")),
        }
        if any(val is not None for val in vol.values()):
            volumes.append(vol)
    return volumes


def normalize_usb_device_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize one raw Windows USB storage record into forensic metadata fields."""
    pnp_device_id = _clean_str(raw.get("pnp_device_id") or raw.get("PNPDeviceID"))
    parent_pnp_device_id = _clean_str(raw.get("parent_pnp_device_id"))
    matched_usb_pnp_id = _clean_str(raw.get("matched_usb_pnp_id"))
    device_id = _clean_str(raw.get("device_id") or raw.get("DeviceID"))

    vid, pid, serial = extract_vid_pid_serial(
        pnp_device_id=pnp_device_id,
        parent_pnp_device_id=parent_pnp_device_id,
        matched_usb_pnp_id=matched_usb_pnp_id,
        raw_serial=_clean_str(raw.get("serial_number") or raw.get("SerialNumber")),
    )
    device_name = _resolve_device_name(raw, pnp_device_id)
    manufacturer = _resolve_manufacturer(raw, pnp_device_id)
    volumes = _normalize_volumes(raw.get("volumes"))
    drive_letters = [v["drive_letter"] for v in volumes if v.get("drive_letter")]
    primary_volume = volumes[0] if volumes else None
    drive_letter = drive_letters[0] if drive_letters else None

    disk_index = _to_int(raw.get("index") if "index" in raw else raw.get("Index"))
    if pnp_device_id:
        device_key = pnp_device_id.upper()
    elif device_id:
        device_key = device_id.upper()
    else:
        device_key = f"{vid or 'UNK'}:{pid or 'UNK'}:{serial or disk_index or device_name}"

    return {
        "device_key": device_key,
        "device_name": device_name,
        "manufacturer": manufacturer,
        "vid": vid,
        "pid": pid,
        "serial_number": serial,
        "drive_letter": drive_letter,
        "drive_letters": drive_letters,
        "volume_info": primary_volume,
        "volumes": volumes,
        "pnp_device_id": pnp_device_id,
        "parent_pnp_device_id": matched_usb_pnp_id or parent_pnp_device_id,
        "physical_drive_id": device_id,
        "disk_index": disk_index,
        "disk_size_bytes": _to_int(raw.get("size_bytes") if "size_bytes" in raw else raw.get("Size")),
        "media_type": _clean_str(raw.get("media_type") or raw.get("MediaType")),
        "interface_type": _clean_str(raw.get("interface_type") or raw.get("InterfaceType")) or "USB",
    }


def parse_usb_storage_output(raw_output: str) -> list[dict[str, Any]]:
    """Parse PowerShell CIM JSON output into normalized USB storage device records."""
    cleaned = (raw_output or "").strip()
    if not cleaned or cleaned.lower() == "null":
        return []
    try:
        decoded = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Unable to parse Windows USB query JSON output: {exc}") from exc

    if decoded is None:
        return []
    if isinstance(decoded, dict):
        records = [decoded]
    elif isinstance(decoded, list):
        records = [item for item in decoded if isinstance(item, dict)]
    else:
        raise ValueError("USB query JSON output must be an object or array of objects.")

    normalized: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for rec in records:
        item = normalize_usb_device_record(rec)
        key = item["device_key"]
        if key in seen_keys:
            continue
        seen_keys.add(key)
        normalized.append(item)
    return normalized


def query_windows_usb_storage_json(*, timeout_seconds: int = 8) -> str:
    """Execute read-only Windows PowerShell CIM query for attached USB storage devices."""
    if platform.system() != "Windows":
        return "[]"
    proc = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            _POWERSHELL_USB_QUERY,
        ],
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        raise RuntimeError(f"PowerShell USB query exited with code {proc.returncode}: {stderr}")
    return (proc.stdout or "").strip() or "[]"


@dataclass
class ActiveUSBSession:
    """Tracks an active attached USB storage device across monitoring polls."""

    session_id: str
    device_key: str
    device: dict[str, Any]
    observed_start_at: str
    present_at_agent_start: bool
    connected_at: str | None


def _format_device_summary(device: dict[str, Any]) -> str:
    parts = [device.get("device_name") or "Unknown USB Storage Device"]
    ids: list[str] = []
    if device.get("vid") and device.get("pid"):
        ids.append(f"VID:{device['vid']} PID:{device['pid']}")
    if device.get("serial_number"):
        ids.append(f"Serial:{device['serial_number']}")
    if device.get("drive_letters"):
        ids.append(f"Drive:{','.join(device['drive_letters'])}")
    elif device.get("drive_letter"):
        ids.append(f"Drive:{device['drive_letter']}")
    if ids:
        parts.append(f"({', '.join(ids)})")
    return " ".join(parts)


class USBStorageMonitor:
    """Polls Windows USB storage devices and emits normalized forensic events."""

    SOURCE_ARTIFACT = "windows_usb_storage_monitor"

    def __init__(
        self,
        *,
        client_id: str,
        hostname: str,
        poll_interval_seconds: int = 2,
        query_runner: QueryRunner | None = None,
        clock_fn: ClockFn | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.client_id = client_id
        self.hostname = hostname
        self.poll_interval_seconds = max(1, int(poll_interval_seconds))
        self._query_runner = query_runner or query_windows_usb_storage_json
        self._clock_fn = clock_fn or utc_now_iso
        self._logger = logger or logging.getLogger(__name__)
        self._active_sessions: dict[str, ActiveUSBSession] = {}
        self._initialized = False

    @property
    def active_sessions(self) -> dict[str, ActiveUSBSession]:
        return dict(self._active_sessions)

    def current_devices(self) -> list[dict[str, Any]]:
        """Query and return currently attached USB storage devices without mutating session state."""
        raw_output = self._query_runner()
        return parse_usb_storage_output(raw_output)

    def poll_once(self) -> list[dict[str, Any]]:
        """Query attached USB storage devices and return any newly generated forensic events."""
        try:
            raw_output = self._query_runner()
            devices = parse_usb_storage_output(raw_output)
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
            self._logger.warning("USB storage scan failed: %s", exc)
            return []

        observed_at = self._clock_fn()
        is_initial_scan = not self._initialized
        self._initialized = True

        current_by_key = {dev["device_key"]: dev for dev in devices}
        events: list[dict[str, Any]] = []

        # 1. Detect newly observed / inserted devices
        for key, dev in current_by_key.items():
            existing = self._active_sessions.get(key)
            if existing is None:
                session_id = str(uuid.uuid4())
                connected_at = None if is_initial_scan else observed_at
                session = ActiveUSBSession(
                    session_id=session_id,
                    device_key=key,
                    device=dev,
                    observed_start_at=observed_at,
                    present_at_agent_start=is_initial_scan,
                    connected_at=connected_at,
                )
                self._active_sessions[key] = session
                events.append(self._build_connected_event(session, observed_at))
            else:
                # Refresh volume/drive-letter metadata if Windows mounted a drive letter after arrival.
                existing.device = self._merge_device_metadata(existing.device, dev)

        # 2. Detect removed / disconnected devices
        removed_keys = [key for key in self._active_sessions if key not in current_by_key]
        for key in removed_keys:
            session = self._active_sessions.pop(key)
            events.append(self._build_disconnected_event(session, observed_at))

        return events

    @staticmethod
    def _merge_device_metadata(previous: dict[str, Any], latest: dict[str, Any]) -> dict[str, Any]:
        merged = dict(latest)
        for field in ("manufacturer", "vid", "pid", "serial_number", "drive_letter", "volume_info"):
            if not merged.get(field) and previous.get(field):
                merged[field] = previous[field]
        if not merged.get("drive_letters") and previous.get("drive_letters"):
            merged["drive_letters"] = previous["drive_letters"]
        if not merged.get("volumes") and previous.get("volumes"):
            merged["volumes"] = previous["volumes"]
        return merged

    def _build_connected_event(
        self,
        session: ActiveUSBSession,
        observed_at: str,
    ) -> dict[str, Any]:
        dev = session.device
        summary = _format_device_summary(dev)

        if session.present_at_agent_start:
            observation_type = "initial_presence"
            explanation = (
                f"USB storage device {summary} was already attached when monitoring started "
                f"(initially observed at {observed_at}; physical insertion time is unknown)."
            )
            limitations = (
                "Device was already attached when USB monitoring started, so the physical insertion "
                "time is unknown. Observing an attached USB storage device does not prove file "
                "copying, file access, or data exfiltration."
            )
        else:
            observation_type = "insertion"
            explanation = (
                f"Observed USB storage device connection: {summary} at {observed_at}."
            )
            limitations = (
                f"Connection timestamp is bounded by the {self.poll_interval_seconds}s polling "
                "interval. Observing a USB storage device connection does not prove file copying, "
                "file access, or data exfiltration."
            )

        raw_observation: dict[str, Any] = {
            "observation_type": observation_type,
            "present_at_agent_start": session.present_at_agent_start,
            "physical_insertion_time_known": not session.present_at_agent_start,
            "observed_start_at": session.observed_start_at,
            "connected_at": session.connected_at,
            "disconnected_at": None,
            "duration_seconds": None,
            "observed_duration_seconds": None,
            "device_key": session.device_key,
            "device_name": dev.get("device_name"),
            "manufacturer": dev.get("manufacturer"),
            "vid": dev.get("vid"),
            "pid": dev.get("pid"),
            "serial_number": dev.get("serial_number"),
            "drive_letter": dev.get("drive_letter"),
            "drive_letters": dev.get("drive_letters", []),
            "volume_info": dev.get("volume_info"),
            "volumes": dev.get("volumes", []),
            "pnp_device_id": dev.get("pnp_device_id"),
            "parent_pnp_device_id": dev.get("parent_pnp_device_id"),
            "physical_drive_id": dev.get("physical_drive_id"),
            "disk_index": dev.get("disk_index"),
            "disk_size_bytes": dev.get("disk_size_bytes"),
            "media_type": dev.get("media_type"),
            "interface_type": dev.get("interface_type"),
        }

        return build_event(
            client_id=self.client_id,
            hostname=self.hostname,
            session_id=session.session_id,
            event_type="usb_connected",
            event_time=observed_at,
            collection_time=observed_at,
            source_artifact=self.SOURCE_ARTIFACT,
            source_location=dev.get("pnp_device_id") or dev.get("physical_drive_id") or "Win32_DiskDrive",
            raw_observation=raw_observation,
            confidence_level="observed",
            explanation=explanation,
            limitations=limitations,
        )

    def _build_disconnected_event(
        self,
        session: ActiveUSBSession,
        observed_at: str,
    ) -> dict[str, Any]:
        dev = session.device
        summary = _format_device_summary(dev)

        observed_duration_seconds: float | None = None
        duration_seconds: float | None = None
        try:
            start_dt = _parse_iso_utc(session.observed_start_at)
            end_dt = _parse_iso_utc(observed_at)
            observed_duration_seconds = round(max(0.0, (end_dt - start_dt).total_seconds()), 2)
            if not session.present_at_agent_start and session.connected_at is not None:
                duration_seconds = observed_duration_seconds
        except ValueError:
            observed_duration_seconds = None
            duration_seconds = None

        if session.present_at_agent_start:
            explanation = (
                f"Observed USB storage device disconnection: {summary} at {observed_at} "
                f"(observed attached for {observed_duration_seconds}s since monitoring started; "
                "total physical connection duration unknown)."
            )
            limitations = (
                "Device was already attached when monitoring began; physical insertion time and "
                "total connection duration are unknown. Observing a USB disconnection does not "
                "prove file copying, file access, or data exfiltration."
            )
        else:
            dur_text = f"{duration_seconds}s" if duration_seconds is not None else "unknown duration"
            explanation = (
                f"Observed USB storage device disconnection: {summary} at {observed_at} "
                f"(connection duration: {dur_text})."
            )
            limitations = (
                f"Connection and disconnection timestamps are bounded by the "
                f"{self.poll_interval_seconds}s polling interval. Observing a USB storage "
                "disconnection does not prove file copying, file access, or data exfiltration."
            )

        raw_observation: dict[str, Any] = {
            "observation_type": "removal",
            "present_at_agent_start": session.present_at_agent_start,
            "physical_insertion_time_known": not session.present_at_agent_start,
            "observed_start_at": session.observed_start_at,
            "connected_at": session.connected_at,
            "disconnected_at": observed_at,
            "duration_seconds": duration_seconds,
            "observed_duration_seconds": observed_duration_seconds,
            "device_key": session.device_key,
            "device_name": dev.get("device_name"),
            "manufacturer": dev.get("manufacturer"),
            "vid": dev.get("vid"),
            "pid": dev.get("pid"),
            "serial_number": dev.get("serial_number"),
            "drive_letter": dev.get("drive_letter"),
            "drive_letters": dev.get("drive_letters", []),
            "volume_info": dev.get("volume_info"),
            "volumes": dev.get("volumes", []),
            "pnp_device_id": dev.get("pnp_device_id"),
            "parent_pnp_device_id": dev.get("parent_pnp_device_id"),
            "physical_drive_id": dev.get("physical_drive_id"),
            "disk_index": dev.get("disk_index"),
            "disk_size_bytes": dev.get("disk_size_bytes"),
            "media_type": dev.get("media_type"),
            "interface_type": dev.get("interface_type"),
        }

        return build_event(
            client_id=self.client_id,
            hostname=self.hostname,
            session_id=session.session_id,
            event_type="usb_disconnected",
            event_time=observed_at,
            collection_time=observed_at,
            source_artifact=self.SOURCE_ARTIFACT,
            source_location=dev.get("pnp_device_id") or dev.get("physical_drive_id") or "Win32_DiskDrive",
            raw_observation=raw_observation,
            confidence_level="observed",
            explanation=explanation,
            limitations=limitations,
        )

"""Unit tests for Windows USB storage parsing, session tracking, and forensic rules."""

from __future__ import annotations

import json

from client.usb_monitor import (
    USBStorageMonitor,
    extract_vid_pid_serial,
    parse_usb_storage_output,
)
from common.models import validate_event_payload


def test_parse_single_powershell_usb_object_and_volumes() -> None:
    mock_stdout = json.dumps(
        {
            "device_id": "\\\\.\\PHYSICALDRIVE2",
            "index": 2,
            "model": "SanDisk Ultra USB Device",
            "caption": "SanDisk Ultra USB Device",
            "manufacturer": "(Standard disk drives)",
            "disk_manufacturer": "(Standard disk drives)",
            "pnp_manufacturer": "SanDisk",
            "pnp_name": "USB Mass Storage Device",
            "pnp_device_id": "USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\\4C530001231234123456&0",
            "parent_pnp_device_id": "USB\\VID_0781&PID_5581\\4C530001231234123456",
            "matched_usb_pnp_id": "USB\\VID_0781&PID_5581\\4C530001231234123456",
            "serial_number": None,
            "size_bytes": 31000000000,
            "media_type": "Removable Media",
            "interface_type": "USB",
            "partitions": 1,
            "volumes": [
                {
                    "drive_letter": "E:",
                    "volume_label": "LAB_USB",
                    "volume_serial_number": "A1B2C3D4",
                    "file_system": "exFAT",
                    "total_size_bytes": 30990000000,
                    "free_space_bytes": 15000000000,
                    "drive_type": 2,
                }
            ],
        }
    )

    devices = parse_usb_storage_output(mock_stdout)
    assert len(devices) == 1
    dev = devices[0]
    assert dev["device_name"] == "SanDisk Ultra USB Device"
    assert dev["manufacturer"] == "SanDisk"
    assert dev["vid"] == "0781"
    assert dev["pid"] == "5581"
    assert dev["serial_number"] == "4C530001231234123456"
    assert dev["drive_letter"] == "E:"
    assert dev["drive_letters"] == ["E:"]
    assert dev["volume_info"]["volume_label"] == "LAB_USB"
    assert dev["volume_info"]["file_system"] == "exFAT"
    assert dev["volume_info"]["volume_serial_number"] == "A1B2C3D4"


def test_handles_missing_serial_manufacturer_and_drive_letter_gracefully() -> None:
    mock_stdout = json.dumps(
        [
            {
                "device_id": "\\\\.\\PHYSICALDRIVE3",
                "index": 3,
                "model": "Generic Flash Disk USB Device",
                "manufacturer": "(Standard disk drives)",
                "pnp_manufacturer": None,
                "pnp_device_id": "USBSTOR\\DISK&VEN_&PROD_FLASH_DISK&REV_8.07\\6&1A2B3C4D&0&2",
                "matched_usb_pnp_id": "USB\\VID_058F&PID_6387\\6&1A2B3C4D&0",
                "serial_number": None,
                "volumes": [],
            }
        ]
    )

    devices = parse_usb_storage_output(mock_stdout)
    assert len(devices) == 1
    dev = devices[0]
    assert dev["device_name"] == "Generic Flash Disk USB Device"
    assert dev["vid"] == "058F"
    assert dev["pid"] == "6387"
    # Synthetic port-based PnP IDs ("6&...") must not be misreported as hardware serials.
    assert dev["serial_number"] is None
    assert dev["drive_letter"] is None
    assert dev["drive_letters"] == []
    assert dev["volume_info"] is None
    assert dev["manufacturer"] == "(Standard disk drives)"


def test_extract_vid_pid_serial_and_empty_outputs() -> None:
    vid, pid, serial = extract_vid_pid_serial(
        pnp_device_id="USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER&REV_PMAP\\001CC0EC34E2FD4170000123&0"
    )
    assert (vid, pid, serial) == (None, None, "001CC0EC34E2FD4170000123")
    assert parse_usb_storage_output("") == []
    assert parse_usb_storage_output("null") == []
    assert parse_usb_storage_output("[]") == []


def test_initial_presence_vs_insertion_and_removal_duration() -> None:
    startup_device = {
        "device_id": "\\\\.\\PHYSICALDRIVE1",
        "index": 1,
        "model": "Kingston DataTraveler 3.0",
        "pnp_manufacturer": "Kingston",
        "pnp_device_id": "USBSTOR\\DISK&VEN_KINGSTON&PROD_DT30\\SNSTART001&0",
        "matched_usb_pnp_id": "USB\\VID_0951&PID_1666\\SNSTART001",
        "volumes": [{"drive_letter": "D:", "volume_label": "BOOT_STICK", "file_system": "FAT32"}],
    }
    inserted_device = {
        "device_id": "\\\\.\\PHYSICALDRIVE2",
        "index": 2,
        "model": "Samsung BAR Plus",
        "pnp_manufacturer": "Samsung",
        "pnp_device_id": "USBSTOR\\DISK&VEN_SAMSUNG&PROD_BAR_PLUS\\SNSAM999&0",
        "matched_usb_pnp_id": "USB\\VID_090C&PID_1000\\SNSAM999",
        "volumes": [{"drive_letter": "F:", "volume_label": "EVIDENCE_TEST", "file_system": "NTFS"}],
    }

    snapshots = iter(
        [
            json.dumps([startup_device]),
            json.dumps([startup_device, inserted_device]),
            json.dumps([]),
        ]
    )
    timestamps = iter(
        [
            "2026-12-01T10:00:00+00:00",
            "2026-12-01T10:01:00+00:00",
            "2026-12-01T10:03:30+00:00",
        ]
    )

    monitor = USBStorageMonitor(
        client_id="laptop-2",
        hostname="WIN11-LAB-02",
        poll_interval_seconds=2,
        query_runner=lambda: next(snapshots),
        clock_fn=lambda: next(timestamps),
    )

    # Poll 1: device already present at startup
    ev_start = monitor.poll_once()
    assert len(ev_start) == 1
    start_ev = validate_event_payload(ev_start[0])
    assert start_ev["event_type"] == "usb_connected"
    assert start_ev["confidence_level"] == "observed"
    assert start_ev["raw_observation"]["present_at_agent_start"] is True
    assert start_ev["raw_observation"]["physical_insertion_time_known"] is False
    assert start_ev["raw_observation"]["connected_at"] is None
    assert "physical insertion time is unknown" in start_ev["explanation"].lower()
    assert "does not prove file copying" in start_ev["limitations"].lower()

    # Poll 2: new USB device inserted while monitoring
    ev_insert = monitor.poll_once()
    assert len(ev_insert) == 1
    ins_ev = validate_event_payload(ev_insert[0])
    assert ins_ev["event_type"] == "usb_connected"
    assert ins_ev["raw_observation"]["present_at_agent_start"] is False
    assert ins_ev["raw_observation"]["physical_insertion_time_known"] is True
    assert ins_ev["raw_observation"]["connected_at"] == "2026-12-01T10:01:00+00:00"
    assert ins_ev["raw_observation"]["vid"] == "090C"
    assert ins_ev["raw_observation"]["pid"] == "1000"

    # Poll 3: both devices disconnected
    ev_remove = monitor.poll_once()
    assert len(ev_remove) == 2
    by_serial = {e["raw_observation"]["serial_number"]: e for e in ev_remove}

    startup_disc = by_serial["SNSTART001"]
    assert startup_disc["event_type"] == "usb_disconnected"
    assert startup_disc["session_id"] == start_ev["session_id"]
    assert startup_disc["raw_observation"]["duration_seconds"] is None
    assert startup_disc["raw_observation"]["observed_duration_seconds"] == 210.0
    assert "physical insertion time" in startup_disc["limitations"].lower()

    inserted_disc = by_serial["SNSAM999"]
    assert inserted_disc["event_type"] == "usb_disconnected"
    assert inserted_disc["session_id"] == ins_ev["session_id"]
    assert inserted_disc["raw_observation"]["duration_seconds"] == 150.0
    assert inserted_disc["raw_observation"]["drive_letter"] == "F:"
    assert inserted_disc["raw_observation"]["volume_info"]["volume_label"] == "EVIDENCE_TEST"
    assert "does not prove file copying" in inserted_disc["limitations"].lower()

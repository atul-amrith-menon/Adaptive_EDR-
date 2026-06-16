"""
agent/config.py
---------------
Handles hardware-based device identity generation and persistent config management.

The device_id is derived from physical hardware serials (CPU, BIOS, Disk) hashed
with SHA-256, making it IP-agnostic and stable across reboots / network changes.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import socket
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Default configuration values
# ---------------------------------------------------------------------------
_DEFAULTS: dict[str, Any] = {
    "device_id": "",
    "hostname": "",
    "server_url": "https://192.168.56.1:8443",
    "ca_cert": "../certs/ca.crt",
    "client_cert": "../certs/agent.crt",
    "client_key": "../certs/agent.key",
    "sync_interval_seconds": 300,          # 5 minutes
    "monitor_poll_interval_seconds": 5,
    "watch_paths": ["C:\\Users", "C:\\Windows\\System32"],
    "sqlite_db_path": "edr_buffer.db",
    "anomaly_model_path": "model.h5",
    "anomaly_window_size": 200,
    "log_level": "INFO",
}

CONFIG_FILE = Path(__file__).parent / "config.json"


# ---------------------------------------------------------------------------
# Hardware identity
# ---------------------------------------------------------------------------

def _query_wmi_serial(wmi_class: str, field: str) -> str:
    """Return the first non-empty serial from a WMI class query."""
    try:
        import wmi  # type: ignore[import-untyped]
        conn = wmi.WMI()
        for obj in conn.query(f"SELECT {field} FROM {wmi_class}"):
            value: str = getattr(obj, field, "").strip()
            if value and value.lower() not in {"", "to be filled by o.e.m.", "default string"}:
                return value
    except Exception as exc:  # noqa: BLE001
        logger.warning("WMI query failed for %s.%s: %s", wmi_class, field, exc)
    return ""


def _generate_device_id() -> str:
    """
    Collect CPU, BIOS, and Disk serials via WMI and hash them into a
    deterministic 64-character hex string.  Falls back to the hostname hash
    if WMI is unavailable (e.g., Linux test environment).
    """
    cpu_serial = _query_wmi_serial("Win32_Processor", "ProcessorId")
    bios_serial = _query_wmi_serial("Win32_BIOS", "SerialNumber")
    disk_serial = _query_wmi_serial("Win32_DiskDrive", "SerialNumber")

    hardware_string = f"{cpu_serial}|{bios_serial}|{disk_serial}"

    if hardware_string == "||":
        # Fallback: use hostname so the ID is at least machine-unique
        logger.warning(
            "No WMI hardware serials found; falling back to hostname-based device_id."
        )
        hardware_string = socket.gethostname()

    return hashlib.sha256(hardware_string.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Config class
# ---------------------------------------------------------------------------

class Config:
    """
    Singleton-style configuration object.

    On first run, generates the hardware device_id and persists the full
    configuration to config.json.  Subsequent runs load from that file.
    """

    def __init__(self) -> None:
        self._data: dict[str, Any] = {}
        self._load()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self._data[key] = value
        self._save()

    def update(self, updates: dict[str, Any]) -> None:
        self._data.update(updates)
        self._save()

    @property
    def device_id(self) -> str:
        return self._data["device_id"]

    @property
    def server_url(self) -> str:
        return self._data["server_url"]

    @property
    def ca_cert(self) -> str:
        return self._data["ca_cert"]

    @property
    def client_cert(self) -> str:
        return self._data["client_cert"]

    @property
    def client_key(self) -> str:
        return self._data["client_key"]

    @property
    def sync_interval(self) -> int:
        return int(self._data["sync_interval_seconds"])

    @property
    def poll_interval(self) -> int:
        return int(self._data["monitor_poll_interval_seconds"])

    @property
    def watch_paths(self) -> list[str]:
        return self._data["watch_paths"]

    @property
    def sqlite_db_path(self) -> str:
        return self._data["sqlite_db_path"]

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _load(self) -> None:
        """Load config from disk; create a fresh one if absent."""
        if CONFIG_FILE.exists():
            try:
                with CONFIG_FILE.open("r", encoding="utf-8") as fh:
                    stored = json.load(fh)
                self._data = {**_DEFAULTS, **stored}
                logger.info("Config loaded from %s", CONFIG_FILE)
                return
            except (json.JSONDecodeError, OSError) as exc:
                logger.error("Failed to read config.json (%s); regenerating.", exc)

        # First run — generate identity and write defaults
        self._data = dict(_DEFAULTS)
        self._data["device_id"] = _generate_device_id()
        self._data["hostname"] = socket.gethostname()
        self._save()
        logger.info(
            "New config created. device_id=%s", self._data["device_id"][:16] + "..."
        )

    def _save(self) -> None:
        try:
            CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            with CONFIG_FILE.open("w", encoding="utf-8") as fh:
                json.dump(self._data, fh, indent=2)
        except OSError as exc:
            logger.error("Failed to save config.json: %s", exc)


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

def load_config() -> Config:
    """Return the global Config instance, initialising it on first call."""
    if not hasattr(load_config, "_instance"):
        load_config._instance = Config()  # type: ignore[attr-defined]
    return load_config._instance  # type: ignore[attr-defined]

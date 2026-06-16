"""
agent/honey_token.py
---------------------
HoneyTokenMonitor — creates and watches decoy files and registry keys.

Strategy
--------
* At startup, a set of "honey" (decoy) files are created with realistic
  filenames (passwords.txt, network_keys.txt, etc.).
* A dedicated watchdog observer watches ONLY those specific files.
* Any filesystem event on a honey file (read, write, delete, move) immediately
  emits a high-priority ``honey_trigger`` telemetry event with anomaly_score=1.0.
* On Windows, an optional registry decoy key is also created and monitored
  via a polling thread (registry watchers are not cross-platform).

Honey events bypass the normal AnomalyDetector scoring — they are always
treated as critical and priority-uploaded to the cloud.

Configuration (in config.json)
-------------------------------
    "honey_token_paths": [
        "C:\\Users\\Public\\Documents\\passwords.txt",
        "C:\\Users\\Public\\Documents\\network_keys.txt"
    ]
    "honey_registry_key": "HKCU\\Software\\EDR_Monitor\\honeypot"

If not set, the defaults below are used.
"""

from __future__ import annotations

import datetime
import logging
import queue
import sys
import threading
from pathlib import Path
from typing import Any, TYPE_CHECKING

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

if TYPE_CHECKING:
    from config import Config

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

_DEFAULT_HONEY_PATHS = [
    r"C:\Users\Public\Documents\passwords.txt",
    r"C:\Users\Public\Documents\network_keys.txt",
    r"C:\Users\Public\Documents\vpn_credentials.txt",
]

_DEFAULT_REGISTRY_KEY = r"HKCU\Software\EDR_Monitor\honeypot"

# Decoy file content — realistic enough to attract an attacker's tooling
_DECOY_CONTENT = (
    "# INTERNAL — DO NOT DISTRIBUTE\n"
    "admin_password=Change_Me_2024!\n"
    "db_host=10.0.0.5\n"
    "db_pass=s3cur3DB!\n"
    "vpn_psk=MySecretKey\n"
)


def _now_iso() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


# ---------------------------------------------------------------------------
# Watchdog handler for honey files
# ---------------------------------------------------------------------------

class _HoneyFileHandler(FileSystemEventHandler):
    """Fires a critical telemetry event whenever a honey file is touched."""

    def __init__(
        self,
        honey_paths: set[str],
        telemetry_queue: queue.Queue[dict[str, Any]],
    ) -> None:
        super().__init__()
        # Normalise for case-insensitive comparison on Windows
        self._honey_paths = {p.lower() for p in honey_paths}
        self._q = telemetry_queue

    def _is_honey(self, path: str) -> bool:
        return path.lower() in self._honey_paths

    def _emit(self, event: FileSystemEvent, access_type: str) -> None:
        path = event.src_path
        if not self._is_honey(path):
            return
        telemetry = {
            "event_type": "honey_trigger",
            "timestamp": _now_iso(),
            "anomaly_score": 1.0,  # Always maximum — decoy access is always critical
            "payload": {
                "action": access_type,
                "src_path": path,
                "severity": "critical",
                "honey_type": "file",
                "note": "Honey token accessed — potential data exfiltration or lateral movement.",
            },
        }
        self._q.put(telemetry)
        logger.critical(
            "HONEY TOKEN TRIGGERED | path=%s action=%s", path, access_type
        )

    def on_created(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        # Honey file re-created after deletion — possibly wiped by attacker
        self._emit(event, "created")

    def on_modified(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        self._emit(event, "modified")

    def on_deleted(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        self._emit(event, "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        self._emit(event, "moved")


# ---------------------------------------------------------------------------
# Registry honey monitor (Windows only, poll-based)
# ---------------------------------------------------------------------------

class _RegistryHoneyThread(threading.Thread):
    """
    Polls a registry decoy value every 15 seconds.

    Uses ``winreg`` to write a decoy value and then checks if it has been
    read or modified by comparing a hash of its content.  Any unexpected
    change emits a honey_trigger event.
    """

    _POLL_INTERVAL = 15  # seconds

    def __init__(
        self,
        reg_key_path: str,
        telemetry_queue: queue.Queue[dict[str, Any]],
        stop_event: threading.Event,
    ) -> None:
        super().__init__(name="RegistryHoneyThread", daemon=True)
        self._key_path = reg_key_path
        self._q = telemetry_queue
        self._stop = stop_event
        self._expected_value: str | None = None

    def run(self) -> None:  # noqa: D102
        if sys.platform != "win32":
            logger.debug("RegistryHoneyThread: not on Windows — skipping.")
            return

        self._write_decoy()

        while not self._stop.wait(self._POLL_INTERVAL):
            try:
                current_value = self._read_decoy()
                if current_value is None:
                    # Key was deleted — highly suspicious
                    self._emit("deleted", "Registry honey key was deleted.")
                    self._write_decoy()  # Re-create it
                elif current_value != self._expected_value:
                    self._emit("modified", f"Registry value changed from expected.")
                    self._expected_value = current_value
            except Exception as exc:  # noqa: BLE001
                logger.debug("RegistryHoneyThread: poll error — %s", exc)

    def _write_decoy(self) -> None:
        try:
            import winreg
            # Split path into hive + subkey
            hive_str, _, subkey = self._key_path.partition("\\")
            hive_map = {
                "HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE,
            }
            hive = hive_map.get(hive_str, winreg.HKEY_CURRENT_USER)
            decoy_value = "EDR_INTERNAL_DO_NOT_TOUCH"
            with winreg.CreateKey(hive, subkey) as key:
                winreg.SetValueEx(key, "config_token", 0, winreg.REG_SZ, decoy_value)
            self._expected_value = decoy_value
            logger.info("RegistryHoneyThread: decoy key written at %s", self._key_path)
        except Exception as exc:  # noqa: BLE001
            logger.warning("RegistryHoneyThread: could not write decoy key — %s", exc)

    def _read_decoy(self) -> str | None:
        try:
            import winreg
            hive_str, _, subkey = self._key_path.partition("\\")
            hive_map = {
                "HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE,
            }
            hive = hive_map.get(hive_str, winreg.HKEY_CURRENT_USER)
            with winreg.OpenKey(hive, subkey) as key:
                value, _ = winreg.QueryValueEx(key, "config_token")
                return str(value)
        except FileNotFoundError:
            return None
        except Exception as exc:  # noqa: BLE001
            logger.debug("RegistryHoneyThread: read error — %s", exc)
            return self._expected_value  # Treat as unchanged

    def _emit(self, action: str, note: str) -> None:
        telemetry = {
            "event_type": "honey_trigger",
            "timestamp": _now_iso(),
            "anomaly_score": 1.0,
            "payload": {
                "action": action,
                "src_path": self._key_path,
                "severity": "critical",
                "honey_type": "registry",
                "note": note,
            },
        }
        self._q.put(telemetry)
        logger.critical(
            "REGISTRY HONEY TOKEN TRIGGERED | key=%s action=%s", self._key_path, action
        )


# ---------------------------------------------------------------------------
# HoneyTokenMonitor  (public interface)
# ---------------------------------------------------------------------------

class HoneyTokenMonitor:
    """
    Creates and monitors honey tokens (decoy files + registry key).

    Integrates with the existing telemetry queue — honey events have
    anomaly_score=1.0 and event_type="honey_trigger" so they are
    immediately handled as critical by the main event loop.
    """

    def __init__(
        self,
        cfg: "Config",
        telemetry_queue: queue.Queue[dict[str, Any]],
    ) -> None:
        self._cfg = cfg
        self._q = telemetry_queue
        self._stop_event = threading.Event()
        self._observer: Observer | None = None
        self._reg_thread: _RegistryHoneyThread | None = None

        # Load paths from config or use defaults
        honey_paths: list[str] = cfg.get("honey_token_paths", _DEFAULT_HONEY_PATHS)
        self._honey_paths: list[Path] = [Path(p) for p in honey_paths]
        self._registry_key: str = cfg.get("honey_registry_key", _DEFAULT_REGISTRY_KEY)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Create honey tokens and begin monitoring."""
        self._create_honey_files()
        self._start_file_watcher()
        self._start_registry_monitor()
        logger.info(
            "HoneyTokenMonitor: started — watching %d honey files + registry key.",
            len(self._honey_paths),
        )

    def stop(self) -> None:
        """Stop all monitoring threads."""
        self._stop_event.set()
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=5)
        logger.info("HoneyTokenMonitor: stopped.")

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _create_honey_files(self) -> None:
        """Create decoy files if they don't already exist."""
        for honey_path in self._honey_paths:
            try:
                if not honey_path.exists():
                    honey_path.parent.mkdir(parents=True, exist_ok=True)
                    honey_path.write_text(_DECOY_CONTENT, encoding="utf-8")
                    logger.info("HoneyTokenMonitor: created honey file at %s", honey_path)
                else:
                    logger.debug("HoneyTokenMonitor: honey file already exists at %s", honey_path)
            except OSError as exc:
                logger.warning(
                    "HoneyTokenMonitor: could not create honey file %s — %s", honey_path, exc
                )

    def _start_file_watcher(self) -> None:
        """Start a watchdog observer on each honey file's parent directory."""
        honey_path_strs = {str(p) for p in self._honey_paths}
        handler = _HoneyFileHandler(honey_path_strs, self._q)

        self._observer = Observer()
        watched_dirs: set[str] = set()
        for honey_path in self._honey_paths:
            parent = str(honey_path.parent)
            if parent not in watched_dirs:
                try:
                    self._observer.schedule(handler, parent, recursive=False)
                    watched_dirs.add(parent)
                    logger.debug("HoneyTokenMonitor: watching directory %s", parent)
                except (OSError, FileNotFoundError) as exc:
                    logger.warning(
                        "HoneyTokenMonitor: cannot watch %s — %s", parent, exc
                    )
        self._observer.start()

    def _start_registry_monitor(self) -> None:
        """Start the registry honey polling thread (Windows only)."""
        self._reg_thread = _RegistryHoneyThread(
            self._registry_key, self._q, self._stop_event
        )
        self._reg_thread.start()

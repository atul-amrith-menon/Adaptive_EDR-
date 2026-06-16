"""
agent/monitor.py
----------------
FileMonitor  – watches filesystem events using watchdog.
ProcessMonitor – polls running processes using psutil.

Both monitors place telemetry dicts onto a shared queue.Queue for the main
orchestrator to consume.
"""

from __future__ import annotations

import datetime
import logging
import queue
import threading
import time
from typing import Any

import psutil
from watchdog.events import FileSystemEvent, PatternMatchingEventHandler
from watchdog.observers import Observer

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Shared telemetry event schema
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


def _file_event(event_type: str, src_path: str, dest_path: str | None = None) -> dict[str, Any]:
    return {
        "event_type": "file",
        "timestamp": _now_iso(),
        "payload": {
            "action": event_type,
            "src_path": src_path,
            "dest_path": dest_path,
        },
    }


def _process_event(proc_info: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_type": "process",
        "timestamp": _now_iso(),
        "payload": proc_info,
    }


# ---------------------------------------------------------------------------
# FileMonitor
# ---------------------------------------------------------------------------

class _EDRFileHandler(PatternMatchingEventHandler):
    """Watchdog handler that forwards FS events to the telemetry queue."""

    def __init__(self, telemetry_queue: queue.Queue[dict[str, Any]]) -> None:
        super().__init__(
            patterns=["*"],
            ignore_patterns=[
                "*.tmp", "*.log", "*.lnk",
                "*\\AppData\\Local\\Temp\\*",
            ],
            ignore_directories=False,
            case_sensitive=False,
        )
        self._q = telemetry_queue

    def _emit(self, event: FileSystemEvent, action: str) -> None:
        dest = getattr(event, "dest_path", None)
        self._q.put(_file_event(action, event.src_path, dest))

    def on_created(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        self._emit(event, "created")

    def on_modified(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        self._emit(event, "modified")

    def on_deleted(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        self._emit(event, "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:  # type: ignore[override]
        self._emit(event, "moved")


class FileMonitor:
    """
    Starts a watchdog Observer on each configured path and feeds events into
    the shared telemetry queue.
    """

    def __init__(
        self,
        watch_paths: list[str],
        telemetry_queue: queue.Queue[dict[str, Any]],
    ) -> None:
        self._paths = watch_paths
        self._q = telemetry_queue
        self._observer: Observer | None = None

    def start(self) -> None:
        self._observer = Observer()
        handler = _EDRFileHandler(self._q)
        for path in self._paths:
            try:
                self._observer.schedule(handler, path, recursive=True)
                logger.info("FileMonitor: watching %s (recursive)", path)
            except (OSError, FileNotFoundError) as exc:
                logger.warning("FileMonitor: cannot watch %s — %s", path, exc)
        self._observer.start()

    def stop(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=5)
            logger.info("FileMonitor: stopped.")


# ---------------------------------------------------------------------------
# ProcessMonitor
# ---------------------------------------------------------------------------

_PROC_ATTRS = [
    "pid", "ppid", "name", "exe", "cmdline", "username",
    "status", "cpu_percent", "memory_percent", "create_time",
]


def _snapshot() -> dict[int, dict[str, Any]]:
    """Return {pid: info_dict} for all running processes."""
    snap: dict[int, dict[str, Any]] = {}
    for proc in psutil.process_iter(_PROC_ATTRS):
        try:
            info = proc.info
            # cpu_percent on first call always returns 0.0 — that is expected.
            snap[info["pid"]] = info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return snap


class ProcessMonitor:
    """
    Polls the process list every `poll_interval` seconds.
    Newly-appeared processes are emitted to the telemetry queue.
    """

    def __init__(
        self,
        telemetry_queue: queue.Queue[dict[str, Any]],
        poll_interval: int = 5,
    ) -> None:
        self._q = telemetry_queue
        self._interval = poll_interval
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._prev_snapshot: dict[int, dict[str, Any]] = {}

    def start(self) -> None:
        self._prev_snapshot = _snapshot()
        self._thread = threading.Thread(
            target=self._run, name="ProcessMonitor", daemon=True
        )
        self._thread.start()
        logger.info("ProcessMonitor: started (poll_interval=%ds)", self._interval)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=10)
        logger.info("ProcessMonitor: stopped.")

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _run(self) -> None:
        while not self._stop_event.wait(self._interval):
            try:
                self._poll()
            except Exception as exc:  # noqa: BLE001
                logger.error("ProcessMonitor poll error: %s", exc)

    def _poll(self) -> None:
        current = _snapshot()

        # Detect new processes (in current but not in previous snapshot)
        new_pids = set(current.keys()) - set(self._prev_snapshot.keys())
        for pid in new_pids:
            info = current[pid]
            info["action"] = "new_process"
            
            # Resolve parent name for contextual awareness
            ppid = info.get("ppid")
            if ppid and ppid in current:
                info["parent_name"] = current[ppid].get("name")
            elif ppid and ppid in self._prev_snapshot:
                info["parent_name"] = self._prev_snapshot[ppid].get("name")
            else:
                info["parent_name"] = None

            self._q.put(_process_event(info))
            logger.debug("ProcessMonitor: new process pid=%d name=%s", pid, info.get("name"))

        # Detect terminated processes
        gone_pids = set(self._prev_snapshot.keys()) - set(current.keys())
        for pid in gone_pids:
            info = dict(self._prev_snapshot[pid])
            info["action"] = "terminated"
            self._q.put(_process_event(info))

        self._prev_snapshot = current

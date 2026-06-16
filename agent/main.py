"""
agent/main.py
-------------
EDR Local Agent — main orchestrator.

Start-up sequence
-----------------
1. Validate that the process is running with Administrator privileges.
2. Load (or create) config.json and derive the hardware device_id.
3. Initialise: AnomalyDetector, Enforcer, SecureSyncManager.
4. Start: FileMonitor, ProcessMonitor, CommandListener.
5. Enter the main event loop: drain the telemetry queue, score events,
   enforce on anomalies, enqueue for cloud sync.
6. Handle SIGINT / SIGTERM for graceful shutdown.

Usage
-----
    python main.py [--config path/to/config.json] [--log-level DEBUG]
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import platform
import queue
import signal
import sys
import threading
import time
from typing import Any

# ---------------------------------------------------------------------------
# Privilege check (Windows only)
# ---------------------------------------------------------------------------

def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False  # Assume non-Windows; skip check


def _require_admin() -> None:
    if sys.platform == "win32" and not _is_admin():
        print(
            "[FATAL] The EDR agent must be run with Administrator privileges.\n"
            "Please re-launch this script from an elevated command prompt.",
            file=sys.stderr,
        )
        sys.exit(1)


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler("edr_agent.log", encoding="utf-8"),
        ],
    )


# ---------------------------------------------------------------------------
# Main agent class
# ---------------------------------------------------------------------------

class EDRAgent:
    """Composes all agent components and runs the main processing loop."""

    def __init__(self) -> None:
        from config import load_config
        from anomaly import AnomalyDetector
        from enforcer import Enforcer
        from sync import SecureSyncManager
        from monitor import FileMonitor, ProcessMonitor
        from command_listener import CommandListener
        from honey_token import HoneyTokenMonitor

        self._cfg = load_config()
        self._telemetry_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=10_000)
        self._shutdown = threading.Event()

        # Core components
        self._anomaly = AnomalyDetector(
            model_path=self._cfg.get("anomaly_model_path", "model.h5"),
            window_size=int(self._cfg.get("anomaly_window_size", 200)),
        )
        self._enforcer = Enforcer()
        self._sync = SecureSyncManager(self._cfg)
        self._file_monitor = FileMonitor(self._cfg.watch_paths, self._telemetry_queue)
        self._process_monitor = ProcessMonitor(
            self._telemetry_queue, self._cfg.poll_interval
        )
        self._cmd_listener = CommandListener(self._cfg, self._enforcer, self._sync)
        self._honey_monitor = HoneyTokenMonitor(self._cfg, self._telemetry_queue)

        logger.info(
            "EDRAgent initialised — device_id=%s...", self._cfg.device_id[:16]
        )

    def start(self) -> None:
        """Start all components and block in the main loop."""
        logger.info("EDRAgent: starting components…")
        self._sync.start()
        self._file_monitor.start()
        self._process_monitor.start()
        self._cmd_listener.start()
        self._honey_monitor.start()

        # Register graceful shutdown handlers
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)

        # Start background heartbeat thread
        hb_interval = int(self._cfg.get("heartbeat_interval_seconds", 60))
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop,
            args=(hb_interval,),
            daemon=True,
            name="heartbeat",
        )
        self._hb_thread.start()

        logger.info("EDRAgent: all components running. Entering main loop.")
        self._main_loop()

    def _main_loop(self) -> None:
        """Drain the telemetry queue, score, enforce, and buffer."""
        while not self._shutdown.is_set():
            try:
                event = self._telemetry_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            try:
                self._process_event(event)
            except Exception as exc:  # noqa: BLE001
                logger.error("EDRAgent: error processing event — %s", exc)
            finally:
                self._telemetry_queue.task_done()

    def _process_event(self, event: dict[str, Any]) -> None:
        """Score the event and take enforcement action if anomalous."""
        is_anomalous, score, requires_escalation = self._anomaly.is_anomalous(event)
        event["anomaly_score"] = score

        if is_anomalous:
            pid: int | None = event.get("payload", {}).get("pid")
            action_taken = "none"

            # If it requires escalation, wait for the cloud instead of acting locally
            if pid and event.get("event_type") == "process" and not requires_escalation:
                # Policy: suspend first, then queue elimination via cloud verdict
                success, message = self._enforcer.sandbox_process(pid)
                action_taken = "suspend"
                enf_event = self._enforcer.build_enforcement_event(
                    "suspend", pid, success, message, score
                )
                self._sync.enqueue(enf_event)
                logger.warning(
                    "Anomalous process sandboxed — pid=%s score=%.4f success=%s",
                    pid, score, success,
                )

            logger.warning(
                "ANOMALY | type=%s score=%.4f threshold=%.4f action=%s",
                event.get("event_type"),
                score,
                self._anomaly.dynamic_threshold(),
                action_taken,
            )

        # Always buffer the original event for cloud analysis
        if requires_escalation or event.get("event_type") == "honey_trigger":
            self._sync.enqueue_priority(event)
        else:
            self._sync.enqueue(event)

    def stop(self) -> None:
        """Graceful shutdown — stop all components in reverse order."""
        logger.info("EDRAgent: shutting down…")
        self._shutdown.set()
        self._honey_monitor.stop()
        self._cmd_listener.stop()
        self._process_monitor.stop()
        self._file_monitor.stop()
        self._sync.force_sync()   # Flush remaining events before exit
        self._sync.stop()
        logger.info("EDRAgent: shutdown complete.")

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        logger.info("EDRAgent: received signal %d — initiating shutdown.", signum)
        # Run stop in a thread so it doesn't block the signal handler
        threading.Thread(target=self.stop, daemon=True).start()

    def _heartbeat_loop(self, interval: int) -> None:
        """Send a heartbeat to the cloud server every ``interval`` seconds."""
        while not self._shutdown.is_set():
            try:
                run_heartbeat()
            except Exception as exc:  # noqa: BLE001
                logger.warning("EDRAgent: heartbeat failed — %s", exc)
            self._shutdown.wait(timeout=interval)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)


def run_heartbeat() -> None:
    """
    Send a liveness ping to the cloud /api/v1/heartbeat endpoint using mTLS.
    Raises on any HTTP or connection error so the caller can log/retry.
    """
    import json as _json
    import ssl
    import urllib.request

    from config import load_config
    cfg = load_config()

    # Build mTLS SSL context (same certs used by the sync manager)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cfg.ca_cert)
    ctx.load_cert_chain(certfile=cfg.client_cert, keyfile=cfg.client_key)

    payload = _json.dumps({
        "device_id":      cfg.device_id,
        "hostname":       cfg.get("hostname", ""),
        "os_version":     platform.version(),
        "agent_version":  "1.0.0",
        "uptime_seconds": int(time.monotonic()),
    }).encode()

    url = f"{cfg.server_url}/api/v1/heartbeat"
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        body = _json.loads(resp.read())

    logger.info(
        "Heartbeat OK — device=%s server_time=%s",
        cfg.device_id[:16],
        body.get("server_time"),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Adaptive EDR Local Agent")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: INFO)",
    )
    parser.add_argument(
        "--heartbeat-only",
        action="store_true",
        help="Perform a network connectivity check to the configured SERVER_URL and exit.",
    )
    args = parser.parse_args()

    _configure_logging(args.log_level)

    if args.heartbeat_only:
        try:
            run_heartbeat()
        except Exception as exc:
            logger.error("Heartbeat check failed — %s", exc)
            sys.exit(1)
        sys.exit(0)

    _require_admin()

    logger.info("=" * 60)
    logger.info("  Adaptive EDR Local Agent — starting up")
    logger.info("=" * 60)

    agent = EDRAgent()
    try:
        agent.start()
    except KeyboardInterrupt:
        agent.stop()


if __name__ == "__main__":
    main()

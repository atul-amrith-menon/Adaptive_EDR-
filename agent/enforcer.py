"""
agent/enforcer.py
-----------------
Enforcer — executes containment actions on suspicious processes.

Methods
-------
sandbox_process(pid)  — suspends the process (requires elevated privileges).
eliminate_process(pid) — kills the process.

Both methods are fully exception-safe and return a (success, message) tuple.
All enforcement actions are logged and can be enqueued for cloud sync.
"""

from __future__ import annotations

import datetime
import logging
from typing import Any

import psutil

logger = logging.getLogger(__name__)


def _now_iso() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


class Enforcer:
    """
    Executes containment and elimination actions on running processes.

    Notes
    -----
    * ``sandbox_process`` uses ``psutil.Process.suspend()`` which maps to
      ``SuspendThread`` / ``SIGSTOP``.  On Windows this requires the agent
      to run with Administrator privileges.
    * ``eliminate_process`` uses ``psutil.Process.kill()`` which sends
      SIGKILL on Unix or calls TerminateProcess on Windows.
    """

    WHITELIST = frozenset({
        "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", 
        "wininit.exe", "smss.exe", "System", "Registry"
    })

    def _is_whitelisted(self, proc: psutil.Process) -> bool:
        try:
            return proc.name().lower() in {x.lower() for x in self.WHITELIST}
        except Exception:
            return False

    def sandbox_process(self, pid: int) -> tuple[bool, str]:
        """
        Suspend the process identified by *pid*.

        Returns
        -------
        (True, "")       on success
        (False, reason)  on failure
        """
        logger.warning("Enforcer: SANDBOX request for pid=%d", pid)
        try:
            proc = psutil.Process(pid)
            if self._is_whitelisted(proc):
                msg = f"Process is in OS whitelist — action blocked for {proc.name()!r}"
                logger.warning("Enforcer: %s", msg)
                return False, msg
                
            proc_name = proc.name()
            proc.suspend()
            msg = f"Process pid={pid} name={proc_name!r} suspended successfully."
            logger.info("Enforcer: %s", msg)
            return True, msg
        except psutil.NoSuchProcess:
            msg = f"Cannot sandbox pid={pid}: process no longer exists."
            logger.warning("Enforcer: %s", msg)
            return False, msg
        except psutil.AccessDenied:
            msg = (
                f"Cannot sandbox pid={pid}: access denied. "
                "Ensure the agent is running with Administrator privileges."
            )
            logger.error("Enforcer: %s", msg)
            return False, msg
        except Exception as exc:  # noqa: BLE001
            msg = f"Cannot sandbox pid={pid}: unexpected error — {exc}"
            logger.error("Enforcer: %s", msg)
            return False, msg

    def eliminate_process(self, pid: int) -> tuple[bool, str]:
        """
        Kill the process identified by *pid*.

        Returns
        -------
        (True, "")       on success
        (False, reason)  on failure
        """
        logger.warning("Enforcer: ELIMINATE request for pid=%d", pid)
        try:
            proc = psutil.Process(pid)
            if self._is_whitelisted(proc):
                msg = f"Process is in OS whitelist — action blocked for {proc.name()!r}"
                logger.warning("Enforcer: %s", msg)
                return False, msg

            proc_name = proc.name()
            proc.kill()
            # Wait up to 3 s for the process to actually terminate
            proc.wait(timeout=3)
            msg = f"Process pid={pid} name={proc_name!r} killed successfully."
            logger.info("Enforcer: %s", msg)
            return True, msg
        except psutil.NoSuchProcess:
            msg = f"Cannot kill pid={pid}: process no longer exists."
            logger.warning("Enforcer: %s", msg)
            # Treat as success — the process is already gone
            return True, msg
        except psutil.AccessDenied:
            msg = (
                f"Cannot kill pid={pid}: access denied. "
                "Ensure the agent is running with Administrator privileges."
            )
            logger.error("Enforcer: %s", msg)
            return False, msg
        except psutil.TimeoutExpired:
            msg = f"pid={pid} did not terminate within 3 s after kill signal."
            logger.error("Enforcer: %s", msg)
            return False, msg
        except Exception as exc:  # noqa: BLE001
            msg = f"Cannot kill pid={pid}: unexpected error — {exc}"
            logger.error("Enforcer: %s", msg)
            return False, msg

    # ------------------------------------------------------------------
    # Convenience: build a telemetry event for cloud sync
    # ------------------------------------------------------------------

    @staticmethod
    def build_enforcement_event(
        action: str,
        pid: int,
        success: bool,
        message: str,
        anomaly_score: float = 0.0,
    ) -> dict[str, Any]:
        """Return a telemetry dict describing an enforcement action."""
        return {
            "event_type": "enforcement",
            "timestamp": _now_iso(),
            "payload": {
                "action": action,
                "pid": pid,
                "success": success,
                "message": message,
                "anomaly_score": anomaly_score,
            },
        }

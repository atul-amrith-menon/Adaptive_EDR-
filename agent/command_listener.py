"""
agent/command_listener.py
--------------------------
WebSocket-based command listener — receives real-time commands from the Cloud Brain
and sends ACKs back over the SAME connection (true bidirectional channel).

Protocol
--------
The agent connects to::

    wss://{server_host}/ws/agent/{device_id}

The cloud pushes JSON commands::

    {"command_id": "...", "action": "kill",          "pid": 1234}
    {"command_id": "...", "action": "suspend",        "pid": 5678}
    {"command_id": "...", "action": "update_policy",  "policy": {...}}
    {"command_id": "...", "action": "ping"}

The agent responds on the SAME socket with an ACK::

    {"command_id": "...", "device_id": "...", "success": true, "message": "..."}

Reconnection
------------
Exponential back-off with jitter between _BACKOFF_MIN and _BACKOFF_MAX seconds.
The WebSocket library handles the low-level ping/pong keep-alive automatically.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import threading
from typing import Any, TYPE_CHECKING

import websockets
from websockets.exceptions import (
    ConnectionClosedError,
    ConnectionClosedOK,
    InvalidHandshake,
    WebSocketException,
)

if TYPE_CHECKING:
    from config import Config
    from enforcer import Enforcer
    from sync import SecureSyncManager

logger = logging.getLogger(__name__)

_BACKOFF_MIN = 5     # seconds
_BACKOFF_MAX = 300   # seconds


class CommandListener:
    """
    Maintains a persistent WebSocket connection to the Cloud Brain and
    dispatches incoming commands to the Enforcer or local config.

    The async event loop runs in a dedicated daemon thread so it doesn't
    interfere with the synchronous main loop.
    """

    def __init__(
        self,
        cfg: "Config",
        enforcer: "Enforcer",
        sync_manager: "SecureSyncManager",
    ) -> None:
        self._cfg = cfg
        self._enforcer = enforcer
        self._sync = sync_manager
        self._stop_event = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the WebSocket event loop in a background daemon thread."""
        self._thread = threading.Thread(
            target=self._run_loop,
            name="CommandListener",
            daemon=True,
        )
        self._thread.start()
        logger.info("CommandListener: WebSocket listener started.")

    def stop(self) -> None:
        """Signal the listener to stop and wait for thread exit."""
        self._stop_event.set()
        if self._loop and self._loop.is_running():
            # Schedule a no-op to wake up the loop so it can check the stop flag
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread:
            self._thread.join(timeout=10)
        logger.info("CommandListener: stopped.")

    # ------------------------------------------------------------------
    # Internal — event loop thread
    # ------------------------------------------------------------------

    def _run_loop(self) -> None:
        """Create a new event loop for this thread and run until stopped."""
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._connect_loop())
        finally:
            self._loop.close()

    async def _connect_loop(self) -> None:
        """Outer reconnection loop with exponential back-off."""
        backoff = _BACKOFF_MIN
        while not self._stop_event.is_set():
            try:
                await self._listen()
                backoff = _BACKOFF_MIN  # Clean close → reset back-off
            except (ConnectionClosedError, ConnectionClosedOK):
                logger.warning(
                    "CommandListener: connection closed — reconnecting in %ds.", backoff
                )
            except InvalidHandshake as exc:
                logger.error("CommandListener: WebSocket handshake failed — %s", exc)
            except WebSocketException as exc:
                logger.warning("CommandListener: WebSocket error — %s", exc)
            except OSError as exc:
                # TCP-level errors: refused, unreachable, etc.
                logger.warning(
                    "CommandListener: cannot reach cloud (%s) — retrying in %ds.", exc, backoff
                )
            except Exception as exc:  # noqa: BLE001
                logger.error("CommandListener: unexpected error — %s", exc)

            if not self._stop_event.is_set():
                # Add ±20% jitter to avoid thundering-herd reconnects
                jitter = random.uniform(0.8, 1.2)
                await asyncio.sleep(backoff * jitter)
                backoff = min(backoff * 2, _BACKOFF_MAX)

    async def _listen(self) -> None:
        """
        Open a WebSocket connection, authenticate with the device_id header,
        and process incoming commands until the connection drops.
        """
        # Build wss:// URI from config (swap https → wss, http → ws)
        base = self._cfg.server_url
        ws_url = (
            base.replace("https://", "wss://")
                .replace("http://", "ws://")
        )
        uri = f"{ws_url}/api/v1/ws/agent/{self._cfg.device_id}"

        # mTLS via SSL context — reuse the same CA + client cert config
        import ssl
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_ctx.load_verify_locations(self._cfg.ca_cert)
        ssl_ctx.load_cert_chain(self._cfg.client_cert, self._cfg.client_key)

        extra_headers = {"X-Device-ID": self._cfg.device_id}

        logger.info("CommandListener: connecting to %s", uri)
        async with websockets.connect(
            uri,
            ssl=ssl_ctx,
            extra_headers=extra_headers,
            ping_interval=30,    # Send WebSocket ping every 30 s
            ping_timeout=10,     # Close if pong not received within 10 s
        ) as ws:
            logger.info("CommandListener: WebSocket connected.")
            async for raw_message in ws:
                if self._stop_event.is_set():
                    await ws.close()
                    break
                await self._dispatch(ws, raw_message)

    # ------------------------------------------------------------------
    # Internal — command dispatch
    # ------------------------------------------------------------------

    async def _dispatch(
        self, ws: websockets.WebSocketClientProtocol, raw: str
    ) -> None:
        """Parse and execute a single command JSON message."""
        try:
            command: dict[str, Any] = json.loads(raw)
        except json.JSONDecodeError as exc:
            logger.error("CommandListener: malformed JSON — %s | raw=%r", exc, raw[:200])
            return

        action = command.get("action", "")
        command_id = command.get("command_id", "unknown")
        logger.info("CommandListener: received command action=%r id=%s", action, command_id)

        success = False
        message = ""

        try:
            if action in ("kill", "terminate"):
                pid = int(command.get("pid", 0))
                success, message = self._enforcer.eliminate_process(pid)
                enf_event = self._enforcer.build_enforcement_event("kill", pid, success, message)
                self._sync.enqueue(enf_event)

            elif action == "suspend":
                pid = int(command.get("pid", 0))
                success, message = self._enforcer.sandbox_process(pid)
                enf_event = self._enforcer.build_enforcement_event("suspend", pid, success, message)
                self._sync.enqueue(enf_event)

            elif action == "update_policy":
                policy: dict[str, Any] = command.get("policy", {})
                try:
                    self._cfg.update(policy)
                    success, message = True, "Policy updated successfully."
                    logger.info("CommandListener: policy updated.")
                except Exception as exc:  # noqa: BLE001
                    success, message = False, str(exc)
                    logger.error("CommandListener: policy update failed — %s", exc)

            elif action == "ping":
                success, message = True, "pong"

            else:
                logger.warning("CommandListener: unknown action %r — ignoring.", action)
                success, message = False, f"Unknown action: {action!r}"
        except Exception as exc:  # noqa: BLE001
            logger.error("CommandListener: error executing command action=%s — %s", action, exc, exc_info=True)
            success = False
            message = f"Error executing command: {exc}"

        # ── Send ACK back over the SAME WebSocket (bidirectional advantage) ──
        ack = {
            "command_id": command_id,
            "device_id": self._cfg.device_id,
            "success": success,
            "message": message,
        }
        try:
            await ws.send(json.dumps(ack))
            logger.debug("CommandListener: ACK sent for command_id=%s", command_id)
        except WebSocketException as exc:
            logger.warning(
                "CommandListener: failed to send ACK for %s — %s", command_id, exc
            )

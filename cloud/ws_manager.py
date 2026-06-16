"""
cloud/ws_manager.py
--------------------
WebSocket manager — maintains persistent two-way connections with EDR agents.

Each connected agent has:
  - An active ``WebSocket`` object (FastAPI native)
  - An ``asyncio.Queue`` for outbound commands

The cloud pushes a command by enqueuing it; a background task drains the queue
and sends it over the live socket.  ACKs arrive from the agent as inbound
WebSocket messages on the same connection.

Offline buffering
-----------------
If an agent is not currently connected, commands are stored in a bounded
``deque`` (max 100 entries per device).  They are delivered immediately when
the agent reconnects.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections import defaultdict, deque
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger(__name__)

_MAX_PENDING = 100     # Offline command buffer per device
_SEND_TIMEOUT = 10.0   # Seconds to wait for a send before giving up


class WSManager:
    """
    Central registry of all active agent WebSocket connections.
    """

    def __init__(self) -> None:
        # device_id -> WebSocket (live connection)
        self._sockets: dict[str, WebSocket] = {}
        # device_id -> asyncio.Queue  (outbound command queue)
        self._queues: dict[str, asyncio.Queue[dict[str, Any] | None]] = {}
        # device_id -> deque of pending commands (agent offline)
        self._pending: dict[str, deque[dict[str, Any]]] = defaultdict(
            lambda: deque(maxlen=_MAX_PENDING)
        )
        # device_id -> background sender task
        self._sender_tasks: dict[str, asyncio.Task[None]] = {}

    # ------------------------------------------------------------------
    # Agent lifecycle
    # ------------------------------------------------------------------

    async def connect(self, device_id: str, ws: WebSocket) -> None:
        """
        Accept the WebSocket handshake and register the agent.
        Delivers any buffered offline commands immediately.
        """
        await ws.accept()
        self._sockets[device_id] = ws
        q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self._queues[device_id] = q

        # Start a background task that drains q → ws.send_text
        task = asyncio.create_task(
            self._sender(device_id, ws, q), name=f"ws-sender-{device_id[:8]}"
        )
        self._sender_tasks[device_id] = task

        logger.info("WSManager: agent %s connected.", device_id[:16])

        # Drain offline buffer
        pending = self._pending.pop(device_id, deque())
        for cmd in pending:
            await q.put(cmd)
            logger.debug(
                "WSManager: delivered buffered command %s to %s.",
                cmd.get("command_id"),
                device_id[:16],
            )

    def disconnect(self, device_id: str) -> None:
        """Unregister the agent and cancel its sender task."""
        self._sockets.pop(device_id, None)
        q = self._queues.pop(device_id, None)
        if q is not None:
            q.put_nowait(None)  # Sentinel — stops the sender task

        task = self._sender_tasks.pop(device_id, None)
        if task and not task.done():
            task.cancel()

        logger.info("WSManager: agent %s disconnected.", device_id[:16])

    def is_connected(self, device_id: str) -> bool:
        return device_id in self._sockets

    def connected_agents(self) -> list[str]:
        return list(self._sockets.keys())

    # ------------------------------------------------------------------
    # Command dispatch
    # ------------------------------------------------------------------

    async def send_command(
        self,
        device_id: str,
        action: str,
        pid: int | None = None,
        reason: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str:
        """
        Push a command to a specific agent.

        Returns the generated ``command_id``.
        If the agent is offline, the command is buffered for later delivery.
        """
        command_id = str(uuid.uuid4())
        payload: dict[str, Any] = {
            "command_id": command_id,
            "action": action,
            "pid": pid,
            "reason": reason,
            **(extra or {}),
        }

        if device_id in self._queues:
            await self._queues[device_id].put(payload)
            logger.info(
                "WSManager: command %s (%s pid=%s) queued for connected agent %s.",
                command_id,
                action,
                pid,
                device_id[:16],
            )
        else:
            self._pending[device_id].append(payload)
            logger.warning(
                "WSManager: agent %s offline — command %s buffered (%d pending).",
                device_id[:16],
                command_id,
                len(self._pending[device_id]),
            )

        return command_id

    async def broadcast(self, action: str, **kwargs: Any) -> int:
        """Send a command to ALL connected agents.  Returns count dispatched."""
        count = 0
        for device_id in list(self._queues.keys()):
            await self.send_command(device_id, action, **kwargs)
            count += 1
        return count

    # ------------------------------------------------------------------
    # Inbound ACK / message receiver
    # ------------------------------------------------------------------

    async def receive_loop(
        self,
        device_id: str,
        ws: WebSocket,
        ack_callback: Any = None,
    ) -> None:
        """
        Block and listen for inbound messages (ACKs) from the agent.
        Calls ``ack_callback(device_id, ack_dict)`` if provided.

        Exits when the WebSocket closes or the agent disconnects.
        """
        try:
            while True:
                raw = await ws.receive_text()
                try:
                    msg: dict[str, Any] = json.loads(raw)
                except json.JSONDecodeError as exc:
                    logger.warning(
                        "WSManager: malformed ACK from %s — %s | raw=%r",
                        device_id[:16],
                        exc,
                        raw[:200],
                    )
                    continue

                logger.info(
                    "WSManager: ACK from %s — command_id=%s success=%s",
                    device_id[:16],
                    msg.get("command_id"),
                    msg.get("success"),
                )
                if ack_callback is not None:
                    try:
                        await ack_callback(device_id, msg)
                    except Exception as exc:  # noqa: BLE001
                        logger.error("WSManager: ack_callback error — %s", exc)

        except WebSocketDisconnect:
            logger.info(
                "WSManager: agent %s disconnected (WebSocketDisconnect).", device_id[:16]
            )
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "WSManager: receive_loop error for %s — %s", device_id[:16], exc
            )
        finally:
            self.disconnect(device_id)

    # ------------------------------------------------------------------
    # Internal — background sender task
    # ------------------------------------------------------------------

    async def _sender(
        self,
        device_id: str,
        ws: WebSocket,
        q: asyncio.Queue[dict[str, Any] | None],
    ) -> None:
        """
        Background coroutine that drains the command queue and sends each
        command as a JSON text frame over the WebSocket.
        """
        try:
            while True:
                payload = await q.get()
                if payload is None:
                    break  # Sentinel — graceful shutdown
                try:
                    await asyncio.wait_for(
                        ws.send_text(json.dumps(payload)), timeout=_SEND_TIMEOUT
                    )
                    logger.debug(
                        "WSManager: sent command %s to %s.",
                        payload.get("command_id"),
                        device_id[:16],
                    )
                except asyncio.TimeoutError:
                    logger.error(
                        "WSManager: send timed out for agent %s — command %s lost.",
                        device_id[:16],
                        payload.get("command_id"),
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.error(
                        "WSManager: send error for %s — %s", device_id[:16], exc
                    )
                    break
        except asyncio.CancelledError:
            pass
        finally:
            logger.debug("WSManager: sender task exiting for %s.", device_id[:16])


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_ws_manager_instance: WSManager | None = None


def get_ws_manager() -> WSManager:
    """Return the global WSManager singleton."""
    global _ws_manager_instance  # noqa: PLW0603
    if _ws_manager_instance is None:
        _ws_manager_instance = WSManager()
    return _ws_manager_instance

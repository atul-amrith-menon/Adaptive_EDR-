"""
agent/sync.py
-------------
SecureSyncManager — durable telemetry buffering and mTLS cloud sync.

Architecture
------------
1. All telemetry events are written synchronously to a local SQLite DB
   (``edr_buffer.db``) before any network operation.  This guarantees zero
   data loss even during prolonged network outages.

2. A background thread fires every ``sync_interval`` seconds, reads all
   un-synced rows, and POSTs them in a single batch to ``POST /ingest``.

3. On success the rows are marked ``synced=1``.
   On failure the rows remain and will be retried next cycle.

4. mTLS is enforced via ``requests`` with ``cert=(client_cert, client_key)``
   and ``verify=ca_cert``.
"""

from __future__ import annotations

import datetime
import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any

import requests

from config import Config

logger = logging.getLogger(__name__)

# Maximum number of events to send per sync batch (prevent huge payloads)
_BATCH_SIZE = 500


class SecureSyncManager:
    """
    Buffers telemetry events to SQLite and periodically syncs them to the
    Cloud Brain via mTLS-protected HTTPS.
    """

    def __init__(self, cfg: Config) -> None:
        self._cfg = cfg
        self._db_path = Path(cfg.sqlite_db_path)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._session: requests.Session = self._build_session()
        self._init_db()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def enqueue(self, event: dict[str, Any]) -> None:
        """
        Write *event* to the local SQLite buffer immediately with normal priority.

        This is the primary ingestion point and must not block significantly.
        """
        payload_str = json.dumps(event)
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO pending_logs (payload, created_at, synced, priority) VALUES (?, ?, 0, 0)",
                    (payload_str, datetime.datetime.utcnow().isoformat()),
                )
        except sqlite3.Error as exc:
            logger.error("SecureSyncManager: failed to enqueue event — %s", exc)

    def enqueue_priority(self, event: dict[str, Any]) -> None:
        """
        Write *event* to the local SQLite buffer with high priority and trigger
        an immediate background flush.
        """
        payload_str = json.dumps(event)
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO pending_logs (payload, created_at, synced, priority) VALUES (?, ?, 0, 10)",
                    (payload_str, datetime.datetime.utcnow().isoformat()),
                )
            logger.info("SecureSyncManager: [ESCALATION] Enqueued priority event.")
            self._flush_escalated()
        except sqlite3.Error as exc:
            logger.error("SecureSyncManager: failed to enqueue priority event — %s", exc)

    def start(self) -> None:
        """Start the background sync thread."""
        self._thread = threading.Thread(
            target=self._run, name="SecureSyncManager", daemon=True
        )
        self._thread.start()
        logger.info(
            "SecureSyncManager: started (interval=%ds, db=%s)",
            self._cfg.sync_interval,
            self._db_path,
        )

    def stop(self) -> None:
        """Signal the sync thread to stop and wait for it to finish."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=15)
        self._session.close()
        logger.info("SecureSyncManager: stopped.")

    def force_sync(self) -> None:
        """Trigger an immediate out-of-schedule sync (blocking)."""
        self._sync_once()

    def _flush_escalated(self) -> None:
        """Trigger an immediate background sync for escalated items."""
        threading.Thread(target=self._sync_once, name="PrioritySync", daemon=True).start()

    # ------------------------------------------------------------------
    # Internal — SQLite
    # ------------------------------------------------------------------

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS pending_logs (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload    TEXT    NOT NULL,
                    created_at TEXT    NOT NULL,
                    synced     INTEGER NOT NULL DEFAULT 0,
                    synced_at  TEXT,
                    priority   INTEGER NOT NULL DEFAULT 0
                )
            """)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_synced ON pending_logs (synced)"
            )
        logger.debug("SecureSyncManager: SQLite DB initialised at %s", self._db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _fetch_pending(self, conn: sqlite3.Connection) -> list[sqlite3.Row]:
        return conn.execute(
            "SELECT id, payload FROM pending_logs WHERE synced = 0 ORDER BY priority DESC, id ASC LIMIT ?",
            (_BATCH_SIZE,),
        ).fetchall()

    def _mark_synced(self, conn: sqlite3.Connection, ids: list[int]) -> None:
        now = datetime.datetime.utcnow().isoformat()
        conn.executemany(
            "UPDATE pending_logs SET synced = 1, synced_at = ? WHERE id = ?",
            [(now, row_id) for row_id in ids],
        )

    # ------------------------------------------------------------------
    # Internal — network sync
    # ------------------------------------------------------------------

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        session.cert = (self._cfg.client_cert, self._cfg.client_key)
        session.verify = self._cfg.ca_cert
        session.headers.update({
            "Content-Type": "application/json",
            "X-Device-ID": self._cfg.device_id,
        })
        return session

    def _run(self) -> None:
        """Background thread: sleep → sync → repeat."""
        while not self._stop_event.wait(self._cfg.sync_interval):
            try:
                self._sync_once()
            except Exception as exc:  # noqa: BLE001
                logger.error("SecureSyncManager: unhandled error in sync loop — %s", exc)

    def _sync_once(self) -> None:
        """Read unsynced rows and POST them to the cloud."""
        try:
            with self._connect() as conn:
                rows = self._fetch_pending(conn)
                if not rows:
                    logger.debug("SecureSyncManager: nothing to sync.")
                    return

                events = [json.loads(row["payload"]) for row in rows]
                row_ids = [row["id"] for row in rows]

                logger.info(
                    "SecureSyncManager: syncing %d events to cloud.", len(events)
                )

                payload = {
                    "device_id": self._cfg.device_id,
                    "hostname": self._cfg.get("hostname", ""),
                    "events": events,
                }

                response = self._session.post(
                    f"{self._cfg.server_url}/api/v1/ingest",
                    json=payload,
                    timeout=30,
                )
                response.raise_for_status()

                self._mark_synced(conn, row_ids)
                logger.info(
                    "SecureSyncManager: %d events synced successfully.", len(events)
                )

        except requests.exceptions.SSLError as exc:
            logger.error("SecureSyncManager: mTLS handshake failed — %s", exc)
        except requests.exceptions.ConnectionError as exc:
            logger.warning("SecureSyncManager: cloud unreachable — %s (will retry)", exc)
        except requests.exceptions.Timeout:
            logger.warning("SecureSyncManager: request timed out (will retry).")
        except requests.exceptions.HTTPError as exc:
            logger.error(
                "SecureSyncManager: cloud returned HTTP %s — %s",
                exc.response.status_code if exc.response is not None else "?",
                exc,
            )
        except sqlite3.Error as exc:
            logger.error("SecureSyncManager: SQLite error during sync — %s", exc)

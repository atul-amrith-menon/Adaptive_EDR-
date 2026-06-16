"""
cloud/auditor.py
----------------
Stateless audit record writer.

Every significant decision made by TF, the AI (Groq), or a human operator
is recorded here as an immutable AuditLog row.  This module is intentionally
thin — it writes a row and returns it.  All callers are responsible for
committing the session.

Usage
-----
    from auditor import Auditor

    record = Auditor.record(
        db=db,
        device_id="abc123",
        event_type="ai_verdict",
        actor="ai",
        action_taken="terminate",
        target="pid:4321",
        outcome="pending",
        notes="Groq confidence=0.92 — dispatching kill command",
    )
    db.commit()
"""

from __future__ import annotations

import datetime
import logging
from typing import Any

from sqlalchemy.orm import Session

from models import AuditLog

logger = logging.getLogger(__name__)


class Auditor:
    """
    Stateless helper — all methods are class-level.

    event_type reference
    --------------------
    tf_local_action   — local heuristic/TF took enforcement action
    ai_verdict        — Groq LLM returned and applied a verdict
    ai_escalation     — event escalated from agent to cloud
    policy_push       — a policy was pushed to an agent
    hitl_approval     — human approved a HITL pending item
    hitl_denial       — human denied a HITL pending item
    hitl_expired      — HITL item timed out (no human response)
    honey_trigger     — a honey token was accessed by a process
    policy_correction — AI self-corrected a failed/rejected policy
    enforcement_ack   — agent ACKed a remote command (success or failure)
    """

    @classmethod
    def record(
        cls,
        db: Session,
        device_id: str,
        event_type: str,
        actor: str,
        action_taken: str,
        target: str | None = None,
        outcome: str = "pending",
        notes: str | None = None,
    ) -> AuditLog:
        """
        Write a single AuditLog row.

        Parameters
        ----------
        db            : SQLAlchemy session (caller must commit)
        device_id     : affected endpoint device_id
        event_type    : one of the event_type values listed above
        actor         : "tf" | "ai" | "human" | "system"
        action_taken  : short human-readable action string
        target        : optional identifier of the target (e.g. "pid:1234")
        outcome       : "success" | "failure" | "pending" | "blocked_by_whitelist"
        notes         : free-form detail text (stack trace, reason, etc.)

        Returns
        -------
        The unsaved AuditLog ORM instance (caller must db.add() + db.commit()).
        """
        entry = AuditLog(
            device_id=device_id,
            event_type=event_type,
            actor=actor,
            action_taken=action_taken,
            target=target,
            outcome=outcome,
            notes=notes,
            created_at=datetime.datetime.utcnow(),
        )
        db.add(entry)
        logger.debug(
            "Auditor: [%s] actor=%s action=%r target=%s outcome=%s",
            event_type,
            actor,
            action_taken,
            target,
            outcome,
        )
        return entry

    @classmethod
    def record_verdict(
        cls,
        db: Session,
        device_id: str,
        action: str,
        confidence: float,
        target_pid: int | None,
        reason: str,
        outcome: str = "pending",
    ) -> AuditLog:
        """Convenience wrapper for recording an AI verdict."""
        return cls.record(
            db=db,
            device_id=device_id,
            event_type="ai_verdict",
            actor="ai",
            action_taken=action,
            target=f"pid:{target_pid}" if target_pid else None,
            outcome=outcome,
            notes=f"confidence={confidence:.3f} | {reason}",
        )

    @classmethod
    def record_hitl(
        cls,
        db: Session,
        device_id: str,
        hitl_id: int,
        resolution: str,  # "approved" | "denied" | "expired"
        resolved_by: str,
        notes: str | None = None,
    ) -> AuditLog:
        """Convenience wrapper for recording a HITL resolution."""
        event_map = {
            "approved": "hitl_approval",
            "denied": "hitl_denial",
            "expired": "hitl_expired",
        }
        return cls.record(
            db=db,
            device_id=device_id,
            event_type=event_map.get(resolution, "hitl_approval"),
            actor="human" if resolution != "expired" else "system",
            action_taken=f"hitl_{resolution}",
            target=f"hitl_id:{hitl_id}",
            outcome="success",
            notes=f"resolved_by={resolved_by}" + (f" | {notes}" if notes else ""),
        )

    @classmethod
    def record_enforcement_ack(
        cls,
        db: Session,
        device_id: str,
        command_id: str,
        success: bool,
        message: str | None,
    ) -> AuditLog:
        """Convenience wrapper for recording an agent ACK."""
        return cls.record(
            db=db,
            device_id=device_id,
            event_type="enforcement_ack",
            actor="system",
            action_taken="command_acknowledged",
            target=f"cmd:{command_id}",
            outcome="success" if success else "failure",
            notes=message,
        )

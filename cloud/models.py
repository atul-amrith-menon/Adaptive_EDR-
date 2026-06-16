"""
cloud/models.py
---------------
SQLAlchemy ORM table definitions.

Tables
------
Device               — registered endpoint registry
TelemetryLog         — raw event stream from agents
SecurityPolicy       — per-device or global policy configurations
EnforcementAction    — audit log of every suspend/kill performed
CommandAck           — acknowledgement records for SSE commands
HITLPending          — borderline AI verdicts awaiting human approval
AuditLog             — unified immutable log of every decision (AI/TF/human)
PolicyCorrectionLog  — tracks self-correcting policy attempts
"""

from __future__ import annotations

import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from database import Base


# ---------------------------------------------------------------------------
# Device
# ---------------------------------------------------------------------------

class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True, unique=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    os_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_seen: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now()
    )
    last_seen: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), onupdate=func.now()
    )

    # Relationships
    logs: Mapped[list["TelemetryLog"]] = relationship(
        "TelemetryLog", back_populates="device", lazy="dynamic"
    )
    policies: Mapped[list["SecurityPolicy"]] = relationship(
        "SecurityPolicy", back_populates="device", lazy="dynamic"
    )

    def __repr__(self) -> str:
        return f"<Device id={self.id} device_id={self.device_id[:8]}… hostname={self.hostname!r}>"


# ---------------------------------------------------------------------------
# TelemetryLog
# ---------------------------------------------------------------------------

class TelemetryLog(Base):
    __tablename__ = "telemetry_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.device_id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )  # "file" | "process" | "enforcement" | etc.
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    verdict: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )  # "terminate" | "resume" | "monitor"
    verdict_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    verdict_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), index=True
    )

    # Relationships
    device: Mapped["Device"] = relationship("Device", back_populates="logs")
    enforcement_actions: Mapped[list["EnforcementAction"]] = relationship(
        "EnforcementAction", back_populates="log"
    )

    def __repr__(self) -> str:
        return (
            f"<TelemetryLog id={self.id} type={self.event_type!r} "
            f"score={self.anomaly_score} verdict={self.verdict!r}>"
        )


# ---------------------------------------------------------------------------
# SecurityPolicy
# ---------------------------------------------------------------------------

class SecurityPolicy(Base):
    __tablename__ = "security_policies"
    __table_args__ = (
        UniqueConstraint("device_id", "policy_name", name="uq_device_policy"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("devices.device_id", ondelete="CASCADE"),
        nullable=True,
        index=True,
        comment="NULL = global policy applied to all devices",
    )
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    updated_at: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), onupdate=func.now()
    )

    # Relationship
    device: Mapped["Device | None"] = relationship("Device", back_populates="policies")

    def __repr__(self) -> str:
        return (
            f"<SecurityPolicy id={self.id} name={self.policy_name!r} "
            f"device_id={self.device_id!r}>"
        )


# ---------------------------------------------------------------------------
# EnforcementAction
# ---------------------------------------------------------------------------

class EnforcementAction(Base):
    __tablename__ = "enforcement_actions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    log_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("telemetry_logs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "kill" | "suspend" | "resume"
    target_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    triggered_by: Mapped[str] = mapped_column(
        String(32), nullable=False, default="ai"
    )  # "ai" | "admin" | "agent_local"
    timestamp: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now()
    )

    # Relationship
    log: Mapped["TelemetryLog | None"] = relationship(
        "TelemetryLog", back_populates="enforcement_actions"
    )

    def __repr__(self) -> str:
        return (
            f"<EnforcementAction id={self.id} action={self.action_type!r} "
            f"pid={self.target_pid} success={self.success}>"
        )


# ---------------------------------------------------------------------------
# CommandAck
# ---------------------------------------------------------------------------

class CommandAck(Base):
    __tablename__ = "command_acks"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    command_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    acked_at: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        return (
            f"<CommandAck id={self.id} command_id={self.command_id!r} "
            f"success={self.success}>"
        )


# ---------------------------------------------------------------------------
# HITLPending  (Human-in-the-Loop approval queue)
# ---------------------------------------------------------------------------

class HITLPending(Base):
    """
    Holds AI verdicts whose confidence falls in the borderline band (0.50–0.79).

    These require explicit human approval before the command is dispatched.
    The system expires items that have been pending for more than 10 minutes,
    defaulting to 'monitor' (no action).
    """
    __tablename__ = "hitl_pending"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    log_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("telemetry_logs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    proposed_action: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "terminate" | "suspend"
    target_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ai_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", index=True
    )  # "pending" | "approved" | "denied" | "expired"
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), index=True
    )
    resolved_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )  # username / "system_expiry"

    def __repr__(self) -> str:
        return (
            f"<HITLPending id={self.id} device={self.device_id[:8]} "
            f"action={self.proposed_action!r} status={self.status!r}>"
        )


# ---------------------------------------------------------------------------
# AuditLog  (Unified immutable decision log)
# ---------------------------------------------------------------------------

class AuditLog(Base):
    """
    Immutable record of every decision made by TF, AI, or a human operator.

    event_type options:
      tf_local_action   — local TensorFlow/heuristic triggered a containment
      ai_verdict        — Groq LLM returned a verdict
      ai_escalation     — TF flagged event for cloud escalation
      policy_push       — AI or human pushed a policy update
      hitl_approval     — human approved a pending HITL item
      hitl_denial       — human denied a pending HITL item
      hitl_expired      — HITL item expired with no human response
      honey_trigger     — a honey token was accessed
      policy_correction — AI self-corrected a failed policy
      enforcement_ack   — agent acknowledged a remote command
    """
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "tf" | "ai" | "human" | "system"
    action_taken: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )  # e.g. "pid:1234" | "path:/tmp/mal.exe"
    outcome: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending"
    )  # "success" | "failure" | "pending" | "blocked_by_whitelist"
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now(), index=True
    )

    def __repr__(self) -> str:
        return (
            f"<AuditLog id={self.id} type={self.event_type!r} "
            f"actor={self.actor!r} outcome={self.outcome!r}>"
        )


# ---------------------------------------------------------------------------
# PolicyCorrectionLog  (AI self-correction attempt tracker)
# ---------------------------------------------------------------------------

class PolicyCorrectionLog(Base):
    """
    Tracks each time the AI detects a failed enforcement command and
    attempts to self-correct by generating an updated policy.

    status options:
      pending   — correction computed, not yet applied
      applied   — corrected policy pushed to agent
      failed    — corrected policy also failed (retry_count incremented)
      escalated — retry_count >= 3, HITL alert raised
    """
    __tablename__ = "policy_correction_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    original_policy_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    corrected_policy_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    failed_command_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", index=True
    )  # "pending" | "applied" | "failed" | "escalated"
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now()
    )
    resolved_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)

    def __repr__(self) -> str:
        return (
            f"<PolicyCorrectionLog id={self.id} device={self.device_id[:8]} "
            f"status={self.status!r} retries={self.retry_count}>"
        )


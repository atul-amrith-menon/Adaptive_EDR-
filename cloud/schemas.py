"""
cloud/schemas.py
----------------
Pydantic v2 request/response schemas for all API endpoints.
"""

from __future__ import annotations

import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

class TelemetryEvent(BaseModel):
    event_type: str = Field(..., description="'file' | 'process' | 'enforcement' | etc.")
    timestamp: str = Field(..., description="ISO-8601 UTC timestamp")
    payload: dict[str, Any] = Field(default_factory=dict)
    anomaly_score: float | None = Field(None, ge=0.0, le=1.0)

    @field_validator("event_type")
    @classmethod
    def event_type_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("event_type must not be blank")
        return v.strip()


class IngestRequest(BaseModel):
    device_id: str = Field(..., min_length=8, max_length=64)
    hostname: str = Field(default="", max_length=255)
    os_version: str | None = Field(None, max_length=255)
    agent_version: str | None = Field(None, max_length=64)
    events: list[TelemetryEvent] = Field(..., min_length=1)


class VerdictItem(BaseModel):
    event_index: int
    action: Literal["terminate", "resume", "monitor"]
    reason: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    target_pid: int | None = None


class IngestResponse(BaseModel):
    status: str = "ok"
    device_id: str
    events_received: int
    verdicts: list[VerdictItem] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Device
# ---------------------------------------------------------------------------

class DeviceOut(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    device_id: str
    hostname: str
    os_version: str | None
    agent_version: str | None
    is_active: bool
    first_seen: datetime.datetime
    last_seen: datetime.datetime


class DeviceListResponse(BaseModel):
    total: int
    devices: list[DeviceOut]


# ---------------------------------------------------------------------------
# Telemetry log
# ---------------------------------------------------------------------------

class TelemetryLogOut(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    device_id: str
    event_type: str
    payload: dict[str, Any]
    anomaly_score: float | None
    verdict: str | None
    verdict_reason: str | None
    verdict_confidence: float | None
    created_at: datetime.datetime


class TelemetryLogListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    logs: list[TelemetryLogOut]


# ---------------------------------------------------------------------------
# Security Policy
# ---------------------------------------------------------------------------

class PolicyUpsert(BaseModel):
    device_id: str | None = Field(
        None,
        description="Target device_id, or null for a global policy",
        max_length=64,
    )
    policy_name: str = Field(..., min_length=1, max_length=128)
    config_json: dict[str, Any]
    description: str | None = None
    created_by: str | None = None
    push_to_agent: bool = Field(
        False,
        description="If true and the agent is online, push immediately via SSE",
    )


class PolicyOut(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    device_id: str | None
    policy_name: str
    config_json: dict[str, Any]
    description: str | None
    updated_at: datetime.datetime


# ---------------------------------------------------------------------------
# Commands (SSE channel)
# ---------------------------------------------------------------------------

class CommandPayload(BaseModel):
    action: Literal["kill", "suspend", "ping"]
    pid: int | None = Field(None, description="Required for kill/suspend actions")
    reason: str | None = None

    @field_validator("pid")
    @classmethod
    def pid_required_for_process_actions(
        cls, v: int | None, info: Any
    ) -> int | None:
        action = (info.data or {}).get("action")
        if action in ("kill", "suspend") and v is None:
            raise ValueError(f"'pid' is required for action '{action}'")
        return v


class CommandAckIn(BaseModel):
    command_id: str = Field(..., min_length=1)
    device_id: str = Field(..., min_length=8, max_length=64)
    success: bool
    message: str | None = None


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

class HealthResponse(BaseModel):
    status: str
    database: bool
    timestamp: datetime.datetime


# ---------------------------------------------------------------------------
# Heartbeat
# ---------------------------------------------------------------------------

class HeartbeatRequest(BaseModel):
    device_id: str = Field(..., min_length=8, max_length=64)
    hostname: str = Field(default="", max_length=255)
    os_version: str | None = Field(None, max_length=255)
    agent_version: str | None = Field(None, max_length=64)
    uptime_seconds: int | None = Field(None, ge=0, description="Agent process uptime in seconds")


class HeartbeatResponse(BaseModel):
    status: str = "ok"
    device_id: str
    server_time: datetime.datetime


# ---------------------------------------------------------------------------
# HITL (Human-in-the-Loop)
# ---------------------------------------------------------------------------

class HITLPendingOut(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    device_id: str
    log_id: int | None
    proposed_action: str
    target_pid: int | None
    ai_reason: str | None
    confidence: float
    status: str
    created_at: datetime.datetime
    resolved_at: datetime.datetime | None
    resolved_by: str | None


class HITLListResponse(BaseModel):
    total: int
    items: list[HITLPendingOut]


class HITLResolveRequest(BaseModel):
    """Body for /hitl/{item_id}/approve or /deny."""
    resolved_by: str = Field(
        default="admin",
        description="Username or identifier of the human operator",
        max_length=128,
    )


# ---------------------------------------------------------------------------
# Audit Log
# ---------------------------------------------------------------------------

class AuditLogOut(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    device_id: str
    event_type: str
    actor: str
    action_taken: str
    target: str | None
    outcome: str
    notes: str | None
    created_at: datetime.datetime


class AuditLogListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    logs: list[AuditLogOut]


# ---------------------------------------------------------------------------
# Policy Correction
# ---------------------------------------------------------------------------

class PolicyCorrectionOut(BaseModel):
    model_config = {"from_attributes": True}

    id: int
    device_id: str
    reason: str | None
    retry_count: int
    status: str
    created_at: datetime.datetime
    resolved_at: datetime.datetime | None


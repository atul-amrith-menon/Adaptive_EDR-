"""
cloud/api.py
------------
All FastAPI route handlers.

Endpoints
---------
POST      /ingest                     — Receive telemetry batch from agents
GET       /health                     — Service health check

GET       /devices                    — List all registered devices
GET       /devices/{device_id}        — Single device details
GET       /devices/{device_id}/logs   — Paginated telemetry logs

POST      /policy                     — Upsert a security policy
GET       /policy/{device_id}         — Get all policies for a device

WebSocket /ws/agent/{device_id}       — Bidirectional command channel (agent connects here)
POST      /commands/{device_id}       — Push ad-hoc command to an agent (admin)

GET       /admin/agents               — List currently connected agents
"""

from __future__ import annotations

import datetime
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from database import get_db, health_check
from decision_engine import get_decision_engine
from models import CommandAck, Device, EnforcementAction, SecurityPolicy, TelemetryLog, HITLPending, AuditLog, PolicyCorrectionLog
from auditor import Auditor
from schemas import (
    CommandPayload,
    DeviceListResponse,
    DeviceOut,
    HealthResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    IngestRequest,
    IngestResponse,
    PolicyOut,
    PolicyUpsert,
    TelemetryLogListResponse,
    TelemetryLogOut,
    VerdictItem,
    HITLPendingOut,
    HITLListResponse,
    HITLResolveRequest,
    AuditLogOut,
    AuditLogListResponse,
)
from ws_manager import get_ws_manager

router = APIRouter()
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@router.get("/health", response_model=HealthResponse, tags=["Meta"])
async def health() -> HealthResponse:
    db_ok = health_check()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        database=db_ok,
        timestamp=datetime.datetime.utcnow(),
    )


# ---------------------------------------------------------------------------
# Heartbeat
# ---------------------------------------------------------------------------

@router.post("/heartbeat", response_model=HeartbeatResponse, tags=["Meta"])
def agent_heartbeat(
    body: HeartbeatRequest,
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    """
    Lightweight liveness ping from the agent.

    - Upserts the Device record so it appears in /devices.
    - Updates last_seen so operators can spot stale agents.
    - Logs a structured line that is visible in ``docker logs edr_cloud``.
    """
    device = db.execute(
        select(Device).where(Device.device_id == body.device_id)
    ).scalar_one_or_none()

    now = datetime.datetime.utcnow()

    if device is None:
        device = Device(
            device_id=body.device_id,
            hostname=body.hostname,
            os_version=body.os_version,
            agent_version=body.agent_version,
        )
        db.add(device)
        logger.info(
            "Heartbeat: NEW device registered — %s (%s)",
            body.device_id[:16],
            body.hostname,
        )
    else:
        device.last_seen = now
        if body.hostname:
            device.hostname = body.hostname
        if body.os_version:
            device.os_version = body.os_version
        if body.agent_version:
            device.agent_version = body.agent_version

    db.commit()

    logger.info(
        "Heartbeat: device=%s hostname=%s uptime=%ss",
        body.device_id[:16],
        body.hostname,
        body.uptime_seconds,
    )

    return HeartbeatResponse(
        status="ok",
        device_id=body.device_id,
        server_time=now,
    )


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

@router.post("/ingest", response_model=IngestResponse, tags=["Telemetry"])
async def ingest(
    body: IngestRequest,
    db: Session = Depends(get_db),
) -> IngestResponse:
    """
    Receive a batch of telemetry events from an agent.

    Flow:
    1. Upsert Device record.
    2. Bulk-insert TelemetryLog rows.
    3. Pass events to DecisionEngine for AI verdicts.
    4. Persist verdicts back to TelemetryLog rows.
    5. For any ``terminate`` verdicts, push a kill command via WebSocket.
    """
    # ── 1. Upsert device ──────────────────────────────────────────────
    device = db.execute(
        select(Device).where(Device.device_id == body.device_id)
    ).scalar_one_or_none()

    if device is None:
        device = Device(
            device_id=body.device_id,
            hostname=body.hostname,
            os_version=body.os_version,
            agent_version=body.agent_version,
        )
        db.add(device)
        logger.info("Ingest: new device registered — %s (%s)", body.device_id[:16], body.hostname)
        db.flush()  # Ensure device row exists before FK references

    # ── 2. Insert telemetry log rows ──────────────────────────────────
    log_rows: list[TelemetryLog] = []
    for ev in body.events:
        row = TelemetryLog(
            device_id=body.device_id,
            event_type=ev.event_type,
            payload=ev.payload,
            anomaly_score=ev.anomaly_score,
        )
        db.add(row)
        log_rows.append(row)
        
        if ev.event_type == "honey_trigger":
            Auditor.record(
                db=db,
                device_id=body.device_id,
                event_type="honey_trigger",
                actor="tf",
                action_taken="honey_token_accessed",
                target=ev.payload.get("src_path"),
                outcome="success",
                notes=ev.payload.get("note")
            )
            
    db.flush()  # Assign IDs
    
    # Extract context needed for the LLM before committing
    first_seen_str = str(device.first_seen)
    last_seen_str = str(device.last_seen)
    log_ids = [row.id for row in log_rows]
    
    # Fetch current policy context for this device
    policy_row = db.execute(
        select(SecurityPolicy).where(
            (SecurityPolicy.device_id == body.device_id)
            | (SecurityPolicy.device_id.is_(None))
        ).order_by(SecurityPolicy.device_id.desc())
    ).scalar_one_or_none()
    policy_context: dict[str, Any] = policy_row.config_json if policy_row else {}
    
    # Commit transaction to release all DB row locks before calling the LLM
    db.commit()

    # ── 3. AI decision ────────────────────────────────────────────────
    device_context: dict[str, Any] = {
        "device_id": body.device_id,
        "hostname": body.hostname,
        "os_version": body.os_version,
        "first_seen": first_seen_str,
        "last_seen": last_seen_str,
    }

    engine = get_decision_engine()
    verdicts: list[VerdictItem] = await engine.analyse(
        body.events, device_context, policy_context
    )

    # ── 4. Persist verdicts (New Transaction) ───────────────────────────
    ws = get_ws_manager()
    commands_to_send = []
    for verdict in verdicts:
        idx = verdict.event_index
        log_id = log_ids[idx] if 0 <= idx < len(log_ids) else None
        
        if log_id:
            row = db.get(TelemetryLog, log_id)
            if row:
                row.verdict = verdict.action
                row.verdict_reason = verdict.reason
                row.verdict_confidence = verdict.confidence

        Auditor.record_verdict(
            db=db,
            device_id=body.device_id,
            action=verdict.action,
            confidence=verdict.confidence,
            target_pid=verdict.target_pid,
            reason=verdict.reason,
        )

        # ── 5. Push commands or route to HITL ──────────────────────────
        if verdict.action in ("terminate", "suspend"):
            if 0.50 <= verdict.confidence < 0.80:
                hitl = HITLPending(
                    device_id=body.device_id,
                    log_id=log_id,
                    proposed_action=verdict.action,
                    target_pid=verdict.target_pid,
                    ai_reason=verdict.reason,
                    confidence=verdict.confidence,
                    status="pending"
                )
                db.add(hitl)
                logger.info(
                    "Ingest: verdict pending HITL approval device=%s pid=%s confidence=%.2f",
                    body.device_id[:16], verdict.target_pid, verdict.confidence
                )
            elif verdict.confidence >= 0.80:
                # Record enforcement intent
                enf = EnforcementAction(
                    device_id=body.device_id,
                    log_id=log_id,
                    action_type=verdict.action,
                    target_pid=verdict.target_pid,
                    success=False,  # Will be updated when agent ACKs via WS
                    triggered_by="ai",
                )
                db.add(enf)
                commands_to_send.append((verdict.action, verdict.target_pid, verdict.reason))

    db.commit()

    # Now that the transaction is committed, we can safely send the commands via WebSocket
    for action, pid, reason in commands_to_send:
        cmd_id = await ws.send_command(
            device_id=body.device_id,
            action=action,
            pid=pid,
            reason=reason,
        )
        logger.warning(
            "Ingest: AI verdict=%s pid=%s device=%s — command_id=%s",
            action, pid, body.device_id[:16], cmd_id
        )

    return IngestResponse(
        device_id=body.device_id,
        events_received=len(body.events),
        verdicts=verdicts,
    )


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------

@router.get("/devices", response_model=DeviceListResponse, tags=["Devices"])
def list_devices(
    active_only: bool = Query(False),
    db: Session = Depends(get_db),
) -> DeviceListResponse:
    q = select(Device)
    if active_only:
        q = q.where(Device.is_active.is_(True))
    devices = db.execute(q.order_by(Device.last_seen.desc())).scalars().all()
    return DeviceListResponse(total=len(devices), devices=[DeviceOut.model_validate(d) for d in devices])


@router.get("/devices/{device_id}", response_model=DeviceOut, tags=["Devices"])
def get_device(device_id: str, db: Session = Depends(get_db)) -> DeviceOut:
    device = db.execute(
        select(Device).where(Device.device_id == device_id)
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")
    return DeviceOut.model_validate(device)


@router.get(
    "/devices/{device_id}/logs",
    response_model=TelemetryLogListResponse,
    tags=["Devices"],
)
def get_device_logs(
    device_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    event_type: str | None = Query(None),
    db: Session = Depends(get_db),
) -> TelemetryLogListResponse:
    q = select(TelemetryLog).where(TelemetryLog.device_id == device_id)
    if event_type:
        q = q.where(TelemetryLog.event_type == event_type)

    total = db.execute(
        select(func.count()).select_from(q.subquery())
    ).scalar_one()

    logs = (
        db.execute(
            q.order_by(TelemetryLog.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return TelemetryLogListResponse(
        total=total,
        page=page,
        page_size=page_size,
        logs=[TelemetryLogOut.model_validate(l) for l in logs],
    )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@router.post("/policy", response_model=PolicyOut, tags=["Policy"])
async def upsert_policy(
    body: PolicyUpsert,
    db: Session = Depends(get_db),
) -> PolicyOut:
    existing = db.execute(
        select(SecurityPolicy).where(
            (SecurityPolicy.device_id == body.device_id)
            & (SecurityPolicy.policy_name == body.policy_name)
        )
    ).scalar_one_or_none()

    if existing:
        existing.config_json = body.config_json
        existing.description = body.description
        existing.created_by = body.created_by
        policy = existing
    else:
        policy = SecurityPolicy(
            device_id=body.device_id,
            policy_name=body.policy_name,
            config_json=body.config_json,
            description=body.description,
            created_by=body.created_by,
        )
        db.add(policy)

    db.commit()
    db.refresh(policy)

    # Push to live agent if requested and agent is connected
    if body.push_to_agent and body.device_id:
        ws = get_ws_manager()
        if ws.is_connected(body.device_id):
            await ws.send_command(
                device_id=body.device_id,
                action="update_policy",
                extra={"policy": body.config_json},
            )
            logger.info(
                "Policy: pushed %r to agent %s via WebSocket.", body.policy_name, body.device_id[:16]
            )

    return PolicyOut.model_validate(policy)


@router.get("/policy/{device_id}", response_model=list[PolicyOut], tags=["Policy"])
def get_policy(device_id: str, db: Session = Depends(get_db)) -> list[PolicyOut]:
    policies = db.execute(
        select(SecurityPolicy).where(
            (SecurityPolicy.device_id == device_id) | (SecurityPolicy.device_id.is_(None))
        ).order_by(SecurityPolicy.updated_at.desc())
    ).scalars().all()
    return [PolicyOut.model_validate(p) for p in policies]


# ---------------------------------------------------------------------------
# Commands (WebSocket)
# ---------------------------------------------------------------------------

@router.websocket("/ws/agent/{device_id}")
async def agent_ws_endpoint(device_id: str, websocket: WebSocket) -> None:
    """
    Persistent bidirectional WebSocket channel for each agent.

    - Cloud  → Agent : JSON command frames (kill / suspend / update_policy / ping)
    - Agent  → Cloud : JSON ACK frames    ({command_id, success, message})

    The WSManager handles:
      * Accepting the connection and registering the agent
      * Delivering any buffered offline commands immediately
      * Running a background coroutine to drain the outbound command queue
      * Receiving inbound ACKs and persisting them to the DB
    """
    ws_mgr = get_ws_manager()
    await ws_mgr.connect(device_id, websocket)

    async def _persist_ack(dev_id: str, ack: dict[str, Any]) -> None:
        """Persist command ACK to the database asynchronously."""
        from database import SessionLocal
        from models import CommandAck, EnforcementAction
        db = SessionLocal()
        try:
            record = CommandAck(
                command_id=ack.get("command_id", ""),
                device_id=dev_id,
                success=bool(ack.get("success", False)),
                message=ack.get("message"),
            )
            # Update corresponding EnforcementAction
            enf = db.execute(
                select(EnforcementAction)
                .where(EnforcementAction.device_id == dev_id)
                .order_by(EnforcementAction.timestamp.desc())
                .limit(1)
            ).scalar_one_or_none()
            if enf and not enf.success:
                enf.success = record.success
                enf.message = record.message
            db.add(record)
            db.commit()

            # Record audit
            Auditor.record_enforcement_ack(
                db=db,
                device_id=dev_id,
                command_id=record.command_id,
                success=record.success,
                message=record.message
            )
            db.commit()

            # Trigger policy corrector if an enforcement command failed
            if not record.success and enf and enf.action_type in ("terminate", "suspend"):
                import asyncio
                async def run_corrector() -> None:
                    from database import SessionLocal
                    from policy_corrector import get_policy_corrector
                    bg_db = SessionLocal()
                    try:
                        policy_row = bg_db.execute(
                            select(SecurityPolicy).where(
                                (SecurityPolicy.device_id == dev_id) | (SecurityPolicy.device_id.is_(None))
                            ).order_by(SecurityPolicy.device_id.desc())
                        ).scalar_one_or_none()
                        policy_context = policy_row.config_json if policy_row else {}
                        
                        corrector = get_policy_corrector()
                        await corrector.analyse_failure(
                            device_id=dev_id,
                            failed_command_id=record.command_id,
                            failed_action=enf.action_type,
                            current_policy=policy_context,
                            db=bg_db
                        )
                        bg_db.commit()
                    except Exception as exc:  # noqa: BLE001
                        bg_db.rollback()
                        logger.error("Policy corrector bg task failed: %s", exc)
                    finally:
                        bg_db.close()
                asyncio.create_task(run_corrector())
        except Exception as exc:  # noqa: BLE001
            logger.error("agent_ws_endpoint: failed to persist ACK — %s", exc)
            db.rollback()
        finally:
            db.close()

    # Block here — receive ACKs until the agent disconnects
    await ws_mgr.receive_loop(device_id, websocket, ack_callback=_persist_ack)


@router.post("/commands/{device_id}", tags=["Commands"])
async def push_command(
    device_id: str,
    body: CommandPayload,
) -> dict[str, Any]:
    """Admin endpoint — push an ad-hoc command to a specific agent via WebSocket."""
    ws_mgr = get_ws_manager()
    command_id = await ws_mgr.send_command(
        device_id=device_id,
        action=body.action,
        pid=body.pid,
        reason=body.reason,
    )
    return {
        "status": "queued",
        "command_id": command_id,
        "device_id": device_id,
        "action": body.action,
        "online": ws_mgr.is_connected(device_id),
    }


# ---------------------------------------------------------------------------
# Admin
# ---------------------------------------------------------------------------

@router.get("/admin/agents", tags=["Admin"])
def list_connected_agents() -> dict[str, Any]:
    """Return the device_ids of all agents currently connected via WebSocket."""
    ws_mgr = get_ws_manager()
    agents = ws_mgr.connected_agents()
    return {"connected": len(agents), "device_ids": agents}


# ---------------------------------------------------------------------------
# HITL Pending Queue
# ---------------------------------------------------------------------------

@router.get("/hitl/pending", response_model=HITLListResponse, tags=["HITL"])
def get_hitl_pending(
    db: Session = Depends(get_db)
) -> HITLListResponse:
    items = db.execute(
        select(HITLPending)
        .where(HITLPending.status == "pending")
        .order_by(HITLPending.created_at.desc())
    ).scalars().all()
    return HITLListResponse(total=len(items), items=[HITLPendingOut.model_validate(i) for i in items])


@router.post("/hitl/{item_id}/approve", response_model=HITLPendingOut, tags=["HITL"])
async def approve_hitl(
    item_id: int,
    body: HITLResolveRequest,
    db: Session = Depends(get_db)
) -> HITLPendingOut:
    item = db.execute(select(HITLPending).where(HITLPending.id == item_id)).scalar_one_or_none()
    if not item or item.status != "pending":
        raise HTTPException(status_code=400, detail="Item not found or not pending")

    item.status = "approved"
    item.resolved_at = datetime.datetime.utcnow()
    item.resolved_by = body.resolved_by

    Auditor.record_hitl(
        db=db, device_id=item.device_id, hitl_id=item.id,
        resolution="approved", resolved_by=body.resolved_by
    )

    ws = get_ws_manager()
    await ws.send_command(
        device_id=item.device_id,
        action=item.proposed_action,
        pid=item.target_pid,
        reason=item.ai_reason
    )
    
    db.commit()
    db.refresh(item)
    return HITLPendingOut.model_validate(item)


@router.post("/hitl/{item_id}/deny", response_model=HITLPendingOut, tags=["HITL"])
async def deny_hitl(
    item_id: int,
    body: HITLResolveRequest,
    db: Session = Depends(get_db)
) -> HITLPendingOut:
    item = db.execute(select(HITLPending).where(HITLPending.id == item_id)).scalar_one_or_none()
    if not item or item.status != "pending":
        raise HTTPException(status_code=400, detail="Item not found or not pending")

    item.status = "denied"
    item.resolved_at = datetime.datetime.utcnow()
    item.resolved_by = body.resolved_by

    Auditor.record_hitl(
        db=db, device_id=item.device_id, hitl_id=item.id,
        resolution="denied", resolved_by=body.resolved_by
    )

    db.commit()
    db.refresh(item)
    return HITLPendingOut.model_validate(item)


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------

@router.get("/audit/{device_id}", response_model=AuditLogListResponse, tags=["Audit"])
def get_audit_logs(
    device_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    event_type: str | None = Query(None),
    db: Session = Depends(get_db)
) -> AuditLogListResponse:
    q = select(AuditLog).where(AuditLog.device_id == device_id)
    if event_type:
        q = q.where(AuditLog.event_type == event_type)
        
    total = db.execute(select(func.count()).select_from(q.subquery())).scalar_one()
    logs = db.execute(
        q.order_by(AuditLog.created_at.desc())
         .offset((page - 1) * page_size)
         .limit(page_size)
    ).scalars().all()

    return AuditLogListResponse(
        total=total,
        page=page,
        page_size=page_size,
        logs=[AuditLogOut.model_validate(l) for l in logs]
    )

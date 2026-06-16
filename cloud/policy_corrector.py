"""
cloud/policy_corrector.py
--------------------------
Self-correcting AI policy loop.

When the cloud receives a failed command ACK from an agent (success=False),
this module is invoked to:

1. Gather the last 20 telemetry log entries for the device.
2. Build a Groq prompt describing the failure + current policy.
3. Parse Groq's proposed corrected policy config_json.
4. If retry_count < MAX_RETRIES:
      a. Upsert the corrected policy via SecurityPolicy.
      b. Push the corrected policy to the live agent via WebSocket.
      c. Increment retry_count on the PolicyCorrectionLog.
5. If retry_count >= MAX_RETRIES:
      a. Set PolicyCorrectionLog.status = "escalated"
      b. Create a HITLPending item so a human can intervene.
      c. Write an AuditLog entry.

All database operations are committed by the caller context.
"""

from __future__ import annotations

import datetime
import json
import logging
from typing import Any

from groq import AsyncGroq
from sqlalchemy import select
from sqlalchemy.orm import Session

from config import get_settings
from models import HITLPending, PolicyCorrectionLog, SecurityPolicy, TelemetryLog
from auditor import Auditor

logger = logging.getLogger(__name__)

settings = get_settings()

# Maximum self-correction retries before escalating to HITL
MAX_RETRIES = 3

_CORRECTION_SYSTEM_PROMPT = """\
You are a Cybersecurity AI operating inside an EDR (Endpoint Detection and Response) system.

An enforcement command (kill/suspend) was dispatched to an endpoint agent but FAILED.
You must analyse the failure context and propose a corrected security policy.

Your output MUST be a JSON object with this exact structure:
{
  "reason": "<brief explanation of why the command failed and what you are changing>",
  "corrected_policy": {
    "<key>": <value>
  },
  "retry_recommended": <true|false>
}

Guidelines:
- "corrected_policy" should be a flat key-value dict of policy config settings.
- Only include keys you are actually changing from the current policy.
- Set "retry_recommended" to false if the situation is unrecoverable without human intervention.
- Be specific and concise in "reason". Max 300 characters.
- Respond ONLY with the JSON object. No prose, no markdown fences.
"""


def _build_correction_prompt(
    device_id: str,
    failed_command_id: str,
    failed_action: str,
    current_policy: dict[str, Any],
    recent_log_summaries: list[dict[str, Any]],
) -> str:
    return json.dumps({
        "device_id": device_id,
        "failed_command_id": failed_command_id,
        "failed_action": failed_action,
        "current_policy": current_policy,
        "recent_events": recent_log_summaries,
    }, indent=2)


class PolicyCorrector:
    """
    Analyses failed enforcement commands and generates corrected policies
    using the Groq LLM.
    """

    def __init__(self) -> None:
        self._client = AsyncGroq(
            api_key=settings.groq_api_key,
            base_url=settings.groq_base_url,
            timeout=30.0,
        )

    async def analyse_failure(
        self,
        *,
        device_id: str,
        failed_command_id: str,
        failed_action: str,
        current_policy: dict[str, Any],
        db: Session,
    ) -> None:
        """
        Entry point called when an agent ACKs a command with success=False.

        Fetches recent telemetry logs, calls Groq for a corrected policy,
        and either applies the correction or escalates to HITL.

        Parameters
        ----------
        device_id        : The endpoint that failed the command
        failed_command_id: The command_id from the ACK
        failed_action    : The action that was attempted (e.g. "kill")
        current_policy   : The device's current policy config_json (dict)
        db               : Active SQLAlchemy session — caller must commit
        """
        # ── Fetch recent logs for context ─────────────────────────────────
        recent_rows = db.execute(
            select(TelemetryLog)
            .where(TelemetryLog.device_id == device_id)
            .order_by(TelemetryLog.created_at.desc())
            .limit(20)
        ).scalars().all()

        log_summaries = [
            {
                "event_type": r.event_type,
                "anomaly_score": r.anomaly_score,
                "verdict": r.verdict,
                "verdict_confidence": r.verdict_confidence,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in recent_rows
        ]

        # ── Find or create a PolicyCorrectionLog for this device ──────────
        correction_log = db.execute(
            select(PolicyCorrectionLog)
            .where(
                PolicyCorrectionLog.device_id == device_id,
                PolicyCorrectionLog.status.in_(["pending", "applied"]),
            )
            .order_by(PolicyCorrectionLog.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()

        if correction_log is None:
            correction_log = PolicyCorrectionLog(
                device_id=device_id,
                original_policy_json=current_policy,
                failed_command_id=failed_command_id,
                retry_count=0,
                status="pending",
            )
            db.add(correction_log)
            db.flush()

        # ── Check retry limit ─────────────────────────────────────────────
        if correction_log.retry_count >= MAX_RETRIES:
            logger.warning(
                "PolicyCorrector: device=%s exceeded %d retries — escalating to HITL.",
                device_id[:16],
                MAX_RETRIES,
            )
            correction_log.status = "escalated"
            correction_log.resolved_at = datetime.datetime.utcnow()

            hitl = HITLPending(
                device_id=device_id,
                proposed_action="policy_review",
                ai_reason=(
                    f"Policy self-correction failed after {MAX_RETRIES} retries "
                    f"for command '{failed_action}'. Manual policy review required."
                ),
                confidence=0.0,
                status="pending",
            )
            db.add(hitl)

            Auditor.record(
                db=db,
                device_id=device_id,
                event_type="policy_correction",
                actor="ai",
                action_taken="escalated_to_hitl",
                target=f"cmd:{failed_command_id}",
                outcome="failure",
                notes=f"Retry limit ({MAX_RETRIES}) reached. HITL item created.",
            )
            return

        # ── Call Groq for a corrected policy ──────────────────────────────
        user_prompt = _build_correction_prompt(
            device_id=device_id,
            failed_command_id=failed_command_id,
            failed_action=failed_action,
            current_policy=current_policy,
            recent_log_summaries=log_summaries,
        )

        try:
            corrected = await self._call_llm(user_prompt)
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "PolicyCorrector: LLM call failed for device=%s — %s", device_id[:16], exc
            )
            Auditor.record(
                db=db,
                device_id=device_id,
                event_type="policy_correction",
                actor="ai",
                action_taken="llm_call_failed",
                target=f"cmd:{failed_command_id}",
                outcome="failure",
                notes=str(exc),
            )
            return

        reason = corrected.get("reason", "No reason provided.")
        new_policy_patch = corrected.get("corrected_policy", {})
        retry_recommended = corrected.get("retry_recommended", True)

        logger.info(
            "PolicyCorrector: device=%s correction reason=%r retry=%s",
            device_id[:16],
            reason,
            retry_recommended,
        )

        # ── Apply the corrected policy ────────────────────────────────────
        merged_policy = {**current_policy, **new_policy_patch}

        # Upsert SecurityPolicy
        policy_row = db.execute(
            select(SecurityPolicy).where(
                SecurityPolicy.device_id == device_id,
                SecurityPolicy.policy_name == "auto_corrected",
            )
        ).scalar_one_or_none()

        if policy_row:
            policy_row.config_json = merged_policy
            policy_row.description = reason
            policy_row.created_by = "policy_corrector"
        else:
            policy_row = SecurityPolicy(
                device_id=device_id,
                policy_name="auto_corrected",
                config_json=merged_policy,
                description=reason,
                created_by="policy_corrector",
            )
            db.add(policy_row)

        # Update correction log
        correction_log.corrected_policy_json = merged_policy
        correction_log.reason = reason
        correction_log.retry_count += 1
        correction_log.status = "applied" if retry_recommended else "failed"
        correction_log.resolved_at = datetime.datetime.utcnow()

        Auditor.record(
            db=db,
            device_id=device_id,
            event_type="policy_correction",
            actor="ai",
            action_taken="policy_corrected_and_applied",
            target=f"cmd:{failed_command_id}",
            outcome="success" if retry_recommended else "failure",
            notes=f"retry_count={correction_log.retry_count} | {reason}",
        )

        # ── Push updated policy to agent via WebSocket ────────────────────
        if retry_recommended:
            try:
                from ws_manager import get_ws_manager
                ws = get_ws_manager()
                if ws.is_connected(device_id):
                    await ws.send_command(
                        device_id=device_id,
                        action="update_policy",
                        extra={"policy": merged_policy},
                    )
                    logger.info(
                        "PolicyCorrector: corrected policy pushed to agent %s via WebSocket.",
                        device_id[:16],
                    )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "PolicyCorrector: failed to push policy via WebSocket — %s", exc
                )

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _call_llm(self, user_prompt: str) -> dict[str, Any]:
        response = await self._client.chat.completions.create(
            model=settings.groq_model,
            messages=[
                {"role": "system", "content": _CORRECTION_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            max_tokens=512,
            response_format={"type": "json_object"},
        )
        raw = response.choices[0].message.content.strip()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            logger.error("PolicyCorrector: failed to parse LLM JSON — %s | raw=%r", exc, raw[:300])
            raise
        return parsed


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_corrector_instance: PolicyCorrector | None = None


def get_policy_corrector() -> PolicyCorrector:
    """Return the global PolicyCorrector instance."""
    global _corrector_instance  # noqa: PLW0603
    if _corrector_instance is None:
        _corrector_instance = PolicyCorrector()
    return _corrector_instance

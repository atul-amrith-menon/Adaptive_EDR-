"""
cloud/decision_engine.py
------------------------
LLM-powered security decision engine using Groq.

For each ingest batch the engine:
1. Filters events with high anomaly scores or suspicious event types.
2. Builds a structured prompt with device context, event details, and policy.
3. Calls Groq (Llama 3.3 70b by default) and parses the JSON verdict.
4. Falls back to a ``monitor`` verdict if the LLM call fails or returns
   malformed JSON.

The verdicts are: ``terminate`` | ``resume`` | ``monitor``.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from groq import AsyncGroq

from config import get_settings
from schemas import TelemetryEvent, VerdictItem

logger = logging.getLogger(__name__)

settings = get_settings()

# Minimum anomaly score to escalate to the LLM (saves tokens for low-risk events)
_ESCALATION_THRESHOLD = 0.4

_SYSTEM_PROMPT = """\
You are a Cybersecurity AI operating inside an Endpoint Detection and Response (EDR) system.

You will receive structured telemetry events from a monitored Windows endpoint.
For each event you must return a JSON verdict.

Your output MUST be a JSON object containing a "verdicts" key with an array of objects:
{
  "verdicts": [
    {
      "event_index": <int>,
      "action": "<terminate|resume|monitor>",
      "reason": "<brief explanation, max 200 chars>",
      "confidence": <float 0.0–1.0>,
      "target_pid": <int or null>
    },
    ...
  ]
}

Guidelines:
- "terminate": Confident the process is malicious. Include target_pid if applicable.
- "resume":    Previously suspended process is now deemed safe.
- "monitor":   Insufficient evidence; continue watching.
- Only choose "terminate" when your own verdict confidence is high (>= 0.85).
- Note: The "anomaly_score" in the event payload (e.g. 0.70) is just a local heuristic score. Do not treat the "anomaly_score" as a threshold. Any process escalated to you is already flagged as suspicious, and you should evaluate the command line arguments ("cmdline") independently. If the command line contains clearly malicious actions (like net user /add, net localgroup administrators /add, deleting shadow copies with vssadmin, etc.), you MUST choose "terminate" with high confidence.
- Consider the device context (hostname, history) and current policy.
- Respond ONLY with the JSON object. No prose, no markdown fences.
"""


def _build_user_prompt(


    events: list[TelemetryEvent],
    device_context: dict[str, Any],
    policy_context: dict[str, Any],
    escalated_indices: list[int],
) -> str:
    event_summaries = []
    for i in escalated_indices:
        ev = events[i]
        event_summaries.append({
            "event_index": i,
            "event_type": ev.event_type,
            "timestamp": ev.timestamp,
            "anomaly_score": ev.anomaly_score,
            "payload_summary": {
                k: v for k, v in (ev.payload or {}).items()
                if k in ("action", "name", "exe", "cmdline", "src_path", "pid", "cpu_percent")
            },
        })

    return json.dumps({
        "device": device_context,
        "active_policy": policy_context,
        "events_to_analyse": event_summaries,
    }, indent=2)


class DecisionEngine:
    """
    Sends high-risk telemetry events to the Groq LLM and returns
    structured verdicts.
    """

    def __init__(self) -> None:
        self._client = AsyncGroq(
            api_key=settings.groq_api_key,
            base_url=settings.groq_base_url,
            timeout=30.0,
        )

    async def analyse(
        self,
        events: list[TelemetryEvent],
        device_context: dict[str, Any],
        policy_context: dict[str, Any],
    ) -> list[VerdictItem]:
        """
        Analyse a batch of telemetry events and return a verdict for each one.

        Only events above the anomaly escalation threshold are sent to the LLM
        to minimise cost and latency.  The rest automatically receive a
        ``monitor`` verdict.
        """
        # ── Separate high-risk events ──────────────────────────────────────
        escalated: list[int] = []
        for i, ev in enumerate(events):
            score = ev.anomaly_score or 0.0
            if score >= _ESCALATION_THRESHOLD or ev.event_type == "enforcement":
                escalated.append(i)

        # Build default monitor verdicts for everything
        verdicts: list[VerdictItem] = [
            VerdictItem(
                event_index=i,
                action="monitor",
                reason="Anomaly score below escalation threshold.",
                confidence=1.0,
            )
            for i in range(len(events))
        ]

        if not escalated:
            logger.debug("DecisionEngine: no events to escalate.")
            return verdicts

        # ── Call the LLM ───────────────────────────────────────────────────
        logger.info(
            "DecisionEngine: escalating %d/%d events to LLM.", len(escalated), len(events)
        )
        user_prompt = _build_user_prompt(events, device_context, policy_context, escalated)

        try:
            llm_verdicts = await self._call_llm(user_prompt)
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "DecisionEngine: LLM call failed (%s) — defaulting to 'monitor'.", exc
            )
            return verdicts  # Return safe defaults

        # Merge LLM verdicts into the result list
        for item in llm_verdicts:
            idx = item.event_index
            if 0 <= idx < len(verdicts):
                verdicts[idx] = item

        return verdicts

    async def close(self) -> None:
        await self._client.close()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _call_llm(self, user_prompt: str) -> list[VerdictItem]:
        """Send the prompt to Groq and parse the JSON response."""
        response = await self._client.chat.completions.create(
            model=settings.groq_model,
            messages=[
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            max_tokens=1024,
            response_format={"type": "json_object"},
        )

        raw_content: str = response.choices[0].message.content.strip()

        # Strip accidental markdown fences (though json_object format rarely has them)
        if raw_content.startswith("```"):
            raw_content = raw_content.split("```")[1]
            if raw_content.startswith("json"):
                raw_content = raw_content[4:]

        try:
            parsed = json.loads(raw_content)
            if isinstance(parsed, dict) and "verdicts" in parsed:
                verdict_list = parsed["verdicts"]
            elif isinstance(parsed, list):
                verdict_list = parsed
            else:
                verdict_list = []
        except json.JSONDecodeError as exc:
            logger.error(
                "DecisionEngine: failed to parse LLM JSON — %s\nRaw: %r", exc, raw_content[:500]
            )
            return []

        results: list[VerdictItem] = []
        for item in verdict_list:
            try:
                results.append(VerdictItem(**item))
            except Exception as exc:  # noqa: BLE001
                logger.warning("DecisionEngine: skipping malformed verdict item — %s", exc)

        return results


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_engine_instance: DecisionEngine | None = None


def get_decision_engine() -> DecisionEngine:
    """Return the global DecisionEngine instance."""
    global _engine_instance  # noqa: PLW0603
    if _engine_instance is None:
        _engine_instance = DecisionEngine()
    return _engine_instance

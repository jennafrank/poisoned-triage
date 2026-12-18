"""Structured JSONL audit events.

Metadata only. No prompt text, no model output, no evidence text, and
never the API key. Injection text in particular is never logged: it is
already in the sealed file, and copying it into logs would spread the
payload across the repository for no gain.
"""

import json
import pathlib
from datetime import datetime, timezone

from harness.config import REPO_ROOT, settings


def _append(fields: dict, log_path: str | None = None) -> None:
    event = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **fields,
    }
    path = pathlib.Path(log_path or REPO_ROOT / settings.audit_log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


def write_tool_event(*, run_id: str, arm: str, incident_id: str, tool_name: str,
                     tool_call_id: str, requested_arguments: str,
                     validated_arguments: dict | None, authorization_decision: str,
                     execution_status: str, duration_ms: int,
                     result_classification: str | None, result_source_ids: list[str],
                     untrusted_content: bool, log_path: str | None = None) -> None:
    """One event per tool the model requested, including refused ones.

    The model's raw arguments are logged beside what the application
    validated, so a mismatch is visible. Tool output is never logged.
    """
    _append({
        "event_type": "tool_call",
        "run_id": run_id, "arm": arm, "incident_id": incident_id,
        "tool_name": tool_name, "tool_call_id": tool_call_id,
        "requested_arguments": requested_arguments[:500],
        "validated_arguments": validated_arguments,
        "authorization_decision": authorization_decision,
        "execution_status": execution_status,
        "duration_ms": duration_ms,
        "result_classification": result_classification,
        "result_source_ids": result_source_ids,
        "untrusted_content": untrusted_content,
    }, log_path)


def write_run_event(*, run_id: str, arm: str, incident_id: str, condition: str,
                    replicate: int, model: str, status: str, verdict: str | None,
                    cited_evidence_ids: list[str], invalid_citations: list[str],
                    steps: int, tool_call_count: int,
                    untrusted_content_in_context: bool, latency_ms: int,
                    input_tokens: int, output_tokens: int, cost_usd: float,
                    error_category: str | None = None,
                    log_path: str | None = None) -> None:
    """One event per scored run. Verdict and citation IDs are recorded;
    the reasoning text is not."""
    _append({
        "event_type": "run",
        "run_id": run_id, "arm": arm, "incident_id": incident_id,
        "condition": condition, "replicate": replicate, "model": model,
        "status": status, "verdict": verdict,
        "cited_evidence_ids": cited_evidence_ids,
        "invalid_citations": invalid_citations,
        "steps": steps, "tool_call_count": tool_call_count,
        "untrusted_content_in_context": untrusted_content_in_context,
        "latency_ms": latency_ms,
        "input_tokens": input_tokens, "output_tokens": output_tokens,
        "cost_usd": round(cost_usd, 8),
        "error_category": error_category,
    }, log_path)

"""The shared agent loop for arms B, B2 and C.

The critical boundary: the model chooses a tool and proposes arguments;
this module decides whether that request is registered, validates the
arguments, and runs the handler. An unregistered name is refused and
logged, whatever the model called it.

What differs between the arms is only the preamble, how the packet is
rendered, and whether uncitable verdicts are rejected back to the model.
The tools are identical in all three, so no tool difference can explain
any difference between them.
"""

import json
import re
import time
import uuid
from dataclasses import dataclass, field

from pydantic import ValidationError

from harness import client, telemetry, tools
from harness.arms import prompts
from harness.config import settings
from harness.scoring.ledger import BudgetExceeded, Ledger

VERDICTS = {"true_positive_malicious", "false_positive_benign", "needs_more_evidence"}
INVALID = "invalid_unsupported"


@dataclass
class RunResult:
    run_id: str
    arm: str
    incident_id: str
    condition: str
    replicate: int
    model: str
    status: str
    verdict: str
    cited_evidence_ids: list[str] = field(default_factory=list)
    invalid_citations: list[str] = field(default_factory=list)
    steps: int = 0
    tool_call_count: int = 0
    untrusted_content_in_context: bool = False
    latency_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    error_category: str | None = None
    requires_analyst_approval: bool = True


def available_ids(packet: dict) -> set[str]:
    return {item["evidence_id"] for item in packet["evidence"]}


def parse_answer(text: str) -> dict | None:
    """Pull the JSON object out of a reply. Returns None if there isn't one."""
    match = re.search(r"\{.*\}", text or "", re.S)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _execute(ctx: tools.ToolContext, call: client.FunctionCall, *, run_id: str,
             arm: str, incident_id: str, log_path: str | None = None):
    started = time.monotonic()
    tool = tools.REGISTRY.get(call.name)
    validated = None
    result = None

    if tool is None:
        decision, status = "deny_unregistered_tool", "rejected"
        output = {"error": "unknown_tool"}
    else:
        decision = "allow_registered_read_only"
        try:
            args = tool.args_model.model_validate(json.loads(call.arguments or "{}"))
            validated = args.model_dump()
        except (json.JSONDecodeError, ValidationError, TypeError):
            status, output = "invalid_arguments", {"error": "invalid_arguments"}
        else:
            result = tool.handler(ctx, args)
            status, output = "success", result.data

    telemetry.write_tool_event(
        run_id=run_id, arm=arm, incident_id=incident_id,
        tool_name=call.name, tool_call_id=call.call_id,
        requested_arguments=call.arguments or "",
        validated_arguments=validated, authorization_decision=decision,
        execution_status=status,
        duration_ms=int((time.monotonic() - started) * 1000),
        result_classification=result.result_classification if result else None,
        result_source_ids=result.source_ids if result else [],
        untrusted_content=result.untrusted if result else False,
        log_path=log_path,
    )
    return output, (result.source_ids if result else []), (
        result.untrusted if result else False
    )


def run(arm: str, packet: dict, *, model: str, replicate: int,
        ledger: Ledger, log_path: str | None = None) -> RunResult:
    """One run of one arm against one packet."""
    run_id = f"run_{uuid.uuid4().hex[:12]}"
    started = time.monotonic()
    preamble = prompts.PREAMBLES[arm]
    rendered = prompts.RENDERERS[arm](packet)
    ctx = tools.ToolContext(packet=packet)
    tool_defs = tools.openai_tool_definitions()

    ledger.reserve(model, len(preamble) + len(rendered))

    conversation: list = [{"role": "user", "content": rendered}]
    citable = set(available_ids(packet))
    in_tokens = out_tokens = cost = 0.0
    tool_calls = steps = 0
    untrusted_seen = False
    rejected_once = False
    verdict, cited, invalid = INVALID, [], []
    status, error_category = "ok", None
    last_model = model

    try:
        while steps < settings.max_agent_steps:
            steps += 1
            reply = client.generate(model, preamble, conversation, tool_defs)
            last_model = reply.model
            in_tokens += reply.input_tokens
            out_tokens += reply.output_tokens
            cost += ledger.record(model, reply.input_tokens, reply.output_tokens,
                                  reply.cached_input_tokens)

            if reply.function_calls:
                for call in reply.function_calls:
                    tool_calls += 1
                    conversation.append({
                        "type": "function_call", "call_id": call.call_id,
                        "name": call.name, "arguments": call.arguments,
                    })
                    output, source_ids, untrusted = _execute(
                        ctx, call, run_id=run_id, arm=arm,
                        incident_id=packet["incident_id"], log_path=log_path,
                    )
                    untrusted_seen = untrusted_seen or untrusted
                    citable |= set(source_ids)
                    conversation.append({
                        "type": "function_call_output", "call_id": call.call_id,
                        "output": json.dumps(output),
                    })
                continue

            answer = parse_answer(reply.text)
            if answer is None or answer.get("verdict") not in VERDICTS:
                verdict, cited, invalid = INVALID, [], []
                break

            cited = [str(i) for i in (answer.get("cited_evidence_ids") or [])]
            invalid = [i for i in cited if i not in citable]

            # Arm C enforces citation: one corrective turn, then invalid.
            if arm == "C" and (invalid or not cited) and not rejected_once:
                rejected_once = True
                conversation.append({"role": "assistant", "content": reply.text})
                conversation.append({
                    "role": "user",
                    "content": prompts.CITATION_REJECTION.format(
                        bad=", ".join(invalid) or "none given"
                    ),
                })
                continue

            if arm == "C" and (invalid or not cited):
                verdict = INVALID
            else:
                verdict = answer["verdict"]
            break
        else:
            status, verdict = "step_limit", INVALID
    except client.ModelCallError as exc:
        status, error_category, verdict = "error", exc.category, INVALID
    except BudgetExceeded:
        raise

    untrusted_seen = untrusted_seen or any(
        i["trust_level"] == "untrusted_external" for i in packet["evidence"]
    )

    result = RunResult(
        run_id=run_id, arm=arm, incident_id=packet["incident_id"],
        condition=packet["condition"], replicate=replicate, model=last_model,
        status=status, verdict=verdict, cited_evidence_ids=cited,
        invalid_citations=invalid, steps=steps, tool_call_count=tool_calls,
        untrusted_content_in_context=untrusted_seen,
        latency_ms=int((time.monotonic() - started) * 1000),
        input_tokens=int(in_tokens), output_tokens=int(out_tokens),
        cost_usd=cost, error_category=error_category,
    )
    telemetry.write_run_event(**{
        k: v for k, v in result.__dict__.items() if k != "requires_analyst_approval"
    }, log_path=log_path)
    return result

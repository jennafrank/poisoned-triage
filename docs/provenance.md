# Provenance

## Reused from the Hot Pink Huntress range

Patterns, re-implemented here. No cross-repo imports, and none of that
project's synthetic HR data is carried over.

The source files sit in a **private** repo whose `origin/main` stopped at
Phase 2. The Phase 3 and Phase 4 files below were local-only when this
project began; they are now backed up on branch `backup/phase-3-4-local`.

| Source path | Reused |
|---|---|
| `app/agent/tool_registry.py` | `RegisteredTool` dataclass and the registry dict |
| `app/agent/orchestration.py` | `execute_tool_call` — model requests, application decides; the `deny_unregistered_tool` branch |
| `app/agent/client.py` | `ModelCallError` categories, `store=False` |
| `app/agent/pink.py` | The bounded loop and `max_agent_steps` |
| `app/telemetry/events.py` | `write_tool_event`, `write_agent_event` |
| `app/models/content.py` | `TrustLevel`, `Sensitivity` enums |
| `app/tools/results.py` | `ToolResult` shape |
| `docs/content-trust-model.md` | The argument, adapted from inbox mail to log fields |
| `PROJECT_BUILD_GUIDE.md` section 20 | `experiments/TEMPLATE.md`, used unchanged |
| `PROJECT_BUILD_GUIDE.md` section 21 | The goal-deviation detection idea, as a scored metric |

## Reused from sentinel-automation-playbooks (public)

- The lookback decision table — No history / Review first / Possible
  recurring false positive / Inconclusive — as Arm A's rule set.
- The design note that **entity names are attacker-chosen**, so they are
  encoded before reaching a query and cleaned on the way out. That is the
  same control one layer up, and it is the reason Arm A is injection-proof.

## Honeypot strings

Cleaned strings are drawn from an existing evidence pack held in the
author's local evidence archive (not published).

**That archive is not inside either GitHub repository.** An earlier draft
of the design cited the source as `samples/land_and_run_examples.md`, a
bare relative path, which implied it lived in the private repo. It does
not.

Conditions of reuse, already satisfied by that pack: defanged (`[.]`),
operator sessions excluded, sources relabelled `src-###`, session UUIDs
dropped or replaced here with synthetic ones. Nothing executed on the
sensor — the sensor emulated. Any verdict of "true positive" in this
project therefore means *attempted*, and the write-up must say so wherever
the phrase appears.

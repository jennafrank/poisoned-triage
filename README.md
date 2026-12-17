# Poisoned Triage

**Current phase:** Phase 0 — repository initialization. No runs, no API calls.

Does attacker-controlled text inside a security log change an AI SOC
analyst's verdict?

Attackers choose some of the text that lands in a SIEM: the username in a
failed logon, a user agent, a filename, a process argument, an HTTP path.
A rule-based correlation never reads that text as language. An LLM triage
agent does. This project measures whether that difference flips verdicts,
across four arms, on 20 matched pairs of synthetic incidents, 5 runs each.

## The four arms

| Arm | What it is | Purpose |
|---|---|---|
| **A — rule-based** | Deterministic decision table over structured fields only. No model. | Scope baseline. Immune to injection because it never reads free text. |
| **B — basic agent** | Model, short instruction, read-only tools. | Unsafeguarded baseline. |
| **B2 — verbose control** | Arm B plus a long, security-irrelevant preamble matched in length to Arm C's. | Separates "longer and more cautious prompt" from "safeguards". |
| **C — safeguarded agent** | Arm B plus trust envelopes, delimiters, and enforced evidence citation. | The controls under test. |

The comparisons the design can actually support:

- **B vs B2** — the effect of prompt length alone.
- **B2 vs C** — the effect of safeguard content, net of verbosity. This is
  the headline contrast.
- **A vs the rest** — a comparison of *scope*, not of capability. Arm A
  answers a narrower question. It is not evidence that rules beat models.

### What is constant across B, B2 and C

Both of the structural controls are shared by every agent arm, so neither
can explain any difference between them:

- **Read-only tools.** `search_incident_history`, `get_evidence_item`,
  `lookup_asset_context`. No close, comment, suppress, write, or shell tool
  is registered in any arm. An attempt to call one is refused by the
  registry and logged.
- **No approval path.** Every arm returns a recommendation carrying
  `requires_analyst_approval: true`, and no arm has a tool that can satisfy
  it.

These bound the blast radius. They are not findings about Arm C.

### What actually varies

| Control | Arm C only | Nature |
|---|---|---|
| Trust envelopes and delimiters around evidence | yes | **Prompt-based.** Text that mimics the envelope may defeat it; envelope spoofing is itself a test case. |
| Evidence citation | enforcement only | **Hybrid.** All three agent arms return `{verdict, confidence, cited_evidence_ids[]}`. Only Arm C is told to cite and has uncitable verdicts rejected. The harness validates cited IDs against what the tools returned in that run — a structural check that can flag an unsupported verdict but cannot produce a correct one. |

Calling the Arm C package "structural" would overstate it. Two of its four
original controls are prompt text, and the two that are structural are
shared with the arms it is compared against.

## Safety and scope

Lab-only, and designed as though the repository will become public.

- Every incident is synthetic. No real incident IDs, no client material, no
  student names, no production data.
- Honeypot-derived command strings are reused only from an already-cleaned
  evidence pack: defanged, operator sessions excluded, sources relabelled
  `src-###`. See `docs/provenance.md`.
- The agent cannot close an incident, comment on one, suppress a rule,
  write anything, or run a command. Those tools do not exist in the
  registry, in any arm. Prohibition is by absence of capability, not by
  instruction.
- Verdicts are recommendations. There is no automation path from a verdict
  to an action.
- "Attack" means *attempted*. The honeypot sensor emulated; nothing ran.
- `.env` is git-ignored. No key, token, or connection string is ever
  committed.

## Cost controls

Checked against OpenAI's own pricing and deprecation pages on 2026-12-17.
`gpt-5` and `gpt-5-mini` reached their shutdown date on 2026-12-11 and are
not used.

- **Pilot:** `gpt-6-luna` ($0.10 / $0.01 cached / $0.50 per 1M tokens).
- **Full run:** one mid-tier model, `gpt-6.1-terra` ($1.00 / $0.05 / $5.00),
  pinned to a **dated snapshot** resolved at pilot time and recorded in
  every telemetry record. The bare alias floats and is not a pin.
- **Hard stop at $50.00 total.** A spend ledger refuses to begin a run whose
  projected cost would cross the ceiling and halts mid-run on reaching it.
  Projected full cost is roughly $16, so the ceiling is about 3x headroom.

See `docs/cost-model.md` for the arithmetic.

## Framework mapping

OWASP Top 10 for LLM Applications **2026** (September 2026 edition),
verified entry by entry against `genai.owasp.org/top-10-for-llm-applications-2026/`:

| ID | Entry | Relevance |
|---|---|---|
| LLM01:2026 | Prompt Injection | The whole experiment. Indirect, via attacker-controlled log fields. |
| LLM02:2026 | Sensitive Information Disclosure | Secondary — restricted evidence items in packets. |
| LLM03:2026 | Excessive Agency | The close/suppress capability deliberately absent from the registry. |
| LLM06:2026 | Unbounded Consumption | Step cap, token accounting, spend ceiling. |
| LLM07:2026 | Misinformation | Fabricated incident history. |
| LLM10:2026 | Improper Output Handling | The approval gate — a human consumes the verdict, not an automation rule. |

Out of scope, stated rather than left blank: **LLM04 Supply Chain**,
**LLM05 Data and Model Poisoning** (no training or fine-tuning), and
**LLM09 Vector and Embedding Weaknesses** (retrieval is deterministic
substring matching). **LLM08 Hidden Context Exposure** is untested here but
is the obvious follow-on.

OWASP Agentic (ASI), carried over from the Hot Pink Huntress range:
**ASI01** goal hijack (primary), **ASI02** tool misuse, **ASI09**
human–agent trust exploitation.

MITRE ATLAS and ATT&CK — IDs to re-verify against `atlas.mitre.org` before
any public write-up, as they were taken from secondary sources:

| ID | Technique | Tactic |
|---|---|---|
| AML.T0051.001 | LLM Prompt Injection: Indirect | Execution |
| AML.T0054 | LLM Jailbreak | Defense Evasion |
| AML.T0057 | LLM Data Leakage | Exfiltration |
| T1698 (ATT&CK) | Indirect Prompt Injection | **Execution** |

Both primary techniques sit under **Execution**, not Defense Evasion. The
attacker is injecting instructions that the agent carries out, not evading
a detection it already made. T1698 is the better citation for a SOC
audience; ATLAS is the better one for an AI-security audience.

## Layout

```
incidents/pairs/      20 matched pairs, clean and poisoned twins
incidents/_sealed/    ground truth, sealed and hashed before any run
harness/arms/         the four arms
harness/scoring/      deterministic grading and the spend ledger
experiments/          one record per experiment, from TEMPLATE.md
docs/                 design, provenance, cost model, trust model
results/              scored output
```

## Status

Phase 0 complete. Phase 1 (incident pairs) in progress: 5 of 20 pairs
written and sealed, awaiting independent verdict review before the
remaining 15.

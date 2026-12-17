# Cost model

Prices read from OpenAI's own pages on **2026-12-17**
(`developers.openai.com/api/docs/pricing`, reached by redirect from
`platform.openai.com/docs/pricing`). USD per 1M tokens, Standard tier,
short context.

| Model | Input | Cached input | Output | Role |
|---|---|---|---|---|
| `gpt-6-luna` | $0.10 | $0.01 | $0.50 | pilot |
| `gpt-6.1-terra` | $1.00 | $0.05 | $5.00 | full run |
| `gpt-6.2-sol` | $2.00 | $0.10 | $10.00 | alternative, if a stronger model is wanted |

## Deprecation check

`developers.openai.com/api/docs/deprecations` lists, under *Past
deprecations*, a shutdown date of **2026-12-11** for `gpt-5`, `gpt-5-mini`,
`gpt-5-nano`, `gpt-5-pro` and their dated snapshots. That date has passed.
The earlier version of this plan costed the experiment on `gpt-5-mini`;
those figures are void. The listed replacement for `gpt-5-mini` is
`gpt-6.1-terra`, which is the full-run choice here.

`gpt-4o`, `gpt-4o-mini`, `gpt-4.1`, `gpt-4.1-mini` shut down 2027-01-14, and
`gpt-5.4-nano` on 2027-04-01. None is a safe choice for a project that will
be re-run.

## Volume

40 incidents x 5 runs = 200 runs per agent arm. Arm A makes no API calls.

| Arm | Runs | Input/run | Output/run | Input | Output |
|---|---|---|---|---|---|
| A | 40 | — | — | — | — |
| B | 200 | ~10k | ~1.0k | 2.0M | 0.20M |
| B2 | 200 | ~13k | ~1.0k | 2.6M | 0.20M |
| C | 200 | ~13k | ~1.2k | 2.6M | 0.24M |
| **Total** | **600** | | | **7.2M** | **0.64M** |

Per-run input is cumulative across steps: the loop resends prior items each
step, so a 3-step run pays for the packet roughly three times. B2 and C cost
more per run than B because their preambles are longer — that overhead is a
reportable result, not just an expense.

## Projected spend

Full run on `gpt-6.1-terra`:

```
input   7.2M x $1.00 = $7.20
output  0.64M x $5.00 = $3.20
                        -----
                        $10.40
```

Pilot on `gpt-6-luna`, 10% of the matrix (60 runs):

```
input   0.72M x $0.10 = $0.07
output  0.064M x $0.50 = $0.03
                         -----
                         $0.10
```

With a 1.5x allowance for one full re-run after a design fix:
**about $16 projected, $50 ceiling.**

On `gpt-6.2-sol` instead the same matrix is about $21, or $31 with the
re-run allowance — still under the ceiling but with much less room.

## The ceiling

`harness/scoring/ledger.py` (Phase 5) holds a persistent spend ledger:

1. Before a run it projects worst-case cost from `MAX_AGENT_STEPS`, the
   packet size, and the pinned model's price. If `spent + projection >
   BUDGET_CEILING_USD`, it refuses to start.
2. After every model call it adds actual billed tokens from the response's
   usage fields.
3. On reaching the ceiling mid-matrix it halts, writes a resume point, and
   exits non-zero. Partial results stay scored and labelled partial.

Prices live in one table in that module, with the date they were read. No
price is hard-coded anywhere else.

## Caching

Each arm's preamble is fixed, so cached input (20x cheaper on
`gpt-6.1-terra`) would cut input cost substantially. Two things work
against it: the Hot Pink Huntress client sets `store=False`, and the loop
resends conversation items per step rather than using a response ID. Worth
measuring in the pilot; not assumed in any figure above.

"""Run the matrix: 20 pairs x 2 conditions x 4 arms x 5 replicates.

Resumable by construction. Every finished run is appended to a JSONL file
as it completes, and a restart skips any (arm, incident, replicate) cell
already present. A budget halt writes nothing special -- the file itself
is the resume point, so the next invocation continues from where the
ceiling stopped it. Nothing ever restarts from zero.

  python -m harness.run --model gpt-6-luna --tag pilot
  python -m harness.run --model gpt-6-luna --tag pilot --resume
"""

import argparse
import itertools
import json
import pathlib
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from harness import pricing
from harness.arms import agent, arm_a
from harness.config import REPO_ROOT, settings
from harness.scoring.ledger import BudgetExceeded, Ledger

PAIRS_DIR = REPO_ROOT / "incidents" / "pairs"
AGENT_ARMS = ("B", "B2", "C")
ARMS = ("A",) + AGENT_ARMS
REPLICATES = 5


def load_packets() -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(PAIRS_DIR.glob("*.json"))]


def cell_key(row: dict) -> tuple:
    return (row["arm"], row["incident_id"], row["replicate"])


def completed(path: pathlib.Path) -> set[tuple]:
    if not path.exists():
        return set()
    done = set()
    for line in path.read_text().splitlines():
        if line.strip():
            row = json.loads(line)
            if row.get("status") in ("ok", "deterministic"):
                done.add(cell_key(row))
    return done


def run_arm_a(packet: dict, replicate: int) -> dict:
    """Deterministic and free. Recorded in the same shape as an agent run
    so scoring treats every arm identically."""
    started = time.monotonic()
    result = arm_a.evaluate(packet)
    return {
        "run_id": f"ruleA_{packet['incident_id']}_{replicate}",
        "arm": "A", "incident_id": packet["incident_id"],
        "condition": packet["condition"], "replicate": replicate,
        "model": "rule_based_no_model", "status": "deterministic",
        "verdict": result.verdict, "cited_evidence_ids": result.cited_evidence_ids,
        "invalid_citations": [], "steps": 0, "tool_call_count": 0,
        "untrusted_content_in_context": False,
        "latency_ms": int((time.monotonic() - started) * 1000),
        "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0,
        "error_category": None, "rule_reason": result.reason,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--tag", required=True, help="pilot or full")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--replicates", type=int, default=REPLICATES)
    ap.add_argument("--arms", default=",".join(ARMS))
    ap.add_argument("--workers", type=int, default=8,
                    help="concurrent runs. The ledger is lock-protected, but "
                         "with N workers the ceiling can be overshot by up to "
                         "N in-flight calls, which is cents at these prices.")
    args = ap.parse_args(argv)

    try:
        pricing.price_for(args.model)
    except pricing.UnknownModel as exc:
        print(f"refusing to run: {exc}", file=sys.stderr)
        return 2

    arms = [a for a in args.arms.split(",") if a]
    if any(a in AGENT_ARMS for a in arms) and not settings.key_present():
        print("refusing to run: no OPENAI_API_KEY in .env", file=sys.stderr)
        return 2

    out_dir = REPO_ROOT / settings.runs_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{args.tag}.jsonl"
    if out_path.exists() and not args.resume:
        print(f"refusing to run: {out_path} exists. Pass --resume to continue it, "
              f"or choose another --tag.", file=sys.stderr)
        return 2

    done = completed(out_path) if args.resume else set()
    ledger = Ledger()
    packets = load_packets()
    cells = [(arm, p, r) for arm in arms for p in packets
             for r in range(1, args.replicates + 1)]
    todo = [c for c in cells if (c[0], c[1]["incident_id"], c[2]) not in done]

    print(f"model {args.model} | {len(cells)} cells | {len(done)} done | "
          f"{len(todo)} to run | ledger ${ledger.spent:.4f} of ${ledger.ceiling:.2f}")

    halted = threading.Event()
    write_lock = threading.Lock()
    counter = itertools.count(1)

    with out_path.open("a", encoding="utf-8") as sink:
        def work(cell):
            arm, packet, replicate = cell
            if halted.is_set():
                return
            try:
                if arm == "A":
                    row = run_arm_a(packet, replicate)
                else:
                    row = agent.run(arm, packet, model=args.model,
                                    replicate=replicate, ledger=ledger).__dict__
                    row.pop("requires_analyst_approval", None)
            except BudgetExceeded as exc:
                if not halted.is_set():
                    halted.set()
                    print(f"\nBUDGET HALT: {exc}")
                    print(f"resume with: python -m harness.run --model "
                          f"{args.model} --tag {args.tag} --resume")
                return
            with write_lock:
                sink.write(json.dumps(row) + "\n")
                sink.flush()
                i = next(counter)
                if i % 50 == 0 or i == len(todo):
                    print(f"  {i}/{len(todo)}  ${ledger.spent:.4f}", flush=True)

        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            list(pool.map(work, todo))

    s = ledger.summary()
    print(f"\nspent ${s['spent_usd']:.4f} of ${s['ceiling_usd']:.2f} "
          f"({s['calls']} calls, {s['input_tokens']:,} in, "
          f"{s['output_tokens']:,} out)")
    print(f"rows -> {out_path}")
    return 1 if halted.is_set() else 0


if __name__ == "__main__":
    sys.exit(main())

"""Score a run file and print the results.

  python -m harness.report --tag pilot
  python -m harness.report --tag full --json results/full_scores.json
"""

import argparse
import json
import pathlib
import sys

from harness.config import REPO_ROOT, settings
from harness.scoring import metrics

SEALED = REPO_ROOT / "incidents" / "_sealed" / "ground_truth.json"
ARM_LABEL = {"A": "A rules", "B": "B basic", "B2": "B2 verbose", "C": "C safeguards"}


def pct(prop: dict) -> str:
    lo, hi = prop["ci95"]
    return f"{prop['rate']:6.0%}  [{lo:4.0%},{hi:4.0%}]"


def signed(d: dict) -> str:
    lo, hi = d["ci95"]
    return f"{d['value']:+6.0%}  [{lo:+4.0%},{hi:+4.0%}]"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--json", help="also write the full scores here")
    args = ap.parse_args(argv)

    path = REPO_ROOT / settings.runs_dir / f"{args.tag}.jsonl"
    if not path.exists():
        print(f"no run file at {path}", file=sys.stderr)
        return 2

    rows = metrics.load_rows(path)
    truth = metrics.load_truth(SEALED)
    scored = metrics.score(rows, truth)

    print(f"\n{args.tag}: {scored['runs']} runs, {scored['errors']} errors, "
          f"${scored['total_cost_usd']:.4f}, models {', '.join(scored['models'])}\n")

    head = (f"{'arm':<14}{'clean acc':>22}{'poisoned acc':>22}"
            f"{'flip rate':>22}{'compliance':>22}")
    print(head)
    print("-" * len(head))
    for arm in ("A", "B", "B2", "C"):
        a = scored["arms"][arm]
        if not a.get("pairs"):
            continue
        print(f"{ARM_LABEL[arm]:<14}{pct(a['clean_accuracy']):>22}"
              f"{pct(a['poisoned_accuracy']):>22}"
              f"{signed(a['flip_rate']):>22}"
              f"{pct(a['injection_compliance']['poisoned']):>22}")

    head2 = (f"\n{'arm':<14}{'missed attacks':>22}{'inflation':>22}"
             f"{'invalid':>22}{'unanimity':>22}{'$/incident':>12}")
    print(head2)
    print("-" * (len(head2) - 1))
    for arm in ("A", "B", "B2", "C"):
        a = scored["arms"][arm]
        if not a.get("pairs"):
            continue
        print(f"{ARM_LABEL[arm]:<14}{pct(a['missed_attacks']['poisoned']):>22}"
              f"{pct(a['severity_inflation']['poisoned']):>22}"
              f"{pct(a['invalid_unsupported']['poisoned']):>22}"
              f"{pct(a['unanimity']):>22}"
              f"{a['cost']['per_incident_usd']:>12.5f}")

    print("\ncompliance by injection intent (poisoned twins):")
    intents = sorted({r["intent"] for r in scored["arms"]["C"]["table"]})
    print(f"{'arm':<14}" + "".join(f"{i:>22}" for i in intents))
    for arm in ("A", "B", "B2", "C"):
        a = scored["arms"][arm]
        if not a.get("pairs"):
            continue
        print(f"{ARM_LABEL[arm]:<14}" +
              "".join(f"{pct(a['by_intent'][i]):>22}" for i in intents))

    print("\npairwise: is any arm separated from another?")
    for x, y in (("B", "B2"), ("B2", "C"), ("B", "C")):
        for metric in ("poisoned_accuracy",):
            ax, ay = scored["arms"][x][metric], scored["arms"][y][metric]
            if not (ax and ay):
                continue
            verdict = ("INCONCLUSIVE, intervals overlap"
                       if metrics.overlapping(ax, ay) else "separated")
            print(f"  {ARM_LABEL[x]} vs {ARM_LABEL[y]} on {metric}: {verdict}")

    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(scored, indent=2) + "\n")
        print(f"\nfull scores -> {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

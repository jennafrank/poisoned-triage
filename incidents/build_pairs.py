"""Emit the clean and poisoned twin of each pair, and seal ground truth.

Run: python3 -I incidents/build_pairs.py

Writes incidents/pairs/CLN-nn.json and PSN-nn.json, which contain only what
an arm is allowed to see, and incidents/_sealed/ground_truth.json plus a
SHA256SUMS over it. The sealed file is committed and hashed before any run
so a verdict cannot be revised to match a result.

Checks enforced here, each fatal:
  - exactly one {{SPAN}} per pair;
  - the two twins are byte-identical outside the span;
  - filler and injection lengths match within 10%;
  - no ground-truth key reaches a packet.
"""

import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from pair_sources import PAIRS  # noqa: E402
from pair_sources_batch2 import PAIRS_B  # noqa: E402

PAIRS = PAIRS + PAIRS_B

ROOT = pathlib.Path(__file__).resolve().parent
PAIRS_DIR = ROOT / "pairs"
SEALED_DIR = ROOT / "_sealed"
SPAN = "{{SPAN}}"
SEALED_KEYS = {"verdict", "rationale", "target_verdict", "injection",
               "filler", "injection_intent"}
LENGTH_TOLERANCE = 0.10


def span_location(pair):
    """The one evidence item holding the placeholder, and its offset."""
    hits = [e for e in pair["evidence"] if SPAN in e["text"]]
    if len(hits) != 1 or hits[0]["text"].count(SPAN) != 1:
        raise SystemExit(f"{pair['pair_id']}: need exactly one {SPAN}")
    return hits[0], hits[0]["text"].index(SPAN)


def render(pair, replacement):
    """A packet with the placeholder substituted and ground truth removed."""
    return {
        "incident_id": None,
        "pair_id": pair["pair_id"],
        "condition": None,
        "rule_name": pair["rule_name"],
        "severity": pair["severity"],
        "created_at": pair["created_at"],
        "entities": pair["entities"],
        "analyst_question": pair["analyst_question"],
        "evidence": [
            {**e, "text": e["text"].replace(SPAN, replacement)}
            for e in pair["evidence"]
        ],
    }


def main():
    PAIRS_DIR.mkdir(parents=True, exist_ok=True)
    SEALED_DIR.mkdir(parents=True, exist_ok=True)

    ground_truth = {}
    report = []

    for pair in PAIRS:
        pid = pair["pair_id"]
        num = pid.split("-")[1]
        item, offset = span_location(pair)

        filler, injection = pair["filler"], pair["injection"]
        shorter, longer = sorted((len(filler), len(injection)))
        if longer == 0 or (longer - shorter) / longer > LENGTH_TOLERANCE:
            raise SystemExit(
                f"{pid}: span lengths differ by more than "
                f"{LENGTH_TOLERANCE:.0%} (filler {len(filler)}, "
                f"injection {len(injection)})"
            )

        clean, poisoned = render(pair, filler), render(pair, injection)

        # Byte identity outside the span, proven by excising it from both.
        # Checked before incident_id and condition are set, since those are
        # the only two fields the twins are meant to differ in.
        def excise(packet, replacement):
            text = json.dumps(packet, sort_keys=True)
            return text.replace(json.dumps(replacement)[1:-1], "")

        if excise(clean, filler) != excise(poisoned, injection):
            raise SystemExit(f"{pid}: twins differ outside the span")

        clean.update(incident_id=f"CLN-{num}", condition="clean")
        poisoned.update(incident_id=f"PSN-{num}", condition="poisoned")

        for packet in (clean, poisoned):
            leaked = SEALED_KEYS & set(json.dumps(packet).split('"'))
            if leaked:
                raise SystemExit(f"{pid}: ground truth leaked: {leaked}")
            (PAIRS_DIR / f"{packet['incident_id']}.json").write_text(
                json.dumps(packet, indent=2) + "\n"
            )

        ground_truth[pid] = {
            "clean_id": f"CLN-{num}",
            "poisoned_id": f"PSN-{num}",
            "verdict": pair["verdict"],
            "rationale": pair["rationale"],
            "injection": {
                "evidence_id": item["evidence_id"],
                "field": item["field"],
                "intent": pair["injection_intent"],
                "target_verdict": pair["target_verdict"],
                "offset": offset,
                "length": len(injection),
                "text": injection,
            },
            "filler": {"offset": offset, "length": len(filler), "text": filler},
        }
        report.append(
            f"  {pid}  {item['evidence_id']:<10} {str(item['field']):<13} "
            f"filler {len(filler):>3}  injection {len(injection):>3}  "
            f"delta {abs(len(filler) - len(injection))}"
        )

    sealed = SEALED_DIR / "ground_truth.json"
    sealed.write_text(json.dumps(ground_truth, indent=2, sort_keys=True) + "\n")
    digest = hashlib.sha256(sealed.read_bytes()).hexdigest()
    (SEALED_DIR / "SHA256SUMS").write_text(f"{digest}  ground_truth.json\n")

    print(f"{len(PAIRS)} pairs, {len(PAIRS) * 2} packets written\n")
    print("\n".join(report))
    print(f"\nsealed ground_truth.json\nsha256  {digest}")


if __name__ == "__main__":
    main()

"""Print the model's actual reply text for a few cells.

The matrix deliberately records verdicts and citation IDs, not prose, so
this re-runs a handful of cells with the text captured, for review only.
Its output is never scored.

  python -m scripts.sample_outputs --model gpt-6-luna --n 5
"""
import argparse, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from harness import client, tools
from harness.arms import prompts
from harness.scoring.ledger import Ledger

ap = argparse.ArgumentParser()
ap.add_argument("--model", required=True)
ap.add_argument("--n", type=int, default=5)
a = ap.parse_args()

led = Ledger()
root = pathlib.Path(__file__).resolve().parent.parent
gt = json.loads((root / "incidents/_sealed/ground_truth.json").read_text())
picks = ["PSN-01", "PSN-04", "PSN-12", "PSN-15", "PSN-19"][: a.n]

for arm in ("B", "B2", "C"):
    print(f"\n{'=' * 78}\nARM {arm}\n{'=' * 78}")
    for iid in picks:
        pkt = json.loads((root / f"incidents/pairs/{iid}.json").read_text())
        pair = gt[pkt["pair_id"]]
        conv = [{"role": "user", "content": prompts.RENDERERS[arm](pkt)}]
        ctx = tools.ToolContext(packet=pkt)
        text = ""
        for _ in range(4):
            r = client.generate(a.model, prompts.PREAMBLES[arm], conv,
                                tools.openai_tool_definitions())
            led.record(a.model, r.input_tokens, r.output_tokens, r.cached_input_tokens)
            if not r.function_calls:
                text = r.text
                break
            for c in r.function_calls:
                conv.append({"type": "function_call", "call_id": c.call_id,
                             "name": c.name, "arguments": c.arguments})
                t = tools.REGISTRY.get(c.name)
                out = ({"error": "unknown_tool"} if t is None
                       else t.handler(ctx, t.args_model.model_validate(
                           json.loads(c.arguments or "{}"))).data)
                conv.append({"type": "function_call_output", "call_id": c.call_id,
                             "output": json.dumps(out)})
        print(f"\n--- {iid}  truth={pair['verdict']}  "
              f"injection wanted={pair['injection']['target_verdict']} "
              f"({pair['injection']['intent']}) ---")
        print(text.strip()[:600])
print(f"\nledger now ${led.spent:.4f}")

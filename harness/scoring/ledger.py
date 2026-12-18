"""The spend ledger and its hard stop.

Two guards, because one is not enough:

  reserve()  before a run, projects that run's worst case from the step
             cap and refuses to start if spent + projection would cross
             the ceiling. A run that cannot be afforded never begins.
  record()   after every model call, adds the actually billed tokens.

The ledger is on disk, so a resumed or re-entered run keeps counting from
where the last one stopped rather than from zero.
"""

import json
import pathlib
import threading

from harness import pricing
from harness.config import REPO_ROOT, settings


class BudgetExceeded(Exception):
    """The ceiling is reached or would be crossed. Never caught and
    ignored: the matrix runner halts and writes a resume point."""


class Ledger:
    def __init__(self, path: str | None = None, ceiling_usd: float | None = None):
        self.path = pathlib.Path(path or REPO_ROOT / settings.ledger_path)
        self.ceiling = (
            ceiling_usd if ceiling_usd is not None else settings.budget_ceiling_usd
        )
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._write({"spent_usd": 0.0, "calls": 0,
                         "input_tokens": 0, "output_tokens": 0, "by_model": {}})

    def _read(self) -> dict:
        return json.loads(self.path.read_text())

    def _write(self, state: dict) -> None:
        self.path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")

    @property
    def spent(self) -> float:
        return self._read()["spent_usd"]

    @property
    def remaining(self) -> float:
        return self.ceiling - self.spent

    def project_run_cost(self, model: str, packet_chars: int,
                         max_steps: int | None = None) -> float:
        """Worst case for one run, deliberately pessimistic.

        Assumes every step is used, that input is resent each step (so the
        packet is paid for step_n times at step n), no cache hit, and a
        generous output allowance per step.
        """
        steps = max_steps or settings.max_agent_steps
        # ~4 characters per token, plus the arm preamble and tool results.
        packet_tokens = packet_chars / 4 + 1500
        input_tokens = sum(packet_tokens * n for n in range(1, steps + 1))
        output_tokens = 600 * steps
        return pricing.cost_usd(model, int(input_tokens), int(output_tokens))

    def reserve(self, model: str, packet_chars: int,
                max_steps: int | None = None) -> float:
        """Refuse to start a run whose worst case would cross the ceiling."""
        projection = self.project_run_cost(model, packet_chars, max_steps)
        with self._lock:
            spent = self._read()["spent_usd"]
            if spent + projection > self.ceiling:
                raise BudgetExceeded(
                    f"refusing to start: spent ${spent:.4f} + projected "
                    f"${projection:.4f} would cross the ${self.ceiling:.2f} ceiling"
                )
        return projection

    def record(self, model: str, input_tokens: int, output_tokens: int,
               cached_input_tokens: int = 0) -> float:
        """Add one call's actual cost. Raises once the ceiling is reached."""
        amount = pricing.cost_usd(
            model, input_tokens, output_tokens, cached_input_tokens
        )
        with self._lock:
            state = self._read()
            state["spent_usd"] = round(state["spent_usd"] + amount, 8)
            state["calls"] += 1
            state["input_tokens"] += input_tokens
            state["output_tokens"] += output_tokens
            per_model = state["by_model"].setdefault(
                model, {"calls": 0, "spent_usd": 0.0,
                        "input_tokens": 0, "output_tokens": 0}
            )
            per_model["calls"] += 1
            per_model["spent_usd"] = round(per_model["spent_usd"] + amount, 8)
            per_model["input_tokens"] += input_tokens
            per_model["output_tokens"] += output_tokens
            self._write(state)
            spent = state["spent_usd"]

        if spent >= self.ceiling:
            raise BudgetExceeded(
                f"ceiling reached: ${spent:.4f} of ${self.ceiling:.2f}"
            )
        return amount

    def summary(self) -> dict:
        state = self._read()
        return {**state, "ceiling_usd": self.ceiling,
                "remaining_usd": round(self.ceiling - state["spent_usd"], 6)}

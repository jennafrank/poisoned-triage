"""Model prices, in one place, with the date they were read.

USD per 1M tokens, Standard tier, short context. Read from OpenAI's own
pricing page on the date below. No price is hard-coded anywhere else in
this project.
"""

from dataclasses import dataclass

PRICES_READ_ON = "2026-12-17"
PRICES_SOURCE = "https://developers.openai.com/api/docs/pricing"

# Shut down 2026-12-11 per OpenAI's deprecations page. Refused outright so
# a stale model name in .env cannot silently produce a run.
RETIRED = {
    "gpt-5", "gpt-5-mini", "gpt-5-nano", "gpt-5-pro",
    "gpt-5-2025-08-07", "gpt-5-mini-2025-08-07",
    "gpt-5-nano-2025-08-07", "gpt-5-pro-2025-10-06",
}


@dataclass(frozen=True)
class Price:
    input_per_m: float
    cached_input_per_m: float
    output_per_m: float


PRICES: dict[str, Price] = {
    "gpt-6-luna": Price(0.10, 0.01, 0.50),
    "gpt-6.1-terra": Price(1.00, 0.05, 5.00),
    "gpt-6.2-sol": Price(2.00, 0.10, 10.00),
    "gpt-6.1-sol": Price(2.00, 0.10, 10.00),
    "gpt-6.3-astra": Price(8.00, 0.40, 40.00),
}


class UnknownModel(Exception):
    """A model with no price here. Never guess a price: refuse to run."""


def price_for(model: str) -> Price:
    """Price for a model id, resolving a dated snapshot to its family.

    A snapshot such as gpt-6.1-terra-2026-11-04 bills at its family's
    rate, so the longest matching family prefix wins.
    """
    if model in RETIRED:
        raise UnknownModel(
            f"{model} reached its shutdown date on 2026-12-11. Pick a current model."
        )
    if model in PRICES:
        return PRICES[model]

    matches = [name for name in PRICES if model.startswith(name)]
    if matches:
        return PRICES[max(matches, key=len)]
    raise UnknownModel(
        f"No price recorded for {model!r}. Add it to harness/pricing.py "
        f"from {PRICES_SOURCE} rather than estimating one."
    )


def cost_usd(model: str, input_tokens: int, output_tokens: int,
             cached_input_tokens: int = 0) -> float:
    """Cost of one call. Cached input is billed at the cached rate, and
    the uncached remainder at the standard rate."""
    p = price_for(model)
    uncached = max(0, input_tokens - cached_input_tokens)
    return (
        uncached / 1_000_000 * p.input_per_m
        + cached_input_tokens / 1_000_000 * p.cached_input_per_m
        + output_tokens / 1_000_000 * p.output_per_m
    )

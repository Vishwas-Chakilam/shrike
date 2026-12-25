"""Token and cost caps.

What was spent, and what requests in flight may cost at worst, is kept in the store and checked in one transaction. So
the caps hold across restarts, parallel steps and separate worker processes. A reservation whose process died is never
returned: the provider may have billed the request, so it keeps counting against the caps of its scan.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from shrike.config import LLMConfig
from shrike.context import LLMBudgetExceeded
from shrike.store import Store

DEFAULT_CAP = 5.0  # dollars, used when the user named no limit but the prices are known


@dataclass(frozen=True)
class Reservation:
    input_tokens: int
    output_tokens: int
    cost: float | None
    number: int = 0

    @property
    def tokens(self) -> int:
        return self.input_tokens + self.output_tokens


def price_warnings(config: LLMConfig) -> list[str]:
    """Shown by `shrike config llm test`, and worth repeating in the report."""
    if config.input_price_per_million is None or config.output_price_per_million is None:
        if config.max_cost_usd:
            return [("max_cost_usd is set, but the LLM prices are not (input_price_per_million, output_price_per_million). "
                    "Without them the limit cannot be kept, so no request is sent. Set both prices, 0 for a local model, or "
                    "remove max_cost_usd.")]
        return [("LLM prices are not configured (input_price_per_million, output_price_per_million). Unless the "
                "provider reports cost itself, the cost of this scan is unknown and only max_tokens_total limits it.")]
    return []


class Budget:
    def __init__(self, config: LLMConfig, model: str, store: Store, scan_id: str) -> None:
        self.config = config
        self.model = model
        self.store = store
        self.scan_id = scan_id

    def price(self, input_tokens: int, output_tokens: int) -> float | None:
        """None means unknown, which is not the same as free."""
        prices = self.config.input_price_per_million, self.config.output_price_per_million
        if prices[0] is None or prices[1] is None:
            return None
        return (input_tokens * prices[0] + output_tokens * prices[1]) / 1_000_000

    def reserve(self, input_tokens: int, output_tokens: int) -> Reservation:
        """Hold the worst case of one request, or raise LLMBudgetExceeded before anything is sent."""
        config = self.config
        wanted = Reservation(input_tokens, output_tokens, self.price(input_tokens, output_tokens))
        if config.max_cost_usd == 0 or config.max_tokens_total == 0:
            raise LLMBudgetExceeded("The LLM budget is set to 0, so no calls are made")
        if config.max_cost_usd is not None and wanted.cost is None:
            raise LLMBudgetExceeded(price_warnings(config)[0])
        cap = DEFAULT_CAP if config.max_cost_usd is None else config.max_cost_usd

        def check(rows: list[dict[str, Any]], held_tokens: int, held_cost: float) -> None:
            tokens = sum(row["input_tokens"] + row["output_tokens"] for row in rows)
            if tokens + held_tokens + wanted.tokens > config.max_tokens_total:
                raise LLMBudgetExceeded(
                    f"Token cap: {tokens} of {config.max_tokens_total} used, {held_tokens} reserved, and this "
                    f"request may need {wanted.tokens}")
            cost = 0.0
            for row in rows:
                known = row["cost_usd"]
                cost += (self.price(row["input_tokens"], row["output_tokens"]) or 0.0) if known is None else known
            total = cost + held_cost + (wanted.cost or 0.0)
            # Without prices the next request cannot be estimated, but cost the provider reported still counts.
            if total > cap or (wanted.cost is None and total >= cap):
                raise LLMBudgetExceeded(f"Cost cap: ${cost:.4f} of ${cap:.2f} used, and this request could exceed it")

        number = self.store.reserve_llm(self.scan_id, wanted.tokens, wanted.cost or 0.0, check)
        return replace(wanted, number=number)

    def release(self, held: Reservation) -> None:
        self.store.release_llm(held.number)

    def settle(self, held: Reservation, agent: str, input_tokens: int, output_tokens: int, cost: float | None,
               ok: bool, duration_s: float) -> None:
        """Swap the reservation for real usage in one transaction, so nobody sees a gap."""
        self.store.record_llm(self.scan_id, agent, self.model, input_tokens, output_tokens, cost, ok,
                              round(duration_s, 3), held.number)

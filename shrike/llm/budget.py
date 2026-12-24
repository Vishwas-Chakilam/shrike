"""Token and cost caps.

What was spent is always read back from the store, so caps survive restarts. Requests in flight are reserved at
their worst case under a lock shared by every client in this process, so parallel steps cannot overshoot together.
Two separate worker processes on one scan do not see each other's reservations, only each other's finished calls.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

from shrike.config import LLMConfig
from shrike.context import LLMBudgetExceeded
from shrike.store import Store


@dataclass
class _Ledger:
    lock: threading.Lock = field(default_factory=threading.Lock)
    tokens: int = 0
    cost: float = 0.0


@dataclass(frozen=True)
class Reservation:
    input_tokens: int
    output_tokens: int
    cost: float | None

    @property
    def tokens(self) -> int:
        return self.input_tokens + self.output_tokens


_LEDGERS: dict[tuple[str, str], _Ledger] = {}
_LEDGERS_LOCK = threading.Lock()


def price_warnings(config: LLMConfig) -> list[str]:
    """Shown by `shrike config llm test`, and worth repeating in the report."""
    if config.input_price_per_million is None or config.output_price_per_million is None:
        return [("LLM prices are not configured (input_price_per_million, output_price_per_million). Unless the "
                "provider reports cost itself, the cost of this scan is unknown and only max_tokens_total limits it, "
                "not max_cost_usd.")]
    return []


class Budget:
    def __init__(self, config: LLMConfig, model: str, store: Store, scan_id: str) -> None:
        self.config = config
        self.model = model
        self.store = store
        self.scan_id = scan_id
        with _LEDGERS_LOCK:
            self._ledger = _LEDGERS.setdefault((str(store.path), scan_id), _Ledger())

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
        with self._ledger.lock:
            rows = self.store.llm_usage(self.scan_id)
            tokens = sum(row["input_tokens"] + row["output_tokens"] for row in rows)
            if tokens + self._ledger.tokens + wanted.tokens > config.max_tokens_total:
                raise LLMBudgetExceeded(
                    f"Token cap: {tokens} of {config.max_tokens_total} used, {self._ledger.tokens} reserved, and this "
                    f"request may need {wanted.tokens}")
            cost = 0.0
            for row in rows:
                known = row["cost_usd"]
                cost += (self.price(row["input_tokens"], row["output_tokens"]) or 0.0) if known is None else known
            total = cost + self._ledger.cost + (wanted.cost or 0.0)
            # Without prices the next request cannot be estimated, but cost the provider reported still counts.
            if total > config.max_cost_usd or (wanted.cost is None and total >= config.max_cost_usd):
                raise LLMBudgetExceeded(
                    f"Cost cap: ${cost:.4f} of ${config.max_cost_usd:.2f} used, and this request could exceed it")
            self._ledger.tokens += wanted.tokens
            self._ledger.cost += wanted.cost or 0.0
        return wanted

    def release(self, held: Reservation) -> None:
        with self._ledger.lock:
            self._release(held)

    def _release(self, held: Reservation) -> None:
        self._ledger.tokens -= held.tokens
        self._ledger.cost -= held.cost or 0.0

    def settle(self, held: Reservation, agent: str, input_tokens: int, output_tokens: int, cost: float | None,
               ok: bool, duration_s: float) -> None:
        """Swap the reservation for real usage in one locked step, so no other thread sees a gap."""
        with self._ledger.lock:
            try:
                self.store.record_llm(self.scan_id, agent, self.model, input_tokens, output_tokens, cost,
                                      ok, round(duration_s, 3))
            finally:
                self._release(held)

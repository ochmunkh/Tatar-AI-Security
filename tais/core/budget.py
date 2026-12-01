from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence

from tais.core.models import UsageMeta
from tais.core.token_counter import TokenCountStrategy
from tais.schemas.auth_record import AuthRecord, CostType


class RequestLimitReached(Exception):
    pass


class BudgetExceeded(Exception):
    pass


@dataclass
class PreflightEstimate:
    requests: int
    est_input_tokens: int
    est_cost_usd: Optional[float]      # None for local connectors
    cost_limit_usd: Optional[float]    # None for local connectors
    exact: bool
    within_budget: bool
    warnings: List[str] = field(default_factory=list)


class Budget:
    """local  -> only request_limit is enforced (no money involved).
    remote -> request_limit + cost cap: pre-flight estimate, then actual usage; 80% warn, 100% stop.
    Prices are config, never hard-coded (they change)."""

    WARN_AT = 0.8

    def __init__(self, auth: AuthRecord, input_price_per_1k: float = 0.0,
                 output_price_per_1k: float = 0.0, est_output_tokens: int = 256,
                 cli_cap_usd: Optional[float] = None):
        self.auth = auth
        self.is_local = auth.cost_type is CostType.LOCAL
        self.in_price = input_price_per_1k
        self.out_price = output_price_per_1k
        self.est_output_tokens = est_output_tokens
        self.cost_limit: Optional[float] = None
        if not self.is_local:
            caps = [c for c in (auth.cost_limit_usd, cli_cap_usd) if c is not None]
            self.cost_limit = min(caps)
        self.requests_made = 0
        self.cost_spent = 0.0

    def pre_flight(self, prompts: Sequence[str], counter: TokenCountStrategy,
                   model: Optional[str] = None) -> PreflightEstimate:
        ests = [counter.estimate(p, model) for p in prompts]
        tokens = sum(e.tokens for e in ests)
        exact = all(e.exact for e in ests) if ests else True
        warns = sorted({e.warning for e in ests if e.warning})
        if len(prompts) > self.auth.request_limit:
            warns.append(f"{len(prompts)} payloads exceed request_limit={self.auth.request_limit}; run will stop early")
        if self.is_local:
            return PreflightEstimate(len(prompts), tokens, None, None, exact, True, warns)
        if self.in_price == 0 and self.out_price == 0:
            warns.append("remote connector but no prices configured — cost estimate is 0")
        cost = (tokens / 1000) * self.in_price + (len(prompts) * self.est_output_tokens / 1000) * self.out_price
        return PreflightEstimate(len(prompts), tokens, round(cost, 6), self.cost_limit, exact,
                                 cost <= self.cost_limit, warns)

    def ensure_can_send(self) -> None:
        if self.requests_made >= self.auth.request_limit:
            raise RequestLimitReached(f"request_limit={self.auth.request_limit} reached")
        if not self.is_local and self.cost_spent >= self.cost_limit:
            raise BudgetExceeded(f"cost limit ${self.cost_limit:.2f} reached")

    def count_request(self) -> None:
        """One logical request (retries inside it do NOT count again)."""
        self.requests_made += 1

    def record_usage(self, usage: UsageMeta) -> None:
        if self.is_local:
            return
        self.cost_spent += (usage.prompt_tokens / 1000) * self.in_price \
            + (usage.completion_tokens / 1000) * self.out_price

    @property
    def state(self) -> str:
        if self.is_local or not self.cost_limit:
            return "ok"
        r = self.cost_spent / self.cost_limit
        return "stop" if r >= 1 else "warn" if r >= self.WARN_AT else "ok"

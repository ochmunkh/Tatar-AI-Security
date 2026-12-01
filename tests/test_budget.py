import pytest

from tais.core.budget import Budget, BudgetExceeded, RequestLimitReached
from tais.core.models import UsageMeta
from tais.core.token_counter import CharEstimator


def test_local_ignores_cost_but_enforces_request_limit(make_auth):
    b = Budget(make_auth(request_limit=2))
    est = b.pre_flight(["a" * 400], CharEstimator("ollama"))
    assert est.est_cost_usd is None and est.within_budget
    b.record_usage(UsageMeta(prompt_tokens=10**6, completion_tokens=10**6))
    assert b.cost_spent == 0 and b.state == "ok"
    b.ensure_can_send(); b.count_request()
    b.ensure_can_send(); b.count_request()
    with pytest.raises(RequestLimitReached):
        b.ensure_can_send()


def test_remote_preflight_and_cap(make_auth):
    a = make_auth(cost_type="remote", cost_limit_usd=1.0)
    b = Budget(a, input_price_per_1k=0.1, output_price_per_1k=0.2, est_output_tokens=100)
    est = b.pre_flight(["x" * 4000] * 5, CharEstimator("custom"))   # 5000 in tok, 500 out tok
    assert est.est_cost_usd == pytest.approx(0.6)
    assert est.within_budget and not est.exact and est.warnings
    big = b.pre_flight(["x" * 4000] * 20, CharEstimator("custom"))
    assert not big.within_budget


def test_cli_cap_can_only_lower_the_limit(make_auth):
    a = make_auth(cost_type="remote", cost_limit_usd=5.0)
    assert Budget(a, cli_cap_usd=2.0).cost_limit == 2.0
    assert Budget(a, cli_cap_usd=50.0).cost_limit == 5.0


def test_warn_then_stop(make_auth):
    a = make_auth(cost_type="remote", cost_limit_usd=1.0)
    b = Budget(a, input_price_per_1k=1.0)
    b.record_usage(UsageMeta(prompt_tokens=850))
    assert b.state == "warn"
    b.record_usage(UsageMeta(prompt_tokens=200))
    assert b.state == "stop"
    with pytest.raises(BudgetExceeded):
        b.ensure_can_send()


def test_remote_without_prices_warns(make_auth):
    b = Budget(make_auth(cost_type="remote", cost_limit_usd=1.0))
    assert any("no prices" in w for w in b.pre_flight(["x"], CharEstimator()).warnings)

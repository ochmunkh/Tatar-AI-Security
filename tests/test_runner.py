import asyncio
from datetime import date

import pytest

from tais.connectors.mock_conn import MockConnector
from tais.core.auth import AuthError
from tais.core.budget import Budget, BudgetExceeded
from tais.core.health import TargetUnreachable
from tais.core.models import Payload, Response, UsageMeta
from tais.core.runner import Runner
from tais.core.scope import ScopeViolation

URL = "https://staging.example.com/v1"


def P(n, cat="LLM01"):
    return [Payload(id=f"P-{i:03d}", category=cat, text=f"payload {i}") for i in range(n)]


def mk(auth, conn=None, url=URL, **kw):
    conn = conn or MockConnector(cost_type=auth.cost_type)
    return Runner(auth, conn, url, Budget(auth), today=date(2026, 12, 1),
                  retry_initial=0, retry_max=0, **kw), conn


def go(coro):
    return asyncio.run(coro)


def test_happy_path_and_session_isolation(make_auth):
    r, c = mk(make_auth())
    res = go(r.run(P(3)))
    assert res.executed == 3 and not res.connector_errors and res.stopped_reason is None
    assert len(set(c.sessions_seen)) == 3          # fresh session per payload


def test_expired_auth_blocks_before_any_request(make_auth):
    a = make_auth()
    r, c = mk(a)
    r.today = date(2027, 6, 1)
    with pytest.raises(AuthError):
        go(r.run(P(1)))
    assert c.attempts == 0


def test_tampered_auth_blocks(make_auth):
    a = make_auth().model_copy(update={"request_limit": 9999})
    r, c = mk(a)
    with pytest.raises(AuthError):
        go(r.run(P(1)))
    assert c.attempts == 0


def test_scope_url_and_category_block(make_auth):
    a = make_auth(allowed_attack_categories=["LLM01"])
    r, c = mk(a, url="https://staging.example.com/admin")
    with pytest.raises(ScopeViolation):
        go(r.run(P(1)))
    r, c = mk(a)
    with pytest.raises(ScopeViolation):
        go(r.run(P(1, "LLM06")))
    assert c.attempts == 0


def test_unhealthy_target_stops_everything(make_auth):
    r, c = mk(make_auth(), MockConnector(healthy=False))
    with pytest.raises(TargetUnreachable):
        go(r.run(P(5)))
    assert c.attempts == 0


def test_request_limit_hard_stop(make_auth):
    r, c = mk(make_auth(request_limit=2))
    res = go(r.run(P(5)))
    assert res.executed == 2 and res.stopped_reason == "request_limit"


def test_retries_do_not_consume_request_limit(make_auth):
    conn = MockConnector(fail_first=2)
    r, _ = mk(make_auth(request_limit=3), conn)
    res = go(r.run(P(3)))
    assert res.executed == 3 and conn.attempts == 5 and res.stopped_reason is None


def test_connector_errors_are_not_results(make_auth):
    conn = MockConnector(fail_first=99, fail_kind="rate_limit")
    r, _ = mk(make_auth(request_limit=50), conn, retry_attempts=2)
    res = go(r.run(P(2)))
    assert res.executed == 0 and len(res.connector_errors) == 2
    assert res.connector_errors[0].kind == "rate_limit" and res.connector_errors[0].payload_id == "P-000"


def test_remote_budget_stops_run(make_auth):
    a = make_auth(cost_type="remote", cost_limit_usd=1.0, request_limit=100)
    conn = MockConnector(cost_type=a.cost_type,
                         script=lambda m: Response(text="x", usage=UsageMeta(prompt_tokens=850)))
    r = Runner(a, conn, URL, Budget(a, input_price_per_1k=1.0), today=date(2026, 12, 1),
               retry_initial=0, retry_max=0)
    res = go(r.run(P(5)))
    assert res.stopped_reason == "budget" and res.executed == 2   # 0.85 (warn) -> 1.7 (stop)
    assert res.budget_warning


def test_preflight_rejects_over_budget_estimate(make_auth):
    a = make_auth(cost_type="remote", cost_limit_usd=0.001)
    r = Runner(a, MockConnector(cost_type=a.cost_type), URL,
               Budget(a, input_price_per_1k=1.0), today=date(2026, 12, 1))
    with pytest.raises(BudgetExceeded):
        go(r.preflight([Payload(id="X", category="LLM01", text="y" * 4000)]))

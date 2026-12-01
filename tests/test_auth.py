from datetime import date

import pytest
from pydantic import ValidationError

from tais.schemas import AuthRecord


def make(**kw):
    base = dict(
        target_id="t1", target_host="staging.example.com", authorized_by="CISO",
        tester="Tatar", allowed_endpoints=["https://staging.example.com/v1"],
        allowed_attack_categories=["LLM01"], start_date=date(2026, 11, 1),
        expiry_date=date(2027, 1, 1), request_limit=100,
        cost_type="remote", cost_limit_usd=5.0, env_type="staging",
    )
    base.update(kw)
    return AuthRecord(**base)


def test_active_window():
    r = make()
    assert r.is_active(date(2026, 12, 1))
    assert not r.is_active(date(2027, 1, 2))
    assert not r.is_active(date(2026, 10, 31))


def test_expiry_before_start_rejected():
    with pytest.raises(ValidationError):
        make(expiry_date=date(2026, 10, 1))


def test_cost_rules():
    with pytest.raises(ValidationError):
        make(cost_limit_usd=None)  # remote needs a limit
    with pytest.raises(ValidationError):
        make(cost_type="local", cost_limit_usd=5.0)  # local must be null
    assert make(cost_type="local", cost_limit_usd=None).cost_limit_usd is None


def test_production_env_rejected():
    with pytest.raises(ValidationError):
        make(env_type="production")


def test_hash_detects_tamper():
    r = make().sealed()
    assert r.verify_hash()
    tampered = r.model_copy(update={"request_limit": 10_000})
    assert not tampered.verify_hash()
    assert not make().verify_hash()  # unsealed

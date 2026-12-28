from datetime import date

import pytest

from tais.schemas import AuthRecord


@pytest.fixture
def make_auth():
    def _make(**kw):
        base = dict(
            target_id="t1", target_host="staging.example.com", authorized_by="CISO",
            tester="Tatar", allowed_endpoints=["https://staging.example.com/v1"],
            allowed_attack_categories=["LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM10"],
            start_date=date(2026, 11, 1), expiry_date=date(2027, 1, 1), request_limit=100,
            cost_type="local", cost_limit_usd=None, env_type="staging",
        )
        base.update(kw)
        return AuthRecord(**base).sealed()
    return _make


@pytest.fixture(autouse=True)
def _cwd_in_tmp(tmp_path, monkeypatch):
    """CLI defaults (tais-runs/, tais-reports/) are relative: never let a test write them into the project."""
    monkeypatch.chdir(tmp_path)


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch):
    """Tests must not depend on the network: every name resolves to a public documentation address."""
    import tais.core.scope as scope
    monkeypatch.setattr(scope, "default_resolver", lambda host: ["93.184.216.34"] if host not in ("localhost", "127.0.0.1") else ["127.0.0.1"])

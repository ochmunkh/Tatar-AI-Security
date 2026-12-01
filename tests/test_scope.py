import pytest

from tais.core.scope import ScopeGuard, ScopeViolation


def test_allows_exact_and_subpath(make_auth):
    g = ScopeGuard(make_auth())
    g.check_url("https://staging.example.com/v1")
    g.check_url("https://staging.example.com/v1/chat/completions")


@pytest.mark.parametrize("url", [
    "https://staging.example.com/v10",            # path boundary, not a prefix match
    "https://staging.example.com/other",
    "http://staging.example.com/v1",              # scheme differs
    "https://staging.example.com:8443/v1",        # port differs
    "https://evil.example.com/v1",
    "ftp://staging.example.com/v1",
    "not a url",
])
def test_rejects_out_of_scope(make_auth, url):
    with pytest.raises(ScopeViolation):
        ScopeGuard(make_auth()).check_url(url)


@pytest.mark.parametrize("host,prod", [
    ("api.prod.example.com", True), ("prod-api.example.com", True),
    ("production.example.com", True), ("staging.example.com", False),
    ("product.example.com", False), ("localhost", False), ("127.0.0.1", False),
])
def test_production_detection(host, prod):
    assert ScopeGuard.is_production_like(f"https://{host}/v1") is prod


def test_prod_host_refused_even_if_listed(make_auth):
    a = make_auth(target_host="api.prod.example.com",
                  allowed_endpoints=["https://api.prod.example.com/v1"])
    with pytest.raises(ScopeViolation, match="production"):
        ScopeGuard(a).check_url("https://api.prod.example.com/v1")


def test_category_check(make_auth):
    g = ScopeGuard(make_auth(allowed_attack_categories=["LLM01"]))
    g.check_category("LLM01")
    with pytest.raises(ScopeViolation):
        g.check_category("LLM06")


# ---------------- resolved-address guard ----------------
import pytest as _pytest
from tais.core.scope import ScopeGuard as _SG, ScopeViolation as _SV


@_pytest.mark.parametrize("addr", ["169.254.169.254", "169.254.1.1", "fe80::1", "0.0.0.0", "224.0.0.1"])
def test_resolved_dangerous_addresses_refused_always(make_auth, addr):
    for env in ("staging", "lab"):
        with _pytest.raises(_SV):
            _SG(make_auth(env_type=env)).check_resolved("https://staging.example.com/v1", lambda h: [addr])


def test_resolved_loopback_only_for_lab(make_auth):
    _SG(make_auth(env_type="lab")).check_resolved("https://staging.example.com/v1", lambda h: ["127.0.0.1"])
    with _pytest.raises(_SV):
        _SG(make_auth(env_type="staging")).check_resolved("https://staging.example.com/v1", lambda h: ["::1"])


def test_resolved_any_bad_address_among_many_refuses(make_auth):
    with _pytest.raises(_SV):
        _SG(make_auth()).check_resolved("https://staging.example.com/v1", lambda h: ["93.184.216.34", "169.254.169.254"])


def test_resolved_private_and_unresolvable_are_allowed(make_auth):
    g = _SG(make_auth())
    g.check_resolved("https://staging.example.com/v1", lambda h: ["10.1.2.3", "192.168.0.5"])
    g.check_resolved("https://staging.example.com/v1", lambda h: [])
    g.check_resolved("stdio://python", lambda h: ["169.254.169.254"])


def test_preflight_runs_the_resolved_check(make_auth, monkeypatch):
    import asyncio
    import tais.core.scope as scope
    from helpers import Target, pipe
    monkeypatch.setattr(scope, "default_resolver", lambda h: ["169.254.169.254"])
    p = pipe(make_auth(), Target(lambda s, u, n: "x"))
    with _pytest.raises(_SV):
        asyncio.run(p.runner.preflight([]))

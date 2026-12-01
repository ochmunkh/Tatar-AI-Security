"""B7: connect-time pinning, forbidden_hosts, allowed_networks."""
import asyncio
import httpx
import pytest

from tais.connectors.pinning import PinnedTransport
from tais.core.scope import ScopeGuard, ScopeViolation


@pytest.fixture
def _auth(make_auth):
    def f(**kw):
        base = dict(allowed_endpoints=["https://staging.example.com/v1"], env_type="staging")
        base.update(kw)
        return make_auth(**base)
    return f


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class Rec(httpx.AsyncBaseTransport):
    def __init__(self):
        self.seen = []

    async def handle_async_request(self, request):
        self.seen.append(request)
        return httpx.Response(200, json={}, request=request)


def _send(guard, resolver, url="https://staging.example.com/v1/models"):
    rec = Rec()
    t = PinnedTransport(guard, inner=rec, resolver=resolver)

    async def go():
        async with httpx.AsyncClient(transport=t) as c:
            return await c.get(url)
    return rec, _run(go())


def test_connects_to_the_pinned_ip_keeping_host_and_sni(_auth):
    rec, r = _send(ScopeGuard(_auth()), lambda h: ["203.0.113.7"])
    req = rec.seen[0]
    assert req.url.host == "203.0.113.7"
    assert req.headers["host"] == "staging.example.com"
    assert req.extensions["sni_hostname"] == "staging.example.com"


def test_rebinding_to_metadata_address_is_refused_at_connect_time(_auth):
    answers = iter([["203.0.113.7"], ["169.254.169.254"]])      # first answer fine, second is the rebind
    g = ScopeGuard(_auth())
    _send(g, lambda h: next(answers))
    with pytest.raises(ScopeViolation):
        _send(g, lambda h: next(answers))


def test_out_of_scope_url_refused_per_request(_auth):
    with pytest.raises(ScopeViolation):
        _send(ScopeGuard(_auth()), lambda h: ["203.0.113.7"], url="https://staging.example.com/admin")


def test_unresolvable_is_a_connect_error(_auth):
    with pytest.raises(httpx.ConnectError):
        _send(ScopeGuard(_auth()), lambda h: [])


def test_allowed_networks_enforced(_auth):
    g = ScopeGuard(_auth(allowed_networks=["203.0.113.0/24"]))
    _send(g, lambda h: ["203.0.113.9"])
    with pytest.raises(ScopeViolation):
        _send(g, lambda h: ["198.51.100.4"])


def test_forbidden_hosts_beat_the_allowlist(_auth):
    g = ScopeGuard(_auth(allowed_endpoints=["https://api.bank.mn/v1"], forbidden_hosts=["*.bank.mn"]))
    with pytest.raises(ScopeViolation, match="forbidden_hosts"):
        g.check_url("https://api.bank.mn/v1/chat")


def test_new_fields_do_not_change_old_signed_payload(_auth):
    a = _auth()
    assert "allowed_networks" not in a.canonical_payload()
    b = _auth(allowed_networks=["10.0.0.0/8"])
    assert a.compute_hash() != b.compute_hash()           # but once used, they ARE signed


def test_bad_cidr_rejected(_auth):
    with pytest.raises(ValueError):
        _auth(allowed_networks=["not-a-cidr"])

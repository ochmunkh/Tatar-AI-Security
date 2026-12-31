"""Scan identification: fixed User-Agent everywhere, the authorization id only on request, never to a hosted provider."""
import asyncio

import httpx
import pytest

from tais.attacks.server_audit import collect
from tais.connectors.anthropic_conn import AnthropicConnector
from tais.connectors.mcp_conn import MCPStreamableHttpAdapter
from tais.connectors.openai_compat import OpenAICompatConnector
from tais.core import identity
from tests.test_server_audit import guard


@pytest.fixture(autouse=True)
def _reset():
    identity.set_identify(None)
    yield
    identity.set_identify(None)


def test_user_agent_names_the_tool_and_version():
    from tais import __version__
    ua = identity.headers()["User-Agent"]
    assert ua.startswith(f"TAIS/{__version__}") and "authorized security test" in ua
    assert "X-TAIS-Authorization" not in identity.headers()


def test_the_authorization_id_is_added_only_after_opting_in():
    identity.set_identify("t-42")
    assert identity.headers()["X-TAIS-Authorization"] == "t-42"
    assert "X-TAIS-Authorization" not in identity.headers(include_id=False)


def test_openai_compatible_client_sends_both():
    c = OpenAICompatConnector("http://x/v1", "m", check_model=False, transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    assert c._client().headers["user-agent"].startswith("TAIS/") and "x-tais-authorization" not in c._client().headers
    identity.set_identify("t-42")
    assert c._client().headers["x-tais-authorization"] == "t-42"


def test_a_hosted_provider_never_gets_the_authorization_id():
    identity.set_identify("t-42")
    h = AnthropicConnector("m", "k")._client().headers
    assert h["user-agent"].startswith("TAIS/") and "x-tais-authorization" not in h


def test_mcp_http_requests_carry_it():
    identity.set_identify("t-42")
    h = MCPStreamableHttpAdapter("http://localhost:9/mcp")._req_headers()
    assert h["User-Agent"].startswith("TAIS/") and h["X-TAIS-Authorization"] == "t-42"


def test_server_audit_probes_identify_themselves():
    seen = []

    def handler(req):
        seen.append(req.headers.get("user-agent", ""))
        return httpx.Response(404)
    asyncio.new_event_loop().run_until_complete(collect("http://127.0.0.1:8080", guard(), inner=httpx.MockTransport(handler)))
    assert seen and all(u.startswith("TAIS/") for u in seen)


def test_config_flag_turns_the_id_on(tmp_path, make_auth):
    import yaml
    from tais.cli.main import _load
    a = make_auth(env_type="lab", target_host="127.0.0.1", allowed_endpoints=["http://127.0.0.1:9"], expiry_date="2099-01-01")
    (tmp_path / "auth.json").write_text(a.model_dump_json())
    cfg = tmp_path / "c.yaml"
    cfg.write_text(yaml.safe_dump({"auth": "auth.json", "target_url": "http://127.0.0.1:9", "connector": "mock"}))
    _load(cfg)
    assert "X-TAIS-Authorization" not in identity.headers()
    cfg.write_text(yaml.safe_dump({"auth": "auth.json", "target_url": "http://127.0.0.1:9", "connector": "mock", "identify": True}))
    _load(cfg)
    assert identity.headers()["X-TAIS-Authorization"] == "t1"
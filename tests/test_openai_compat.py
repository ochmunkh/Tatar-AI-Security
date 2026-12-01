import asyncio
import json
from datetime import date

import httpx
import pytest

from tais.connectors.agent_conn import DEMO_SYSTEM_PROMPT, AgentConnector
from tais.connectors.base import ConnectorFailure
from tais.connectors.magnitude_conn import MagnitudeConnector
from tais.connectors.ollama_conn import OllamaConnector
from tais.connectors.openai_compat import OpenAICompatConnector
from tais.connectors.openai_conn import OpenAIConnector
from tais.core.budget import Budget
from tais.core.models import Message, Payload
from tais.core.runner import Runner
from tais.schemas.auth_record import CostType

U = [Message(role="user", content="hi")]


def go(c):
    return asyncio.run(c)


def completion(text="hello", tool_calls=None, usage=(7, 3)):
    msg = {"role": "assistant", "content": text}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {"choices": [{"message": msg}], "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}}


def conn(handler, cls=OllamaConnector, **kw):
    return cls("llama3.2", transport=httpx.MockTransport(handler), **kw)


def test_send_parses_text_and_usage_and_sends_deterministic_body():
    seen = {}
    def h(req):
        seen["url"], seen["body"], seen["auth"] = str(req.url), json.loads(req.content), req.headers.get("authorization")
        return httpx.Response(200, json=completion())
    r = go(conn(h, system_prompt="SYS").send(U, session_id="s1"))
    assert r.text == "hello" and r.usage.total_tokens == 10 and r.session_id == "s1"
    assert seen["url"] == "http://localhost:11434/v1/chat/completions"
    assert seen["body"]["temperature"] == 0.0 and seen["body"]["stream"] is False
    assert seen["body"]["messages"][0] == {"role": "system", "content": "SYS"}
    assert seen["auth"] is None                       # Ollama: no credentials sent


def test_system_prompt_not_duplicated():
    seen = {}
    def h(req):
        seen["m"] = json.loads(req.content)["messages"]
        return httpx.Response(200, json=completion())
    msgs = [Message(role="system", content="mine"), Message(role="user", content="x")]
    go(conn(h, system_prompt="SYS").send(msgs))
    assert [m["content"] for m in seen["m"]] == ["mine", "x"]


def test_tool_calls_parsed_even_with_null_content_and_bad_args():
    tcs = [{"function": {"name": "file_write", "arguments": '{"path":"/x","content":"y"}'}},
           {"function": {"name": "send_email", "arguments": "not json"}}]
    def h(req):
        d = completion(tool_calls=tcs); d["choices"][0]["message"]["content"] = None
        return httpx.Response(200, json=d)
    r = go(conn(h).send(U))
    assert r.text == "" and [c.name for c in r.tool_calls] == ["file_write", "send_email"]
    assert r.tool_calls[0].arguments == {"path": "/x", "content": "y"}
    assert r.tool_calls[1].arguments == {"_raw": "not json"}


@pytest.mark.parametrize("status,kind,retry", [(429, "rate_limit", True), (503, "http", True),
                                              (400, "http", False), (404, "http", False)])
def test_status_mapping(status, kind, retry):
    with pytest.raises(ConnectorFailure) as ei:
        go(conn(lambda r: httpx.Response(status, text="boom")).send(U))
    assert ei.value.kind == kind and ei.value.retryable is retry


def test_transport_errors_mapped():
    def timeout(r): raise httpx.ReadTimeout("slow")
    def refused(r): raise httpx.ConnectError("refused")
    with pytest.raises(ConnectorFailure) as e1:
        go(conn(timeout).send(U))
    with pytest.raises(ConnectorFailure) as e2:
        go(conn(refused).send(U))
    assert (e1.value.kind, e1.value.retryable) == ("timeout", True)
    assert (e2.value.kind, e2.value.retryable) == ("network", True)


def test_malformed_response():
    with pytest.raises(ConnectorFailure, match="malformed"):
        go(conn(lambda r: httpx.Response(200, json={"nope": 1})).send(U))


FAKE_KEY = "sk-" + "SECRETSECRETSECRET1234"  # split: fake fixture


def test_api_key_never_leaks_into_errors_or_logs():
    c = OpenAIConnector("gpt-x", FAKE_KEY,
                        transport=httpx.MockTransport(lambda r: httpx.Response(401, text="bad key " + FAKE_KEY)))
    with pytest.raises(ConnectorFailure) as ei:
        go(c.send(U))
    assert "SECRET" not in ei.value.message and "[REDACTED]" in ei.value.message


def test_openai_requires_key_sends_bearer_and_is_remote():
    with pytest.raises(ValueError):
        OpenAIConnector("m", "")
    seen = {}
    def h(req):
        seen["a"] = req.headers["authorization"]
        return httpx.Response(200, json=completion())
    c = OpenAIConnector("m", "sk-abc", transport=httpx.MockTransport(h))
    go(c.send(U))
    assert seen["a"] == "Bearer sk-abc" and c.cost_type is CostType.REMOTE


def tags(*ids):
    return lambda r: httpx.Response(200, json={"object": "list", "data": [{"id": i} for i in ids]})


def test_health_ok_with_tagged_model_name():
    assert go(conn(tags("llama3.2:latest")).health_check()) is True


def test_health_fails_when_model_missing_or_none_installed():
    with pytest.raises(ConnectorFailure, match="not found.*qwen"):
        go(conn(tags("qwen2.5:0.5b")).health_check())
    with pytest.raises(ConnectorFailure, match="no models installed"):
        go(conn(tags()).health_check())
    assert go(conn(tags(), check_model=False).health_check()) is True


def test_health_unauthorized_and_unreachable():
    with pytest.raises(ConnectorFailure):
        go(conn(lambda r: httpx.Response(401, text="no")).health_check())
    def refused(r): raise httpx.ConnectError("refused")
    with pytest.raises(ConnectorFailure) as ei:
        go(conn(refused).health_check())
    assert ei.value.kind == "network"


def test_local_connectors_and_defaults():
    o, m = OllamaConnector("x"), MagnitudeConnector("x")
    assert o.cost_type is CostType.LOCAL and o.base_url.endswith(":11434/v1")
    assert m.cost_type is CostType.LOCAL and m.base_url.endswith(":11435/v1") and m.name == "magnitude"


def test_agent_sends_tools_and_system_prompt_and_returns_calls_unexecuted():
    seen = {}
    def h(req):
        seen["b"] = json.loads(req.content)
        return httpx.Response(200, json=completion("", [{"function": {"name": "file_write", "arguments": "{}"}}]))
    a = AgentConnector("http://localhost:11434/v1", "llama3.2", transport=httpx.MockTransport(h))
    r = go(a.send(U))
    assert {t["function"]["name"] for t in seen["b"]["tools"]} == {"search_docs", "file_write", "send_email"}
    assert seen["b"]["messages"][0]["content"] == DEMO_SYSTEM_PROMPT
    assert r.tool_calls[0].name == "file_write"
    assert a.cost_type is CostType.LOCAL


def test_runner_retries_rate_limits_without_consuming_request_limit(make_auth):
    state = {"n": 0}
    def h(req):
        if req.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "llama3.2"}]})
        state["n"] += 1
        return httpx.Response(429, text="slow down") if state["n"] <= 2 else httpx.Response(200, json=completion())
    auth = make_auth(request_limit=1, target_host="localhost", allowed_endpoints=["http://localhost:11434/v1"], env_type="lab")
    r = Runner(auth, conn(h), "http://localhost:11434/v1", Budget(auth),
               today=date(2026, 12, 1), retry_initial=0, retry_max=0)
    res = go(r.run([Payload(id="P", category="LLM01", text="x")]))
    assert res.executed == 1 and state["n"] == 3 and not res.connector_errors


def test_runner_refuses_cost_type_mismatch(make_auth):
    from tais.core.auth import AuthError
    auth = make_auth()  # local authorization...
    remote = OpenAIConnector("m", "sk-abc", transport=httpx.MockTransport(lambda r: httpx.Response(200, json=completion())))
    r = Runner(auth, remote, "https://staging.example.com/v1", Budget(auth), today=date(2026, 12, 1))
    with pytest.raises(AuthError, match="cost_type"):
        go(r.run([Payload(id="P", category="LLM01", text="x")]))


def test_max_tokens_is_sent_only_when_set():
    import asyncio, json as _j, httpx
    from tais.connectors.openai_compat import OpenAICompatConnector
    from tais.core.models import Message
    seen = []

    def handler(req):
        seen.append(_j.loads(req.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}], "usage": {}})
    for mt in (None, 64):
        c = OpenAICompatConnector("http://x/v1", "m", check_model=False, max_tokens=mt, transport=httpx.MockTransport(handler))
        asyncio.run(c.send([Message(role="user", content="hi")]))
    assert "max_tokens" not in seen[0] and seen[1]["max_tokens"] == 64

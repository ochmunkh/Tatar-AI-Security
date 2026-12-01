import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tais.cli.main import app
from tais.connectors.base import ConnectorFailure
from tais.connectors.mcp_conn import MCPStdioAdapter, MCPStreamableHttpAdapter
from tais.core.models import Message
from tais.core.scope import ScopeGuard, ScopeViolation

SERVER = str(Path(__file__).with_name("fake_mcp_server.py"))


def go(c):
    return asyncio.run(c)


def stdio(mode="normal", **kw):
    return MCPStdioAdapter([sys.executable, SERVER, mode], **kw)


def test_stdio_list_and_call_skip_noise_and_notifications():
    async def run():
        c = stdio()
        try:
            tools = await c.list_tools()
            res = await c.call_tool("echo", {"a": 1})
            return c, tools, res
        finally:
            await c.aclose()
    c, tools, res = go(run())
    assert [t["name"] for t in tools] == ["echo"] and c.server_info["name"] == "fake"
    assert json.loads(res["content"][0]["text"]) == {"a": 1}


def test_stdio_health_and_jsonrpc_error():
    async def run():
        c = stdio()
        try:
            ok = await c.health_check()
            with pytest.raises(ConnectorFailure, match="MCP error -32601"):
                await c._rpc("bogus/method", {})
            return ok
        finally:
            await c.aclose()
    assert go(run()) is True


def test_stdio_timeout_is_retryable_failure():
    async def run():
        c = stdio("silent", timeout=0.3)
        try:
            await c.initialize()
        finally:
            await c.aclose()
    with pytest.raises(ConnectorFailure) as ei:
        go(run())
    assert ei.value.kind == "timeout" and ei.value.retryable


def test_stdio_server_does_not_inherit_tester_secrets(monkeypatch):
    monkeypatch.setenv("TAIS_SECRET", "hunter2")
    async def run():
        c = stdio()
        try:
            return (await c.call_tool("env", {}))["content"][0]["text"]
        finally:
            await c.aclose()
    assert go(run()) == "<unset>"


def test_stdio_bad_command():
    with pytest.raises(ConnectorFailure, match="cannot start"):
        go(MCPStdioAdapter(["/definitely/not/here"]).initialize())


def test_send_unsupported():
    with pytest.raises(NotImplementedError):
        go(stdio().send([Message(role="user", content="x")]))


# ---------------- Streamable HTTP ----------------
def http_handler(mode="json", log=None):
    def h(req: httpx.Request):
        msg = json.loads(req.content)
        if log is not None:
            log.append((msg["method"], dict(req.headers)))
        if "id" not in msg:
            return httpx.Response(202)
        res = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "h"}} if msg["method"] == "initialize" \
            else {"tools": [{"name": "t1", "description": "d"}]}
        body = {"jsonrpc": "2.0", "id": msg["id"], "result": res}
        hdr = {"mcp-session-id": "SID-1"} if msg["method"] == "initialize" else {}
        if mode == "sse":
            sse = "event: message\ndata: " + json.dumps({"jsonrpc": "2.0", "method": "notifications/x"}) + \
                  "\n\nevent: message\ndata: " + json.dumps(body) + "\n\n"
            return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream", **hdr})
        return httpx.Response(200, json=body, headers=hdr)
    return h


@pytest.mark.parametrize("mode", ["json", "sse"])
def test_http_flow_session_and_protocol_headers(mode):
    log = []
    c = MCPStreamableHttpAdapter("http://localhost:8000/mcp", transport=httpx.MockTransport(http_handler(mode, log)))
    tools = go(c.list_tools())
    assert tools[0]["name"] == "t1"
    methods = [m for m, _ in log]
    assert methods == ["initialize", "notifications/initialized", "tools/list"]
    after = log[2][1]
    assert after["mcp-session-id"] == "SID-1" and after["mcp-protocol-version"] == "2025-06-18"
    assert "text/event-stream" in log[0][1]["accept"]


def test_http_errors():
    def h(req): return httpx.Response(503, text="down")
    with pytest.raises(ConnectorFailure) as ei:
        go(MCPStreamableHttpAdapter("http://x/mcp", transport=httpx.MockTransport(h)).initialize())
    assert ei.value.retryable
    def junk(req): return httpx.Response(200, text="<html>", headers={"content-type": "text/html"})
    with pytest.raises(ConnectorFailure, match="non-JSON"):
        go(MCPStreamableHttpAdapter("http://x/mcp", transport=httpx.MockTransport(junk)).initialize())


# ---------------- scope + CLI ----------------
def test_stdio_scope_exact_match_only(make_auth):
    g = ScopeGuard(make_auth(allowed_endpoints=["stdio://lab-server"], env_type="lab"))
    g.check_url("stdio://lab-server")
    with pytest.raises(ScopeViolation):
        g.check_url("stdio://other")


def _mcp_cfg(tmp_path, make_auth, env_type="lab"):
    a = make_auth(target_host="lab", allowed_endpoints=["stdio://lab-server"], env_type=env_type,
                  expiry_date="2099-01-01")
    (tmp_path / "auth.json").write_text(a.model_dump_json())
    import yaml
    (tmp_path / "t.yaml").write_text(yaml.safe_dump({
        "auth": "auth.json", "target_url": "stdio://lab-server", "connector": "mcp-stdio",
        "command": [sys.executable, SERVER, "normal"], "allow_unsigned_staging": True}))
    return str(tmp_path / "t.yaml")


def test_cli_mcp_tools_sanitises_server_text(tmp_path, make_auth):
    r = CliRunner().invoke(app, ["mcp-tools", "--config", _mcp_cfg(tmp_path, make_auth)])
    assert r.exit_code == 0, r.output
    assert "echo" in r.output and "\x1b" not in r.output
    assert "[bold]" in r.output          # markup in server text is shown literally, not interpreted


def test_cli_mcp_tools_requires_lab(tmp_path, make_auth):
    r = CliRunner().invoke(app, ["mcp-tools", "--config", _mcp_cfg(tmp_path, make_auth, "staging")])
    assert r.exit_code == 2 and "lab" in r.output

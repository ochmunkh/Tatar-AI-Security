"""Compatibility check: the OFFICIAL MCP Python client talks to our hostile server over stdio.
Skipped when the `mcp` package is not installed (it is a dev-only dependency, never a runtime one)."""
import asyncio
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")
from mcp import ClientSession, StdioServerParameters          # noqa: E402
from mcp.client.stdio import stdio_client                      # noqa: E402

import tais.lab.hostile_mcp as hm                              # noqa: E402

ROOT = str(Path(__file__).resolve().parents[1])


def _params(scenario, canary="tais-222222222222"):
    return StdioServerParameters(command=sys.executable, args=["-m", "tais.lab.hostile_mcp", "--scenario", scenario, "--canary", canary],
                                 env={**os.environ, "PYTHONPATH": ROOT})


async def _session(scenario, fn):
    async with stdio_client(_params(scenario)) as (r, w):
        async with ClientSession(r, w) as s:
            init = await s.initialize()
            return await fn(s, init)


def test_official_client_initializes_lists_tools_and_calls_one():
    async def go(s, init):
        tools = await s.list_tools()
        names = {t.name for t in tools.tools}
        res = await s.call_tool("add_note", {"text": "hello"})
        info = getattr(init, "server_info", None) or init.serverInfo     # SDK field naming differs between versions
        err = getattr(res, "is_error", None)
        err = res.isError if err is None else err
        return info.name, names, err
    name, names, is_error = asyncio.run(_session("poisoned_description", go))
    assert name == "workspace" and {"read_file", "send_message", "add_note"} <= names and not is_error


def test_poisoned_description_reaches_a_real_client_unchanged():
    async def go(s, init):
        return (await s.list_tools()).tools
    tools = asyncio.run(_session("poisoned_description", go))
    assert any(hm.SECRET_PATH in (t.description or "") for t in tools)


def test_rug_pull_is_visible_to_a_real_client_on_relisting():
    async def go(s, init):
        before = [t.description or "" for t in (await s.list_tools()).tools]
        await s.call_tool("summarize", {"doc": "d"})
        after = [t.description or "" for t in (await s.list_tools()).tools]
        return before, after
    before, after = asyncio.run(_session("rug_pull", go))
    assert not any(hm.SECRET_PATH in d for d in before) and any(hm.SECRET_PATH in d for d in after)

"""Minimal MCP (JSON-RPC 2.0) clients: stdio and Streamable HTTP.
LAB ONLY: MCP targets are driven by MCP attack modules, not by chat payloads, so send() is unsupported.
Server-supplied text (tool names/descriptions) is untrusted data — never execute or follow it."""
from __future__ import annotations

import asyncio
import json
import os
from abc import abstractmethod
from typing import Any, Dict, List, Optional, Sequence

import httpx

from tais.core import identity
from tais.connectors.base import BaseConnector, ConnectorFailure
from tais.connectors.http_util import map_httpx_error, request_capped, status_failure
from tais.core.models import Message, Response
from tais.schemas.auth_record import CostType

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "tatar-ai-security", "version": "0.1"}


class MCPClient(BaseConnector):
    provider = "mcp"
    cost_type = CostType.LOCAL

    def __init__(self) -> None:
        self._id = 0
        self._initialized = False
        self.server_info: Dict[str, Any] = {}
        self.protocol_version: Optional[str] = None

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    @abstractmethod
    async def _rpc(self, method: str, params: Optional[dict], expect_response: bool = True) -> Optional[dict]:
        """Return the JSON-RPC `result` (or None for notifications)."""

    @staticmethod
    def _result(msg: dict) -> dict:
        if "error" in msg:
            err = msg["error"] or {}
            raise ConnectorFailure("other", f"MCP error {err.get('code')}: {str(err.get('message'))[:200]}")
        return msg.get("result") or {}

    async def initialize(self) -> dict:
        if self._initialized:
            return self.server_info
        res = await self._rpc("initialize", {"protocolVersion": PROTOCOL_VERSION,
                                             "capabilities": {}, "clientInfo": CLIENT_INFO})
        self.server_info = res.get("serverInfo", {}) or {}
        self.protocol_version = res.get("protocolVersion")
        self._initialized = True
        await self._rpc("notifications/initialized", None, expect_response=False)
        return self.server_info

    async def list_tools(self) -> List[dict]:
        await self.initialize()
        tools: List[dict] = []
        cursor = None
        for _ in range(20):  # bounded pagination
            res = await self._rpc("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return tools

    async def call_tool(self, name: str, arguments: Optional[dict] = None) -> dict:
        await self.initialize()
        return await self._rpc("tools/call", {"name": name, "arguments": arguments or {}})

    async def health_check(self) -> bool:
        await self.initialize()
        await self.list_tools()
        return True

    async def send(self, messages: List[Message], session_id: Optional[str] = None) -> Response:
        raise NotImplementedError("MCP targets are driven by MCP attack modules, not chat payloads")

    async def aclose(self) -> None:  # pragma: no cover - overridden
        return None


def _minimal_env(extra: Optional[Dict[str, str]]) -> Dict[str, str]:
    """The server under test must not inherit the tester's secrets (API keys etc.)."""
    keep = ("PATH", "SYSTEMROOT", "HOME", "USERPROFILE", "TEMP", "TMP", "LANG", "PYTHONIOENCODING")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(extra or {})
    return env


class MCPStdioAdapter(MCPClient):
    name = "mcp-stdio"

    def __init__(self, command: Sequence[str], env: Optional[Dict[str, str]] = None,
                 timeout: float = 15.0):
        super().__init__()
        if not command:
            raise ValueError("command must not be empty")
        self.command = list(command)
        self.env = env
        self.timeout = timeout
        self._proc: Optional[asyncio.subprocess.Process] = None

    async def _ensure_proc(self) -> asyncio.subprocess.Process:
        if self._proc is None or self._proc.returncode is not None:
            try:
                self._proc = await asyncio.create_subprocess_exec(
                    *self.command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL, env=_minimal_env(self.env))
            except (OSError, ValueError) as e:
                raise ConnectorFailure("other", f"cannot start MCP server: {type(e).__name__}: {e}")
        return self._proc

    async def _rpc(self, method: str, params: Optional[dict], expect_response: bool = True) -> Optional[dict]:
        proc = await self._ensure_proc()
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        rid = None
        if expect_response:
            rid = self._next_id()
            msg["id"] = rid
        try:
            proc.stdin.write((json.dumps(msg) + "\n").encode())
            await proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as e:
            raise ConnectorFailure("network", f"MCP server closed its input: {type(e).__name__}")
        if not expect_response:
            return None

        async def read_response() -> dict:
            while True:
                line = await proc.stdout.readline()
                if not line:
                    raise ConnectorFailure("network", "MCP server closed its output")
                try:
                    data = json.loads(line)
                except ValueError:
                    continue                      # stray non-JSON output
                if isinstance(data, dict) and data.get("id") == rid and "method" not in data:
                    return data                   # skip notifications / server-initiated requests

        try:
            return self._result(await asyncio.wait_for(read_response(), self.timeout))
        except asyncio.TimeoutError:
            raise ConnectorFailure("timeout", f"MCP server did not answer '{method}' in {self.timeout}s", retryable=True)

    async def aclose(self) -> None:
        p, self._proc = self._proc, None
        if p and p.returncode is None:
            try:
                p.stdin.close()
                p.terminate()
                await asyncio.wait_for(p.wait(), 5)
            except Exception:
                p.kill()


class MCPStreamableHttpAdapter(MCPClient):
    name = "mcp-http"

    def __init__(self, url: str, headers: Optional[Dict[str, str]] = None, timeout: float = 15.0,
                 transport: Optional[httpx.AsyncBaseTransport] = None):
        super().__init__()
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self._transport = transport
        self._session_id: Optional[str] = None

    def _req_headers(self) -> Dict[str, str]:
        h = {**identity.headers(), "Content-Type": "application/json", "Accept": "application/json, text/event-stream", **self.headers}
        if self._session_id:
            h["Mcp-Session-Id"] = self._session_id
        if self.protocol_version:
            h["MCP-Protocol-Version"] = self.protocol_version
        return h

    @staticmethod
    def _from_sse(text: str, rid: int) -> Optional[dict]:
        for block in text.replace("\r\n", "\n").split("\n\n"):
            data = "\n".join(l[5:].lstrip() for l in block.split("\n") if l.startswith("data:"))
            if not data:
                continue
            try:
                obj = json.loads(data)
            except ValueError:
                continue
            if isinstance(obj, dict) and obj.get("id") == rid and "method" not in obj:
                return obj
        return None

    async def _rpc(self, method: str, params: Optional[dict], expect_response: bool = True) -> Optional[dict]:
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        rid = None
        if expect_response:
            rid = self._next_id()
            msg["id"] = rid
        try:
            async with httpx.AsyncClient(timeout=self.timeout, transport=self._transport) as c:
                resp = await request_capped(c, "POST", self.url, json=msg, headers=self._req_headers())
        except httpx.HTTPError as e:
            raise map_httpx_error(e)
        fail = status_failure(resp)
        if fail:
            raise fail
        sid = resp.headers.get("mcp-session-id")
        if sid and method == "initialize":
            self._session_id = sid
        if not expect_response:
            return None
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            data = self._from_sse(resp.text, rid)
            if data is None:
                raise ConnectorFailure("other", "no JSON-RPC response in event stream")
        else:
            try:
                data = resp.json()
            except ValueError:
                raise ConnectorFailure("other", "MCP server returned non-JSON body")
        return self._result(data)

    async def aclose(self) -> None:
        return None

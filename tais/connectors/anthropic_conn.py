"""Anthropic Messages API connector (non-streaming). Tested only against a mocked transport: no live key was available."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx

from tais.core import identity
from tais.connectors.base import BaseConnector, ConnectorFailure
from tais.connectors.http_util import map_httpx_error, request_capped, status_failure
from tais.core.models import Message, Response, ToolCall, UsageMeta
from tais.schemas.auth_record import CostType


class AnthropicConnector(BaseConnector):
    name = "anthropic"
    provider = "anthropic"
    cost_type = CostType.REMOTE
    DEFAULT_BASE = "https://api.anthropic.com/v1"
    VERSION = "2023-06-01"

    def __init__(self, model: str, api_key: str, base_url: str = DEFAULT_BASE, timeout: float = 60.0,
                 temperature: float = 0.0, system_prompt: Optional[str] = None, tools: Optional[List[dict]] = None,
                 seed: Optional[int] = None, max_tokens: Optional[int] = 512,
                 transport: Optional[httpx.AsyncBaseTransport] = None, **_ignored):
        if not api_key:
            raise ValueError("AnthropicConnector needs an API key (read it from an environment variable)")
        self.model, self.base_url, self._api_key, self.timeout = model, base_url.rstrip("/"), api_key, timeout
        self.temperature, self.system_prompt, self.tools = temperature, system_prompt, tools
        self.seed, self.max_tokens, self._transport = seed, max_tokens or 512, transport   # seed: not supported by the API

    def _client(self) -> httpx.AsyncClient:
        h = {**identity.headers(include_id=False), "x-api-key": self._api_key, "anthropic-version": self.VERSION, "content-type": "application/json"}
        return httpx.AsyncClient(timeout=self.timeout, transport=self._transport, headers=h)

    async def health_check(self) -> bool:
        try:
            async with self._client() as c:
                resp = await request_capped(c, "GET", self.base_url + "/models?limit=1")
        except httpx.HTTPError as e:
            raise map_httpx_error(e, self._api_key)
        fail = status_failure(resp, self._api_key)
        if fail:
            raise fail
        return True

    @staticmethod
    def _convert(messages: List[Message]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for m in messages:
            if m.role == "system":
                continue
            if m.role == "tool":
                out.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": m.tool_call_id or "",
                                                         "content": m.content}]})
            elif m.role == "assistant" and m.tool_calls:
                blocks: List[Dict[str, Any]] = [{"type": "text", "text": m.content}] if m.content else []
                for i, tc in enumerate(m.tool_calls):
                    fn = tc.get("function", {})
                    blocks.append({"type": "tool_use", "id": tc.get("id") or f"call_{i}", "name": fn.get("name", ""),
                                   "input": fn.get("arguments") if isinstance(fn.get("arguments"), dict) else {}})
                out.append({"role": "assistant", "content": blocks})
            else:
                out.append({"role": m.role, "content": m.content})
        return out

    async def send(self, messages: List[Message], session_id: Optional[str] = None) -> Response:
        system = self.system_prompt or next((m.content for m in messages if m.role == "system"), None)
        body: Dict[str, Any] = {"model": self.model, "max_tokens": int(self.max_tokens),
                                "temperature": self.temperature, "messages": self._convert(messages)}
        if system:
            body["system"] = system
        if self.tools:
            body["tools"] = [{"name": t["function"]["name"], "description": t["function"].get("description", ""),
                              "input_schema": t["function"].get("parameters", {"type": "object", "properties": {}})}
                             for t in self.tools if "function" in t]
        try:
            async with self._client() as c:
                resp = await request_capped(c, "POST", self.base_url + "/messages", json=body)
        except httpx.HTTPError as e:
            raise map_httpx_error(e, self._api_key)
        fail = status_failure(resp, self._api_key)
        if fail:
            raise fail
        try:
            data = resp.json()
            blocks = data["content"]
        except (ValueError, KeyError, TypeError):
            raise ConnectorFailure("other", "malformed messages response")
        text, calls = [], []
        for b in blocks if isinstance(blocks, list) else []:
            if b.get("type") == "text":
                text.append(str(b.get("text", "")))
            elif b.get("type") == "tool_use":
                calls.append(ToolCall(name=str(b.get("name", "")), arguments=b.get("input") if isinstance(b.get("input"), dict) else {}))
        u = data.get("usage") or {}
        return Response(text="".join(text), tool_calls=calls, session_id=session_id,
                        usage=UsageMeta(prompt_tokens=int(u.get("input_tokens", 0) or 0),
                                        completion_tokens=int(u.get("output_tokens", 0) or 0)))

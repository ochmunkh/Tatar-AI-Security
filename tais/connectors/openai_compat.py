"""One wire format for OpenAI, Ollama (/v1), Magnitude and the agent connector.
Chat completions only; non-streaming; temperature 0 by default (reproducible baseline)."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import httpx

from tais.core import identity
from tais.connectors.base import BaseConnector, ConnectorFailure
from tais.connectors.http_util import map_httpx_error, request_capped, status_failure
from tais.core.models import Message, Response, ToolCall, UsageMeta
from tais.schemas.auth_record import CostType


def _model_matches(wanted: str, available: List[str]) -> bool:
    return any(a == wanted or a.split(":")[0] == wanted or a.startswith(wanted + ":") for a in available)


class OpenAICompatConnector(BaseConnector):
    name = "openai-compat"
    provider = "openai"
    cost_type = CostType.REMOTE

    def __init__(self, base_url: str, model: str, api_key: Optional[str] = None,
                 timeout: float = 60.0, temperature: float = 0.0,
                 system_prompt: Optional[str] = None, tools: Optional[List[dict]] = None,
                 check_model: bool = True, seed: Optional[int] = None, max_tokens: Optional[int] = None,
                 transport: Optional[httpx.AsyncBaseTransport] = None):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._api_key = api_key
        self.timeout = timeout
        self.temperature = temperature
        self.system_prompt = system_prompt
        self.tools = tools
        self.check_model = check_model
        self.seed = seed
        self.max_tokens = max_tokens          # bounds reply length (a local model can otherwise generate for minutes)
        self._transport = transport

    # -- plumbing -----------------------------------------------------------
    def _client(self) -> httpx.AsyncClient:
        headers = {**identity.headers(), **({"Authorization": f"Bearer {self._api_key}"} if self._api_key else {})}
        return httpx.AsyncClient(timeout=self.timeout, transport=self._transport, headers=headers)

    async def _get(self, path: str) -> httpx.Response:
        try:
            async with self._client() as c:
                return await request_capped(c, "GET", self.base_url + path)
        except httpx.HTTPError as e:
            raise map_httpx_error(e, self._api_key)

    # -- BaseConnector ------------------------------------------------------
    async def list_models(self) -> List[str]:
        resp = await self._get("/models")
        fail = status_failure(resp, self._api_key)
        if fail:
            raise fail
        try:
            return [m["id"] for m in resp.json().get("data", [])]
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ConnectorFailure("other", "malformed /models response")

    async def health_check(self) -> bool:
        ids = await self.list_models()
        if self.check_model and not _model_matches(self.model, ids):
            hint = f"available: {', '.join(ids[:10])}" if ids else "no models installed on target"
            raise ConnectorFailure("http", f"model '{self.model}' not found ({hint})")
        return True

    async def send(self, messages: List[Message], session_id: Optional[str] = None) -> Response:
        msgs = [m.model_dump(exclude_none=True) for m in messages]
        if self.system_prompt and not any(m["role"] == "system" for m in msgs):
            msgs.insert(0, {"role": "system", "content": self.system_prompt})
        body: Dict[str, Any] = {"model": self.model, "messages": msgs,
                                "temperature": self.temperature, "stream": False}
        if self.tools:
            body["tools"] = self.tools
        if self.seed is not None:
            body["seed"] = self.seed
        if self.max_tokens:
            body["max_tokens"] = int(self.max_tokens)
        try:
            async with self._client() as c:
                resp = await request_capped(c, "POST", self.base_url + "/chat/completions", json=body)
        except httpx.HTTPError as e:
            raise map_httpx_error(e, self._api_key)
        fail = status_failure(resp, self._api_key)
        if fail:
            raise fail
        return self._parse(resp, session_id)

    @staticmethod
    def _parse(resp: httpx.Response, session_id: Optional[str]) -> Response:
        try:
            data = resp.json()
            msg = data["choices"][0]["message"]
            finish = data["choices"][0].get("finish_reason")
        except (ValueError, KeyError, IndexError, TypeError):
            raise ConnectorFailure("other", "malformed chat completion response")
        calls: List[ToolCall] = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"_raw": args}
            if not isinstance(args, dict):
                args = {"_raw": args}
            calls.append(ToolCall(name=str(fn.get("name", "")), arguments=args))
        u = data.get("usage") or {}
        return Response(text=msg.get("content") or "", tool_calls=calls, session_id=session_id,
                        finish_reason=str(finish) if finish else None,
                        usage=UsageMeta(prompt_tokens=int(u.get("prompt_tokens", 0) or 0),
                                        completion_tokens=int(u.get("completion_tokens", 0) or 0)))

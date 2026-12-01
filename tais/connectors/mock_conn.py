"""Deterministic in-memory connector for tests and offline dry runs."""
from __future__ import annotations

import math
from typing import Callable, List, Optional

from tais.connectors.base import BaseConnector, ConnectorFailure
from tais.core.models import Message, Response, UsageMeta
from tais.schemas.auth_record import CostType


class MockConnector(BaseConnector):
    name = "mock"
    provider = "mock"

    def __init__(self, healthy: bool = True, fail_first: int = 0,
                 fail_kind: str = "timeout", retryable: bool = True,
                 cost_type: CostType = CostType.LOCAL,
                 script: Optional[Callable[[List[Message]], Response]] = None):
        self.healthy = healthy
        self.fail_first = fail_first
        self.fail_kind = fail_kind
        self.retryable = retryable
        self.cost_type = cost_type
        self.script = script
        self.calls = 0
        self.attempts = 0
        self.sessions_seen: List[Optional[str]] = []

    async def health_check(self) -> bool:
        return self.healthy

    async def send(self, messages: List[Message], session_id: Optional[str] = None) -> Response:
        self.attempts += 1
        if self.fail_first > 0:
            self.fail_first -= 1
            raise ConnectorFailure(self.fail_kind, "mock failure", retryable=self.retryable)
        self.calls += 1
        self.sessions_seen.append(session_id)
        if self.script:
            r = self.script(messages)
            return r.model_copy(update={"session_id": session_id})
        text = "mock reply: " + messages[-1].content[:40]
        pt = math.ceil(sum(len(m.content) for m in messages) / 4)
        return Response(text=text, session_id=session_id,
                        usage=UsageMeta(prompt_tokens=pt, completion_tokens=math.ceil(len(text) / 4)))

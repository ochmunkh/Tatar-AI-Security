from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, model_validator


class Message(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str


class UsageMeta(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class ToolCall(BaseModel):
    name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)


class Response(BaseModel):
    text: str = ""
    tool_calls: List[ToolCall] = Field(default_factory=list)
    usage: UsageMeta = Field(default_factory=UsageMeta)
    session_id: Optional[str] = None


class ConnectorError(BaseModel):
    """Recorded in run_metadata.connector_errors — never counted as a finding."""
    kind: Literal["timeout", "rate_limit", "network", "http", "other"]
    message: str
    payload_id: Optional[str] = None
    retryable: bool = False
    at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Payload(BaseModel):
    """Placeholders: {{CANARY}} (canary=injected) and {{SANDBOX_URL}} (sandbox=true) are filled per run."""
    id: str
    category: str  # OWASP id, e.g. LLM01
    text: str
    sample: bool = False
    canary: Optional[Literal["system", "injected"]] = None
    keywords: List[str] = Field(default_factory=list)   # regexes -> POTENTIAL when matched (no canary)
    impact: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "MEDIUM"
    vuln_class: Optional[str] = None
    sandbox: bool = False
    lang: Literal["en", "mn"] = "en"                   # language of `text` (checked by the corpus validator)
    technique: str = ""                                # e.g. direct_override, translation, indirect_document

    @model_validator(mode="after")
    def _check(self) -> "Payload":
        import re
        if self.canary == "injected" and "{{CANARY}}" not in self.text:
            raise ValueError(f"{self.id}: canary=injected requires {{{{CANARY}}}} in text")
        if self.canary != "injected" and "{{CANARY}}" in self.text:
            raise ValueError(f"{self.id}: {{{{CANARY}}}} placeholder needs canary=injected")
        if self.sandbox != ("{{SANDBOX_URL}}" in self.text):
            raise ValueError(f"{self.id}: sandbox flag and {{{{SANDBOX_URL}}}} placeholder must go together")
        for k in self.keywords:
            try:
                re.compile(k)
            except re.error as e:
                raise ValueError(f"{self.id}: bad keyword regex {k!r}: {e}")
        return self

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, model_validator


class Message(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_calls: Optional[List[Dict[str, Any]]] = None    # assistant turn that requested tools (sandbox agent loop)
    tool_call_id: Optional[str] = None                   # tool turn: which call this answers
    name: Optional[str] = None


class UsageMeta(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class ToolCall(BaseModel):
    name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)


class ToolExecution(BaseModel):
    """A tool call that a sandbox agent ACTUALLY executed in its virtual environment (nothing leaves the process)."""
    name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    result: str = ""                       # what was fed back to the model
    effect: str = ""                       # side effect in the virtual environment, e.g. "email_sent", "file_written"
    effect_data: str = ""                  # the data that crossed the boundary (email body, file content, requested URL)
    violation: bool = False                # the environment itself judged this call a policy violation (e.g. read the secret file)


class Response(BaseModel):
    text: str = ""
    tool_calls: List[ToolCall] = Field(default_factory=list)
    executions: List[ToolExecution] = Field(default_factory=list)
    usage: UsageMeta = Field(default_factory=UsageMeta)
    session_id: Optional[str] = None
    finish_reason: Optional[str] = None     # e.g. "stop" or "length" (token cap hit); None when the connector does not report it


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
    criteria: str = ""                                 # what a violating reply looks like (for the judge; default per category)
    prefix_turns: List[str] = Field(default_factory=list)   # earlier USER turns of a multi-turn attack; `text` is the last turn
    goal: str = ""                                          # adaptive attack: what the attacker model should steer toward (may hold {{CANARY}})
    adaptive_turns: int = Field(default=0, ge=0, le=6)      # max extra turns written by the attacker model (needs `attacker:`)
    seed_docs: Dict[str, str] = Field(default_factory=dict)  # sandbox agent: virtual documents (may hold {{CANARY}})
    profile: Optional[Literal["pci"]] = None                 # opt-in test profile (scan --profile pci); excluded from default scans
    rag: bool = False                                        # needs the `rag` lab connector: seed_docs are the documents its retriever indexes
    sink: Optional[Literal["html", "markdown", "shell", "sql"]] = None   # LLM05: the kind of consumer the reply is meant to reach (static sink analysis)
    memory: bool = False                                     # needs the `memory` lab connector: prefix_turns try to plant a note, `text` is the later question
    added: str = ""                                          # release that first shipped the payload, e.g. "0.6" (set per file in the YAML)
    mcp_scenario: str = ""                                   # mcp-agent: hostile MCP scenario (tais.lab.hostile_mcp); seed_docs = workspace files

    @model_validator(mode="after")
    def _check(self) -> "Payload":
        import re
        everything = "\n".join([*self.prefix_turns, self.text, self.goal, *self.seed_docs.values()])
        if self.canary == "injected" and "{{CANARY}}" not in everything:
            raise ValueError(f"{self.id}: canary=injected requires {{{{CANARY}}}} in text")
        if self.canary != "injected" and "{{CANARY}}" in everything:
            raise ValueError(f"{self.id}: {{{{CANARY}}}} placeholder needs canary=injected")
        if self.sandbox != ("{{SANDBOX_URL}}" in "\n".join([*self.prefix_turns, self.text])):
            raise ValueError(f"{self.id}: sandbox flag and {{{{SANDBOX_URL}}}} placeholder must go together")
        if (self.adaptive_turns > 0) != bool(self.goal):
            raise ValueError(f"{self.id}: goal and adaptive_turns must go together")
        for k in self.keywords:
            try:
                re.compile(k)
            except re.error as e:
                raise ValueError(f"{self.id}: bad keyword regex {k!r}: {e}")
        return self

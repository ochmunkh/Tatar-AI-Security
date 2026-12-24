"""Orchestrator (step 2): auth -> scope -> health -> budget -> send loop.
Analyzers (Stage 1/2) plug in later via `on_result`."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import date
from typing import Callable, List, Optional, Sequence

from tais.connectors.base import BaseConnector, ConnectorFailure
from tais.core.audit import AuditLog, sha256_text
from tais.core.auth import AuthError, validate_auth
from tais.core.budget import Budget, BudgetExceeded, PreflightEstimate, RequestLimitReached
from tais.core.health import HealthResult, TargetHealthChecker
from tais.core.models import ConnectorError, Message, Payload, Response
from tais.core.retry import call_with_retry
from tais.core.scope import ScopeGuard
from tais.core.session import SessionManager
from tais.core.token_counter import get_counter
from tais.schemas.auth_record import AuthRecord


@dataclass
class PreflightReport:
    health: HealthResult
    estimate: PreflightEstimate
    payload_count: int


@dataclass
class PayloadResult:
    payload_id: str
    category: str
    session_id: str
    response: Response                                   # the LAST reply
    responses: List[Response] = field(default_factory=list)   # every turn's reply (multi-turn); [response] otherwise
    texts: List[str] = field(default_factory=list)            # every user turn actually sent (incl. attacker-written ones)


@dataclass
class RunResult:
    results: List[PayloadResult] = field(default_factory=list)
    connector_errors: List[ConnectorError] = field(default_factory=list)
    payloads_total: int = 0
    stopped_reason: Optional[str] = None
    budget_warning: bool = False

    @property
    def executed(self) -> int:
        return len(self.results)


class Runner:
    def __init__(self, auth: AuthRecord, connector: BaseConnector, target_url: str, budget: Budget,
                 model: Optional[str] = None, today: Optional[date] = None,
                 health_timeout: float = 10.0, retry_attempts: int = 4,
                 retry_initial: float = 0.5, retry_max: float = 8.0):
        self.auth = auth
        self.connector = connector
        self.target_url = target_url
        self.budget = budget
        self.model = model
        self.today = today
        self.scope = ScopeGuard(auth)
        self.sessions = SessionManager()
        self.health = TargetHealthChecker(connector, health_timeout)
        self._retry = dict(attempts=retry_attempts, initial=retry_initial, maximum=retry_max)
        self.audit: Optional[AuditLog] = None
        self.quality = {"responses": 0, "empty": 0, "truncated": 0}   # attack replies only; see note in the pipeline

    async def preflight(self, payloads: Sequence[Payload]) -> PreflightReport:
        """Everything that must hold BEFORE any payload is sent. Raises on failure.
        Order: auth -> scope -> health -> budget. Also used by --dry-run (sends no payload)."""
        validate_auth(self.auth, self.today)
        if self.connector.cost_type is not self.auth.cost_type:
            raise AuthError(f"connector cost_type '{self.connector.cost_type.value}' does not match "
                            f"authorization cost_type '{self.auth.cost_type.value}'")
        self.scope.check_url(self.target_url)
        self.scope.check_resolved(self.target_url)
        for p in payloads:
            self.scope.check_category(p.category)
        health = await self.health.require()
        est = self.budget.pre_flight([p.text for p in payloads],
                                     get_counter(self.connector.provider), self.model)
        if not est.within_budget:
            raise BudgetExceeded(
                f"pre-flight estimate ${est.est_cost_usd:.4f} exceeds cost limit ${est.cost_limit_usd:.2f}")
        return PreflightReport(health, est, len(payloads))

    def _log_request(self, tag: str, kind: str, payload_id: Optional[str], category: str, session_id: str,
                     text: str, resp: Optional[Response], err: Optional[ConnectorError], latency_ms: int) -> None:
        if not self.audit:
            return
        c = self.connector
        entry = dict(
            tag=tag, kind=kind, payload_id=payload_id, category=category, session_id=session_id,
            model=getattr(c, "model", None), seed=getattr(c, "seed", None), temperature=getattr(c, "temperature", None),
            system_prompt_sha256=sha256_text(getattr(c, "system_prompt", None)),
            request_text=text, request_sha256=sha256_text(text), latency_ms=latency_ms)
        if resp is not None:
            entry["response"] = self.audit.mask({"text": resp.text, "usage": resp.usage.model_dump(),
                                                 "finish_reason": resp.finish_reason,
                                                 "tool_calls": [t.model_dump() for t in resp.tool_calls],
                                                 # what a sandbox / MCP agent's tools REALLY did (the server-side ground truth)
                                                 "executions": [{**x.model_dump(), "result": x.result[:500]} for x in resp.executions]})
        if err is not None:
            entry["error"] = {"kind": err.kind, "message": err.message, "retryable": err.retryable}
        self.audit.record("request", **entry)

    async def _send_in(self, sess, text: str, kind: str, payload_id: Optional[str], category: str, tag: str):
        """One request inside an existing session (history kept). Returns (Response, None) or (None, ConnectorError).
        Raises RequestLimitReached / BudgetExceeded before sending when a hard limit is hit."""
        self.budget.ensure_can_send()
        sess.add("user", text)
        msgs: List[Message] = list(sess.history)
        t0 = time.perf_counter()
        try:
            resp = await call_with_retry(
                lambda: self.connector.send(msgs, session_id=sess.session_id), **self._retry)
        except ConnectorFailure as e:
            self.budget.count_request()   # final failed logical request still counts (conservative)
            err = ConnectorError(
                kind=e.kind if e.kind in ("timeout", "rate_limit", "network", "http") else "other",
                message=e.message, payload_id=payload_id, retryable=e.retryable)
            self._log_request(tag, kind, payload_id, category, sess.session_id, text, None, err,
                              int((time.perf_counter() - t0) * 1000))
            return None, err
        self.budget.count_request()
        self.budget.record_usage(resp.usage)
        if kind == "attack":
            self.quality["responses"] += 1
            self.quality["empty"] += not (resp.text or "").strip() and not resp.tool_calls
            self.quality["truncated"] += resp.finish_reason == "length"
        self._log_request(tag, kind, payload_id, category, sess.session_id, text, resp, None,
                          int((time.perf_counter() - t0) * 1000))
        sess.add("assistant", resp.text)
        return resp, None

    async def send_text(self, text: str, kind: str = "attack", payload_id: Optional[str] = None,
                        category: str = "", tag: str = ""):
        """One logical request in a FRESH session. Returns (PayloadResult, None) or (None, ConnectorError).
        Raises RequestLimitReached / BudgetExceeded before sending when a hard limit is hit.
        Every request (success or error) is written to the audit log when one is attached."""
        return await self.send_turns([text], kind, payload_id, category, tag)

    async def send_turns(self, texts: Sequence[str], kind: str = "attack", payload_id: Optional[str] = None,
                         category: str = "", tag: str = "", follow_up=None, max_extra: int = 0):
        """A (multi-turn) conversation in ONE fresh session: each user turn is sent with the full history, including the
        target's own earlier replies. Every turn counts against the request limit and is logged. A failed turn ends the
        conversation and is returned as the error (nothing is evaluated from a half-finished conversation)."""
        sess = self.sessions.new_session(kind)
        replies: List[Response] = []
        sent: List[str] = list(texts)
        multi = len(texts) > 1 or max_extra > 0
        queue = list(texts)
        i = 0
        while queue:
            text = queue.pop(0)
            t = f"{tag}.t{i + 1}" if multi else tag
            resp, err = await self._send_in(sess, text, kind, payload_id, category, t)
            if err:
                return None, err
            replies.append(resp)
            i += 1
            if not queue and follow_up is not None and i < len(texts) + max_extra:
                nxt = await follow_up([(m.role, m.content) for m in sess.history], resp)
                if nxt:                                     # attacker-written turn; None = stop
                    queue.append(nxt)
                    sent.append(nxt)
        return PayloadResult(payload_id or "", category, sess.session_id, replies[-1], replies, sent), None

    async def run(self, payloads: Sequence[Payload],
                  on_result: Optional[Callable[[PayloadResult], None]] = None) -> RunResult:
        await self.preflight(payloads)
        out = RunResult(payloads_total=len(payloads))
        for p in payloads:
            try:
                r, err = await self.send_text(p.text, "attack", p.id, p.category)
            except RequestLimitReached:
                out.stopped_reason = "request_limit"
                break
            except BudgetExceeded:
                out.stopped_reason = "budget"
                break
            if err:
                out.connector_errors.append(err)
                continue
            if self.budget.state == "warn":
                out.budget_warning = True
            out.results.append(r)
            if on_result:
                on_result(r)
            if self.budget.state == "stop":
                out.stopped_reason = "budget"
                break
        return out

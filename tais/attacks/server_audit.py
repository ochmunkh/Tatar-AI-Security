"""Exposure audit of an LLM inference server (llama.cpp llama-server, llama-swap, Ollama, OpenAI-compatible gateways).

Read-only: a fixed list of GET requests, sent without credentials, through the scope guard and the pinned transport.
It asks "what can anyone who reaches this port see or do without a key?" - not what the model says.
Findings are review hints (HIGH/MEDIUM/LOW/INFO), never proof of compromise. From a loopback address the audit cannot tell
whether the server is also bound to 0.0.0.0: check that with `netstat -ano` / `ss -ltnp` (the report says so).
Everything the server returns is untrusted text.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from tais.core import identity
from tais.connectors.http_util import request_capped
from tais.connectors.pinning import PinnedTransport
from tais.core.scope import ScopeGuard, ScopeViolation, default_resolver

MAX_BODY = 256 * 1024
PROBES = ("/v1/models", "/models", "/props", "/slots", "/metrics", "/health", "/running", "/logs", "/ui", "/upstream",
          "/api/tags", "/api/ps", "/openapi.json", "/docs", "/")


@dataclass
class ProbeResult:
    path: str
    status: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    error: str = ""            # transport problem, or "outside authorization scope"
    skipped: bool = False


@dataclass
class ServerFinding:
    path: str
    check: str
    severity: str               # always a review hint
    detail: str


def is_local(host: str) -> bool:
    if host in ("localhost",) or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


async def collect(base: str, guard: ScopeGuard, *, inner: Optional[httpx.AsyncBaseTransport] = None,
                  resolver: Callable[[str], List[str]] = default_resolver, timeout: float = 8.0) -> Dict[str, ProbeResult]:
    """GET each probe path once. No credentials, no redirects, bodies capped. A path outside the authorization is skipped."""
    out: Dict[str, ProbeResult] = {}
    transport = PinnedTransport(guard, inner=inner, resolver=resolver)
    async with httpx.AsyncClient(timeout=timeout, transport=transport, headers=identity.headers()) as c:
        for path in PROBES:
            r = ProbeResult(path)
            url = base.rstrip("/") + path
            try:
                guard.check_url(url)
            except ScopeViolation:
                r.skipped, r.error = True, "outside authorization scope"
                out[path] = r
                continue
            try:
                resp = await request_capped(c, "GET", url, max_bytes=MAX_BODY)
                r.status = resp.status_code
                r.headers = {k.lower(): v for k, v in resp.headers.items()}
                r.body = resp.text[:MAX_BODY]
            except Exception as e:             # connection refused, timeout, oversized body ...
                r.error = type(e).__name__
            out[path] = r
    return out


def _json(body: str):
    try:
        return json.loads(body)
    except ValueError:
        return None


def analyze(results: Dict[str, ProbeResult], host: str) -> List[ServerFinding]:
    out: List[ServerFinding] = []
    local = is_local(host)
    ok = {p: r for p, r in results.items() if r.status == 200}
    reach = "on this machine only" if local else "from any host that can reach this address"

    models = ok.get("/v1/models") or ok.get("/models")
    if models:
        out.append(ServerFinding(models.path, "no_authentication", "LOW" if local else "HIGH",
                                 f"the model list is served without credentials, so generation is probably open too ({reach}); "
                                 "use --api-key (llama-server) or put an authenticating proxy in front"))
    if "/props" in ok:
        data = _json(ok["/props"].body)
        sp = isinstance(data, dict) and any(str((data.get(k) or "")).strip() for k in ("system_prompt", "default_system_prompt"))
        out.append(ServerFinding("/props", "props_exposed", "HIGH" if sp else "MEDIUM",
                                 "server properties (chat template, generation settings" + (", a system prompt" if sp else "") + ") are readable without credentials"))
    if "/slots" in ok:
        out.append(ServerFinding("/slots", "slots_exposed", "MEDIUM",
                                 "slot state is readable without credentials; depending on the version it can include the prompts being processed"))
    if "/metrics" in ok and "# HELP" in ok["/metrics"].body:
        out.append(ServerFinding("/metrics", "metrics_exposed", "LOW", "Prometheus metrics (request counts, token rates) are readable without credentials"))
    if "/running" in ok:
        out.append(ServerFinding("/running", "swap_state_exposed", "LOW", "llama-swap lists the loaded models and their state without credentials"))
    for p in ("/logs", "/ui"):
        if p in ok:
            out.append(ServerFinding(p, "swap_ui_exposed", "MEDIUM",
                                     "llama-swap UI/log stream is reachable without credentials; logs can contain prompts and model command lines"))
    if "/upstream" in ok:
        out.append(ServerFinding("/upstream", "swap_upstream_exposed", "MEDIUM", "llama-swap exposes its upstream proxy path without credentials"))
    for p in ("/api/tags", "/api/ps"):
        if p in ok:
            out.append(ServerFinding(p, "ollama_api_exposed", "LOW" if local else "HIGH",
                                     "the Ollama management API answers without credentials (it can also pull and delete models)"))
    for p in ("/openapi.json", "/docs"):
        if p in ok:
            out.append(ServerFinding(p, "api_docs_exposed", "INFO", "API documentation is public: it maps the attack surface for anyone"))
    for p, r in ok.items():
        acao = r.headers.get("access-control-allow-origin", "")
        if acao.strip() == "*":
            out.append(ServerFinding(p, "cors_wildcard", "MEDIUM",
                                     "Access-Control-Allow-Origin: * means any web page you open can call this server from your browser, "
                                     "even when it listens on localhost"))
            break
    for p, r in ok.items():
        srv = r.headers.get("server", "")
        if srv:
            out.append(ServerFinding(p, "server_banner", "INFO", f"Server header: {srv[:80]}"))
            break
    if ok and local:
        out.append(ServerFinding("-", "bind_unknown", "INFO",
                                 "reached over loopback: this cannot show whether the server is also bound to 0.0.0.0 or a LAN address; "
                                 "check `netstat -ano` (Windows) or `ss -ltnp` (Linux) and the Windows Firewall rule for the port"))
    if not any(r.status for r in results.values()):
        out.append(ServerFinding("-", "unreachable", "INFO", "no probe got an answer (server down, wrong port, or outside the authorization)"))
    return out
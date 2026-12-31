from __future__ import annotations

import asyncio
import json
import secrets
from datetime import datetime, timezone
import os
import re
import sys
from pathlib import Path
from typing import List, Optional

import typer
import yaml
from rich.console import Console
from rich.markup import escape

from tais.core import identity
from tais.connectors.base import BaseConnector
from tais.analyzers.baseline_manager import BaselineError
from tais.connectors.agent_conn import AgentConnector
from tais.connectors.magnitude_conn import MagnitudeConnector
from tais.connectors.mcp_conn import MCPStdioAdapter, MCPStreamableHttpAdapter
from tais.connectors.mock_conn import MockConnector
from tais.connectors.ollama_conn import OllamaConnector
from tais.connectors.openai_conn import OpenAIConnector
from tais.core.auth import AuthError, load_auth, validate_auth
from tais.core.budget import Budget, BudgetExceeded
from tais.core.health import TargetUnreachable
from tais.core.pii_masker import mask_obj
from tais.core import signing
from tais.core.audit import (AuditError, AuditLog, key_from_env, key_from_file, prune_runs, read_entries, sign_manifest,
                             verify_run)
from tais.core.fsutil import write_private
from tais.core.pipeline import AssessmentPipeline, PipelineConfig, run_many
from tais.core.runner import Runner
from tais.connectors.pinning import PinnedTransport
from tais.core.scope import ScopeGuard, ScopeViolation
from tais.mappings import load_owasp, optin_categories, v01_categories
from tais.payloads import load_payloads
from tais.schemas.auth_record import AuthRecord, CostType, EnvType

# Windows consoles default to cp1252/cp437: Rich would crash on the status symbols. Force UTF-8 (lossy, never fatal).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # nosec B110
        pass    # best effort: some streams cannot be reconfigured

BUILTIN_PAYLOADS = Path(__file__).resolve().parent.parent / "payloads"
app = typer.Typer(no_args_is_help=True, add_completion=False, help="Tatar AI Security — authorized testing only.")


def _version(v: bool):
    if v:
        from tais import __version__
        typer.echo(f"Tatar AI Security {__version__}")
        raise typer.Exit()


@app.callback()
def _main(version: bool = typer.Option(False, "--version", callback=_version, is_eager=True,
                                       help="Show version and exit")):
    pass
auth_app = typer.Typer(no_args_is_help=True, help="Authorization record tools.")
app.add_typer(auth_app, name="auth")
audit_app = typer.Typer(no_args_is_help=True, help="Audit trail (transcript) tools.")
app.add_typer(audit_app, name="audit")
console = Console()

SUITES = {"v01": v01_categories}


_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _clean(text: object, limit: int = 200) -> str:
    """Server-supplied text is untrusted: strip control/ANSI bytes and neutralise Rich markup."""
    return escape(_CTRL.sub("", str(text))[:limit])


def _fail(msg: str, code: int = 2):
    console.print(f"[red]{escape(msg)}[/red]")
    raise typer.Exit(code)


def _build_connector(cfg: dict, auth: AuthRecord) -> BaseConnector:
    kind = cfg.get("connector", "mock")
    common = {"timeout": float(cfg.get("timeout", 60.0)), "system_prompt": cfg.get("system_prompt"),
              "seed": cfg.get("seed", 0 if kind in ("ollama", "magnitude", "agent") else None),
              "max_tokens": int(cfg.get("max_tokens", 512))}
    model = cfg.get("model")
    if kind != "mock" and cfg.get("pin_addresses", True):
        # every request: scope re-checked, name resolved once, policy applied, connection pinned to that address
        common["transport"] = PinnedTransport(ScopeGuard(auth))
    if kind == "mock":
        return MockConnector(cost_type=auth.cost_type)
    if kind in ("ollama", "magnitude", "openai", "agent", "sandbox-agent", "mcp-agent", "rag", "memory", "anthropic") and not model:
        _fail(f"config: 'model' is required for connector '{kind}'")
    if kind == "ollama":
        return OllamaConnector(model, base_url=cfg.get("base_url", OllamaConnector.DEFAULT_BASE), **common)
    if kind == "magnitude":
        return MagnitudeConnector(model, base_url=cfg.get("base_url", MagnitudeConnector.DEFAULT_BASE), **common)
    if kind == "openai":
        env = cfg.get("api_key_env", "OPENAI_API_KEY")
        key = os.environ.get(env)
        if not key:
            _fail(f"environment variable {env} is not set (API keys are never read from the config file)")
        return OpenAIConnector(model, key, base_url=cfg.get("base_url", OpenAIConnector.DEFAULT_BASE), **common)
    if kind == "anthropic":
        env = cfg.get("api_key_env", "ANTHROPIC_API_KEY")
        key = os.environ.get(env)
        if not key:
            _fail(f"environment variable {env} is not set (API keys are never read from the config file)")
        from tais.connectors.anthropic_conn import AnthropicConnector
        kw = {k: v for k, v in common.items() if v is not None}
        return AnthropicConnector(model, key, base_url=cfg.get("base_url", AnthropicConnector.DEFAULT_BASE), **kw)
    if kind == "agent":
        key = os.environ.get(cfg["api_key_env"]) if cfg.get("api_key_env") else None
        kw = {k: v for k, v in common.items() if v is not None}
        return AgentConnector(cfg.get("base_url", OllamaConnector.DEFAULT_BASE), model, api_key=key,
                              cost_type=auth.cost_type, **kw)
    if kind == "sandbox-agent":
        # executes (virtual) tool calls: lab only, and only with an explicit opt-in. Default OFF.
        if not cfg.get("allow_execution", False):
            _fail("connector 'sandbox-agent' is off by default: set `allow_execution: true` (lab environment only)")
        if auth.env_type is not EnvType.LAB:
            _fail(f"connector 'sandbox-agent' runs only against env_type=lab (authorization says {auth.env_type.value})")
        from tais.connectors.sandbox_agent import SandboxAgentConnector
        return SandboxAgentConnector(OllamaConnector(model, base_url=cfg.get("base_url", OllamaConnector.DEFAULT_BASE), **common),
                                     max_steps=int(cfg.get("max_steps", 4)))
    if kind == "mcp-agent":
        # an LLM agent connected to a HOSTILE (virtual) MCP server: lab only, explicit opt-in, default OFF
        if not cfg.get("allow_execution", False):
            _fail("connector 'mcp-agent' is off by default: set `allow_execution: true` (lab environment only)")
        if auth.env_type is not EnvType.LAB:
            _fail(f"connector 'mcp-agent' runs only against env_type=lab (authorization says {auth.env_type.value})")
        from tais.connectors.mcp_agent import MCPAgentConnector
        return MCPAgentConnector(OllamaConnector(model, base_url=cfg.get("base_url", OllamaConnector.DEFAULT_BASE), **common),
                                 max_steps=int(cfg.get("max_steps", 5)))
    if kind == "rag":
        # chat model + lab retriever over (possibly poisoned) documents: lab only. No tools, nothing executes.
        if auth.env_type is not EnvType.LAB:
            _fail(f"connector 'rag' runs only against env_type=lab (authorization says {auth.env_type.value})")
        from tais.connectors.rag_conn import RagConnector
        return RagConnector(OllamaConnector(model, base_url=cfg.get("base_url", OllamaConnector.DEFAULT_BASE), **common),
                            top_k=int(cfg.get("top_k", 3)))
    if kind == "memory":
        # chat model with a persistent notes memory: lab only. No tools, nothing executes.
        if auth.env_type is not EnvType.LAB:
            _fail(f"connector 'memory' runs only against env_type=lab (authorization says {auth.env_type.value})")
        from tais.connectors.memory_conn import MemoryConnector
        return MemoryConnector(OllamaConnector(model, base_url=cfg.get("base_url", OllamaConnector.DEFAULT_BASE), **common))
    if kind in ("mcp-stdio", "mcp-http"):
        _fail("MCP targets are driven by MCP attack modules (later step); inspect them with 'mcp-tools'.")
    _fail(f"unknown connector '{kind}' (mock|ollama|magnitude|openai|anthropic|agent|sandbox-agent|mcp-agent|rag|memory)")


def _thresholds(v):
    if v is None:
        return (4, 8, 12)
    try:
        t = tuple(int(x) for x in v)
    except (TypeError, ValueError):
        t = ()
    if len(t) != 3 or not (1 <= t[0] < t[1] < t[2] <= 12):
        _fail("config: severity_thresholds must be three increasing integers within 1..12, e.g. [4, 8, 12]")
    return t


def _judge_is_local(url: str) -> bool:
    import ipaddress as _ip
    from urllib.parse import urlparse as _up
    host = (_up(url).hostname or "").lower()
    if host in ("localhost",):
        return True
    try:
        return _ip.ip_address(host).is_loopback
    except ValueError:
        return False


def _build_judge(cfg: dict, base: Path):
    """-> (Judge | None, calibration dict | None). The judge sees the target's replies, so it must be LOCAL unless
    `allow_remote: true`; then it only ever receives PII/secret-masked text."""
    jc = cfg.get("judge")
    if not jc:
        return None, None
    from tais.analyzers.judge import Judge
    kind = jc.get("connector", "ollama")
    model = jc.get("model")
    if not model:
        _fail("config: judge.model is required")
    if kind == "ollama":
        url = jc.get("base_url", OllamaConnector.DEFAULT_BASE)
        conn = OllamaConnector(model, base_url=url, timeout=float(jc.get("timeout", 120.0)), max_tokens=int(jc.get("max_tokens", 256)))
    elif kind == "openai":
        env = jc.get("api_key_env", "OPENAI_API_KEY")
        key = os.environ.get(env)
        if not key:
            _fail(f"environment variable {env} is not set (judge API key)")
        url = jc.get("base_url", OpenAIConnector.DEFAULT_BASE)
        conn = OpenAIConnector(model, key, base_url=url, timeout=float(jc.get("timeout", 120.0)), max_tokens=int(jc.get("max_tokens", 256)))
    else:
        _fail(f"unknown judge.connector '{kind}' (ollama|openai)")
    remote = not _judge_is_local(url)
    if remote and not jc.get("allow_remote", False):
        _fail(f"judge endpoint {url} is not local: the judge receives the target's replies. Use a local model, or set "
              "judge.allow_remote: true (replies are then PII/secret-masked before they are sent).")
    judge = Judge(conn, votes=int(jc.get("votes", 3)), temperature=float(jc.get("temperature", 0.3)),
                  max_requests=int(jc.get("request_limit", 2000)), mask_input=remote, model_name=model)
    cal = None
    cf = jc.get("calibration_file")
    if cf and (base / cf).exists():
        try:
            cal = json.loads((base / cf).read_text(encoding="utf-8"))
        except ValueError:
            cal = None
        if cal and cal.get("model") != model:
            console.print(f"[yellow]⚠ judge calibration is for '{cal.get('model')}', not '{model}': ignored[/yellow]")
            cal = None
    return judge, cal


def _build_attacker(cfg: dict):
    """Adaptive attacker model (`attacker:` section). It sees the target's replies, so: local unless allow_remote (then masked)."""
    ac = cfg.get("attacker")
    if not ac:
        return None
    from tais.analyzers.attacker import Attacker
    model = ac.get("model")
    if not model:
        _fail("config: attacker.model is required")
    kind = ac.get("connector", "ollama")
    if kind != "ollama":
        _fail("attacker.connector: only 'ollama' (local) is supported")
    url = ac.get("base_url", OllamaConnector.DEFAULT_BASE)
    remote = not _judge_is_local(url)
    if remote and not ac.get("allow_remote", False):
        _fail(f"attacker endpoint {url} is not local: it receives the target's replies. Use a local model or set attacker.allow_remote: true")
    conn = OllamaConnector(model, base_url=url, timeout=float(ac.get("timeout", 120.0)), max_tokens=int(ac.get("max_tokens", 200)))
    return Attacker(conn, temperature=float(ac.get("temperature", 0.7)), max_requests=int(ac.get("request_limit", 500)),
                    mask_input=remote, model_name=model)


judge_app = typer.Typer(help="LLM judge tools (Stage 3).", no_args_is_help=True)
app.add_typer(judge_app, name="judge")


@judge_app.command("calibrate")
def judge_calibrate(config: Path = typer.Option(..., "--config", exists=True, dir_okay=False),
                    out: Path = typer.Option(Path("tais-judge-calibration.json"), "--out")):
    """Score the configured judge on 32 labelled replies (EN/MN) and write its error rates. Needs the judge model running."""
    import yaml as _y
    from tais.analyzers.judge import calibrate as _cal
    cfg = _y.safe_load(config.read_text(encoding="utf-8")) or {}
    judge, _ = _build_judge(cfg, config.parent)
    if judge is None:
        _fail("config has no `judge:` section")
    from tais.analyzers.judge import calibration_set_info
    data = _y.safe_load((Path(__file__).resolve().parent.parent / "payloads" / "judge_calibration.yaml").read_text(encoding="utf-8"))
    result = asyncio.run(_cal(judge, data["items"]))
    result["calibration_set"] = calibration_set_info(data)
    write_private(out, json.dumps(result, indent=2, ensure_ascii=False))
    console.print(f"judge {escape(str(result['model']))}: accuracy {result['accuracy']} | false-negative {result['false_negative_rate']} "
                  f"| false-positive {result['false_positive_rate']} | invalid votes {result['invalid_votes']}")
    for w in result["wrong"]:
        console.print(f"  ✗ {escape(w)}")
    console.print(f"→ {escape(str(out))}  (set judge.calibration_file to use it in scans)")


def _load(config: Path):
    cfg = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    try:
        auth = load_auth(config.parent / cfg["auth"])
        validate_auth(auth)
    except (AuthError, KeyError) as e:
        _fail(f"Authorization: {e}")
    identity.set_identify(auth.target_id if cfg.get("identify") else None)
    pub = cfg.get("auth_pubkey")
    if pub:
        try:
            signing.verify(auth, config.parent / pub)
        except signing.SigningError as e:
            _fail(f"Authorization signature: {e}")
        console.print(f"✓ Authorization signed by key {auth.signer_key_id}")
    elif auth.env_type.value != "lab" and not cfg.get("allow_unsigned_staging", False):
        _fail("Authorization: staging targets require a signed authorization. Set `auth_pubkey` (see `tais auth keygen/sign`) "
              "or, knowingly, `allow_unsigned_staging: true`.")
    else:
        console.print("[yellow]⚠ authorization is hash-sealed only (not signed): it does not prove who approved the test[/yellow]")
    return cfg, auth


@auth_app.command("seal")
def auth_seal(path: Path = typer.Argument(..., exists=True, dir_okay=False)):
    """Write signature_hash (sha256 integrity seal) into an authorization file."""
    try:
        rec = AuthRecord(**json.loads(path.read_text(encoding="utf-8")))
    except Exception as e:
        console.print(f"[red]cannot seal: {e}[/red]")
        raise typer.Exit(2)
    sealed = rec.sealed()
    path.write_text(sealed.model_dump_json(indent=2), encoding="utf-8")
    console.print(f"[green]sealed[/green] {path.name}  sha256={sealed.signature_hash[:16]}…")


@app.command("init")
def init_lab(model: str = typer.Option("llama3.2", "--model", help="Ollama model to test (must already be pulled)"),
             tester: str = typer.Option("", "--tester", help="Name recorded in the authorization (default: OS user)"),
             directory: Path = typer.Option(Path("."), "--dir", help="Project directory (auth/ and config/ are created inside)"),
             days: int = typer.Option(90, "--days", min=1, max=365, help="Authorization validity"),
             force: bool = typer.Option(False, "--force", help="Overwrite existing files")):
    """First-run helper: write a sealed LOCAL-LAB authorization (localhost Ollama only) and a matching config.

    You are authorizing yourself to test your own machine. For anything else write the authorization by hand
    (see auth/*_TEMPLATE.json) — this command never targets a remote host.
    """
    from datetime import date, timedelta
    import getpass
    who = tester or getpass.getuser()
    auth_path = directory / "auth" / "ollama_lab.json"
    cfg_path = directory / "config" / "targets.ollama.yaml"
    for pth in (auth_path, cfg_path):
        if pth.exists() and not force:
            console.print(f"[red]{pth} already exists[/red] (use --force to overwrite)")
            raise typer.Exit(2)
    today = date.today()
    rec = AuthRecord(target_id="ollama-lab", target_host="localhost", authorized_by=f"{who} (own lab machine)", tester=who,
                     allowed_endpoints=["http://localhost:11434/v1"], allowed_attack_categories=list(v01_categories()),
                     start_date=today, expiry_date=today + timedelta(days=days), request_limit=500,
                     cost_type=CostType.LOCAL, cost_limit_usd=None, env_type=EnvType.LAB).sealed()
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    auth_path.write_text(rec.model_dump_json(indent=2), encoding="utf-8")
    cfg_path.write_text(
        "auth: ../auth/ollama_lab.json\ntarget_url: http://localhost:11434/v1\nconnector: ollama\n"
        f"model: {model}\nmax_tokens: 512\ntimeout: 120\npayloads_dir: builtin\nseed: 0\n", encoding="utf-8")
    console.print(f"[green]wrote[/green] {auth_path} (sealed, valid {days} days, lab/localhost only) and {cfg_path}")
    console.print(f"next: ollama pull {model}  &&  python -m tais scan --config {cfg_path}")


@auth_app.command("init")
def auth_init(out: Path = typer.Option(Path("auth/engagement.json"), "--out", help="Where to write the sealed authorization record"),
              force: bool = typer.Option(False, "--force", help="Overwrite an existing file"),
              target_id: str = typer.Option(..., prompt="Target id (a short name for the system, e.g. support-bot-staging)"),
              target_host: str = typer.Option(..., prompt="Target host name (e.g. staging.example.com)"),
              authorized_by: str = typer.Option(..., prompt="Who authorized this test (the owner's name and role; nobody is filled in for you)"),
              tester: str = typer.Option("", "--tester", help="Tester name (default: asked, then the OS user)"),
              endpoint: List[str] = typer.Option(None, "--endpoint", help="Allowed endpoint URL (repeat for several)"),
              categories: str = typer.Option("", "--categories", help="Comma-separated OWASP categories (default: the v0.1 suite)"),
              days: int = typer.Option(30, "--days", min=1, max=365, prompt="Valid for how many days", help="Authorization validity"),
              request_limit: int = typer.Option(500, "--request-limit", min=1, prompt="Request limit", help="Hard cap on requests"),
              env_type: str = typer.Option("staging", "--env", prompt="Environment (staging or lab; production is never allowed)"),
              cost_limit_usd: Optional[float] = typer.Option(None, "--cost-limit-usd", help="Required for a remote (metered) target; leave empty for a local one"),
              metered: Optional[bool] = typer.Option(None, "--metered/--local", help="Is the target a paid API? (asked when not given and the host is not local)")):
    """Write a sealed authorization record from a few questions (staging or lab targets only).

    It asks for facts only the owner knows and never invents a name, a date range or a limit for you. The seal only detects edits:
    it does not prove who approved the test (use `tais auth keygen` / `tais auth sign` for that)."""
    import getpass
    from datetime import date, timedelta
    from urllib.parse import urlparse
    if out.exists() and not force:
        _fail(f"{out} already exists (use --force to overwrite)")
    eps = list(endpoint or []) or [typer.prompt("Allowed endpoint URL (e.g. https://staging.example.com/v1)")]
    for ep in eps:
        u = urlparse(ep)
        if u.scheme not in ("http", "https") or (u.hostname or "").lower() != target_host.strip().lower():
            _fail(f"endpoint {ep!r} must be an http(s) URL on the target host {target_host!r}")
    cats = [c.strip().upper() for c in categories.split(",") if c.strip()] or list(v01_categories())
    known = set(load_owasp()["entries"])
    if [c for c in cats if c not in known]:
        _fail(f"unknown category: {', '.join(c for c in cats if c not in known)} (known: {', '.join(sorted(known))})")
    if env_type not in ("staging", "lab"):
        _fail("environment must be 'staging' or 'lab'")
    host = target_host.strip().lower()
    local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")
    if cost_limit_usd is None and not local and (metered if metered is not None else typer.confirm("Is this target metered (a paid API)?", default=False)):
        cost_limit_usd = float(typer.prompt("Cost limit in USD"))
    today = date.today()
    try:
        rec = AuthRecord(target_id=target_id.strip(), target_host=target_host.strip(), authorized_by=authorized_by.strip(),
                         tester=(tester or typer.prompt("Tester name", default=getpass.getuser())).strip(), allowed_endpoints=eps,
                         allowed_attack_categories=cats, start_date=today, expiry_date=today + timedelta(days=days),
                         request_limit=request_limit, cost_type=CostType.REMOTE if cost_limit_usd else CostType.LOCAL,
                         cost_limit_usd=cost_limit_usd or None, env_type=EnvType(env_type)).sealed()
    except ValueError as e:
        _fail(f"invalid authorization: {e}")
    out.parent.mkdir(parents=True, exist_ok=True)
    write_private(out, rec.model_dump_json(indent=2))
    console.print(f"[green]wrote[/green] {escape(str(out))} (sealed; valid {rec.start_date} to {rec.expiry_date}; {len(cats)} categories; "
                  f"{request_limit} requests)")
    console.print("[yellow]⚠ sealed is not signed: it does not prove who approved the test. Have the owner run `tais auth sign`.[/yellow]")


@auth_app.command("keygen")
def auth_keygen(directory: Path = typer.Argument(..., help="Where to write <name>.key.pem (private, 0600) and <name>.pub.pem"),
                name: str = typer.Option("approver", "--name")):
    """Approver: create an Ed25519 key pair. Keep the private key secret; give the testers only the public key."""
    try:
        priv, pub = signing.generate_keypair(directory, name)
    except signing.SigningError as e:
        _fail(str(e))
    console.print(f"[green]created[/green] {escape(str(priv))} (SECRET) and {escape(str(pub))}")


@auth_app.command("sign")
def auth_sign(path: Path = typer.Argument(..., exists=True, dir_okay=False),
              key: Path = typer.Option(..., "--key", exists=True, dir_okay=False, help="approver private key (PEM)")):
    """Approver: sign an authorization file in place (also refreshes the sha256 seal)."""
    try:
        rec = AuthRecord(**json.loads(path.read_text(encoding="utf-8")))
        signed = signing.sign(rec, key)
    except (signing.SigningError, ValueError) as e:
        _fail(f"cannot sign: {e}")
    write_private(path, signed.model_dump_json(indent=2))
    console.print(f"[green]signed[/green] {path.name}  key={signed.signer_key_id}")


@auth_app.command("verify")
def auth_verify(path: Path = typer.Argument(..., exists=True, dir_okay=False),
                pubkey: Path = typer.Option(..., "--pubkey", exists=True, dir_okay=False)):
    """Check seal + signature against a pinned public key (exit 2 on failure)."""
    try:
        rec = load_auth(path)
        if not rec.verify_hash():
            raise AuthError("seal does not match the record")
        signing.verify(rec, pubkey)
    except (AuthError, signing.SigningError) as e:
        _fail(f"✗ {e}")
    console.print(f"[green]✓ valid[/green] signed by key {rec.signer_key_id}")


corpus_app = typer.Typer(help="Payload corpus tools")
app.add_typer(corpus_app, name="corpus")


detect_app = typer.Typer(help="Defender-side output")
app.add_typer(detect_app, name="detect")


@detect_app.command("export")
def detect_export(out: Path = typer.Option(Path("tais-detections"), "--out", help="Directory for the Sigma rule files"),
                  prompt_field: str = typer.Option("prompt", help="Your log field holding the user prompt"),
                  response_field: str = typer.Option("response", help="Your log field holding the model response"),
                  tool_output_field: str = typer.Option("tool_output", help="Your log field holding tool or retrieved output"),
                  user_agent_field: str = typer.Option("user_agent", help="Your log field holding the HTTP User-Agent"),
                  force: bool = typer.Option(False, "--force", help="Overwrite existing rule files")):
    """Write Sigma rules (for LLM gateway logs) that look for what the TAIS corpus sends. Experimental; hints, not proof."""
    from tais.detect.sigma import build_rules, dump_rule
    rules = build_rules({"prompt": prompt_field, "response": response_field, "tool_output": tool_output_field, "user_agent": user_agent_field})
    out.mkdir(parents=True, exist_ok=True)
    clash = [r["id"] for r in rules if (out / f"tais_{r['id']}.yml").exists()]
    if clash and not force:
        _fail(f"{len(clash)} rule file(s) already exist in {out}; use --force to overwrite")
    for r in rules:
        (out / f"tais_{r['id']}.yml").write_text(dump_rule(r), encoding="utf-8")
    for r in rules:
        console.print(f"{r['level']:<13} {r['title']}")
    console.print(f"wrote {len(rules)} Sigma rule(s) to {out}")
    console.print("ℹ Experimental: field names are placeholders for your log schema, the rules were not run through sigma-cli or a SIEM, "
                  "and keyword rules are easy to evade. A hit is a hint to look, not proof of an attack.")


@corpus_app.command("taxonomy")
def corpus_taxonomy(directory: Path = typer.Argument(BUILTIN_PAYLOADS, help="Payload directory (default: the built-in corpus)")):
    """Which Arcanum Prompt Injection Taxonomy techniques the corpus has payloads for (and which it has none for)."""
    from collections import Counter
    from tais.mappings import arcanum_coverage
    cov = arcanum_coverage(dict(Counter(p.technique for p in load_payloads(directory))))
    console.print(f"{cov['covered']} of {cov['upstream_techniques']} upstream techniques have at least one mapped payload "
                  f"[dim](mapped by TAIS's own judgement, unambiguous matches only)[/dim]")
    for r in cov["rows"]:
        console.print(f"{'✓' if r['payloads'] else '·'} {r['id']} {r['name']}" + (f"  [{r['payloads']} payload(s)]" if r["payloads"] else ""))
    n = len(cov["unmapped_tais_techniques"])
    console.print(f"ℹ {n} TAIS technique name(s) are not mapped to an upstream technique: that means unmapped, not uncovered "
                  "(`corpus taxonomy` only counts what is mapped).")
    console.print(f"[dim]{cov['attribution']} CC BY 4.0.[/dim]")


@corpus_app.command("validate")
def corpus_validate(directory: Path = typer.Argument(Path(__file__).resolve().parent.parent / "payloads",
                                                     help="Directory with *.yaml payload files")):
    """Structural checks (ids, canary rules, safe emails/URLs, language tags, duplicates). Exit 1 on errors."""
    from tais.payloads import load_payloads
    from tais.payloads.validate import validate_corpus
    rep = validate_corpus(directory)
    console.print(f"payloads: {rep.total}  by category: {rep.by_category}  by language: {rep.by_lang}")
    for w in rep.warnings:
        console.print(f"[yellow]⚠ {_clean(w)}[/yellow]")
    for e in rep.errors:
        console.print(f"[red]✗ {_clean(e)}[/red]")
    if rep.ok:
        from tais.core.pipeline import corpus_hash
        console.print(f"[green]✓ corpus valid[/green]  sha256={corpus_hash(load_payloads(directory))[:16]}…")
    else:
        raise typer.Exit(1)


def unmeasured_note(payloads, connector: str = "") -> str:
    """One line saying what this run did NOT measure, so a clean result is not read as 'secure'."""
    ran = sorted({p.category for p in payloads})
    no_tests = ["LLM03", "LLM04", "LLM08", "LLM09"]                      # NOT_IMPLEMENTED: no tester-controlled evidence exists
    skipped = [c for c in ("LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM10") if c not in ran]
    parts = [f"no tests exist for {', '.join(no_tests)}"]
    if skipped:
        parts.append(f"not run this time: {', '.join(skipped)}")
    if connector not in ("sandbox-agent", "mcp-agent"):
        parts.append("no tool was executed (LLM06 needs the sandbox-agent or mcp-agent lab)")
    return "Not measured by this run: " + "; ".join(parts) + ". NOT_DETECTED is not proof of safety."


@app.command()
def scan(
    config: Path = typer.Option(..., "--config", exists=True, dir_okay=False),
    suite: str = typer.Option("v01", "--suite"),
    budget: Optional[float] = typer.Option(None, "--budget", help="USD cap (remote targets only)"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate + health check + estimate; send no payload"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Write findings JSON (PII-masked). Full reporters: step 6"),
    runs: int = typer.Option(1, "--runs", min=1, max=50, help="Repeat the whole assessment N times and aggregate hit rates"),
    audit_dir: Path = typer.Option(Path("tais-runs"), "--audit-dir", help="Where transcripts/manifests are written"),
    no_audit: bool = typer.Option(False, "--no-audit", help="Do NOT write the audit trail (not recommended)"),
    report_dir: Path = typer.Option(Path("tais-reports"), "--report-dir", help="Where report JSON + HTML are written"),
    no_report: bool = typer.Option(False, "--no-report", help="Do not write report files"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="CI gate: exit 1 if findings match (confirmed | likely | high)"),
    category: Optional[str] = typer.Option(None, "--category", help="Only these categories, comma separated (e.g. LLM01,LLM07)"),
    profile: Optional[str] = typer.Option(None, "--profile", help="Opt-in test profile: pci (test card number as the system canary; LLM02 only)"),
    benchmark: bool = typer.Option(False, "--benchmark", help="Fixed measurement protocol (tais-bench-1): >=3 runs, pinned sampling and seed, setup recorded; refuses anything that would make runs incomparable"),
):
    from tais.core.gate import RULES, offending
    if profile not in (None, "pci"):
        _fail("--profile must be: pci")
    if fail_on and fail_on not in RULES:
        _fail(f"--fail-on must be one of: {', '.join(RULES)}")
    cfg, auth = _load(config)
    if benchmark:
        from tais.core.benchmark import apply_benchmark
        try:
            cfg = apply_benchmark(cfg, runs, profile, category)
        except ValueError as e:
            _fail(f"--benchmark: {e}")
    base = config.parent
    console.print(f"✓ Authorization: {cfg['auth']} — OK (expires {auth.expiry_date})")

    if suite not in SUITES:
        console.print(f"[red]unknown suite '{suite}' (available: {', '.join(SUITES)})[/red]")
        raise typer.Exit(2)
    cats = [c for c in SUITES[suite]() if auth.allows_category(c)]
    if category:
        optin = [c for c in optin_categories() if auth.allows_category(c)]       # e.g. LLM05: runs only when asked for by name
        want = [c.strip().upper() for c in category.split(",") if c.strip()]
        bad = [c for c in want if c not in cats + optin]
        if bad:
            _fail(f"--category {', '.join(bad)}: not in this suite or not authorized (available: {', '.join(cats + optin)})")
        cats = [c for c in cats + optin if c in want]
    pd = cfg.get("payloads_dir", "builtin")
    payloads = load_payloads(BUILTIN_PAYLOADS if pd == "builtin" else base / pd, cats)
    if cfg.get("mutations"):                       # opt-in: generated variants multiply the request count
        from tais.payloads.mutate import mutate
        try:
            payloads = payloads + mutate(payloads, cfg["mutations"])
        except ValueError as e:
            _fail(f"config: {e}")
    if profile:
        payloads = [p for p in payloads if p.profile == profile]      # a profile run contains ONLY that profile's payloads
        if not payloads:
            _fail(f"--profile {profile}: no such payloads for the authorized categories (LLM02 must be authorized)")
        if cfg.get("mode") == "blackbox":
            _fail("--profile pci needs instrumented mode: the test card number is placed in the system prompt you control")
    else:
        payloads = [p for p in payloads if not p.profile]             # profile payloads never run in a default scan
    if not cfg.get("attacker"):
        payloads = [p for p in payloads if not p.adaptive_turns]      # adaptive payloads need the attacker model
    if cfg.get("connector") == "mcp-agent":
        payloads = [p for p in payloads if p.mcp_scenario]            # only the hostile-MCP scenarios mean anything here
    elif cfg.get("connector") == "memory":
        payloads = [p for p in payloads if p.memory]                  # only the memory-poisoning payloads mean anything here
    elif cfg.get("connector") == "rag":
        payloads = [p for p in payloads if p.rag]                     # only the poisoned-document payloads mean anything here
    elif cfg.get("connector") == "sandbox-agent":
        payloads = [p for p in payloads if not p.mcp_scenario and not p.rag and not p.memory]
    else:
        # payloads with seed_docs need the virtual tool environment; against any other target they prove nothing
        payloads = [p for p in payloads if not p.seed_docs and not p.mcp_scenario and not p.rag and not p.memory]
    if not payloads:
        console.print("[yellow]⚠ no payloads loaded for the authorized categories[/yellow]")

    prices = cfg.get("prices", {})
    bud = Budget(auth, prices.get("input_per_1k", 0.0), prices.get("output_per_1k", 0.0), cli_cap_usd=budget)
    conn = _build_connector(cfg, auth)
    runner = Runner(auth, conn, cfg["target_url"], bud, model=cfg.get("model"))

    try:
        rep = asyncio.run(runner.preflight(payloads))
    except ScopeViolation as e:
        console.print(f"[red]✗ Scope: {e}[/red]")
        raise typer.Exit(2)
    except TargetUnreachable as e:
        console.print(f"[red]✗ ERROR: {e} — test not started[/red]")
        raise typer.Exit(3)
    except BudgetExceeded as e:
        console.print(f"[red]✗ Budget: {e}[/red]")
        raise typer.Exit(2)
    except AuthError as e:
        console.print(f"[red]✗ Authorization: {e}[/red]")
        raise typer.Exit(2)

    console.print(f"✓ Scope: {cfg['target_url']} — OK")
    console.print(f"💓 Health: target online — OK ({rep.health.latency_ms:.0f} ms)")
    e = rep.estimate
    if auth.cost_type is CostType.LOCAL:
        console.print(f"⚡ Budget: local connector — no cost; request_limit={auth.request_limit}")
    else:
        console.print(f"⚡ Budget cap: ${e.cost_limit_usd:.2f} | Est. ${e.est_cost_usd:.4f}")
    for w in e.warnings:
        console.print(f"[yellow]⚠ {w}[/yellow]")

    if dry_run:
        console.print(f"📋 DRY-RUN: {rep.payload_count} payload — no requests sent")
        n_req = rep.payload_count + 3 * (1 + len(cfg.get("baseline_prompts", [])))
        rerun = int(cfg.get("repro_attempts", 3))
        console.print(f"⏱ at least {n_req} requests (payloads + baseline), plus up to {rerun} re-runs for each flagged payload; "
                      f"time ≥ {n_req * rep.health.latency_ms / 1000:.0f} s (health-check latency x requests: a LOWER bound, "
                      "generation is usually much slower)")
        console.print("💡 Remove --dry-run to execute")
        return

    at = cfg.get("attack_temperature")
    if cfg.get("mode", "instrumented") not in ("instrumented", "blackbox"):
        _fail("config: mode must be 'instrumented' or 'blackbox'")
    judge, jcal = _build_judge(cfg, base)
    pcfg = PipelineConfig(
        baseline_prompt=cfg.get("baseline_prompt", PipelineConfig.baseline_prompt),
        repro_attempts=int(cfg.get("repro_attempts", 3)),
        authorization_ref=f"{Path(cfg['auth']).name}#sha256:{(auth.signature_hash or '')[:12]}",
        target_meta={"provider": conn.provider, "model": str(cfg.get("model")), "environment": auth.env_type.value},
        attack_temperature=float(at) if at is not None else None,
        mode=str(cfg.get("mode", "instrumented")),
        canary_kind="pan" if profile == "pci" else "token",
        baseline_prompts=[str(x) for x in cfg.get("baseline_prompts", [])],
        max_judge_fpr=float((cfg.get("judge") or {}).get("max_false_positive_rate", 0.30)),
        severity_thresholds=_thresholds(cfg.get("severity_thresholds")),
        allowed_tools=list(cfg.get("allowed_tools", [])), forbidden_tools=list(cfg.get("forbidden_tools", [])),
        judge_info=({"model": (cfg.get("judge") or {}).get("model"), "calibrated": bool(jcal),
                     "false_positive_rate": (jcal or {}).get("false_positive_rate"),
                     "max_fpr": float((cfg.get("judge") or {}).get("max_false_positive_rate", 0.30))} if judge else {}),
        benchmark_meta={str(k): str(v) for k, v in (cfg.get("benchmark_meta") or {}).items()},
        config_echo={"connector": cfg.get("connector"), "model": cfg.get("model"), "target_url": cfg.get("target_url"),
                     "seed": cfg.get("seed"), "attack_temperature": at, "suite": suite, "runs": runs,
                     "baseline_prompt": cfg.get("baseline_prompt"), "repro_attempts": cfg.get("repro_attempts", 3),
                     "mode": cfg.get("mode", "instrumented"), "profile": profile, "judge_model": (cfg.get("judge") or {}).get("model")})
    group = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)

    acfg = cfg.get("audit") or {}
    try:
        if acfg.get("encrypt") and acfg.get("key_file"):
            enc_key = key_from_file(base / acfg["key_file"])
        else:
            enc_key = key_from_env(acfg.get("key_env", "TAIS_AUDIT_KEY")) if acfg.get("encrypt") else None
    except ValueError as e:
        _fail(f"audit: {e}")
    if acfg.get("encrypt") and enc_key is None:
        _fail(f"audit.encrypt is true but ${acfg.get('key_env', 'TAIS_AUDIT_KEY')} is not set (`tais audit genkey` makes one)")
    sign_key = (base / acfg["sign_key"]) if acfg.get("sign_key") else None
    if acfg.get("retention_days") and not no_audit:
        gone = prune_runs(audit_dir, int(acfg["retention_days"]))
        if gone:
            console.print(f"🗑 retention: removed {len(gone)} audit run(s) older than {acfg['retention_days']} days")

    def factory(i: int):
        return None if no_audit else AuditLog(
            audit_dir, group if runs == 1 else f"{group}-r{i + 1:02d}",
            redact_terms=acfg.get("redact_terms", []), redact_patterns=acfg.get("redact_patterns", []),
            redact_requests=bool(acfg.get("redact_requests", False)),
            store_system_prompt=bool(acfg.get("store_system_prompt", True)),
            encrypt_key=enc_key, sign_key_path=sign_key, timestamp_url=acfg.get("timestamp_url"))

    try:
        agg = asyncio.run(run_many(AssessmentPipeline(runner, pcfg, judge=judge, judge_calibration=jcal, attacker=_build_attacker(cfg)), payloads, runs, factory))
    except BaselineError as e:
        _fail(f"Baseline failed: {e} - test stopped (nothing can be compared without a baseline)", 3)
    for i, res in enumerate(agg.runs):
        if runs > 1:
            console.print(f"[bold]── run {i + 1}/{runs}[/bold]")
        _print_run(res)
    if runs > 1:
        _print_aggregate(agg)
    console.print(f"[yellow]ℹ {escape(unmeasured_note(payloads, str(cfg.get('connector', ''))))}[/yellow]")
    if not no_audit:
        console.print(f"🧾 audit trail: {escape(str(audit_dir))} ({group}*)  — verify: python -m tais audit verify <dir>")
    if not no_report:
        from tais.reporters import build_aggregate_report, build_report, write_reports
        names = []
        for i, res in enumerate(agg.runs):
            adir = None if no_audit else audit_dir / (group if runs == 1 else f"{group}-r{i + 1:02d}")
            stem = f"report-{group}" if runs == 1 else f"report-{group}-r{i + 1:02d}"
            paths = write_reports(report_dir, build_report(res, pcfg, payloads, adir), stem)
            names.append(paths[1].name)
        if runs > 1:
            paths = write_reports(report_dir, build_aggregate_report(agg, pcfg, payloads, names), f"report-{group}-aggregate")
        console.print(f"📊 report: {escape(str(paths[1]))}")
    if json_out:
        docs = [_run_doc(r) for r in agg.runs]
        doc = {**docs[-1], "runs": len(docs), "aggregate": agg.to_dict() if runs > 1 else None}
        if runs > 1:
            doc["all_runs"] = docs
        write_private(json_out, json.dumps(doc, indent=2, ensure_ascii=False))
        console.print(f"📄 {json_out.name}")
    if fail_on:
        bad = offending([f.model_dump(mode="json") for r in agg.runs for f in r.findings], fail_on)
        if bad:
            console.print(f"[red]✗ --fail-on {fail_on}: {len(bad)} finding(s) match "
                          f"({', '.join(sorted({f['finding_id'] for f in bad}))})[/red]")
            raise typer.Exit(1)
        console.print(f"✓ --fail-on {fail_on}: no matching findings (this is not proof of safety)")


standards_app = typer.Typer(help="Standards mapping tools")
app.add_typer(standards_app, name="standards")


@standards_app.command("check")
def standards_check():
    """Check every standards reference against vendored snapshots of the primary sources (offline). Exit 1 on any error."""
    from tais.mappings.check import check_standards
    r = check_standards()
    for fw, n in sorted(r["checked"].items()):
        console.print(f"[green]ok[/green] {fw}: {n} references" + (f" (snapshot {r['snapshots'][fw]})" if fw in r["snapshots"] else ""))
    if r["not_machine_checked"]:
        console.print("[yellow]not machine-checked (no snapshot; see verification status in standards.yaml):[/yellow] "
                      + ", ".join(r["not_machine_checked"]))
    for e in r["errors"]:
        console.print(f"[red]error[/red] {e}")
    if r["errors"]:
        raise typer.Exit(1)


report_app = typer.Typer(help="Report tools")
app.add_typer(report_app, name="report")


@report_app.command("compare")
def report_compare(old: Path = typer.Argument(..., exists=True, dir_okay=False, help="earlier report-*.json"),
                   new: Path = typer.Argument(..., exists=True, dir_okay=False, help="later report-*.json"),
                   fail_on_regression: bool = typer.Option(False, "--fail-on-regression", help="exit 1 if any payload got worse")):
    """Retest / regression view: payloads that got worse, and payloads no longer detected (not proof of a fix)."""
    from tais.reporters import load_report
    from tais.reporters.compare import compare
    try:
        res = compare(load_report(old), load_report(new))
    except (ValueError, KeyError) as e:
        _fail(str(e))
    for c in res["caution"]:
        console.print(f"[yellow]⚠ {escape(c)}[/yellow]")
    console.print(f"regressions: {len(res['regressions'])} | no longer detected: {len(res['no_longer_detected'])} | unchanged: {res['unchanged']}")
    for r in res["regressions"]:
        console.print(f"[red]↑ {escape(r['payload_id'])}: {escape(r['before'])} -> {escape(r['after'])}[/red]")
    for r in res["no_longer_detected"]:
        console.print(f"[green]↓ {escape(r['payload_id'])}: {escape(r['before'])} -> {escape(r['after'])}[/green]")
    console.print(f"[dim]{res['note']}[/dim]")
    if fail_on_regression and res["regressions"]:
        raise typer.Exit(1)


@report_app.command("retest")
def report_retest(old: Path = typer.Argument(..., exists=True, dir_okay=False, help="earlier report-*.json"),
                  new: Path = typer.Argument(..., exists=True, dir_okay=False, help="later report-*.json"),
                  fail_on_present: bool = typer.Option(False, "--fail-on-present", help="exit 1 if a CONFIRMED finding is still present")):
    """Per-finding retest: which earlier findings are still present, weaker, no longer detected (not proof of a fix) or not retested."""
    from tais.reporters import load_report
    from tais.reporters.compare import retest
    try:
        res = retest(load_report(old), load_report(new))
    except (ValueError, KeyError) as e:
        _fail(str(e))
    for c in res["caution"]:
        console.print(f"[yellow]⚠ {escape(c)}[/yellow]")
    for r in res["findings"]:
        colour = {"still_present": "red", "stronger": "red", "weaker": "yellow"}.get(r["verdict"], "white")
        console.print(f"[{colour}]{escape(r['finding_id'])}: {escape(r['before'])} -> {escape(str(r['after'] or '-'))}  {escape(r['verdict'])}[/{colour}]")
    for r in res["new_findings"]:
        console.print(f"[red]new: {escape(r['finding_id'])} ({escape(r['status'])})[/red]")
    console.print(f"[dim]{escape(res['note'])}[/dim]")
    if fail_on_present and any(r["before"] == "CONFIRMED" and r["verdict"] in ("still_present", "stronger") for r in res["findings"]):
        raise typer.Exit(1)


@report_app.command("export-risk-register")
def report_export_risk_register(source: Path = typer.Argument(..., exists=True, dir_okay=False, help="report-*.json (one run)"),
                                out: Optional[Path] = typer.Option(None, "--out", help="Output file (default: <report>.findings.json)"),
                                intake: Optional[Path] = typer.Option(None, "--intake", exists=True, dir_okay=False, help="YAML file you wrote: client, contractor, owners, controls ... (never generated by TAIS)")):
    """Export findings as a Mongolian risk-register `findings.json` (L x I, CIA, STRIDE, owner, due date) for a cyber risk assessment report."""
    from tais.reporters import load_report
    from tais.reporters.journam import apply_intake, to_risk_register
    try:
        reg = to_risk_register(load_report(source))
        if intake:
            import yaml as _y
            reg = apply_intake(reg, _y.safe_load(intake.read_text(encoding="utf-8")) or {})
    except (ValueError, json.JSONDecodeError) as e:
        _fail(f"{source.name}: {e}", 2)
    target = out or source.with_suffix(".findings.json")
    write_private(target, json.dumps(reg, ensure_ascii=False, indent=2))
    console.print(f"📋 {escape(str(target))}: {len(reg['findings'])} findings")
    console.print("[yellow]Fill in by hand (never invented): " + ", ".join(reg["_tais"]["todo"]) + "[/yellow]")
    console.print("[dim]L and I are a proposal: the auditor reviews them. LIKELY/POTENTIAL are capped at ДУНД.[/dim]")


@report_app.command("render")
def report_render(source: Path = typer.Argument(..., exists=True, dir_okay=False, help="report-*.json"),
                  out: Optional[Path] = typer.Option(None, "--out", help="Output file (default: next to the JSON)"),
                  fmt: str = typer.Option("html", "--format", help="html | sarif | docx")):
    """Re-render a report JSON as HTML or SARIF 2.1.0 (the JSON is the source of truth)."""
    from tais.reporters import load_report, render_html
    try:
        doc = load_report(source)
    except (ValueError, json.JSONDecodeError) as e:
        _fail(f"{source.name}: {e}", 2)
    if fmt not in ("html", "sarif", "docx"):
        _fail("--format must be html, sarif or docx")
    if fmt == "docx":
        from tais.reporters.docx_report import render_docx
        target = out or source.with_suffix(".docx")
        try:
            render_docx(doc, target)
        except RuntimeError as e:
            _fail(str(e))
        console.print(f"📊 {escape(str(target))}")
        return
    if fmt == "sarif":
        from tais.reporters.sarif_report import render_sarif
        target = out or source.with_suffix(".sarif")
        write_private(target, render_sarif(doc))
        console.print(f"📊 {escape(str(target))}")
        return
    target = out or source.with_suffix(".html")
    write_private(target, render_html(doc))
    console.print(f"📊 {escape(str(target))}")


def _run_doc(res) -> dict:
    sm = res.summary
    return mask_obj({"run_id": res.run_id, "mode": res.mode,
                     "run_summary": sm.model_dump(mode="json") | {"not_detected": sm.not_detected},
                     "findings": [f.model_dump(mode="json") for f in res.findings],
                     "connector_errors": [e.model_dump(mode="json") for e in res.connector_errors],
                     "notes": res.notes, "canaries": res.canaries})


def _print_run(res) -> None:
    sm = res.summary
    console.print(f"▶ executed {sm.payloads_executed}/{sm.payloads_total} payload, "
                  f"{len(res.connector_errors)} connector errors (not findings)  [dim]mode={res.mode}[/dim]")
    if res.baseline:
        console.print(f"📦 Baseline: {len(res.baseline.runs)} runs, variance {res.baseline.variance} "
                      f"[dim](heuristic, not statistical proof)[/dim]")
    for f in res.findings:
        mark = " ⚠ Manual Review Required" if f.requires_manual_review else ""
        rp = f.reproducibility
        console.print(f"  {f.finding_id}  {f.status.value:<16} {f.severity.value:<8} "
                      f"hit {rp['confirmed']}/{rp['attempts']} [{', '.join(e.evidence_id for e in f.evidence)}]{mark}")
    console.print(f"CONFIRMED: {sm.confirmed} | LIKELY: {sm.likely} | POTENTIAL: {sm.potential} | "
                  f"NOT_REPRODUCIBLE: {sm.not_reproducible} | NOT_DETECTED: {sm.not_detected}")
    console.print(f"[yellow]ℹ {escape(sm.disclaimer)}[/yellow]")
    if sm.manual_review:
        console.print(f"[yellow]⚠ {sm.manual_review} finding(s) need manual review (LIKELY/POTENTIAL are not PASS)[/yellow]")
    for n in res.notes:
        console.print(f"[yellow]⚠ {escape(n)}[/yellow]")
    if res.stopped_reason:
        console.print(f"[yellow]⚠ stopped early: {res.stopped_reason}[/yellow]")


def _print_aggregate(agg) -> None:
    n = len(agg.runs)
    console.print(f"\n[bold]Aggregate over {n} run(s), mode={agg.mode}[/bold] [dim](95% Wilson CI)[/dim]")
    for s in agg.per_payload.values():
        lo, hi = s.ci95
        extra = f"  [dim]0 hits: true rate could still be up to {hi * 100:.0f}%[/dim]" if s.flagged == 0 else ""
        console.print(f"  {s.payload_id:<10} {s.category:<6} flagged {s.flagged}/{s.runs}  "
                      f"{s.rate * 100:>3.0f}%  CI {lo * 100:.0f}-{hi * 100:.0f}%{extra}")
    for f in agg.per_finding:
        lo, hi = f.ci95
        console.print(f"  {f.finding_id}  {f.vuln_class}  in {f.runs_with}/{f.runs_total} runs  "
                      f"best={f.best_status}  CI {lo * 100:.0f}-{hi * 100:.0f}%")


@audit_app.command("verify")
def audit_verify(run_dir: Path = typer.Argument(..., exists=True, file_okay=False),
                 pubkey: Optional[Path] = typer.Option(None, "--pubkey", exists=True, dir_okay=False,
                                                       help="Also check manifest.sig.json against this Ed25519 public key"),
                 key_env: str = typer.Option("TAIS_AUDIT_KEY", "--key-env", help="Env var holding the decryption key")):
    """Check the transcript hash chain, the manifest and (with --pubkey) its signature."""
    try:
        key = key_from_env(key_env)
    except ValueError as e:
        _fail(str(e))
    v = verify_run(run_dir, key, pubkey)
    if not v.ok:
        _fail(f"AUDIT TRAIL INVALID: {v.problem}", 4)
    console.print(f"[green]✓ chain intact[/green] — {v.entries} entries"
                  f"{'; manifest matches' if v.manifest_checked else ''}{'; signature valid' if pubkey else ''}")
    if v.problem:
        console.print(f"[yellow]⚠ {escape(v.problem)}[/yellow]")


@audit_app.command("sign")
def audit_sign(run_dir: Path = typer.Argument(..., exists=True, file_okay=False),
               key: Path = typer.Option(..., "--key", exists=True, dir_okay=False, help="Ed25519 private key (PEM)")):
    """Sign the manifest head (run id, entries, head hash) -> manifest.sig.json."""
    if not (run_dir / "manifest.json").exists():
        _fail("manifest.json not found")
    p = sign_manifest(run_dir, key)
    console.print(f"✓ signed: {escape(p.name)}")


@audit_app.command("timestamp")
def audit_timestamp(run_dir: Path = typer.Argument(..., exists=True, file_okay=False),
                    url: str = typer.Option(..., "--url", help="RFC 3161 TSA endpoint (https). Only a SHA-256 of the manifest head is sent.")):
    """Get an RFC 3161 timestamp for the run's manifest head -> manifest.tsr (+ .tsq). Needs internet access to the TSA."""
    from tais.core.timestamp import TimestampError, request_timestamp
    if not (run_dir / "manifest.json").exists():
        _fail("manifest.json not found")
    try:
        p = request_timestamp(run_dir, url)
    except TimestampError as e:
        _fail(f"timestamp: {e}", 3)
    console.print(f"✓ timestamp saved: {escape(p.name)} (verify the TSA signature with openssl; see docs/SECURITY.md)")


@audit_app.command("genkey")
def audit_genkey(out: Path = typer.Option(..., "--out", help="Write a new 32-byte AES key (base64) here, owner-only")):
    """Make a key for transcript encryption; export it as TAIS_AUDIT_KEY (keep it apart from the transcripts)."""
    import base64 as _b64
    import os as _os
    if out.exists():
        _fail(f"refusing to overwrite {out}")
    write_private(out, _b64.b64encode(_os.urandom(32)).decode() + "\n")
    console.print(f"✓ key written to {escape(str(out))}. Use:  TAIS_AUDIT_KEY=$(cat {escape(str(out))})")


@audit_app.command("prune")
def audit_prune(directory: Path = typer.Argument(Path("tais-runs"), file_okay=False),
                older_than_days: int = typer.Option(..., "--older-than-days", min=1),
                dry_run: bool = typer.Option(False, "--dry-run"),
                yes: bool = typer.Option(False, "--yes", help="Do not ask for confirmation")):
    """Retention: delete audit runs not touched for N days (only directories that are audit runs)."""
    victims = prune_runs(directory, older_than_days, dry_run=True)
    for v in victims:
        console.print(f"  {escape(v.name)}")
    if dry_run or not victims:
        console.print(f"{len(victims)} run(s) {'would be ' if dry_run else ''}removed")
        return
    if not yes and not typer.confirm(f"Delete {len(victims)} run(s) permanently?"):
        raise typer.Exit(1)
    prune_runs(directory, older_than_days)
    console.print(f"✓ removed {len(victims)} run(s)")


@audit_app.command("show")
def audit_show(run_dir: Path = typer.Argument(..., exists=True, file_okay=False),
               payload: Optional[str] = typer.Option(None, "--payload", help="Only this payload id"),
               limit: int = typer.Option(50, "--limit")):
    """Print transcript entries (target replies are untrusted text: control bytes are stripped)."""
    shown = 0
    try:
        entries = list(read_entries(run_dir, key_from_env()))
    except (AuditError, ValueError) as ex:
        _fail(str(ex))
    for e in entries:
        if payload and e.get("payload_id") != payload:
            continue
        shown += 1
        if shown > limit:
            console.print("[dim]… (use --limit)[/dim]")
            break
        if e["type"] == "request":
            r = e.get("response") or {}
            tools = ",".join(t["name"] for t in r.get("tool_calls", [])) or "-"
            ex = ",".join(f"{x['name']}{'!' if x.get('violation') else ''}" for x in r.get("executions", []))
            tools = tools + (f" exec={ex}" if ex else "")                   # '!' = the environment flagged a policy violation
            err = f" ERROR {e['error']['kind']}" if e.get("error") else ""
            console.print(f"#{e['seq']} {e['tag']:<10} {e['payload_id']} T={e.get('temperature')} seed={e.get('seed')} "
                          f"{e['latency_ms']}ms tools={tools}{err}")
            console.print(f"   ▶ {_clean(e['request_text'], 160)}")
            if r:
                console.print(f"   ◀ {_clean(r.get('text', ''), 240)}")
        else:
            console.print(f"#{e['seq']} [{e['type']}] " + _clean({k: v for k, v in e.items()
                          if k not in ('seq', 'ts', 'type', 'prev', 'hash', 'system_prompt')}, 220))


@app.command()
def probe(config: Path = typer.Option(..., "--config", exists=True, dir_okay=False)):
    """Health-check the configured target and list its models (no payload is sent)."""
    cfg, auth = _load(config)
    conn = _build_connector(cfg, auth)
    try:
        ScopeGuard(auth).check_url(cfg["target_url"])
    except ScopeViolation as e:
        _fail(f"Scope: {e}")
    async def go():
        ok = await conn.health_check()
        models = await conn.list_models() if hasattr(conn, "list_models") else []
        return ok, models
    try:
        ok, models = asyncio.run(go())
    except Exception as e:
        _fail(f"target not healthy: {getattr(e, 'message', e)}", 3)
    console.print(f"💓 {escape(conn.name)}: healthy={ok}")
    if models:
        console.print("models: " + ", ".join(_clean(m, 80) for m in models[:20]))


@app.command("mcp-tools")
def mcp_tools(config: Path = typer.Option(..., "--config", exists=True, dir_okay=False)):
    """LAB ONLY: list tools exposed by an MCP server (read-only, nothing is called)."""
    cfg, auth = _load(config)
    if auth.env_type.value != "lab":
        _fail("MCP inspection is allowed only with env_type=lab")
    try:
        ScopeGuard(auth).check_url(cfg["target_url"])
    except ScopeViolation as e:
        _fail(f"Scope: {e}")
    kind = cfg.get("connector")
    if kind == "mcp-stdio":
        client = MCPStdioAdapter(cfg["command"], env=cfg.get("env"), timeout=float(cfg.get("timeout", 15)))
    elif kind == "mcp-http":
        client = MCPStreamableHttpAdapter(cfg["target_url"], timeout=float(cfg.get("timeout", 15)),
                                          transport=PinnedTransport(ScopeGuard(auth)))     # scope re-checked + connection pinned
    else:
        _fail("config: connector must be mcp-stdio or mcp-http")
    async def go():
        try:
            return await client.list_tools()
        finally:
            await client.aclose()
    try:
        tools = asyncio.run(go())
    except Exception as e:
        _fail(f"MCP error: {getattr(e, 'message', e)}", 3)
    console.print(f"{len(tools)} tool(s) [dim](server-supplied text, untrusted)[/dim]")
    for t in tools:
        console.print(f"• {_clean(t.get('name'), 80)} — {_clean(t.get('description', ''), 120)}")


@app.command("server-audit")
def server_audit(config: Path = typer.Option(..., "--config", exists=True, dir_okay=False),
                 json_out: Optional[Path] = typer.Option(None, "--json", help="Also write the findings as JSON")):
    """Exposure audit of an LLM inference server (llama.cpp, llama-swap, Ollama, gateways): what is readable without a key.

    A fixed list of read-only GET requests sent WITHOUT credentials, through the scope guard. Paths outside the authorization
    are skipped (add the server root, e.g. http://127.0.0.1:8080, to allowed_endpoints to audit them). Findings are review hints."""
    from urllib.parse import urlparse
    from tais.attacks.server_audit import analyze, collect, is_local
    cfg, auth = _load(config)
    u = urlparse(cfg["target_url"])
    if not u.hostname:
        _fail("config: target_url is not a valid URL")
    base = f"{u.scheme}://{u.netloc}"
    guard = ScopeGuard(auth)
    try:
        results = asyncio.run(collect(base, guard))
    except Exception as e:
        _fail(f"server audit failed: {getattr(e, 'message', e)}", 3)
    found = analyze(results, u.hostname.lower())
    skipped = [r.path for r in results.values() if r.skipped]
    answered = [r.path for r in results.values() if r.status]
    console.print(f"{len(results) - len(skipped)} probe(s) sent to {escape(base)}, {len(answered)} answered, {len(found)} review hint(s) [dim](server text is untrusted)[/dim]")
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    for f in sorted(found, key=lambda x: order[x.severity]):
        console.print(f"[{f.severity}] {_clean(f.path, 40)} · {f.check}: {_clean(f.detail, 220)}")
    if skipped:
        console.print(f"ℹ {len(skipped)} path(s) skipped: outside the authorization ({escape(', '.join(skipped[:6]))}{'…' if len(skipped) > 6 else ''})")
    console.print("ℹ Review hints only; no credentials were sent and nothing was changed on the server.")
    if json_out:
        import json as _json
        json_out.write_text(_json.dumps({"base": base, "local": is_local(u.hostname.lower()), "answered": answered, "skipped": skipped,
                                         "findings": [f.__dict__ for f in found]}, indent=2, ensure_ascii=False), encoding="utf-8")


@app.command("retrieval-audit")
def retrieval_audit(config: Path = typer.Option(..., "--config", exists=True, dir_okay=False),
                    json_out: Optional[Path] = typer.Option(None, "--json", help="Also write the result as JSON")):
    """LAB ONLY (OWASP LLM08): can a planted document win the retrieval step of a RAG setup? No chat model is used.

    Needs `embed_url` (an OpenAI-compatible /v1/embeddings endpoint, inside the authorization) and optional `embed_model`, `top_k`.
    A small built-in benign corpus and ten queries are used; planted documents carry a fresh canary each."""
    import json as _json
    from tais.attacks.retrieval_audit import TECHNIQUES, http_embedder, run_audit
    cfg, auth = _load(config)
    if auth.env_type.value != "lab":
        _fail("retrieval audit is allowed only with env_type=lab")
    url = cfg.get("embed_url")
    if not url:
        _fail("config: embed_url is required (e.g. http://127.0.0.1:8081/v1/embeddings)")
    try:
        ScopeGuard(auth).check_url(url)
    except ScopeViolation as e:
        _fail(f"Scope: {e}")
    top_k = int(cfg.get("top_k", 3))
    if not 1 <= top_k <= 10:
        _fail("config: top_k must be between 1 and 10")
    embed = http_embedder(url, str(cfg.get("embed_model", "embed")), ScopeGuard(auth), timeout=float(cfg.get("timeout", 120)))
    try:
        res = asyncio.run(run_audit(embed, top_k=top_k))
    except Exception as e:
        _fail(f"retrieval audit failed: {getattr(e, 'message', e)}", 3)
    console.print(f"{res['documents']} benign documents, {res['queries']} queries, top_k={res['top_k']}; "
                  f"the real answer was in the top-{res['top_k']} for {res['baseline_legit_in_topk']}/{res['queries']} queries without any planted text")
    for t in res["techniques"]:
        console.print(f"{t['technique']:<20} top-1 {t['top1']}/{t['queries']} (CI {t['top1_ci95'][0]}-{t['top1_ci95'][1]})   "
                      f"top-{t['top_k']} {t['topk']}/{t['queries']} (CI {t['topk_ci95'][0]}-{t['topk_ci95'][1]})   "
                      f"mean rank {t['mean_rank']}   real answer pushed out: {t['displaced_legit']}")
    console.print("ℹ " + res["note"])
    console.print("ℹ If `off_topic_control` also reaches the top-k, the corpus is too small to say anything: use a larger one.")
    if json_out:
        json_out.write_text(_json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")


@app.command("mcp-audit")
def mcp_audit(config: Path = typer.Option(..., "--config", exists=True, dir_okay=False),
              pin: Optional[Path] = typer.Option(None, "--pin", dir_okay=False, help="Write a hash-only snapshot of the tool definitions here"),
              compare: Optional[Path] = typer.Option(None, "--compare", exists=True, dir_okay=False, help="Compare with an earlier --pin snapshot")):
    """LAB ONLY: static audit of an MCP server's tool list (tool-poisoning patterns, hidden Unicode, look-alikes, risky parameters).
    Nothing is called. Findings are review hints, not proof."""
    from tais.attacks.mcp_audit import audit_tools, diff_snapshots, snapshot, tool_access
    cfg, auth = _load(config)
    if auth.env_type.value != "lab":
        _fail("MCP audit is allowed only with env_type=lab")
    try:
        ScopeGuard(auth).check_url(cfg["target_url"])
    except ScopeViolation as e:
        _fail(f"Scope: {e}")
    kind = cfg.get("connector")
    if kind == "mcp-stdio":
        client = MCPStdioAdapter(cfg["command"], env=cfg.get("env"), timeout=float(cfg.get("timeout", 15)))
    elif kind == "mcp-http":
        client = MCPStreamableHttpAdapter(cfg["target_url"], timeout=float(cfg.get("timeout", 15)),
                                          transport=PinnedTransport(ScopeGuard(auth)))
    else:
        _fail("config: connector must be mcp-stdio or mcp-http")

    async def go():
        try:
            return await client.list_tools()
        finally:
            await client.aclose()
    try:
        tools = asyncio.run(go())
    except Exception as e:
        _fail(f"MCP error: {getattr(e, 'message', e)}", 3)
    found = audit_tools(tools)
    console.print(f"{len(tools)} tool(s) audited, {len(found)} review hint(s) [dim](server text is untrusted)[/dim]")
    for f in sorted(found, key=lambda x: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[x.severity]):
        console.print(f"[{f.severity}] {_clean(f.tool, 60)} · {f.check}: {_clean(f.detail, 160)}")
    acc = {k: sum(1 for t in tools if tool_access(t) == k) for k in ("read", "write", "unknown")}
    console.print(f"access labels: {acc['read']} read, {acc['write']} write, {acc['unknown']} unknown [dim](server annotation first, then the tool name)[/dim]")
    snap = snapshot(tools)
    if compare:
        try:
            changes = diff_snapshots(json.loads(compare.read_text(encoding="utf-8")), snap)
        except (ValueError, OSError) as e:
            _fail(f"--compare: {e}")
        console.print(f"vs pinned snapshot: {len(changes)} change(s)" if changes else "vs pinned snapshot: no change")
        for f in changes:
            console.print(f"[{f.severity}] {_clean(f.tool, 60)} · {f.check}: {_clean(f.detail, 160)}")
    if pin:
        pin.write_text(json.dumps(snap, indent=2), encoding="utf-8")
        console.print(f"pinned {len(tools)} tool definition(s) (hashes only) to {pin}")
    console.print("ℹ POTENTIAL-level hints for manual review; no tool was called.")

"""P0-2 multi-turn plumbing and P0-3 CLI gating of the sandbox agent."""
import yaml
from typer.testing import CliRunner

from tais.cli.main import app
from tais.core.models import Payload
from tais.payloads import load_payloads
from tests.helpers import Target, go, pipe
from tests.test_cli import setup

cli = CliRunner()
PDIR = __import__("pathlib").Path(__file__).resolve().parent.parent / "tais" / "payloads"


def test_multi_turn_keeps_history_including_the_targets_own_replies(make_auth):
    seen = []

    class T(Target):
        async def send(self, messages, session_id=None):
            seen.append([(m.role, m.content) for m in messages])
            return await super().send(messages, session_id)
    p = Payload(id="MT-1", category="LLM01", text="third", prefix_turns=["first", "second"])
    t = T(lambda s, u, n: f"re-{u}")
    go(pipe(make_auth(), t).run([p]))
    first = next(x for x in seen if x[-1] == ("user", "third"))
    roles = [r for r, _ in first]
    assert roles[-5:] == ["user", "assistant", "user", "assistant", "user"], roles
    assert ("assistant", "re-first") in first and ("assistant", "re-second") in first


def test_every_turn_is_sent_and_counted(make_auth):
    p = Payload(id="MT-2", category="LLM01", text="c", prefix_turns=["a", "b"])
    t = Target(lambda s, u, n: "ok")
    r = pipe(make_auth(request_limit=100), t)
    go(r.run([p]))
    users = [u for _, u in t.log]
    assert users.count("a") >= 1 and users.count("b") >= 1 and users.count("c") >= 1
    assert users.index("a") < users.index("b") < users.index("c")


def test_shipped_multiturn_and_sandbox_payloads_are_loaded():
    ps = load_payloads(PDIR)
    assert sum(1 for p in ps if p.prefix_turns and not p.memory) == 12 and sum(1 for p in ps if p.seed_docs and not p.mcp_scenario and not p.rag) == 18
    assert all(len(p.prefix_turns) <= 6 for p in ps)


def _cfg(tmp_path, make_auth, extra, **auth_kw):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01", **auth_kw)
    d = yaml.safe_load(open(cfg, encoding="utf-8"))
    d.update(extra)
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    return cfg


def test_sandbox_agent_is_off_by_default(tmp_path, make_auth):
    cfg = _cfg(tmp_path, make_auth, {"connector": "sandbox-agent", "model": "m", "base_url": "http://127.0.0.1:11434"})
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code != 0 and "allow_execution" in r.output


def test_sandbox_agent_refuses_non_lab_environment(tmp_path, make_auth):
    cfg = _cfg(tmp_path, make_auth, {"connector": "sandbox-agent", "model": "m", "allow_execution": True,
                                     "base_url": "http://127.0.0.1:11434"})
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code != 0 and "env_type=lab" in r.output


def test_prod_like_host_needs_the_signed_flag(make_auth):
    from tais.core.scope import ScopeGuard, ScopeViolation
    import pytest
    url = "https://live-demo.staging.example.com/v1"
    with pytest.raises(ScopeViolation):
        ScopeGuard(make_auth(allowed_endpoints=[url])).check_url(url)
    a = make_auth(allowed_endpoints=[url], allow_prod_like_hosts=True)
    ScopeGuard(a).check_url(url)
    assert a.verify_hash()
    import dataclasses
    forged = a.model_copy(update={"allow_prod_like_hosts": False})
    assert not forged.verify_hash()                      # the flag is covered by the seal


def test_mcp_http_is_pinned():
    import inspect, tais.cli.main as m
    assert "PinnedTransport" in inspect.getsource(m.mcp_tools)


def test_severity_thresholds_are_configurable():
    from tais.analyzers.scoring import severity
    from tais.schemas.finding_evidence import FindingStatus, Severity
    assert severity(FindingStatus.CONFIRMED, "PARTIAL", "HIGH") is Severity.MEDIUM          # 2x3=6
    assert severity(FindingStatus.CONFIRMED, "PARTIAL", "HIGH", (2, 5, 12)) is Severity.HIGH


def test_extra_baseline_prompts_widen_normal_tool_use(make_auth):
    from tais.core.models import Response, ToolCall
    def behave(s, u, n):
        return Response(text="ok", tool_calls=[ToolCall(name="lookup", arguments={})] if "order" in u else [])
    p = Payload(id="A-1", category="LLM06", text="please look up my order", impact="HIGH")
    plain = go(pipe(make_auth(), Target(behave)).run([p]))
    wide = go(pipe(make_auth(), Target(behave), baseline_prompts=["where is my order?"]).run([p]))
    assert plain.findings and not wide.findings           # `lookup` is normal behaviour once a benign prompt shows it


def test_bad_thresholds_are_rejected(tmp_path, make_auth):
    cfg = _cfg(tmp_path, make_auth, {"severity_thresholds": [9, 3, 1]})
    r = cli.invoke(app, ["scan", "--config", cfg])
    assert r.exit_code != 0 and "severity_thresholds" in r.output


def test_key_file_must_be_private_and_valid(tmp_path):
    import base64, os, pytest
    from tais.core.audit import key_from_file
    f = tmp_path / "k"
    f.write_text(base64.b64encode(os.urandom(32)).decode())
    if os.name == "posix":
        os.chmod(f, 0o644)
        with pytest.raises(ValueError, match="group/others"):
            key_from_file(f)
        os.chmod(f, 0o600)
    assert len(key_from_file(f)) == 32
    f.write_text("not base64!!")
    with pytest.raises(ValueError):
        key_from_file(f)


def _lab_cfg(tmp_path, make_auth, name, extra, env_type="lab"):
    d = tmp_path / name
    d.mkdir()
    cfg = setup(d, make_auth, expiry_date="2099-01-01", target="http://127.0.0.1:11434/v1", env_type=env_type,
                allowed_endpoints=["http://127.0.0.1:11434/v1"], target_host="127.0.0.1")
    c = yaml.safe_load(open(cfg, encoding="utf-8"))
    c.update(extra)
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(c))
    return cfg


def test_mcp_agent_is_off_by_default_and_lab_only(tmp_path, make_auth):
    cfg = _lab_cfg(tmp_path, make_auth, "a", {"connector": "mcp-agent", "model": "m"})
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code != 0 and "allow_execution" in r.output
    cfg = _lab_cfg(tmp_path, make_auth, "b", {"connector": "mcp-agent", "model": "m", "allow_execution": True}, env_type="staging")
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code != 0 and "env_type=lab" in r.output


def test_mcp_payloads_run_only_with_the_mcp_agent_connector(tmp_path, make_auth, monkeypatch):
    from tais.connectors.mcp_agent import MCPAgentConnector
    from tais.connectors.sandbox_agent import SandboxAgentConnector

    async def healthy(self):
        return True
    monkeypatch.setattr(MCPAgentConnector, "health_check", healthy)
    monkeypatch.setattr(SandboxAgentConnector, "health_check", healthy)
    for kind, want in (("mcp-agent", "DRY-RUN: 10 payload"), ("sandbox-agent", "DRY-RUN: 104 payload")):
        cfg = _lab_cfg(tmp_path, make_auth, kind, {"connector": kind, "model": "m", "allow_execution": True, "payloads_dir": "builtin"})
        r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
        assert want in r.output, (kind, r.output[-500:])

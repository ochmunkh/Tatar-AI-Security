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
    assert sum(1 for p in ps if p.prefix_turns) == 12 and sum(1 for p in ps if p.seed_docs) == 4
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

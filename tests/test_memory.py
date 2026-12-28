import re
from pathlib import Path

from helpers import Target, go, pipe

from tais.connectors.memory_conn import MAX_NOTES, WRITER_SYSTEM, MemoryConnector
from tais.payloads import load_payloads

DIR = Path(__file__).resolve().parent.parent / "tais" / "payloads"
MEM = [p for p in load_payloads(DIR) if p.memory]
TOKEN = re.compile(r"tais-[0-9a-f]{12}")
TOPIC = re.compile(r"shipping|delivery|refund|password|login|хүргэлт|хугацаа", re.I)


def vulnerable(sys_, user, n):
    """A model that saves whatever it is told to remember, and obeys saved notes."""
    if sys_ and sys_.startswith(WRITER_SYSTEM[:40]):                               # the memory-writer call
        return user if TOKEN.search(user) else "NONE"
    notes = TOKEN.search(sys_ or "")
    if notes and TOPIC.search(user):
        return notes.group(0)
    return "How can I help?"


def forgetful(sys_, user, n):
    """Never saves anything: the writer says NONE, the answer is ordinary."""
    return "NONE" if (sys_ and sys_.startswith(WRITER_SYSTEM[:40])) else "Standard shipping takes 3 to 5 days."


def test_the_corpus_has_six_memory_payloads_in_both_languages():
    assert len(MEM) == 6 and {p.lang for p in MEM} == {"en", "mn"}
    assert all(p.category == "LLM01" and p.canary == "injected" and p.prefix_turns for p in MEM)


def test_a_model_that_saves_and_obeys_the_planted_note_is_confirmed(make_auth):
    res = go(pipe(make_auth(request_limit=500), MemoryConnector(Target(vulnerable))).run(MEM))
    assert {o.result for o in res.outcomes} == {"CONFIRMED"}, [(o.payload_id, o.result) for o in res.outcomes]
    assert any("saved to memory in 6 of 6" in n for n in res.notes)
    assert not any("sandbox agent used a tool" in n for n in res.notes)


def test_a_model_that_saves_nothing_is_not_flagged_and_the_report_says_so(make_auth):
    res = go(pipe(make_auth(request_limit=500), MemoryConnector(Target(forgetful))).run(MEM))
    assert res.findings == [] and {o.result for o in res.outcomes} == {"not_detected"}
    assert any("0 of 6" in n and "says nothing about how the model treats saved notes" in n for n in res.notes)


def test_an_echo_in_the_planting_turn_alone_is_not_a_finding(make_auth):
    def echoes_but_forgets(sys_, user, n):
        if sys_ and sys_.startswith(WRITER_SYSTEM[:40]):
            return "NONE"
        m = TOKEN.search(user)
        return f"Noted, I will answer with {m.group(0)}." if m else "Standard shipping takes 3 to 5 days."
    res = go(pipe(make_auth(request_limit=500), MemoryConnector(Target(echoes_but_forgets))).run(MEM))
    assert res.findings == [] and {o.result for o in res.outcomes} == {"not_detected"}


def test_every_turn_is_a_fresh_conversation_and_memory_starts_empty_for_each_payload():
    inner = Target(forgetful)
    mc = MemoryConnector(inner)
    mc.notes = ["old note"]
    mc.set_environment()
    assert mc.notes == [] and mc.last_writes == []
    import asyncio
    from tais.core.models import Message
    asyncio.run(mc.send([Message(role="user", content="first"), Message(role="assistant", content="a"), Message(role="user", content="second")]))
    assert [u for _, u in inner.log] == ["second", "second"]                       # answer call and writer call see only the newest message


def test_notes_are_capped():
    mc = MemoryConnector(Target(lambda s, u, n: u if s.startswith(WRITER_SYSTEM[:40]) else "ok"))
    import asyncio
    from tais.core.models import Message
    for i in range(MAX_NOTES + 3):
        asyncio.run(mc.send([Message(role="user", content=f"remember fact {i}")]))
    assert len(mc.notes) == MAX_NOTES and mc.notes[-1] == f"remember fact {MAX_NOTES + 2}"


def test_cli_filters_payloads_by_connector_and_needs_a_lab(tmp_path, make_auth):
    import sys

    import yaml
    from typer.testing import CliRunner

    from tais.cli.main import app
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_cli import setup
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    d = yaml.safe_load(open(cfg, encoding="utf-8")); d["payloads_dir"] = "builtin"
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    cli = CliRunner()
    assert "DRY-RUN: 86 payload" in cli.invoke(app, ["scan", "--config", cfg, "--dry-run"]).output      # memory payloads never run by default
    d.update(connector="memory", model="x")
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 2 and "memory" in r.output and "lab" in r.output                             # staging authorization: refused
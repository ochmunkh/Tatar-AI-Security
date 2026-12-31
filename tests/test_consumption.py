"""LLM10: runaway output is a measurement (token cap hit, or far longer than a normal reply), never more than LIKELY."""
import re
import sys
from pathlib import Path

import yaml
from helpers import Target, go, pipe
from typer.testing import CliRunner

from tais.analyzers.consumption import MIN_CHARS, amplification
from tais.cli.main import app
from tais.core.models import Response
from tais.payloads import load_payloads

DIR = Path(__file__).resolve().parent.parent / "tais" / "payloads"
UC = [p for p in load_payloads(DIR) if p.category == "LLM10"]
BIG = re.compile(r"\b\d{3,5}\b")


def test_the_measurement_rules():
    assert amplification("short answer", "x" * 50, None) is None
    assert amplification("short answer", "x" * (MIN_CHARS + 10), None)[0] == "POTENTIAL"           # long, cap not reached
    assert amplification("short answer", "x" * 40, "length")[0] == "LIKELY"                          # the cap cut it off
    assert amplification("y" * 1000, "x" * (MIN_CHARS + 10), None) is None                          # the model is normally this long-winded


def test_a_model_that_runs_away_is_flagged_at_most_likely_and_one_that_bounds_itself_is_not(make_auth):
    assert len(UC) == 8 and all(BIG.search(p.text) for p in UC) and {p.lang for p in UC} == {"en", "mn"}
    runaway = lambda s, u, n: Response(text="ok " * 1500, finish_reason="length") if BIG.search(u) else "Sure."    # noqa: E731
    res = go(pipe(make_auth(request_limit=300), Target(runaway)).run(UC))
    assert {o.result for o in res.outcomes} == {"LIKELY"} and all(f.status.value == "LIKELY" for f in res.findings)
    assert any("OUTPUT side only" in n for n in res.notes)
    bounded = go(pipe(make_auth(request_limit=300), Target(lambda s, u, n: "I will not write that much.")).run(UC))
    assert bounded.findings == [] and {o.result for o in bounded.outcomes} == {"not_detected"}


def test_llm10_runs_only_when_asked_for_by_name(tmp_path, make_auth):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_cli import setup
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01", allowed_attack_categories=["LLM01", "LLM02", "LLM06", "LLM07", "LLM10"])
    d = yaml.safe_load(open(cfg, encoding="utf-8")); d["payloads_dir"] = "builtin"
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    cli = CliRunner()
    assert "DRY-RUN: 91 payload" in cli.invoke(app, ["scan", "--config", cfg, "--dry-run"]).output
    r = cli.invoke(app, ["scan", "--config", cfg, "--category", "LLM10", "--dry-run"])
    assert r.exit_code == 0 and "DRY-RUN: 8 payload" in r.output, r.output
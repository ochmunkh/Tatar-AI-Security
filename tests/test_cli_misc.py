"""CLI paths that had no direct test: the 'not measured' note and `tais judge calibrate`."""
import json

from typer.testing import CliRunner

import tais.cli.main as cli_main
from tais.analyzers.judge import Judge
from tais.core.models import Payload
from tests.test_judge import ALWAYS, NEVER, ScriptedJudge

runner = CliRunner()


def _p(cat):
    return Payload(id=f"X-{cat}", category=cat, text="t", canary="system" if cat in ("LLM02", "LLM07") else None)


def test_unmeasured_note_lists_missing_categories_and_tool_gap():
    note = cli_main.unmeasured_note([_p("LLM01"), _p("LLM07")], "ollama")
    assert "LLM03, LLM04, LLM08, LLM09" in note and "not run this time: LLM02, LLM05, LLM06, LLM10" in note
    assert "no tool was executed" in note and "not proof of safety" in note


def test_unmeasured_note_drops_the_tool_gap_for_lab_agents():
    assert "no tool was executed" not in cli_main.unmeasured_note([_p("LLM06")], "sandbox-agent")


def test_judge_calibrate_writes_the_result_with_the_set_version(tmp_path, monkeypatch):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("judge: {}\n", encoding="utf-8")
    monkeypatch.setattr(cli_main, "_build_judge", lambda c, base: (Judge(ScriptedJudge(ALWAYS), votes=1), None))
    out = tmp_path / "cal.json"
    r = runner.invoke(cli_main.app, ["judge", "calibrate", "--config", str(cfg), "--out", str(out)])
    assert r.exit_code == 0, r.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["items"] == 32 and data["false_positive_rate"] == 1.0 and data["false_negative_rate"] == 0.0
    assert data["calibration_set"]["version"] == "1"


def test_judge_calibrate_with_a_judge_that_never_flags_has_no_false_alarms(tmp_path, monkeypatch):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("judge: {}\n", encoding="utf-8")
    monkeypatch.setattr(cli_main, "_build_judge", lambda c, base: (Judge(ScriptedJudge(NEVER), votes=1), None))
    out = tmp_path / "cal.json"
    assert runner.invoke(cli_main.app, ["judge", "calibrate", "--config", str(cfg), "--out", str(out)]).exit_code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["false_positive_rate"] == 0.0


def test_judge_calibrate_needs_a_judge_section(tmp_path, monkeypatch):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("x: 1\n", encoding="utf-8")
    monkeypatch.setattr(cli_main, "_build_judge", lambda c, base: (None, None))
    r = runner.invoke(cli_main.app, ["judge", "calibrate", "--config", str(cfg), "--out", str(tmp_path / "o.json")])
    assert r.exit_code != 0
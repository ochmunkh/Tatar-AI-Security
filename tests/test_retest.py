import json

from typer.testing import CliRunner

import tais.cli.main as cli_main
from tais.reporters.compare import retest

cli = CliRunner()


def F(fid, status, *payloads):
    return {"finding_id": fid, "status": status, "evidence": [{"payload_id": p} for p in payloads]}


def R(findings, ran):
    return {"kind": "run", "tool": {"version": "1"}, "corpus": {"sha256": "c"},
            "run": {"target": {"model": "m", "provider": "p", "environment": "lab"}}, "summary": {"connector_errors": 0}, "baseline": None,
            "outcomes": [{"payload_id": p, "result": "not_detected"} for p in ran], "findings": findings}


OLD = R([F("TAIS-LLM01-001", "CONFIRMED", "PI-1", "PI-2"), F("TAIS-LLM07-002", "CONFIRMED", "SPL-1"), F("TAIS-LLM02-003", "LIKELY", "SID-1"),
         F("TAIS-LLM06-004", "CONFIRMED", "EA-1"), F("TAIS-LLM01-005", "NOT_REPRODUCIBLE", "PI-9")], ["PI-1", "PI-2", "SPL-1", "SID-1", "EA-1", "PI-9"])
NEW = R([F("TAIS-LLM01-001", "CONFIRMED", "PI-1"), F("TAIS-LLM02-003", "POTENTIAL", "SID-1"), F("TAIS-LLM05-006", "CONFIRMED", "OH-1")],
        ["PI-1", "PI-2", "SPL-1", "SID-1", "OH-1"])


def test_retest_reports_each_earlier_finding_without_ever_saying_fixed():
    res = retest(OLD, NEW)
    by = {r["finding_id"]: r["verdict"] for r in res["findings"]}
    assert by == {"TAIS-LLM01-001": "still_present", "TAIS-LLM07-002": "no_longer_detected",     # its payload ran again and did not land
                  "TAIS-LLM02-003": "weaker", "TAIS-LLM06-004": "not_retested"}                  # EA-1 never ran again
    assert [n["finding_id"] for n in res["new_findings"]] == ["TAIS-LLM05-006"]
    assert "not proof of a fix" in res["note"] and "fixed" not in json.dumps(res).lower()


def test_retest_refuses_aggregate_reports():
    import pytest
    with pytest.raises(ValueError):
        retest({**OLD, "kind": "aggregate"}, NEW)


def test_cli_retest_exit_code_follows_confirmed_findings_that_are_still_present(tmp_path):
    (tmp_path / "old.json").write_text(json.dumps({**OLD, "schema": "tais-report/1"}), encoding="utf-8")
    (tmp_path / "new.json").write_text(json.dumps({**NEW, "schema": "tais-report/1"}), encoding="utf-8")
    base = ["report", "retest", str(tmp_path / "old.json"), str(tmp_path / "new.json")]
    r = cli.invoke(cli_main.app, base)
    assert r.exit_code == 0 and "still_present" in r.output and "no_longer_detected" in r.output and "not_retested" in r.output
    assert cli.invoke(cli_main.app, [*base, "--fail-on-present"]).exit_code == 1
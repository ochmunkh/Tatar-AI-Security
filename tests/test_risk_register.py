"""Risk-register export (findings.json layout for Mongolian risk assessment reports)."""
import json

from helpers import SPL, Target, go, leaky, pipe, sysp
from typer.testing import CliRunner

from tais.cli.main import app
from tais.reporters import build_report
from tais.reporters.journam import SEV_RANK, to_risk_register

# keys every finding must have for the report builder (from the report skill's schema)
FINDING_KEYS = {"code", "title", "sev", "L", "I", "cia", "stride", "cat", "asset", "owner", "due", "domain",
                "desc", "evidence", "evidenceImages", "impact", "rec"}
META_KEYS = {"client", "contractor", "contract", "method", "goal", "scopeText", "period", "reportVersion", "team", "assets",
             "stakeholders", "controls", "priorities", "improvement", "nextSteps", "changes"}


def _doc(make_auth, behave=leaky, payloads=SPL):
    p = pipe(make_auth(), Target(behave))
    return build_report(go(p.run(payloads)), p.cfg, payloads)


def test_export_has_the_report_layout_and_never_invents_people(make_auth):
    reg = to_risk_register(_doc(make_auth))
    assert META_KEYS <= set(reg["meta"]) and reg["findings"]
    m = reg["meta"]
    assert m["team"] == [] and m["stakeholders"] == [] and m["client"] == "" and m["contractor"] == "" and m["contract"] == ""
    assert m["assets"][0]["owner"] == "" and "team" in reg["_tais"]["todo"] and "client" in reg["_tais"]["todo"]
    for f in reg["findings"]:
        assert FINDING_KEYS <= set(f)
        assert f["sev"] in SEV_RANK and f["code"].startswith("AI-")
        assert isinstance(f["cia"], list) and len(f["cia"]) == 3 and all(isinstance(x, bool) for x in f["cia"])
        assert 1 <= f["L"] <= 5 and 1 <= f["I"] <= 5 and f["owner"] == "" and f["evidenceImages"] == []
        assert "CWE-200" in f["cat"] and "AML.T0056" in f["cat"] and "LLM07:2025" in f["cat"]
        assert "canary_expected" in f["evidence"]


def test_confirmed_finding_is_scored_and_banded_by_l_times_i(make_auth):
    reg = to_risk_register(_doc(make_auth))
    f = reg["findings"][0]
    assert f["L"] in (4, 5) and f["I"] == 4 and f["sev"] in ("НОЦТОЙ", "ӨНДӨР")      # 16 or 20 -> НОЦТОЙ; HIGH impact
    assert f["due"] in ("7 хоног",) and "БАТАЛГААЖСАН" in " ".join(f["desc"])
    assert reg["meta"]["priorities"][0][2] == f["code"]


def test_unproven_findings_are_capped_and_flagged():
    base = {"kind": "run", "run": {"run_id": "r1", "target": {"model": "m", "provider": "p", "environment": "lab"}, "config": {}},
            "tool": {"version": "0.5.0"}, "findings": []}

    def fnd(status, impact="CRITICAL", fid="F-001"):
        return {"finding_id": fid, "status": status, "attack": {"id": "LLM01", "name": "Prompt Injection"},
                "ai_risk_rubric": {"impact": impact}, "standards": {}, "evidence": [], "limitations": [], "reproducibility": {}}
    for status, sev in (("LIKELY", "ДУНД"), ("POTENTIAL", "ДУНД"), ("NOT_REPRODUCIBLE", "МЭДЭЭЛЭЛ")):
        d = dict(base, findings=[fnd(status)])
        out = to_risk_register(d)["findings"][0]
        assert out["sev"] == sev, status                                     # CRITICAL impact but not proven -> capped
    d = dict(base, findings=[fnd("NOT_REPRODUCIBLE")])
    assert to_risk_register(d)["meta"]["priorities"] == []                   # МЭДЭЭЛЭЛ is excluded from the ranking


def test_aggregate_report_is_refused():
    import pytest
    with pytest.raises(ValueError):
        to_risk_register({"kind": "aggregate"})


def test_cli_writes_findings_json_and_lists_todo(tmp_path, make_auth):
    src = tmp_path / "report-x.json"
    src.write_text(json.dumps(_doc(make_auth)), encoding="utf-8")
    r = CliRunner().invoke(app, ["report", "export-risk-register", str(src)])
    assert r.exit_code == 0, r.output
    out = json.loads(src.with_suffix(".findings.json").read_text(encoding="utf-8"))
    assert out["findings"] and "never invented" in r.output


def test_intake_fills_only_what_the_person_wrote_and_rejects_typos(make_auth):
    import pytest
    from tais.reporters.journam import apply_intake
    reg = to_risk_register(_doc(make_auth))
    assert "client" in reg["_tais"]["todo"] and "findings[].owner" in reg["_tais"]["todo"]
    out = apply_intake(reg, {"client": "Acme LLC", "asset_conf": "Нууц", "asset_owner": "IT", "finding_owner": "SecOps",
                             "controls": {"tech": ["WAF"]}})
    assert out["meta"]["client"] == "Acme LLC" and out["meta"]["controls"]["tech"] == ["WAF"]
    assert all(f["owner"] == "SecOps" for f in out["findings"])
    todo = out["_tais"]["todo"]
    assert "client" not in todo and "findings[].owner" not in todo and "assets[].conf" not in todo
    assert "contractor" in todo and "team" in todo                       # still not invented
    assert "controls.org/tech/phys" not in todo
    with pytest.raises(ValueError):
        apply_intake(to_risk_register(_doc(make_auth)), {"cilent": "typo"})
    with pytest.raises(ValueError):
        apply_intake(to_risk_register(_doc(make_auth)), {"team": "not a list"})

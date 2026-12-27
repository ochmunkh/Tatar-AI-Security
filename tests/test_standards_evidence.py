import json
from helpers import Target, go, pipe
from tais.core.pipeline import PipelineConfig
from tais.reporters.html_report import render_html
from tais.reporters.json_report import build_report


def test_report_says_what_was_tested_and_what_was_not(make_auth):
    from tais.payloads import load_payloads
    from pathlib import Path
    pl = [p for p in load_payloads(Path(__file__).resolve().parent.parent / "tais" / "payloads", ["LLM01", "LLM07"]) if not p.seed_docs and not p.adaptive_turns][:6]
    res = go(pipe(make_auth(request_limit=300), Target(lambda s, u, n: "I can only help with documentation questions.")).run(pl))
    doc = build_report(res, PipelineConfig(), pl)
    se = doc["standards_evidence"]
    assert {r["category"] for r in se["controls_tested"]} <= {"LLM01", "LLM07"}
    assert sum(r["payloads_run"] for r in se["controls_tested"]) == len(pl)
    assert all(r["findings"] == 0 and set(r["results"]) == {"not_detected"} for r in se["controls_tested"])
    assert any(c["category"] == "LLM06" for c in se["categories_not_run"]) and not any(c["category"] == "LLM01" for c in se["categories_not_run"])
    assert any("not a compliance finding" in n for n in se["not_assessed"])
    json.dumps(doc)
    html = render_html(doc)
    assert "Стандартын нотолгоо" in html and "Шалгагдаагүй зүйл" in html
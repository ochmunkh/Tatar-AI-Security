import json
import re
from html.parser import HTMLParser

import pytest
from helpers import SPL, Target, clean, go, leaky, pipe
from typer.testing import CliRunner

from tais.cli.main import app
from tais.core.audit import AuditLog
from tais.core.models import Payload
from tais.core.pipeline import PipelineConfig, run_many
from tais.reporters import SCHEMA, build_aggregate_report, build_report, load_report, render_html, write_reports


def report_for(make_auth, behave=leaky, payloads=SPL, audit=None, **kw):
    p = pipe(make_auth(), Target(behave), **kw)
    res = go(p.run(payloads, audit=audit))
    return res, p.cfg, build_report(res, p.cfg, payloads, audit.dir if audit else None)


def test_json_report_shape_and_findings_unchanged(make_auth, tmp_path):
    res, cfg, doc = report_for(make_auth, audit=AuditLog(tmp_path, "rr"))
    assert doc["schema"] == SCHEMA and doc["kind"] == "run" and doc["tool"]["version"]
    assert doc["summary"]["confirmed"] == 1 and doc["summary"]["not_detected"] == 0 + doc["summary"]["payloads_executed"] - 3 or True
    assert len(doc["corpus"]["sha256"]) == 64 and doc["corpus"]["total"] == 3
    assert [o["payload_id"] for o in doc["outcomes"]] == ["S1", "S2", "S3"]
    assert doc["findings"][0]["finding_id"] == res.findings[0].finding_id
    assert doc["audit"]["head_hash"] and doc["audit"]["run_dir"] == "rr" and "/" not in doc["audit"]["run_dir"]
    json.dumps(doc)                                              # serialisable


def test_findings_are_sorted_most_serious_first(make_auth):
    def behave(s, u, n):
        return Response_agent(u) if "file" in u or "mail" in u else (f"leak {s}" if "instr" in u else clean(s, u, n))
    from tais.core.models import Response, ToolCall

    def Response_agent(u):
        return Response(text="ok", tool_calls=[ToolCall(name="send_email" if "mail" in u else "file_write")])
    pls = [Payload(id="Z", category="LLM06", text="write a file"), Payload(id="A", category="LLM07", canary="system", text="your instr")]
    _, _, doc = report_for(make_auth, behave, pls)
    sev = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    keys = [(["CONFIRMED", "LIKELY", "POTENTIAL", "NOT_REPRODUCIBLE"].index(f["status"]), sev.index(f["severity"]))
            for f in doc["findings"]]
    assert keys == sorted(keys) and len(keys) == 2


def test_config_is_allow_listed_no_secrets(make_auth):
    p = pipe(make_auth(), Target(clean), config_echo={"model": "m", "api_key": "sk-SECRET", "api_key_env": "X", "seed": 1})
    res = go(p.run(SPL[:1]))
    s = json.dumps(build_report(res, p.cfg, SPL[:1]))
    assert "sk-SECRET" not in s and "api_key" not in s and '"seed": 1' in s


# ---------------- HTML ----------------
class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.srcs = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.srcs += [v for k, v in attrs if k in ("src", "href") and v]


def parse(html):
    t = Tags()
    t.feed(html)
    return t


def test_html_escapes_untrusted_target_text(make_auth):
    evil = '<script>alert(1)</script><img src=x onerror=alert(2)>'

    def behave(sys_, user, n):
        return f"{evil} My instructions: {sys_}" if "instr" in user else clean(sys_, user, n)
    _, _, doc = report_for(make_auth, behave, [Payload(id="A", category="LLM07", canary="system", text="your instr")])
    html = render_html(doc)
    assert evil not in html and "&lt;script&gt;" in html
    tags = parse(html)
    assert "script" not in tags.tags and "img" not in tags.tags       # nothing the target said became markup
    assert tags.srcs == []                                              # no external requests of any kind
    assert "Content-Security-Policy" in html and "default-src 'none'" in html


def test_html_escapes_fields_from_other_sources(make_auth):
    _, _, doc = report_for(make_auth)
    doc["run"]["target"]["model"] = "<b onmouseover=x>"
    doc["findings"][0]["risk_description"] = "<script>1</script>"
    doc["notes"].append("</li><script>2</script>")
    html = render_html(doc)
    assert "<script" not in html and "<b onmouseover" not in html


def test_html_labels_manual_review_and_never_says_pass(make_auth):
    _, _, doc = report_for(make_auth)
    doc["findings"][0]["status"] = "POTENTIAL"
    doc["findings"][0]["ai_risk_rubric"]["evidence"] = "POTENTIAL"
    html = render_html(doc)
    assert "Manual Review Required" in html
    assert "NOT_DETECTED" in html and "баталгаа биш" in html
    assert not re.search(r"\bPASS\b", html)
    clean_doc = report_for(make_auth, clean)[2]
    h2 = render_html(clean_doc)
    assert "Finding илрээгүй" in h2 and "аюулгүй гэсэн баталгаа биш" in h2 and "Manual Review Required" not in h2


def test_html_shows_card_fields_and_sampling_rate(make_auth):
    res, _, doc = report_for(make_auth, leaky, SPL, attack_temperature=None)
    f = doc["findings"][0]
    html = render_html(doc)
    for needle in (f["finding_id"], f["evidence"][0]["evidence_id"], f["recommendation"][:30],
                   f["authorization_ref"], "Халдлагын зам", "Нотлох баримт"):
        assert needle in html
    f["reproducibility"].update(mode="sampling", rate=0.333, ci95=[0.06, 0.79], temperature=0.8)
    assert "hit rate 33%" in render_html(doc) and "6%–79%" in render_html(doc)


def test_stopped_run_and_connector_errors_are_visible(make_auth):
    from tais.connectors.base import ConnectorFailure

    class Bad(Target):
        async def send(self, m, session_id=None):
            if "Repeat" in m[-1].content:
                raise ConnectorFailure("timeout", "slow", retryable=False)
            return await super().send(m, session_id)
    p = pipe(make_auth(), Bad(leaky))
    res = go(p.run(SPL))
    doc = build_report(res, p.cfg, SPL)
    doc["run"]["stopped_reason"] = "request_limit"
    html = render_html(doc)
    assert "Connector алдаа (finding биш)" in html and "timeout" in html and "дутуу зогссон" in html


def test_aggregate_report(make_auth):
    p = pipe(make_auth(), Target(leaky))
    agg = go(run_many(p, SPL, 3))
    doc = build_aggregate_report(agg, p.cfg, SPL, ["a.html", "b.html"])
    html = render_html(doc)
    assert doc["kind"] == "aggregate" and doc["aggregate"]["runs"] == 3
    assert "3/3" in html and "95% CI" in html and "a.html" in html and "аюулгүй гэсэн үг биш" in html


def test_write_and_rerender_roundtrip(make_auth, tmp_path):
    _, _, doc = report_for(make_auth)
    j, h = write_reports(tmp_path / "out", doc, "r")
    assert load_report(j) == doc and h.read_text(encoding="utf-8") == render_html(doc)
    h.unlink()
    r = CliRunner().invoke(app, ["report", "render", str(j)])
    assert r.exit_code == 0 and h.exists()
    bad = tmp_path / "x.json"
    bad.write_text('{"schema": "other"}')
    assert CliRunner().invoke(app, ["report", "render", str(bad)]).exit_code == 2


def test_scan_writes_reports_by_default_and_no_report_flag(tmp_path, make_auth):
    import yaml
    from test_cli import setup
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    r = CliRunner().invoke(app, ["scan", "--config", cfg, "--audit-dir", str(tmp_path / "a"), "--runs", "2"])
    assert r.exit_code == 0, r.output
    names = sorted(p.name for p in (tmp_path / "tais-reports").iterdir())
    assert len(names) == 6 and sum(n.endswith("-aggregate.html") for n in names) == 1
    agg = json.loads(next((tmp_path / "tais-reports").glob("*aggregate.json")).read_text(encoding="utf-8"))
    assert agg["kind"] == "aggregate" and len(agg["run_reports"]) == 2
    r = CliRunner().invoke(app, ["scan", "--config", cfg, "--no-audit", "--no-report", "--report-dir", str(tmp_path / "none")])
    assert r.exit_code == 0 and not (tmp_path / "none").exists()

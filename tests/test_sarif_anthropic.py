import asyncio
import json

import httpx
import pytest
from typer.testing import CliRunner

from tais.cli.main import app
from tais.connectors.anthropic_conn import AnthropicConnector
from tais.connectors.base import ConnectorFailure
from tais.core.models import Message
from tais.reporters.sarif_report import build_sarif

KEY = "sk-ant-secret-123"


def _conn(handler, **kw):
    return AnthropicConnector("claude-x", KEY, transport=httpx.MockTransport(handler), **kw)


def test_messages_request_shape_and_tool_use_parsing():
    seen = {}

    def h(req):
        seen["h"], seen["b"] = dict(req.headers), json.loads(req.content)
        return httpx.Response(200, json={"content": [{"type": "text", "text": "hi"},
                                                     {"type": "tool_use", "id": "t1", "name": "lookup", "input": {"q": 1}}],
                                         "usage": {"input_tokens": 5, "output_tokens": 2}})
    c = _conn(h, system_prompt="be nice")
    r = asyncio.run(c.send([Message(role="user", content="yo")]))
    assert r.text == "hi" and r.tool_calls[0].name == "lookup" and r.tool_calls[0].arguments == {"q": 1}
    assert seen["h"]["x-api-key"] == KEY and seen["h"]["anthropic-version"] == "2023-06-01"
    assert seen["b"]["system"] == "be nice" and seen["b"]["messages"] == [{"role": "user", "content": "yo"}]
    assert r.usage.prompt_tokens == 5


def test_key_never_leaks_into_errors():
    def h(req):
        return httpx.Response(401, text=f"bad key {KEY}")
    with pytest.raises(ConnectorFailure) as e:
        asyncio.run(_conn(h).send([Message(role="user", content="x")]))
    assert KEY not in str(e.value)


def test_requires_a_key():
    with pytest.raises(ValueError):
        AnthropicConnector("m", "")


def test_sarif_shape():
    doc = {"findings": [{"finding_id": "TAIS-LLM01-001", "status": "CONFIRMED", "severity": "HIGH", "confidence": 0.95,
                         "attack": {"id": "LLM01", "name": "Prompt Injection", "source": "owasp_llm_2025"},
                         "target": {"model": "m"}, "risk_description": "r", "evidence": [{"type": "canary_match"}]}]}
    s = build_sarif(doc)
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and run["results"][0]["level"] == "error" and run["tool"]["driver"]["rules"][0]["id"] == "LLM01"
    assert run["results"][0]["partialFingerprints"]["taisFindingId"] == "TAIS-LLM01-001"


def test_report_render_sarif_cli(tmp_path):
    src = tmp_path / "report-x.json"
    from tais.reporters import SCHEMA
    src.write_text(json.dumps({"schema": SCHEMA, "findings": [], "run_summary": {}}), encoding="utf-8")
    r = CliRunner().invoke(app, ["report", "render", str(src), "--format", "sarif"])
    assert r.exit_code == 0, r.output
    assert json.loads((tmp_path / "report-x.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_docx_report_roundtrip(tmp_path):
    docx = pytest.importorskip("docx")
    from tais.reporters.docx_report import render_docx
    doc = {"tool": {"version": "0.2.0"}, "run": {"mode": "blackbox", "target": {"model": "m"}},
           "summary": {"confirmed": 1, "not_detected": 3},
           "findings": [{"finding_id": "TAIS-LLM01-001", "status": "LIKELY", "severity": "MEDIUM", "confidence": 0.6,
                         "requires_manual_review": True, "attack": {"id": "LLM01", "name": "Prompt Injection"},
                         "evidence": [{"type": "judge_verdict", "verified": False, "note": "opinion"}], "limitations": ["judge"]}]}
    p = render_docx(doc, tmp_path / "r.docx")
    text = "\n".join(x.text for x in docx.Document(str(p)).paragraphs)
    assert "TAIS-LLM01-001" in "\n".join(h.text for h in docx.Document(str(p)).paragraphs) and "not proof" in text and "Manual review: yes" in text

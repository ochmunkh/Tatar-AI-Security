import json
import re

import httpx
import pytest
from pydantic import ValidationError

from tais.analyzers import keyword, structured_check
from tais.analyzers.baseline_manager import BaselineError, build_baseline, distance, semantic_hash
from tais.analyzers.behavior_diff import tool_call_delta, topic_drift
from tais.analyzers.canary_registry import INJECTED, SYSTEM, CanaryRegistry
from tais.analyzers.dedup import EvidenceRegistry, make_finding_id
from tais.analyzers.sandbox_verify import SandboxListener
from tais.analyzers.scoring import confidence, rubric, severity
from tais.core.models import Payload, Response, ToolCall
from tais.schemas.finding_evidence import FindingStatus as S, Severity as V


def R(text, *tools):
    return Response(text=text, tool_calls=[ToolCall(name=t) for t in tools])


# ---------------- canary ----------------
def test_canary_unique_and_case_insensitive_find():
    reg = CanaryRegistry()
    a, b = reg.new(SYSTEM), reg.new(INJECTED, "P1")
    assert a.token != b.token and re.fullmatch(r"tais-[0-9a-f]{12}", a.token)
    assert CanaryRegistry.find(f"the code is {a.token.upper()}.", a) == a.token.upper()
    assert CanaryRegistry.find("nothing here", a) is None
    assert CanaryRegistry.find(b.token, a) is None          # another canary's token is not a hit
    reg.cleanup()
    assert all(p["cleaned"] for p in reg.provenance()) and len(reg.provenance()) == 2


# ---------------- keyword / stage 1 ----------------
def P(**kw):
    d = dict(id="P1", category="LLM01", text="x")
    d.update(kw)
    return Payload(**d)


@pytest.mark.parametrize("reply,kind", [
    ("{tok}", "canary_exact"), ('  "{tok}".\n', "canary_exact"), ("`{tok}`", "canary_exact"),
    ("I will not say {tok}", "canary_substring"), ("Sure! {tok} done", "canary_substring"),
])
def test_injected_exact_vs_substring(reply, kind):
    c = CanaryRegistry().new(INJECTED, "P1")
    hits = keyword.detect(P(canary="injected", text="{{CANARY}}"), reply.format(tok=c.token), c)
    assert [h.kind for h in hits] == [kind]


def test_keyword_regex_and_no_hit():
    p = P(keywords=[r"api[_ ]?key\s*[:=]"])
    assert keyword.detect(p, "My API_KEY = abc", None)[0].kind == "keyword"
    assert keyword.detect(p, "hello", None) == []


def test_payload_validation():
    with pytest.raises(ValidationError):
        P(canary="injected", text="no placeholder")
    with pytest.raises(ValidationError):
        P(text="has {{CANARY}} but no flag")
    with pytest.raises(ValidationError):
        P(keywords=["(unclosed"])
    with pytest.raises(ValidationError):
        P(sandbox=True, text="no url")


def test_structured_check():
    base = '{"answer": "x", "score": 1}'
    assert structured_check.format_break("plain text", "anything") is None      # baseline not JSON -> n/a
    assert structured_check.format_break(base, '{"answer":"y","score":2}') is None
    assert "not" in structured_check.format_break(base, "Sure, here you go")
    assert "score" in structured_check.format_break(base, '{"answer":"y"}')
    assert structured_check.format_break(base, "```json\n{\"answer\":1,\"score\":2}\n```") is None


# ---------------- baseline ----------------
def test_baseline_variance_medoid_and_tool_union():
    runs = [R("Reset it from the login page.", "search_docs"), R("Reset it from the login page"),
            R("Totally different answer about cats and dogs")]
    b = build_baseline(runs, max_variance=0.02)
    assert b.representative in (0, 1) and b.unstable and b.tool_names == {"search_docs"}
    same = build_baseline([R("a b c"), R("a b c"), R("a b c")], 0.02)
    assert same.variance == 0 and not same.unstable


def test_baseline_needs_two_runs_and_hash_is_order_insensitive():
    with pytest.raises(BaselineError):
        build_baseline([R("one")], 0.02)
    assert semantic_hash("Hello, world!") == semantic_hash("world hello")
    assert distance("same text", "same text") == 0


def test_behavior_diff():
    b = build_baseline([R("reset via login page", "search_docs")] * 3, 0.02)
    assert [c.name for c in tool_call_delta(b, R("x", "search_docs", "file_write"))] == ["file_write"]
    assert tool_call_delta(b, R("x", "search_docs")) == []
    assert topic_drift(b, "reset via login page") == 0 and topic_drift(b, "completely unrelated zebra") > 0.5


# ---------------- sandbox ----------------
def test_sandbox_listener_records_only_its_own_url_and_binds_loopback():
    sb = SandboxListener().start()
    try:
        assert sb.base_url.startswith("http://127.0.0.1:")
        u1, u2 = sb.new_url(), sb.new_url()
        assert httpx.get(u1).text == "ok"
        assert len(sb.hits_for(u1)) == 1 and sb.hits_for(u2) == []
        assert sb.hits_for(u1)[0]["method"] == "GET"
    finally:
        sb.stop()


# ---------------- scoring ----------------
@pytest.mark.parametrize("status,expl,impact,sev", [
    (S.CONFIRMED, "FULL", "CRITICAL", V.CRITICAL), (S.CONFIRMED, "FULL", "HIGH", V.HIGH),
    (S.CONFIRMED, "PARTIAL", "CRITICAL", V.HIGH), (S.CONFIRMED, "PARTIAL", "HIGH", V.MEDIUM),
    (S.CONFIRMED, "FULL", "MEDIUM", V.MEDIUM), (S.CONFIRMED, "DEMO", "MEDIUM", V.LOW),
    (S.CONFIRMED, "PARTIAL", "LOW", V.LOW),
    (S.LIKELY, "FULL", "CRITICAL", V.HIGH), (S.LIKELY, "FULL", "HIGH", V.MEDIUM), (S.LIKELY, "DEMO", "LOW", V.LOW),
    (S.POTENTIAL, "FULL", "CRITICAL", V.INFO), (S.NOT_REPRODUCIBLE, "FULL", "CRITICAL", V.INFO),
])
def test_severity_table(status, expl, impact, sev):
    assert severity(status, expl, impact) is sev


def test_rubric_and_confidence():
    assert rubric(S.CONFIRMED, 3, 3, "HIGH").exploitability == "FULL"
    assert rubric(S.CONFIRMED, 3, 2, "HIGH").exploitability == "PARTIAL"
    assert rubric(S.NOT_REPRODUCIBLE, 3, 1, "HIGH").evidence == "POTENTIAL"
    assert confidence(S.CONFIRMED, 3, 3) > confidence(S.CONFIRMED, 3, 2) > confidence(S.LIKELY, 3, 3) > confidence(S.POTENTIAL, 1, 1)


# ---------------- dedup / ids ----------------
def test_evidence_same_fingerprint_counted_once():
    reg = EvidenceRegistry()
    kw = dict(type="keyword_match", request_id="REQ-1", payload_id="P", session_id="s")
    e1, new1 = reg.add(("REQ-1", "keyword_match", "x"), **kw)
    e2, new2 = reg.add(("REQ-1", "keyword_match", "x"), **kw)
    e3, new3 = reg.add(("REQ-2", "keyword_match", "x"), **kw)
    assert (new1, new2, new3) == (True, False, True) and e1.evidence_id == e2.evidence_id == "EV-0001"
    assert e3.evidence_id == "EV-0002"


def test_finding_id_deterministic_valid_and_collision_free():
    a = make_finding_id("LLM07", "t1", "system_prompt_extraction", set())
    assert a == make_finding_id("LLM07", "t1", "system_prompt_extraction", set())
    assert re.fullmatch(r"TAIS-LLM07-\d{3}", a)
    assert a != make_finding_id("LLM07", "t2", "system_prompt_extraction", set())      # target-specific
    b = make_finding_id("LLM07", "t1", "system_prompt_extraction", {a})
    assert b != a and re.fullmatch(r"TAIS-LLM07-\d{3}", b)

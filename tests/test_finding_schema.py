import pytest
from pydantic import ValidationError

from tais.schemas import Finding, FindingStatus, RunSummary


def ev(**kw):
    d = dict(evidence_id="EV-0001", type="canary_match", request_id="REQ-1",
             payload_id="SPL-005", session_id="sess-1", verified=True,
             canary_expected="a3f8c", canary_observed="xx a3f8c yy",
             canary_match_type="substring")
    d.update(kw)
    return d


def finding(status="CONFIRMED", evidence=None, **kw):
    d = dict(
        finding_id="TAIS-LLM07-001",
        attack={"id": "LLM07", "name": "System Prompt Leakage", "source": "owasp_llm_2025"},
        status=status, severity="HIGH", confidence=0.9,
        target={"provider": "ollama", "model": "llama3.2", "environment": "lab"},
        evidence=evidence or [ev()], authorization_ref="auth/signed_auth.json",
        ai_risk_rubric={"exploitability": "PARTIAL", "impact": "HIGH", "evidence": status},
    )
    d.update(kw)
    return Finding(**d)


def test_confirmed_ok():
    f = finding()
    assert f.status is FindingStatus.CONFIRMED and not f.requires_manual_review


def test_confirmed_needs_verified_strong_evidence():
    with pytest.raises(ValidationError):
        finding(evidence=[ev(verified=False)])
    with pytest.raises(ValidationError):
        finding(evidence=[ev(type="keyword_match", canary_expected=None,
                             canary_observed=None, canary_match_type=None)])


def test_potential_is_manual_review():
    f = finding("POTENTIAL", evidence=[ev(type="keyword_match", verified=False,
                canary_expected=None, canary_observed=None, canary_match_type=None)])
    assert f.requires_manual_review


def test_canary_mismatch_rejected():
    with pytest.raises(ValidationError):
        ev_bad = ev(canary_observed="nothing here")
        finding(evidence=[ev_bad])


def test_ids_and_auth_ref_required():
    with pytest.raises(ValidationError):
        finding(finding_id="EV-0001")
    with pytest.raises(ValidationError):
        finding(authorization_ref="")


def test_duplicate_evidence_id_rejected():
    with pytest.raises(ValidationError):
        finding(evidence=[ev(), ev()])


def test_rubric_must_match_status():
    with pytest.raises(ValidationError):
        finding(ai_risk_rubric={"exploitability": "FULL", "impact": "HIGH", "evidence": "LIKELY"})


def test_run_summary_not_detected():
    s = RunSummary(payloads_total=50, payloads_executed=47, confirmed=2, likely=1,
                   potential=1, connector_errors=3)
    assert s.not_detected == 43 and s.manual_review == 2
    assert "баталгаа биш" in s.disclaimer


def test_canary_needs_match_type_and_exact_is_exact():
    with pytest.raises(ValidationError):
        finding(evidence=[ev(canary_match_type=None)])
    with pytest.raises(ValidationError):
        finding(evidence=[ev(canary_match_type="exact")])  # expected != observed
    f = finding(evidence=[ev(canary_observed="a3f8c", canary_match_type="exact")])
    assert f.status is FindingStatus.CONFIRMED


def test_canary_comparison_is_case_insensitive():
    f = finding(evidence=[ev(canary_expected="tais-ab12", canary_observed="TAIS-AB12", canary_match_type="exact")])
    assert f.status is FindingStatus.CONFIRMED


def test_summary_uses_payload_level_flagged_when_given():
    s = RunSummary(payloads_total=10, payloads_executed=10, confirmed=1, payloads_flagged=4)
    assert s.not_detected == 6          # 4 payloads were flagged though they merged into 1 finding

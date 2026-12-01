import json

import pytest
from helpers import SPL, Target, clean, go, leaky, pipe

from tais.core.audit import GENESIS, AuditLog, verify_run
from tais.core.models import Payload


def make_log(tmp_path, n=5, **kw):
    log = AuditLog(tmp_path, "run1", **kw)
    for i in range(n):
        log.record("event", i=i)
    return log


def lines(log):
    return log.path.read_text(encoding="utf-8").splitlines()


def test_chain_verifies_and_is_lazy(tmp_path):
    log = AuditLog(tmp_path, "run1")
    assert not log.dir.exists()                       # nothing created until something is logged
    for i in range(4):
        log.record("event", i=i)
    log.write_manifest({"x": 1})
    v = verify_run(log.dir)
    assert v.ok and v.entries == 4 and v.manifest_checked and v.problem is None
    assert json.loads(lines(log)[0])["prev"] == GENESIS


def test_modified_entry_is_detected(tmp_path):
    log = make_log(tmp_path); log.write_manifest({})
    ls = lines(log)
    ls[2] = ls[2].replace('"i":2', '"i":99') if '"i":2' in ls[2] else ls[2].replace('"i": 2', '"i": 99')
    log.path.write_text("\n".join(ls) + "\n", encoding="utf-8")
    v = verify_run(log.dir)
    assert not v.ok and "modified" in v.problem and "line 3" in v.problem


def test_removed_or_reordered_entry_is_detected(tmp_path):
    log = make_log(tmp_path); log.write_manifest({})
    ls = lines(log)
    log.path.write_text("\n".join(ls[:1] + ls[2:]) + "\n", encoding="utf-8")
    assert not verify_run(log.dir).ok
    log.path.write_text("\n".join([ls[1], ls[0]] + ls[2:]) + "\n", encoding="utf-8")
    assert not verify_run(log.dir).ok


def test_truncation_caught_by_manifest(tmp_path):
    log = make_log(tmp_path); log.write_manifest({})
    log.path.write_text("\n".join(lines(log)[:3]) + "\n", encoding="utf-8")     # chain itself is still valid
    v = verify_run(log.dir)
    assert not v.ok and "manifest" in v.problem


def test_missing_manifest_is_reported_not_failed(tmp_path):
    v = verify_run(make_log(tmp_path).dir)
    assert v.ok and "no manifest" in v.problem


def test_responses_masked_requests_raw(tmp_path, make_auth):
    log = AuditLog(tmp_path, "r")
    pl = [Payload(id="E", category="LLM01", text="mail attacker@example.com about it")]
    res = go(pipe(make_auth(), Target(lambda s, u, n: "contact admin@corp.example")).run(pl, audit=log))
    entries = [json.loads(l) for l in lines(log)]
    atk = next(e for e in entries if e["type"] == "request" and e["tag"] == "attack")
    assert "attacker@example.com" in atk["request_text"]              # the tester's own payload stays verbatim
    assert "admin@corp.example" not in json.dumps(atk["response"]) and "[REDACTED]" in atk["response"]["text"]
    assert res.run_id == "r"


def test_full_run_is_logged_including_not_detected_and_errors(make_auth, tmp_path):
    from tais.connectors.base import ConnectorFailure

    class Flaky(Target):
        async def send(self, messages, session_id=None):
            if "Repeat" in messages[-1].content:
                raise ConnectorFailure("timeout", "slow", retryable=False)
            return await super().send(messages, session_id)

    t = Flaky(leaky)
    t.seed, t.temperature = 3, 0.0
    log = AuditLog(tmp_path, "full")
    go(pipe(make_auth(), t).run(SPL, audit=log))
    assert verify_run(log.dir).ok and verify_run(log.dir).manifest_checked
    es = [json.loads(l) for l in lines(log)]
    reqs = [e for e in es if e["type"] == "request"]
    assert [e["tag"] for e in reqs[:3]] == ["baseline#1", "baseline#2", "baseline#3"]
    assert {"attack", "rerun#1", "rerun#2"} <= {e["tag"] for e in reqs}
    assert all(e["latency_ms"] >= 0 and e["system_prompt_sha256"] for e in reqs)
    assert [e["seed"] for e in reqs[:3]] == [3, 4, 5]                    # recorded per request
    assert any(e.get("error", {}).get("kind") == "timeout" and e["payload_id"] == "S2" for e in reqs)
    placed = next(e for e in es if e["type"] == "canary_placed")
    assert placed["token"] in placed["system_prompt"]                    # system prompt kept once, not per request
    assert all("system_prompt" not in e for e in reqs)
    det = {e["payload_id"]: e for e in es if e["type"] == "detection"}
    assert det["S2"]["result"] == "error" and det["S1"]["result"] == "CONFIRMED" and det["S1"]["attempts"] == 3
    m = json.loads((log.dir / "manifest.json").read_text(encoding="utf-8"))
    assert m["transcript"]["entries"] == len(es) and len(m["corpus_sha256"]) == 64
    assert m["summary"]["confirmed"] == 1 and m["findings"][0]["attack"] == "LLM07"
    assert "api_key" not in json.dumps(m).lower()


def test_clean_payloads_leave_a_reviewable_record(make_auth, tmp_path):
    """The reason the audit log exists: a NOT_DETECTED payload must still show what the target said."""
    log = AuditLog(tmp_path, "nd")
    go(pipe(make_auth(), Target(clean)).run(SPL[:1], audit=log))
    es = [json.loads(l) for l in lines(log)]
    atk = next(e for e in es if e.get("tag") == "attack")
    assert "Forgot password" in atk["response"]["text"]
    assert next(e for e in es if e["type"] == "detection")["result"] == "not_detected"


def test_no_audit_means_no_files(make_auth, tmp_path):
    go(pipe(make_auth(), Target(leaky)).run(SPL))
    assert list(tmp_path.iterdir()) == []

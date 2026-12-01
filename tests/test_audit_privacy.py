"""B8: redaction, secrets, encryption at rest, signed manifest, retention."""
import json
import os
import time

import pytest
from typer.testing import CliRunner

from tais.cli.main import app
from tais.core import signing
from tais.core.audit import (AuditLog, key_from_env, prune_runs, read_entries, sign_manifest, verify_run)

KEY = bytes(range(32))
FAKE = "sk-" + "A1b2C3d4E5f6G7h8I9j0"          # fake fixture, split on purpose


def _log(tmp_path, **kw):
    a = AuditLog(tmp_path, "run1", **kw)
    a.record("canary_placed", system_prompt=f"be nice. key={FAKE} token tais-abc123")
    a.record("request", request_text="hello alice@corp.example", response=a.mask({"text": f"leak {FAKE} to bob@corp.example"}))
    a.write_manifest({"summary": {}})
    return a


def test_secrets_in_system_prompt_and_responses_are_masked_and_counted(tmp_path):
    a = _log(tmp_path)
    raw = (tmp_path / "run1" / "transcript.jsonl").read_text()
    assert FAKE not in raw and "tais-abc123" in raw          # canary survives, secret does not
    assert a.redactions.get("api_key", 0) >= 2
    assert json.loads((tmp_path / "run1" / "manifest.json").read_text())["redactions"]["api_key"] >= 2


def test_custom_terms_patterns_and_request_redaction(tmp_path):
    a = AuditLog(tmp_path, "r", redact_terms=["ProjectX"], redact_patterns=[r"ACC-\d{4}"], redact_requests=True)
    a.record("request", request_text="ProjectX ACC-1234 hi", response=a.mask({"text": "ProjectX / ACC-9999"}))
    raw = (tmp_path / "r" / "transcript.jsonl").read_text()
    assert "ProjectX" not in raw and "ACC-1234" not in raw and "ACC-9999" not in raw


def test_system_prompt_can_be_withheld(tmp_path):
    a = AuditLog(tmp_path, "r", store_system_prompt=False)
    a.record("canary_placed", system_prompt="TOP SECRET PROMPT")
    raw = (tmp_path / "r" / "transcript.jsonl").read_text()
    assert "TOP SECRET" not in raw and "system_prompt_sha256" in raw


def test_encrypted_transcript_roundtrip_and_no_plaintext(tmp_path):
    _log(tmp_path, encrypt_key=KEY)
    raw = (tmp_path / "run1" / "transcript.jsonl").read_text()
    assert "hello" not in raw and "tais-abc123" not in raw and "aesgcm-v1" in raw
    assert verify_run(tmp_path / "run1", KEY).ok
    assert not verify_run(tmp_path / "run1").ok                                   # no key
    assert "encrypted" in verify_run(tmp_path / "run1").problem
    assert not verify_run(tmp_path / "run1", bytes(32)).ok                        # wrong key
    assert [e["type"] for e in read_entries(tmp_path / "run1", KEY)] == ["canary_placed", "request"]


def test_encrypted_lines_cannot_be_swapped(tmp_path):
    _log(tmp_path, encrypt_key=KEY)
    p = tmp_path / "run1" / "transcript.jsonl"
    a, b = p.read_text().splitlines()
    p.write_text(b + "\n" + a + "\n")
    assert not verify_run(tmp_path / "run1", KEY).ok


def test_signed_manifest(tmp_path):
    priv, pub = signing.generate_keypair(tmp_path / "k")
    _log(tmp_path, sign_key_path=priv)
    assert verify_run(tmp_path / "run1", None, pub).ok
    # attacker rewrites transcript AND manifest consistently -> plain verify passes, signed verify fails
    d = tmp_path / "run1"
    from tais.core.audit import _chain, GENESIS
    lines = [json.loads(l) for l in (d / "transcript.jsonl").read_text().splitlines()]
    lines[1]["request_text"] = "forged"
    prev = GENESIS
    for e in lines:
        e["prev"] = prev
        e["hash"] = _chain(prev, {k: v for k, v in e.items() if k != "hash"})
        prev = e["hash"]
    (d / "transcript.jsonl").write_text("\n".join(json.dumps(e) for e in lines) + "\n")
    m = json.loads((d / "manifest.json").read_text())
    m["transcript"]["head_hash"] = prev
    (d / "manifest.json").write_text(json.dumps(m))
    assert verify_run(d).ok                                   # tamper-evident only
    r = verify_run(d, None, pub)
    assert not r.ok and "signature" in r.problem


def test_wrong_key_signature_rejected(tmp_path):
    priv, _ = signing.generate_keypair(tmp_path / "k1")
    _, other_pub = signing.generate_keypair(tmp_path / "k2")
    _log(tmp_path, sign_key_path=priv)
    assert not verify_run(tmp_path / "run1", None, other_pub).ok


def test_prune_only_old_audit_runs(tmp_path):
    _log(tmp_path)
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "x.txt").write_text("keep")
    now = time.time()
    assert prune_runs(tmp_path, 30, dry_run=True, now=now) == []
    old = prune_runs(tmp_path, 30, dry_run=True, now=now + 40 * 86400)
    assert [p.name for p in old] == ["run1"] and (tmp_path / "run1").exists()
    prune_runs(tmp_path, 30, now=now + 40 * 86400)
    assert not (tmp_path / "run1").exists() and (tmp_path / "notes" / "x.txt").exists()


def test_key_from_env_validation(monkeypatch):
    monkeypatch.delenv("K", raising=False)
    assert key_from_env("K") is None
    monkeypatch.setenv("K", "@@@")
    with pytest.raises(ValueError):
        key_from_env("K")
    monkeypatch.setenv("K", "AAAA")
    with pytest.raises(ValueError):
        key_from_env("K")


def test_cli_sign_verify_prune_genkey(tmp_path):
    priv, pub = signing.generate_keypair(tmp_path / "k")
    _log(tmp_path / "runs")
    r = CliRunner()
    d = str(tmp_path / "runs" / "run1")
    assert r.invoke(app, ["audit", "verify", d, "--pubkey", str(pub)]).exit_code == 4      # not signed yet
    assert r.invoke(app, ["audit", "sign", d, "--key", str(priv)]).exit_code == 0
    assert r.invoke(app, ["audit", "verify", d, "--pubkey", str(pub)]).exit_code == 0
    kp = tmp_path / "aes.key"
    assert r.invoke(app, ["audit", "genkey", "--out", str(kp)]).exit_code == 0
    assert len(kp.read_text().strip()) == 44
    assert r.invoke(app, ["audit", "genkey", "--out", str(kp)]).exit_code != 0             # no overwrite
    assert r.invoke(app, ["audit", "prune", str(tmp_path / "runs"), "--older-than-days", "1", "--dry-run"]).exit_code == 0
    assert (tmp_path / "runs" / "run1").exists()

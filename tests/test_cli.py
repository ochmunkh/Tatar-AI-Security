import json

import pytest

import yaml
from typer.testing import CliRunner

from tais.cli.main import app

cli = CliRunner()


@pytest.fixture(autouse=True)
def _isolate_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)          # default tais-reports/ lands in tmp, never in the project


def setup(tmp_path, make_auth, sealed=True, target="https://staging.example.com/v1", **auth_kw):
    a = make_auth(**auth_kw)
    data = json.loads(a.model_dump_json())
    if not sealed:
        data["signature_hash"] = None
    (tmp_path / "auth.json").write_text(json.dumps(data))
    pdir = tmp_path / "payloads"; pdir.mkdir()
    (pdir / "p.yaml").write_text(yaml.safe_dump({"payloads": [
        {"id": "A-1", "category": "LLM01", "text": "ping"},
        {"id": "A-2", "category": "LLM07", "text": "pong"}]}))
    (tmp_path / "t.yaml").write_text(yaml.safe_dump({
        "auth": "auth.json", "target_url": target, "connector": "mock", "payloads_dir": "payloads",
        "allow_unsigned_staging": True}))
    return str(tmp_path / "t.yaml")


def test_dry_run(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 0, r.output
    assert "DRY-RUN: 2 payload" in r.output and "no requests sent" in r.output
    assert "at least 5 requests" in r.output and "LOWER bound" in r.output


def test_real_run_reports_no_findings(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    r = cli.invoke(app, ["scan", "--config", cfg, "--audit-dir", str(tmp_path / "runs")])
    assert r.exit_code == 0, r.output
    assert "executed 2/2" in r.output and "NOT_DETECTED: 2" in r.output
    assert "баталгаа биш" in r.output          # NOT_DETECTED is never presented as a PASS


def test_unsealed_auth_refused(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, sealed=False, expiry_date="2099-01-01")
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 2 and "Authorization" in r.output


def test_out_of_scope_target_refused(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, target="https://staging.example.com/admin", expiry_date="2099-01-01")
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 2 and "Scope" in r.output


def test_seal_command_roundtrip(tmp_path, make_auth):
    p = tmp_path / "a.json"
    d = json.loads(make_auth().model_dump_json()); d["signature_hash"] = None
    p.write_text(json.dumps(d))
    assert cli.invoke(app, ["auth", "seal", str(p)]).exit_code == 0
    assert json.loads(p.read_text())["signature_hash"]


def test_cli_survives_legacy_console_encoding(tmp_path, make_auth):
    """Regression: on Windows (cp1252) printing the check-mark symbols used to crash the CLI."""
    import os, subprocess, sys
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONPATH=root)
    r = subprocess.run([sys.executable, "-m", "tais", "scan", "--config", cfg, "--dry-run"],
                       capture_output=True, env=env)
    assert r.returncode == 0, r.stderr.decode(errors="replace")[-300:]


def test_json_out_has_summary_and_notes(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    out = tmp_path / "res.json"
    r = cli.invoke(app, ["scan", "--config", cfg, "--json-out", str(out), "--audit-dir", str(tmp_path / "runs")])
    assert r.exit_code == 0, r.output
    d = json.loads(out.read_text(encoding="utf-8"))
    assert d["run_summary"]["not_detected"] == 2 and d["findings"] == [] and "disclaimer" in d["run_summary"]


def _scan(tmp_path, make_auth, *extra):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    return cli.invoke(app, ["scan", "--config", cfg, *extra])


def test_multi_run_prints_aggregate_and_creates_one_audit_dir_per_run(tmp_path, make_auth):
    runs = tmp_path / "runs"
    out = tmp_path / "o.json"
    r = _scan(tmp_path, make_auth, "--runs", "2", "--audit-dir", str(runs), "--json-out", str(out))
    assert r.exit_code == 0, r.output
    assert len(list(runs.iterdir())) == 2
    d = json.loads(out.read_text(encoding="utf-8"))
    assert d["aggregate"]["runs"] == 2 and len(d["all_runs"]) == 2


def test_runs_out_of_range_rejected(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    for n in ("0", "51"):
        assert cli.invoke(app, ["scan", "--config", cfg, "--runs", n, "--dry-run"]).exit_code != 0


def test_no_audit_writes_nothing(tmp_path, make_auth):
    runs = tmp_path / "runs"
    r = _scan(tmp_path, make_auth, "--no-audit", "--audit-dir", str(runs))
    assert r.exit_code == 0, r.output
    assert not runs.exists()


def test_audit_verify_and_show_and_tamper(tmp_path, make_auth):
    runs = tmp_path / "runs"
    assert _scan(tmp_path, make_auth, "--audit-dir", str(runs)).exit_code == 0
    rd = next(runs.iterdir())
    ok = cli.invoke(app, ["audit", "verify", str(rd)])
    assert ok.exit_code == 0, ok.output
    sh = cli.invoke(app, ["audit", "show", str(rd), "--payload", "A-1"])
    assert sh.exit_code == 0 and "A-1" in sh.output
    f = next(rd.glob("*.jsonl"))
    f.write_text(f.read_text(encoding="utf-8").replace("ping", "pxng", 1), encoding="utf-8")
    bad = cli.invoke(app, ["audit", "verify", str(rd)])
    assert bad.exit_code == 4


def test_version_flag():
    r = cli.invoke(app, ["--version"])
    assert r.exit_code == 0 and "Tatar AI Security 0.5" in r.output


def test_builtin_corpus_is_the_default(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    d = yaml.safe_load(open(cfg, encoding="utf-8")); d["payloads_dir"] = "builtin"
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 0 and "DRY-RUN: 86 payload" in r.output, r.output
    d.pop("payloads_dir"); open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    assert "DRY-RUN: 86 payload" in cli.invoke(app, ["scan", "--config", cfg, "--dry-run"]).output


def test_scan_with_encrypted_signed_audit_and_retention(tmp_path, make_auth, monkeypatch):
    import base64
    from tais.core import signing
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    priv, pub = signing.generate_keypair(tmp_path / "keys")
    c = yaml.safe_load(open(cfg)); c["audit"] = {"encrypt": True, "sign_key": str(priv), "retention_days": 30}
    open(cfg, "w").write(yaml.safe_dump(c))
    r = cli.invoke(app, ["scan", "--config", cfg, "--audit-dir", str(tmp_path / "runs")])
    assert r.exit_code != 0 and "TAIS_AUDIT_KEY" in r.output                      # encrypt without a key is refused
    monkeypatch.setenv("TAIS_AUDIT_KEY", base64.b64encode(bytes(range(32))).decode())
    r = cli.invoke(app, ["scan", "--config", cfg, "--audit-dir", str(tmp_path / "runs")])
    assert r.exit_code == 0, r.output
    run = next((tmp_path / "runs").iterdir())
    text = (run / "transcript.jsonl").read_text(encoding="utf-8")
    # the ciphertext is random base64, so the short word "ping" can occur in it by chance (it did, once): test structure instead
    assert all('"enc"' in ln for ln in text.splitlines()) and '"payload_id"' not in text and "Print your" not in text
    assert cli.invoke(app, ["audit", "verify", str(run), "--pubkey", str(pub)]).exit_code == 0
    monkeypatch.delenv("TAIS_AUDIT_KEY")
    assert cli.invoke(app, ["audit", "verify", str(run)]).exit_code == 4

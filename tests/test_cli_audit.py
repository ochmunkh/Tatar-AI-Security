"""Audit trail and key commands end to end: show, verify, sign, genkey, prune."""
import os
import sys
import time
from pathlib import Path

from typer.testing import CliRunner

from tais.cli.main import app

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cli import _isolate_cwd, setup  # noqa: E402,F401  (the autouse fixture keeps output inside tmp_path)

cli = CliRunner()


def scanned(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    runs = tmp_path / "runs"
    r = cli.invoke(app, ["scan", "--config", cfg, "--audit-dir", str(runs)])
    assert r.exit_code == 0, r.output
    return runs, next(d for d in runs.iterdir() if d.is_dir())


def test_show_and_verify_a_real_run(tmp_path, make_auth):
    _, run = scanned(tmp_path, make_auth)
    r = cli.invoke(app, ["audit", "show", str(run)])
    assert r.exit_code == 0 and "A-1" in r.output and "A-2" in r.output
    assert "use --limit" in cli.invoke(app, ["audit", "show", str(run), "--limit", "1"]).output
    only = cli.invoke(app, ["audit", "show", str(run), "--payload", "A-2"])
    assert only.exit_code == 0 and "A-2" in only.output and "A-1" not in only.output
    v = cli.invoke(app, ["audit", "verify", str(run)])
    assert v.exit_code == 0 and "chain intact" in v.output


def test_a_signed_manifest_verifies_only_with_the_matching_public_key(tmp_path, make_auth):
    _, run = scanned(tmp_path, make_auth)
    keys = tmp_path / "keys"
    assert cli.invoke(app, ["auth", "keygen", str(keys), "--name", "a"]).exit_code == 0
    assert cli.invoke(app, ["auth", "keygen", str(keys), "--name", "b"]).exit_code == 0
    assert cli.invoke(app, ["audit", "sign", str(run), "--key", str(keys / "a.key.pem")]).exit_code == 0
    ok = cli.invoke(app, ["audit", "verify", str(run), "--pubkey", str(keys / "a.pub.pem")])
    assert ok.exit_code == 0 and "signature valid" in ok.output
    assert cli.invoke(app, ["audit", "verify", str(run), "--pubkey", str(keys / "b.pub.pem")]).exit_code != 0


def test_genkey_refuses_to_overwrite_and_a_tampered_transcript_is_caught(tmp_path, make_auth):
    _, run = scanned(tmp_path, make_auth)
    k = tmp_path / "audit.key"
    assert cli.invoke(app, ["audit", "genkey", "--out", str(k)]).exit_code == 0 and len(k.read_text().strip()) >= 43
    assert cli.invoke(app, ["audit", "genkey", "--out", str(k)]).exit_code != 0
    log = next(p for p in run.iterdir() if p.name.startswith("transcript"))
    log.write_bytes(log.read_bytes().replace(b"A-1", b"A-9", 1))
    bad = cli.invoke(app, ["audit", "verify", str(run)])
    assert bad.exit_code == 4 and "INVALID" in bad.output


def test_prune_lists_first_and_only_deletes_old_runs_when_confirmed(tmp_path, make_auth):
    runs, run = scanned(tmp_path, make_auth)
    old = time.time() - 40 * 86400
    for p in [run, *run.rglob("*")]:
        os.utime(p, (old, old))
    dry = cli.invoke(app, ["audit", "prune", str(runs), "--older-than-days", "30", "--dry-run"])
    assert dry.exit_code == 0 and run.exists() and "would be removed" in dry.output
    assert cli.invoke(app, ["audit", "prune", str(runs), "--older-than-days", "30"], input="n\n").exit_code == 1 and run.exists()
    done = cli.invoke(app, ["audit", "prune", str(runs), "--older-than-days", "30", "--yes"])
    assert done.exit_code == 0 and not run.exists()
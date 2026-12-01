import json
import os
import stat
import sys

import pytest
import yaml
from typer.testing import CliRunner

from tais.cli.main import app
from tais.core import signing
from tais.core.signing import SigningError
from test_cli import setup

cli = CliRunner()


@pytest.fixture
def keys(tmp_path):
    return signing.generate_keypair(tmp_path / "keys")


def test_sign_verify_roundtrip(make_auth, keys):
    priv, pub = keys
    rec = signing.sign(make_auth(), priv)
    assert rec.signature and rec.signer_key_id and rec.verify_hash()
    signing.verify(rec, pub)


@pytest.mark.parametrize("field,value", [("request_limit", 9999), ("tester", "Mallory"),
                                         ("allowed_endpoints", ["https://staging.example.com/admin"])])
def test_any_edit_after_signing_is_detected(make_auth, keys, field, value):
    priv, pub = keys
    rec = signing.sign(make_auth(), priv)
    forged = rec.model_copy(update={field: value}).sealed()            # attacker re-seals the hash...
    with pytest.raises(SigningError, match="does not match"):          # ...but cannot forge the signature
        signing.verify(forged, pub)


def test_wrong_key_unsigned_and_garbage_signature_rejected(make_auth, keys, tmp_path):
    priv, pub = keys
    _, other_pub = signing.generate_keypair(tmp_path / "other")
    rec = signing.sign(make_auth(), priv)
    with pytest.raises(SigningError, match="pinned key"):
        signing.verify(rec, other_pub)
    with pytest.raises(SigningError, match="not signed"):
        signing.verify(make_auth(), pub)
    with pytest.raises(SigningError):
        signing.verify(rec.model_copy(update={"signature": "!!!notbase64"}), pub)
    with pytest.raises(SigningError):
        signing.verify(rec, tmp_path / "missing.pem")


def test_keygen_never_overwrites_and_private_key_is_owner_only(tmp_path):
    priv, _ = signing.generate_keypair(tmp_path / "k")
    with pytest.raises(SigningError, match="overwrite"):
        signing.generate_keypair(tmp_path / "k")
    if not sys.platform.startswith("win"):
        assert stat.S_IMODE(os.stat(priv).st_mode) == 0o600


def test_resealing_does_not_break_the_signature(make_auth, keys):
    priv, pub = keys
    rec = signing.sign(make_auth(), priv)
    signing.verify(rec.sealed(), pub)


def test_cli_flow_keygen_sign_verify_and_scan(tmp_path, make_auth):
    d = tmp_path / "k"
    assert cli.invoke(app, ["auth", "keygen", str(d)]).exit_code == 0
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    c = yaml.safe_load(open(cfg, encoding="utf-8"))
    c.pop("allow_unsigned_staging"); c["auth_pubkey"] = "k/approver.pub.pem"
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(c))
    # unsigned -> refused
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 2 and "not signed" in r.output
    assert cli.invoke(app, ["auth", "sign", str(tmp_path / "auth.json"), "--key", str(d / "approver.key.pem")]).exit_code == 0
    assert cli.invoke(app, ["auth", "verify", str(tmp_path / "auth.json"), "--pubkey", str(d / "approver.pub.pem")]).exit_code == 0
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 0 and "signed by key" in r.output
    # tamper after signing, even with a fresh seal -> refused
    a = json.loads((tmp_path / "auth.json").read_text()); a["request_limit"] = 99999
    (tmp_path / "auth.json").write_text(json.dumps(a))
    assert cli.invoke(app, ["auth", "seal", str(tmp_path / "auth.json")]).exit_code == 0
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 2 and "signature" in r.output.lower()


def test_staging_requires_signature_unless_explicitly_waived(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    c = yaml.safe_load(open(cfg, encoding="utf-8")); c.pop("allow_unsigned_staging")
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(c))
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 2 and "require a signed authorization" in r.output


def test_lab_may_run_unsigned_with_a_warning(tmp_path, make_auth):
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01", env_type="lab")
    c = yaml.safe_load(open(cfg, encoding="utf-8")); c.pop("allow_unsigned_staging")
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(c))
    r = cli.invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert r.exit_code == 0 and "not signed" in r.output

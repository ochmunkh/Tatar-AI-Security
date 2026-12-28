"""Connector construction in the CLI, authorization file errors and private file output: paths that were never exercised."""
import json
import os

import pytest
import typer

from tais.cli.main import _build_connector
from tais.core import fsutil
from tais.core.auth import AuthError, load_auth, validate_auth


def build(make_auth, cfg, **auth_kw):
    return _build_connector({"target_url": "http://localhost:11434/v1", **cfg}, make_auth(**auth_kw))


def test_chat_connectors_need_a_model_and_the_remote_ones_need_a_key_in_the_environment(make_auth, monkeypatch):
    with pytest.raises(typer.Exit):
        build(make_auth, {"connector": "ollama"})                                           # no model
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    for kind in ("openai", "anthropic"):
        with pytest.raises(typer.Exit):
            build(make_auth, {"connector": kind, "model": "m"})                              # key missing: never read from the config
    monkeypatch.setenv("OPENAI_API_KEY", "placeholder")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "placeholder")
    assert build(make_auth, {"connector": "openai", "model": "m"}).name == "openai"
    assert build(make_auth, {"connector": "anthropic", "model": "m"}).name == "anthropic"


def test_local_chat_and_agent_connectors_are_built(make_auth):
    assert build(make_auth, {"connector": "ollama", "model": "m"}).name == "ollama"
    assert build(make_auth, {"connector": "magnitude", "model": "m"}).name == "magnitude"
    assert build(make_auth, {"connector": "agent", "model": "m"}).name == "agent"


def test_lab_connectors_need_a_lab_authorization_and_the_executing_ones_an_explicit_opt_in(make_auth):
    for kind in ("rag", "memory"):
        with pytest.raises(typer.Exit):
            build(make_auth, {"connector": kind, "model": "m"})                              # staging authorization
        assert build(make_auth, {"connector": kind, "model": "m"}, env_type="lab").name == kind
    for kind in ("sandbox-agent", "mcp-agent"):
        with pytest.raises(typer.Exit):
            build(make_auth, {"connector": kind, "model": "m"}, env_type="lab")              # allow_execution missing
        with pytest.raises(typer.Exit):
            build(make_auth, {"connector": kind, "model": "m", "allow_execution": True})     # not a lab
        assert build(make_auth, {"connector": kind, "model": "m", "allow_execution": True}, env_type="lab").name == kind
    with pytest.raises(typer.Exit):
        build(make_auth, {"connector": "nope", "model": "m"})


def test_authorization_file_errors_are_plain_messages(tmp_path):
    with pytest.raises(AuthError, match="not found"):
        load_auth(tmp_path / "missing.json")
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(AuthError, match="not valid JSON"):
        load_auth(tmp_path / "bad.json")
    (tmp_path / "wrong.json").write_text(json.dumps({"target_id": "x"}), encoding="utf-8")
    with pytest.raises(AuthError, match="invalid AuthRecord"):
        load_auth(tmp_path / "wrong.json")


def test_an_expired_or_not_yet_valid_or_unsealed_authorization_is_refused(make_auth):
    from datetime import date
    rec = make_auth()
    with pytest.raises(AuthError, match="expired"):
        validate_auth(rec, today=date(2099, 1, 1))
    with pytest.raises(AuthError, match="not valid before"):
        validate_auth(rec, today=date(2000, 1, 1))
    data = json.loads(rec.model_dump_json()); data["signature_hash"] = None
    from tais.schemas.auth_record import AuthRecord
    with pytest.raises(AuthError, match="tampered/unsealed"):
        validate_auth(AuthRecord(**data), today=date(2026, 12, 2))


def test_private_files_replace_looser_ones_and_the_windows_acl_helper_degrades_to_false(tmp_path, monkeypatch):
    p = tmp_path / "f.txt"
    p.write_text("old", encoding="utf-8")
    fsutil.write_private(p, "new")
    fsutil.write_private(p, "+more", append=True)
    assert p.read_text(encoding="utf-8") == "new+more"
    d = tmp_path / "already"; d.mkdir()
    assert fsutil.private_dir(d) == d and fsutil.private_dir(tmp_path / "x" / "y").is_dir()
    monkeypatch.setattr(os, "name", "posix")
    assert fsutil.restrict_windows_acl(p) is False
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.delenv("USERNAME", raising=False)
    assert fsutil.restrict_windows_acl(p) is False                                           # no user name: cannot claim privacy
    monkeypatch.setenv("USERNAME", "tester")

    class Done:
        returncode = 0
    monkeypatch.setattr("subprocess.run", lambda *a, **k: Done())
    assert fsutil.restrict_windows_acl(p) is True
    Done.returncode = 5
    assert fsutil.restrict_windows_acl(p) is False

    def boom(*a, **k):
        raise OSError("no icacls")
    monkeypatch.setattr("subprocess.run", boom)
    assert fsutil.restrict_windows_acl(p) is False
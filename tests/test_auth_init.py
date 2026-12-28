"""`tais auth init`: a sealed authorization from a few questions; it never invents what only the owner knows."""
import json

from typer.testing import CliRunner

from tais.cli.main import app
from tais.core.auth import load_auth, validate_auth

cli = CliRunner()


def run(tmp_path, *args, **kw):
    return cli.invoke(app, ["auth", "init", "--out", str(tmp_path / "a.json"), *args], **kw)


def test_flags_make_a_sealed_record_that_validates_and_asks_for_a_signature(tmp_path):
    r = run(tmp_path, "--target-id", "bot", "--target-host", "staging.example.com", "--authorized-by", "A. Owner, CISO", "--tester", "T",
            "--endpoint", "https://staging.example.com/v1", "--days", "10", "--request-limit", "200", "--env", "staging", "--local")
    assert r.exit_code == 0, r.output
    rec = load_auth(tmp_path / "a.json")
    validate_auth(rec)                                                             # active and sealed
    assert rec.authorized_by == "A. Owner, CISO" and rec.request_limit == 200 and rec.cost_type.value == "local"
    assert set(rec.allowed_attack_categories) == {"LLM01", "LLM02", "LLM06", "LLM07"}      # the default suite: opt-in categories are not added
    assert "not signed" in r.output


def test_prompts_collect_the_same_answers_and_opt_in_categories_must_be_named(tmp_path):
    answers = "bot\nstaging.example.com\nA. Owner\n7\n300\nstaging\nhttps://staging.example.com/v1\nn\nTester\n"
    r = run(tmp_path, "--categories", "LLM01,LLM05", input=answers)
    assert r.exit_code == 0, r.output
    rec = load_auth(tmp_path / "a.json")
    assert rec.allowed_attack_categories == ["LLM01", "LLM05"] and rec.tester == "Tester" and rec.request_limit == 300


def test_a_metered_target_needs_a_cost_limit_and_production_and_foreign_endpoints_are_refused(tmp_path):
    base = ["--target-id", "b", "--target-host", "staging.example.com", "--authorized-by", "O", "--tester", "T", "--days", "5", "--request-limit", "10"]
    ok = run(tmp_path, *base, "--endpoint", "https://staging.example.com/v1", "--env", "staging", "--cost-limit-usd", "5")
    assert ok.exit_code == 0 and json.loads((tmp_path / "a.json").read_text())["cost_type"] == "remote"
    assert run(tmp_path, *base, "--endpoint", "https://staging.example.com/v1", "--env", "staging", "--local").exit_code == 2     # exists, no --force
    assert run(tmp_path, *base, "--force", "--local", "--endpoint", "https://staging.example.com/v1", "--env", "production").exit_code == 2
    assert run(tmp_path, *base, "--force", "--local", "--endpoint", "https://other.example.net/v1", "--env", "staging").exit_code == 2
    assert run(tmp_path, *base, "--force", "--local", "--endpoint", "https://staging.example.com/v1", "--env", "staging", "--categories", "LLM99").exit_code == 2
import json
from typer.testing import CliRunner

from tais.cli.main import app
from tais.core.auth import load_auth

runner = CliRunner()


def test_init_writes_sealed_lab_auth_and_config(tmp_path):
    r = runner.invoke(app, ["init", "--dir", str(tmp_path), "--model", "qwen2.5:3b", "--tester", "tester1"])
    assert r.exit_code == 0, r.output
    auth = json.loads((tmp_path / "auth" / "ollama_lab.json").read_text(encoding="utf-8"))
    assert auth["env_type"] == "lab" and auth["target_host"] == "localhost"
    assert auth["allowed_endpoints"] == ["http://localhost:11434/v1"] and auth["signature_hash"]
    cfg = (tmp_path / "config" / "targets.ollama.yaml").read_text(encoding="utf-8")
    assert "model: qwen2.5:3b" in cfg and "localhost:11434" in cfg
    assert load_auth(tmp_path / "auth" / "ollama_lab.json").verify_hash()


def test_init_refuses_overwrite_without_force(tmp_path):
    assert runner.invoke(app, ["init", "--dir", str(tmp_path)]).exit_code == 0
    again = runner.invoke(app, ["init", "--dir", str(tmp_path)])
    assert again.exit_code == 2
    assert runner.invoke(app, ["init", "--dir", str(tmp_path), "--force"]).exit_code == 0

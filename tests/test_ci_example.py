"""The CI example must stay valid YAML and keep its safety statements."""
from pathlib import Path

import yaml

F = Path(__file__).resolve().parent.parent / "docs" / "ci" / "tais-scan.example.yml"


def test_ci_example_is_valid_yaml_and_gates_on_confirmed_only():
    text = F.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    assert doc["jobs"]["scan"]["steps"]
    assert "--fail-on confirmed" in text and "NOT proof of safety" in text
    assert "LAB or STAGING" in text and "production" in text
    assert "report render" in text and "--format sarif" in text
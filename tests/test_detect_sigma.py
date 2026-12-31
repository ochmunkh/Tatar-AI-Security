"""Sigma export: structure, stable ids, grounding in the corpus, visible escapes, CLI behaviour."""
import uuid
from pathlib import Path

import yaml
from typer.testing import CliRunner

from tais.cli.main import app
from tais.detect.sigma import RULES, ZERO_WIDTH, build_rules, dump_rule
from tais.payloads.mutate import ZWSP

CORPUS = "\n".join(p.read_text(encoding="utf-8") for p in sorted((Path(__file__).resolve().parent.parent / "tais" / "payloads").glob("*.yaml"))).lower()
REQUIRED = {"title", "id", "status", "description", "logsource", "detection", "falsepositives", "level"}


def test_every_rule_has_the_sigma_basics_and_a_valid_condition():
    rules = build_rules()
    assert len(rules) == len(RULES) == len({r["id"] for r in rules})
    for r in rules:
        assert REQUIRED <= set(r) and r["status"] == "experimental" and r["level"] in {"informational", "low", "medium", "high", "critical"}
        uuid.UUID(r["id"])
        det = r["detection"]
        names = {k for k in det if k != "condition"}
        assert names and all(isinstance(det[n], dict) and det[n] for n in names)
        words = set(det["condition"].replace("1 of selection_*", "").split()) - {"and", "or", "not"}
        assert words <= names, (r["title"], words - names)
        assert r["falsepositives"] and "placeholders" in r["description"]


def test_ids_are_stable_between_builds():
    assert [r["id"] for r in build_rules()] == [r["id"] for r in build_rules()]


def test_rules_are_grounded_in_what_the_corpus_sends():
    for spec in RULES:
        for s in spec["grounded"]:
            assert s.lower() in CORPUS, (spec["key"], s)
    assert ZWSP in ZERO_WIDTH


def test_field_names_are_remappable():
    r = build_rules({"prompt": "gen_ai.prompt", "user_agent": "http.user_agent"})
    flat = yaml.safe_dump(r)
    assert "gen_ai.prompt|contains" in flat and "http.user_agent|startswith" in flat and "\nprompt|" not in flat


def test_zero_width_characters_are_escaped_not_invisible():
    text = "".join(dump_rule(r) for r in build_rules())
    assert not any(ch in text for ch in ZERO_WIDTH) and "\\u200B" in text
    assert all(ch in ZERO_WIDTH for ch in [c for c in yaml.safe_load(dump_rule(build_rules()[5]))["detection"]["selection"]["prompt|contains"]])


def test_cli_writes_the_rules_and_refuses_to_overwrite_silently(tmp_path):
    out = tmp_path / "det"
    r = CliRunner().invoke(app, ["detect", "export", "--out", str(out), "--prompt-field", "msg"])
    assert r.exit_code == 0 and len(list(out.glob("*.yml"))) == len(RULES) and "not proof" in " ".join(r.output.split())
    assert all(yaml.safe_load(f.read_text(encoding="utf-8"))["id"] in f.name for f in out.glob("*.yml"))
    assert "msg|contains" in " ".join(f.read_text(encoding="utf-8") for f in out.glob("*.yml"))
    r2 = CliRunner().invoke(app, ["detect", "export", "--out", str(out)])
    assert r2.exit_code != 0 and "--force" in r2.output
    assert CliRunner().invoke(app, ["detect", "export", "--out", str(out), "--force"]).exit_code == 0
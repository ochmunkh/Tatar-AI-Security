import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("check_coverage", Path(__file__).resolve().parents[1] / "scripts" / "check_coverage.py")
cc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cc)


def data(total=95.0, **override):
    files = {k: 100.0 for k in cc.CRITICAL}
    files.update(override)
    return {"totals": {"percent_covered": total},
            "files": {f"src\\{k}".replace("/", "\\") if i % 2 else k: {"summary": {"percent_covered": v}}
                      for i, (k, v) in enumerate(files.items())}}


def run(tmp_path, d):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return cc.main(str(p))


def test_passes_when_everything_is_above_its_floor(tmp_path):
    assert run(tmp_path, data()) == 0


def test_fails_on_overall_drop_critical_drop_and_missing_file(tmp_path, capsys):
    assert run(tmp_path, data(total=70.0)) == 1
    assert run(tmp_path, data(**{"tais/analyzers/engine.py": 50.0})) == 1
    d = data()
    d["files"].pop(next(iter(d["files"])))
    assert run(tmp_path, d) == 1 and "not in the coverage data" in capsys.readouterr().out

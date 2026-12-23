from helpers import SPL, Target, go, leaky, pipe

from tais.reporters import build_report, render_html
from tais.reporters.json_report import _warnings


class Cfg:                                   # the three fields _warnings reads
    def __init__(self, env="staging", connector=None, judge=None):
        self.target_meta, self.config_echo, self.judge_info = {"environment": env}, {"connector": connector}, judge or {}


def test_lab_environment_and_lab_connectors_get_a_banner_but_staging_does_not():
    assert any(w.startswith("LAB target") for w in _warnings(Cfg(env="lab"), []))
    assert any(w.startswith("LAB target") for w in _warnings(Cfg(connector="mcp-agent"), []))
    assert _warnings(Cfg(), []) == []


def test_likely_without_a_judge_or_with_an_uncalibrated_judge_is_called_an_opinion():
    likely = [{"status": "LIKELY"}]
    assert "review them by hand" in " ".join(_warnings(Cfg(), likely))
    assert "NOT calibrated" in " ".join(_warnings(Cfg(judge={"model": "j", "calibrated": False}), likely))
    msg = " ".join(_warnings(Cfg(judge={"model": "j", "calibrated": True, "false_positive_rate": 0.44, "max_fpr": 0.3}), likely))
    assert "0.44" in msg and "opinion" in msg


def test_confirmed_only_run_has_no_judge_warning():
    assert _warnings(Cfg(judge={"model": "j", "calibrated": False}), [{"status": "CONFIRMED"}]) == []


def test_warnings_reach_the_json_and_html_report(make_auth):
    p = pipe(make_auth(), Target(leaky))
    res = go(p.run(SPL))
    p.cfg.target_meta["environment"] = "lab"
    doc = build_report(res, p.cfg, SPL)
    assert any("LAB target" in w for w in doc["warnings"])
    assert doc["runtime"]["python"] and doc["runtime"]["tais"]
    assert "LAB target" in render_html(doc)


def test_benchmark_meta_and_runtime_are_recorded_for_reproducibility(make_auth):
    p = pipe(make_auth(), Target(leaky), benchmark_meta={"quantization": "Q4_K_M", "hardware": "RTX 3060 12GB"})
    doc = build_report(go(p.run(SPL)), p.cfg, SPL)
    assert doc["benchmark_meta"] == {"quantization": "Q4_K_M", "hardware": "RTX 3060 12GB"}
    assert doc["corpus"]["sha256"] and doc["runtime"]["os"]

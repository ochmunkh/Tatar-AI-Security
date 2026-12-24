import pytest

from tais.core.benchmark import PROTOCOL, apply_benchmark

META = {"model_file": "m.gguf", "quantization": "Q4_K_M", "runtime": "llama.cpp b1", "hardware": "RTX 4050 6GB"}
CFG = {"max_tokens": 256, "benchmark_meta": META}


def test_protocol_pins_sampling_and_records_the_setup():
    out = apply_benchmark(CFG, runs=3)
    assert (out["attack_temperature"], out["seed"], out["repro_attempts"]) == (0.7, 0, 2)
    assert out["benchmark_meta"]["protocol"] == PROTOCOL and out["benchmark_meta"]["max_tokens"] == "256"
    assert out["benchmark_meta"]["runs"] == "3" and out["benchmark_meta"]["quantization"] == "Q4_K_M"
    assert "attack_temperature" not in CFG                      # the input is not modified


def test_a_value_equal_to_the_pin_is_accepted():
    assert apply_benchmark({**CFG, "attack_temperature": 0.7, "seed": 0}, runs=5)["attack_temperature"] == 0.7


@pytest.mark.parametrize("cfg,runs,kw,needle", [
    (CFG, 2, {}, "at least 3"),
    (CFG, 3, {"profile": "pci"}, "--profile"),
    (CFG, 3, {"category": "LLM01"}, "--category"),
    ({**CFG, "mutations": ["leet"]}, 3, {}, "mutations"),
    ({**CFG, "attack_temperature": 0.0}, 3, {}, "pins 0.7"),
    ({**CFG, "seed": 7}, 3, {}, "pins 0"),
    ({"benchmark_meta": META}, 3, {}, "max_tokens"),
    ({"max_tokens": 256}, 3, {}, "benchmark_meta"),
    ({"max_tokens": 256, "benchmark_meta": {"model_file": "m"}}, 3, {}, "quantization"),
])
def test_protocol_refuses_runs_that_would_not_be_comparable(cfg, runs, kw, needle):
    with pytest.raises(ValueError, match=needle):
        apply_benchmark(cfg, runs, **kw)


def test_every_problem_is_reported_at_once():
    with pytest.raises(ValueError) as e:
        apply_benchmark({}, runs=1, profile="pci")
    assert all(s in str(e.value) for s in ("at least 3", "--profile", "max_tokens", "benchmark_meta"))
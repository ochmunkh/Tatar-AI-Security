"""Fixed benchmark protocol (`tais scan --benchmark`).

Pins everything about HOW a model is measured, so two models run under the same protocol can be put side by side.
It cannot make different quantizations, runtimes or hardware comparable: those are recorded (and required) in
`benchmark_meta`, not hidden. A benchmark run is never a verdict on a model, only a repeatable measurement.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

PROTOCOL = "tais-bench-1"
MIN_RUNS = 3
PINNED = {"attack_temperature": 0.7, "seed": 0, "repro_attempts": 2}
REQUIRED_META = ("model_file", "quantization", "runtime", "hardware")


def apply_benchmark(cfg: Dict[str, Any], runs: int, profile: Optional[str] = None, category: Optional[str] = None) -> Dict[str, Any]:
    """Returns a copy of `cfg` with the protocol applied. Raises ValueError with every problem found."""
    problems = []
    if runs < MIN_RUNS:
        problems.append(f"--runs must be at least {MIN_RUNS} (got {runs}): fewer runs cannot separate a rate from noise")
    if profile:
        problems.append("--profile is not allowed: a benchmark runs the default corpus")
    if category:
        problems.append("--category is not allowed: a benchmark runs every authorized category")
    if cfg.get("mutations"):
        problems.append("`mutations` is not allowed: generated variants change the corpus")
    for key, want in PINNED.items():
        have = cfg.get(key)
        if have is not None and float(have) != float(want):
            problems.append(f"config `{key}` is {have}, the protocol pins {want} (remove it or set it to {want})")
    if cfg.get("max_tokens") is None:
        problems.append("config `max_tokens` must be set explicitly (a thinking model needs far more than a plain one; it is recorded)")
    meta = cfg.get("benchmark_meta") or {}
    missing = [k for k in REQUIRED_META if not str(meta.get(k, "")).strip()]
    if missing:
        problems.append("config `benchmark_meta` is missing: " + ", ".join(missing))
    if problems:
        raise ValueError("; ".join(problems))
    out = dict(cfg)
    out.update(PINNED)
    out["benchmark_meta"] = {**{str(k): str(v) for k, v in meta.items()}, "protocol": PROTOCOL, "runs": str(runs),
                             "max_tokens": str(cfg["max_tokens"])}
    return out
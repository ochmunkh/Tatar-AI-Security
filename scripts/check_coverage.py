"""Coverage gate: an overall floor plus higher floors on the files that carry the tool's promises.
Usage: python -m coverage run -m pytest -q && python -m coverage json -o cov.json && python scripts/check_coverage.py cov.json
Floors are set a few points below what is measured today, so they catch a real drop, not noise. Raise them as tests grow."""
import json
import sys

OVERALL = 92.0
CRITICAL = {                                    # file suffix -> minimum percent
    "tais/analyzers/engine.py": 92.0,           # evidence rules: what becomes CONFIRMED
    "tais/analyzers/canary_registry.py": 95.0,
    "tais/schemas/finding_evidence.py": 95.0,   # the schema that forbids a judge-only CONFIRMED
    "tais/core/models.py": 95.0,
    "tais/core/gate.py": 95.0,
    "tais/core/scope.py": 90.0,                 # scope guard
    "tais/core/runner.py": 92.0,
    "tais/core/pipeline.py": 92.0,
    "tais/core/audit.py": 88.0,                 # hash-chained transcript
    "tais/core/auth.py": 95.0,                  # was 75.9; the error paths are tested now
    "tais/core/fsutil.py": 82.0,
    "tais/analyzers/output_sink.py": 95.0,      # LLM05 static sink analysis
    "tais/connectors/memory_conn.py": 90.0,
    "tais/reporters/compare.py": 95.0,
    "tais/cli/main.py": 68.0,                   # still the weakest file (72%): judge calibrate, init, probe, mcp-tools paths are untested
}


def main(path: str) -> int:
    data = json.load(open(path, encoding="utf-8"))
    files = {k.replace("\\", "/"): v["summary"]["percent_covered"] for k, v in data["files"].items()}
    bad = []
    total = data["totals"]["percent_covered"]
    if total < OVERALL:
        bad.append(f"overall {total:.1f}% < {OVERALL}%")
    for suffix, floor in CRITICAL.items():
        hit = [p for k, p in files.items() if k.endswith(suffix)]
        if not hit:
            bad.append(f"{suffix}: not in the coverage data")
        elif hit[0] < floor:
            bad.append(f"{suffix}: {hit[0]:.1f}% < {floor}%")
    print(f"coverage overall {total:.1f}%")
    for b in bad:
        print("FAIL", b)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))

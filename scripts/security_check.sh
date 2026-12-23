#!/usr/bin/env bash
# Tool self-check (run inside the project venv, so the SBOM lists the exact installed versions): tests, static analysis, dependency audit, corpus validation, SBOM. Exit != 0 on any failure.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== tests";            python -m pytest -q
echo "== corpus";           python -m tais corpus validate
echo "== standards";        python -m tais standards check
echo "== bandit (SAST)";    python -m bandit -q -r tais -ll          # -ll = fail on Medium+; Low findings are reviewed by hand
echo "== pip-audit (deps)"; python -m pip_audit -r requirements.lock
echo "== SBOM (CycloneDX)"; mkdir -p tais-reports && python -m cyclonedx_py environment -o tais-reports/sbom.cdx.json && echo "tais-reports/sbom.cdx.json"
echo "ALL CHECKS PASSED"

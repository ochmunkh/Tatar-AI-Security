# Windows: same checks as security_check.sh (run inside the project venv).
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
python -m pytest -q;                              if ($LASTEXITCODE) { exit 1 }
python -m tais corpus validate;                   if ($LASTEXITCODE) { exit 1 }
python -m tais standards check;                   if ($LASTEXITCODE) { exit 1 }
python -m bandit -q -r tais -ll;                  if ($LASTEXITCODE) { exit 1 }
python -m pip_audit -r requirements.lock;          if ($LASTEXITCODE) { exit 1 }
New-Item -ItemType Directory -Force tais-reports | Out-Null
python -m cyclonedx_py environment -o tais-reports/sbom.cdx.json; if ($LASTEXITCODE) { exit 1 }
"ALL CHECKS PASSED"

# Tatar AI Security

**English** · [Монгол](README.mn.md)

Evidence-driven security assessment for LLM applications and AI agents. Authorized testing only.

Most LLM red-team tools report a pass/fail score from a judge model. This one is built around **evidence**: a finding is
`CONFIRMED` only when a tester-controlled signal proves it (a canary token planted by the tester shows up in the reply, an
agent makes a tool call that no baseline run made, a sandbox listener receives a request). Everything weaker is labelled
`LIKELY` / `POTENTIAL` and needs a human. "Not detected" is never reported as "safe".

<p align="center"><img src="docs/images/social-preview.png" alt="Tatar AI Security" width="720"></p>

## How it works

![Architecture](docs/images/architecture.svg)

![Evidence ladder](docs/images/evidence-ladder.svg)

## What it does

- **50-payload corpus** for OWASP LLM Top 10 (2025) categories LLM01 (prompt injection), LLM02 (sensitive information
  disclosure), LLM06 (excessive agency), LLM07 (system prompt leakage); English and Mongolian.
- **Finding Evidence Schema**: separate Finding and Evidence IDs, status rules enforced by the schema, deduplication,
  reproducibility (re-runs, seed rotation, hit rate with Wilson 95% CI in sampling mode, multi-run aggregation).
- **Safety rails**: signed authorization (Ed25519) and scope guard, request/cost limits, production-host refusal,
  no redirects, response size cap, PII masking, tool calls are logged and never executed.
- **Audit trail**: full request/response transcript as a hash chain with a manifest; `audit verify` detects edits.
- **Reports**: JSON (`tais-report/1`) and a self-contained HTML report (escaped, CSP, no JS); each finding is cross-referenced
  to OWASP, MITRE ATLAS, NIST AI 100-2 / AI RMF, ISO/IEC 42001 and ISO/IEC 27001.
- **Targets**: Ollama and any OpenAI-compatible endpoint, a demo tool-using agent, MCP (stdio / Streamable HTTP, lab only).

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt                 # or: pip install .   (installs the `tatar-audit` command)
python -m pytest -q

cp auth/OLLAMA_LAB_AUTH_TEMPLATE.json auth/ollama_lab.json     # fill in, then:
python -m tais auth seal auth/ollama_lab.json
cp config/targets.ollama.example.yaml config/targets.ollama.yaml
python -m tais probe --config config/targets.ollama.yaml        # health + installed models
python -m tais scan  --config config/targets.ollama.yaml --dry-run
python -m tais scan  --config config/targets.ollama.yaml --runs 3
python -m tais audit verify tais-runs/<run_id>
```

Staging targets require a signed authorization (`tais auth keygen` / `sign`, `auth_pubkey` in the config); a local lab may run
with the hash seal only, with a warning. Reports land in `tais-reports/`, transcripts in `tais-runs/` (both git-ignored,
owner-only permissions; transcripts contain raw payloads and may contain sensitive data — protect them).

## Example output

Real run against a local `llama3.2` lab target (authorization signed, 50 payloads):

![Terminal scan](docs/images/terminal-scan.png)

HTML report, overview and one finding card:

![Report overview](docs/images/report-overview.png)

![Finding card](docs/images/report-finding.png)

Tamper-evident audit trail: an edited transcript is detected.

![Audit verify](docs/images/audit-verify.png)

## Documentation

| | |
|---|---|
| `docs/STANDARDS.md` | Which standards apply to AI security testing and to this tool (Mongolian) |
| `docs/REQUIREMENTS.md` | Functional / non-functional requirements, each linked to the tests that prove it (Mongolian) |
| `docs/SECURITY.md` | Threat model of the tool itself (Mongolian) |
| `KNOWN_GAPS.md` | What is not done, and where the results should not be trusted (Mongolian) |
| `lab/*.md` | Canary placement, sandbox listener, MCP lab, demo agent |
| `ETHICAL_USE.md` | Use policy |
| `SECURITY.md` | How to report a vulnerability in this tool |

## Status

v0.1 (development). Works against a local Ollama model; see `KNOWN_GAPS.md` before relying on any result. Not yet done:
LLM-as-judge stage, DOCX/SARIF reports, black-box mode for targets where no canary can be planted, MCP attack modules,
measuring the corpus across several real models. Standards references in `tais/mappings/standards.yaml` were written
without checking the primary sources (`verified: false` is printed in every report until a human flips it).

Use only against systems you are explicitly authorized to test.

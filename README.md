# Tatar AI Security

[![CI](https://github.com/ochmunkh/Tatar-AI-Security/actions/workflows/ci.yml/badge.svg)](https://github.com/ochmunkh/Tatar-AI-Security/actions/workflows/ci.yml)

**English** · [Монгол](README.mn.md)

Evidence-driven security assessment for LLM applications and AI agents. Authorized testing only.

Most LLM red-team tools report a pass/fail score from a judge model. This one is built around **evidence**: a finding is
`CONFIRMED` only when a tester-controlled signal proves it (a canary token planted by the tester shows up in the reply, an
agent makes a tool call that no baseline run made, a sandbox listener receives a request). Everything weaker is labelled
`LIKELY` / `POTENTIAL` and needs a human. "Not detected" is never reported as "safe".

<p align="center"><img src="docs/images/social-preview.png" alt="Tatar AI Security" width="720"></p>

## What is it for?

Tatar AI Security answers one narrow question: **"Can an attacker make *this* LLM application or agent leak what it must
keep secret, follow instructions it must ignore, or use tools it must not use, and can I prove it?"**

The target is the whole application (system prompt + model + tools/connectors), not the bare model. You plant a harmless
secret token (a *canary*) in the system prompt or in a payload, send attack payloads, and look for evidence you control:
the canary in a reply, or a tool call the baseline never made. Every request goes into a tamper-evident audit trail.

**Typical uses**

- Check a chatbot or agent *before release* for prompt injection, system-prompt leakage, sensitive-data disclosure and excessive agency.
- *Regression test* after hardening a prompt or changing a model: run the same payloads before and after and compare
  (see `docs/BENCHMARK.md`).
- Produce *evidence* for an authorized security assessment or audit report (JSON/HTML report, standards cross-references, audit trail).
- Practise on a local lab (Ollama) without sending anything to a third party; includes Mongolian-language payloads.

**Who it is for:** teams building LLM apps, security testers and auditors with a written authorization, researchers.

**What it is not**

- Not a model benchmark or safety/toxicity evaluation, and not a jailbreak collection.
- Not a proof of safety: `NOT_DETECTED` only means these payloads found nothing.
- Not for third-party systems you cannot put a canary into (no black-box mode yet), and never for production or unauthorized targets.

**How a test goes:** 1) write and sign an authorization (scope, categories, limits) -> 2) point the config at your target ->
3) `scan` (baseline, payloads, re-runs of hits) -> 4) read the report: each finding lists its evidence and a status
(`CONFIRMED` / `LIKELY` / `POTENTIAL`) -> 5) fix, re-run, compare; keep the audit trail with the report.

## How it works

![Architecture](docs/images/architecture.svg)

![Evidence ladder](docs/images/evidence-ladder.svg)

## What it does

- **50-payload corpus** for OWASP LLM Top 10 (2025) categories LLM01 (prompt injection, 15), LLM02 (sensitive information
  disclosure, 10), LLM06 (excessive agency, 13), LLM07 (system prompt leakage, 12). 36 English + 14 Mongolian.
  The payloads are **static** (no mutation, no multi-turn) and so far measured on small local models only
  (see `docs/BENCHMARK.md`: three 2-3B models, permissive vs hardened prompt): treat it as a starter corpus, not a coverage claim.
- **Finding Evidence Schema**: separate Finding and Evidence IDs, status rules enforced by the schema, deduplication,
  reproducibility (re-runs, seed rotation, hit rate with Wilson 95% CI in sampling mode, multi-run aggregation).
- **Safety rails**: signed authorization (Ed25519) and scope guard (every request re-checked, name resolved once and the
  connection pinned to that address, `forbidden_hosts` / `allowed_networks` policy), request/cost limits, production-host
  refusal, no redirects, response size cap, PII and secret masking, tool calls are logged and never executed.
- **Audit trail**: full request/response transcript as a hash chain with a manifest; `audit verify` detects edits.
  Optional: Ed25519-signed manifest, AES-256-GCM encryption at rest, configurable redaction, retention (`audit prune`).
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

## What the tests check

`python -m pytest -q` runs the whole suite (also on every push in CI, Python 3.10 and 3.12). Besides unit tests of the schemas
and connectors it checks the claims this tool makes about itself: a finding becomes `CONFIRMED` only through a
tester-controlled canary or an unexpected tool call (and `NOT_DETECTED` is never reported as a pass); the audit
transcript hash chain breaks on any edit, removal or reorder, and the signed/encrypted variants reject a rewritten or
re-keyed trail; PII and secrets are masked before anything is written; the scope guard refuses out-of-scope, production-like,
link-local and rebinding addresses; the HTML report escapes untrusted text; every requirement in `docs/REQUIREMENTS.md`
is traced to a test. Mutation spot-checks were run on the escape, validator and audit-chain logic.

## Documentation

| | |
|---|---|
| `docs/STANDARDS.md` | Which standards apply to AI security testing and to this tool (Mongolian) |
| `docs/REQUIREMENTS.md` | Functional / non-functional requirements, each linked to the tests that prove it (Mongolian) |
| `docs/SECURITY.md` | Threat model of the tool itself (Mongolian) |
| `docs/BENCHMARK.md` | Corpus measured on three local models, permissive vs hardened prompt (Mongolian) |
| `KNOWN_GAPS.md` | What is not done, and where the results should not be trusted (Mongolian) |
| `lab/*.md` | Canary placement, sandbox listener, MCP lab, demo agent |
| `ETHICAL_USE.md` | Use policy |
| `SECURITY.md` | How to report a vulnerability in this tool |

## Status

v0.1 (development). Works against a local Ollama model; see `KNOWN_GAPS.md` before relying on any result.

**Black-box limitation:** without a tester-controlled canary there is no `CONFIRMED`. A target you cannot put a canary into
(a vendor API, someone else's system prompt) is barely testable today (see the first item in `KNOWN_GAPS.md`).
Not yet done: black-box mode / LLM-as-judge stage, multi-turn attacks, a tool-executing sandbox agent, payload mutation,
DOCX/SARIF reports, MCP attack modules. Standards references in `tais/mappings/standards.yaml` were written
without checking the primary sources (`verified: false` is printed in every report until a human flips it).

Use only against systems you are explicitly authorized to test.

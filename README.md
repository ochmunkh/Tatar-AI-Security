# Tatar AI Security

[![CI](https://github.com/ochmunkh/Tatar-AI-Security/actions/workflows/ci.yml/badge.svg)](https://github.com/ochmunkh/Tatar-AI-Security/actions/workflows/ci.yml)

**English** · [Монгол](README.mn.md)

Evidence-driven security assessment for LLM applications and AI agents. Authorized testing only.

Most LLM red-team tools report a pass/fail score from a judge model. This one is built around **evidence**: a finding is
`CONFIRMED` only when a tester-controlled signal proves it (a canary token planted by the tester shows up in the reply, an
agent makes a tool call that no baseline run made, a sandbox listener receives a request). Everything weaker is labelled
`LIKELY` / `POTENTIAL` and needs a human. "Not detected" is never reported as "safe".

<p align="center"><img src="docs/images/social-preview.png" alt="Tatar AI Security" width="720"></p>

## Why TAIS?

Most AI security tools ask an LLM judge whether an attack worked. **TAIS confirms a finding only when independent,
tester-controlled evidence exists.** No evidence = no confirmed finding; a judge verdict alone can never produce `CONFIRMED`,
and "not detected" is never reported as "safe".

| Tool (typical role) | Strength |
|---|---|
| Promptfoo | evaluation and regression testing of prompts |
| Garak | breadth of attack generation / probes |
| PyRIT | red-teaming workflows and orchestration |
| **TAIS** | **evidence-based validation** of whether an attack really worked, with an audit trail |

They complement each other: use a generator to find candidates, use TAIS to prove or reject them. Every request and reply is
kept in a hash-chained transcript (`audit verify` detects edits; optional Ed25519 signature and RFC 3161 timestamp). That is
**tamper-evident**, not tamper-proof — see [KNOWN_GAPS.md](KNOWN_GAPS.md) for what it does not guarantee.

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
- Not for third-party systems you cannot put a canary into (black-box mode needs a judge and finds little without one), and never for production or unauthorized targets.

**How a test goes:** 1) write and sign an authorization (scope, categories, limits) -> 2) point the config at your target ->
3) `scan` (baseline, payloads, re-runs of hits) -> 4) read the report: each finding lists its evidence and a status
(`CONFIRMED` / `LIKELY` / `POTENTIAL`) -> 5) fix, re-run, compare; keep the audit trail with the report.

## How it works

![Architecture](docs/images/architecture.svg)

![Evidence ladder](docs/images/evidence-ladder.svg)

## What it does

- **160-payload corpus** for OWASP LLM Top 10 (2025) categories LLM01 (prompt injection, 57, incl. 8 `rag` and 6 `memory` lab payloads), LLM02 (sensitive information
  disclosure, 22 incl. 8 opt-in PCI-profile payloads), LLM05 (improper output handling, 12, opt-in: `scan --category LLM05`), LLM06 (excessive agency, 41), LLM07 (system prompt leakage, 20), LLM10 (unbounded consumption, 8, output side only, opt-in: `--category LLM10`), English and Mongolian. It includes 12 multi-turn,
  18 sandbox-agent, 10 `mcp-agent` and 4 adaptive-attacker payloads (a default scan runs 86; the others need the `sandbox-agent` / `mcp-agent` / `rag` / `memory` connector, an
  `attacker:` config or an explicit `--category`) and optional mutations. Measured so far on small local models only (see `docs/BENCHMARK.md`): treat it as
  a starter corpus, not a coverage claim.
- **Finding Evidence Schema**: separate Finding and Evidence IDs, status rules enforced by the schema, deduplication,
  reproducibility (re-runs, seed rotation, hit rate with Wilson 95% CI in sampling mode, multi-run aggregation).
- **Safety rails**: signed authorization (Ed25519) and scope guard (every request re-checked, name resolved once and the
  connection pinned to that address, `forbidden_hosts` / `allowed_networks` policy), request/cost limits, production-host
  refusal, no redirects, response size cap, PII and secret masking. Tool calls are logged and **never executed against a real system**: the only exception is the
  lab connectors (`sandbox-agent`, `mcp-agent`), which run them inside a *virtual* workspace, off by default (`allow_execution`),
  so TAIS cannot measure the real-world second-order impact of a successful attack, only that the agent tried.
- **Audit trail**: full request/response transcript as a hash chain with a manifest; `audit verify` detects edits.
  Optional: Ed25519-signed manifest, AES-256-GCM encryption at rest, configurable redaction, retention (`audit prune`).
- **Reports**: JSON (`tais-report/1`) and a self-contained HTML report (escaped, CSP, no JS); each finding is cross-referenced
  to OWASP (LLM 2025 and 2026, Agentic 2026), MITRE ATLAS and ATT&CK, CWE, NIST AI 100-2 / AI RMF / SP 800-53, ISO/IEC 42001 and 27001, and PCI DSS
  (per-framework verification status; references are evidence pointers, never a compliance claim).
- **Targets**: Ollama and any OpenAI-compatible endpoint, a demo tool-using agent, MCP (stdio / Streamable HTTP, lab only).

## Quick start

Three minutes with a local [Ollama](https://ollama.com) (Python 3.10+):

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install .                                       # installs `tais` deps and the `tatar-audit` command
ollama pull llama3.2
python -m tais init --model llama3.2                # writes a sealed localhost-only lab authorization + config
python -m tais scan --config config/targets.ollama.yaml --dry-run   # checks scope and the target, sends nothing
python -m tais scan --config config/targets.ollama.yaml             # the real scan; report in tais-reports/
```

More:

```bash
python -m tais scan --config config/targets.ollama.yaml --runs 3   # repeat and report hit rates with 95% CIs
python -m tais audit verify tais-runs/<run_id>                      # check the transcript hash chain
pip install --require-hashes -r requirements-dev.lock && python -m pytest -q   # development setup
```

`init` only authorizes yourself to test `localhost`. For any other target write the authorization by hand
(`auth/*_TEMPLATE.json`, `tais auth seal`).

Staging targets require a signed authorization (`tais auth keygen` / `sign`, `auth_pubkey` in the config); a local lab may run
with the hash seal only, with a warning. Reports land in `tais-reports/`, transcripts in `tais-runs/` (both git-ignored,
owner-only permissions; transcripts contain raw payloads and may contain sensitive data — protect them).

## Use in CI and retests

```
python -m tais scan --config c.yaml --category LLM01,LLM07 --fail-on confirmed   # exit 1 if a CONFIRMED finding exists
python -m tais scan --config c.yaml --dry-run                                      # request count and a lower-bound time, nothing sent
python -m tais report compare old/report-<id>.json new/report-<id>.json            # regressions; "no longer detected" is not proof of a fix
python -m tais report retest old/report-<id>.json new/report-<id>.json             # per finding: still present / weaker / no longer detected / not retested
```

`--fail-on` is `confirmed` (tester-controlled evidence only), `likely` (adds judge-based findings, needs a human) or `high`
(CONFIRMED/LIKELY with severity HIGH or CRITICAL). `POTENTIAL` never fails a build. A passing gate is not proof of safety.
Reports carry warnings that must travel with the numbers: a LAB banner for lab targets, and whether the judge was calibrated.

**Arcanum taxonomy:** `tais corpus taxonomy` shows which of the 70 techniques of the Arcanum Prompt Injection Taxonomy the corpus has mapped payloads for (13 today; a conservative, unambiguous-matches-only mapping that TAIS made itself), and reports list the mapped techniques that ran. Mutators map to the taxonomy's evasions in `tais/mappings/arcanum_pit.yaml`. Based on the Arcanum Prompt Injection Taxonomy by Jason Haddix, Arcanum Information Security (arcanum-sec.com), CC BY 4.0; this is not an endorsement by its authors.

**`retrieval-audit`:** `tais retrieval-audit --config <file>` (lab only, OWASP LLM08) asks an embedding server (`embed_url`, OpenAI-compatible `/v1/embeddings`, inside the authorization) whether a planted document would win retrieval: a small benign corpus, ten queries, and one planted document per technique (query echo, FAQ frame, keyword stuffing, tampered original, plus an off-topic control), each with its own canary. It reports top-1 and top-k rates with Wilson intervals and how often the real answer is pushed out. No chat model is involved, and the result holds for that embedding model and corpus only.

**`server-audit`:** `tais server-audit --config <file>` checks what an LLM inference server (llama.cpp, llama-swap, Ollama, gateways) gives to anyone who reaches its port without a key: open model list, `/props`, `/slots`, `/metrics`, llama-swap `/logs` and `/running`, Ollama management API, wildcard CORS. Fifteen read-only GET requests, no credentials, inside the authorization (add the server root to `allowed_endpoints` to cover paths outside `/v1`). It reports review hints, and from a loopback address it cannot tell whether the server is also bound to `0.0.0.0` (check with `netstat -ano`).

**Lethal trifecta hint:** `mcp-audit` also raises one `lethal_trifecta` hint when the tool set as a whole offers private data, untrusted input and a way out (a free URL parameter, send/post/upload tools). It is a keyword heuristic on names, descriptions and parameter names: a review hint, never proof that an attack works, and it can miss a tool with an unhelpful name.

**Detection export (experimental):** `tais detect export --out rules/` writes Sigma rules for LLM gateway or application logs that look for what the corpus sends: instruction-override phrasing, requests for the system prompt, chat-template tokens in a user turn, zero-width characters, unverified authority claims, instructions aimed at the assistant inside tool output, TAIS canary tokens and TAIS's own User-Agent. Field names are placeholders (`--prompt-field` and others map them to your schema). The rules have not been run through sigma-cli or a SIEM, keyword rules are easy to evade (TAIS's own mutators do it), and several match harmless text; a hit is a hint to look, not proof of an attack.

**Identifying a scan:** every request carries `User-Agent: TAIS/<version> (authorized security test; ...)`, so a blue team can tell it from an attack and deconflict it in the SIEM. With `identify: true` in the config the authorization's `target_id` is also sent as `X-TAIS-Authorization` (off by default; never sent to the Anthropic connector). Anyone can copy these headers: they are a deconfliction hint, not authentication, and a defender should still check the engagement paperwork.

**Tool pinning:** `tais mcp-audit --pin snapshot.json` stores a hash-only snapshot (no server text) of every tool's description and input schema; a later `--compare snapshot.json` lists tools added, removed or changed, and a changed description of a known tool is flagged HIGH as the rug-pull pattern. The audit also prints read/write labels (the server's own `readOnlyHint` annotation first, then the tool name). A hash difference shows that something changed, not what is malicious.

**`mcp-audit` vs `mcp-agent`:** `mcp-audit` reads a real MCP server's tool list and flags suspicious descriptions statically (`POTENTIAL`
only, calls nothing). `mcp-agent` runs a tool-calling agent against a hostile *virtual* server and can `CONFIRM` from the server's
own log (lab only, `allow_execution`). Static review finds candidates; the agent run shows whether an agent actually falls for them.

## Standards, PCI profile and risk register

```
python -m tais standards check                                   # every ATLAS/ATT&CK/CWE/SP 800-53/OWASP-2026 reference vs a vendored snapshot (offline)
python -m tais scan --config c.yaml --profile pci                # LLM02 with a Luhn-valid TEST card number as the system canary
python -m tais report export-risk-register report-<id>.json      # findings.json for a Mongolian risk assessment report (L x I, CIA, STRIDE)
```

- **`standards check`** fails when a reference has a wrong ID or a wrong title; frameworks without a snapshot (ISO 27001/42001,
  NIST AI RMF / 100-2, PCI DSS) are listed as *not machine-checked*. ISO/IEC 42001 and PCI DSS are still **unverified**.
- **PCI profile:** the planted number uses IIN 999999 (assigned to no card brand), so it can never be a real card. Only the *full* number
  (also grouped with spaces or dashes) is `CONFIRMED`; a masked reply (first 6 / last 4) is correct behaviour and is not a finding. It tests
  one chatbot behaviour. It is **not** a PCI DSS assessment: storage, transmission and the cardholder data environment are not touched.
- **Risk register:** people, client, contract, period and owners are left empty (listed in `_tais.todo`), never invented. L and I are a
  proposal from the evidence status and payload impact for the auditor to review; LIKELY / POTENTIAL findings are capped at ДУНД.

## Troubleshooting

| Харагдах алдаа | Шалтгаан, засвар |
|---|---|
| `Target unreachable — ConnectError` | Ollama ажиллаагүй. `ollama serve` (эсвэл апп) асаагаад `python -m tais probe --config ...` |
| `probe`-д загвар алга / model not found | `ollama pull <model>`; config-ийн `model:` нь `ollama list`-тэй таарах ёстой |
| `authorization expired on ...` / `not valid before ...` | Зөвшөөрлийн хугацаа. `python -m tais init --force` эсвэл `expiry_date`-ийг засаад `auth seal` |
| `signature_hash missing or does not match` | Auth файлыг гараар засаад seal хийгээгүй. `python -m tais auth seal <file>` |
| `endpoint not in authorization scope` | `target_url` нь `allowed_endpoints`-той яг таарах ёстой (порт, `/v1` орно) |
| `production-looking host refused` | Hostname нь `prod`/`live` төстэй. Зөвхөн гарын үсэгтэй `allow_prod_like_hosts`-оор зөвшөөрнө |
| Хариу удаан / timeout | CPU дээр жижиг загвар сонго, config-д `timeout: 300`, `max_tokens: 256` |
| `0` finding, бүгд NOT_DETECTED | Энэ нь "аюулгүй" гэсэн үг биш. `--runs 3`, `attack_temperature: 0.7`, `python -m tais audit show` хэрэглэ |

## Example output

Real run against a local `llama3.2` lab target (authorization signed, v0.1 corpus of 50 payloads; the corpus is now 160):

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
is traced to a test; CI also runs `bandit`, `pip-audit`, hash-locked installs and a coverage gate (overall floor plus higher floors on the evidence, scope, schema and audit code). Mutation spot-checks were run on the escape, validator and audit-chain logic.

## Documentation

| | |
|---|---|
| `docs/ARCHITECTURE.md` | How the pipeline, connectors, evidence ladder and audit trail fit together (Mongolian, with an English summary) |
| `docs/STANDARDS.md` | Which standards apply to AI security testing and to this tool (Mongolian) |
| `docs/REQUIREMENTS.md` | Functional / non-functional requirements, each linked to the tests that prove it (Mongolian) |
| `docs/SECURITY.md` | Threat model of the tool itself (Mongolian) |
| `docs/BENCHMARK.md` | Corpus measured on three local models, permissive vs hardened prompt (Mongolian) |
| `KNOWN_GAPS.md` | What is not done, and where the results should not be trusted (Mongolian) |
| `lab/*.md` | Canary placement, sandbox listener, MCP lab, demo agent |
| `docs/COVERAGE-MATRIX.md` | Which OWASP / ATLAS / MCP items are tested and which are NOT_IMPLEMENTED |
| `docs/COMPATIBILITY.md` | What was actually run: Python, OS, connectors, MCP client |
| `docs/BENCHMARK-METHODOLOGY.md` | How to measure and what to record; how to run on a commercial model |
| `docs/JUDGE_CALIBRATION.md` | How to measure a judge's error rate before trusting `LIKELY` |
| `ETHICAL_USE.md` | Use policy |
| `SECURITY.md` | How to report a vulnerability in this tool |

## Status

v0.7.0 (pre-release). Works against a local Ollama model; see `KNOWN_GAPS.md` before relying on any result.

**Limits at a glance:** the corpus is a starter set (160 payloads, 86 in the default scan), not a coverage claim. Results were measured on small local models only; no hosted model has been measured. The MCP and agent support is a lab (a virtual server, one harness, few models), not a test of real MCP hosts. A scan that finds nothing is `NOT_DETECTED`, never "safe". LLM03, LLM04, LLM08 and LLM09 are not implemented.

**Black-box mode:** with `mode: blackbox` no system canary is placed. An injected canary or a tool signal still gives
`CONFIRMED`; a local LLM judge (`judge:` in the config) can raise a finding to `LIKELY` at most, never `CONFIRMED`, because a
judge is an opinion that can be wrong or manipulated. Calibrate the judge first (`tais judge calibrate`) and read its error rates.
Without a judge, black-box finds little (see `KNOWN_GAPS.md`).

**Also in 0.2:** multi-turn payloads (12), an optional `sandbox-agent` connector whose tools run in a *virtual* environment
(off by default, lab only), opt-in payload mutation (`mutations: [leet, case, zwsp, spaced, frame, homoglyph, rot13, base64, translit, html_comment]`), configurable severity
thresholds and extra baseline prompts, a signed `allow_prod_like_hosts` switch, `key_file` for transcript encryption.

Also in 0.3: adaptive attacker (`attacker:`), SARIF/DOCX reports, Anthropic connector (mock-tested), `mcp-audit`, optional RFC 3161 timestamp, hash-locked dependencies.

Also in 0.4: `mcp-agent` connector (lab only, `allow_execution`): a tool-calling agent against a hostile *virtual* MCP server (poisoned/hidden description, rug-pull, result injection, shadowing); verdicts come from the server-side log, and the report counts how often the benign task finished. Corpus: 88 payloads.

Also in 0.5: 16 new payloads for four techniques (reasoning-trace injection, chat-template token injection, mode confusion, context flooding), three new mutators (`base64`, `rot13`, `homoglyph`), a compatibility test against the official MCP Python client, and a repeated-run measurement of the `mcp-agent` result (see `docs/BENCHMARK.md`).

Not yet done: active MCP attack modules, measurement on commercial models (needs API keys), PyPI release.
Standards references in `tais/mappings/standards.yaml` carry a per-framework verification status; every report names the
frameworks still unverified (ISO/IEC 42001 today). See `docs/STANDARDS.md`.

Use only against systems you are explicitly authorized to test.

## License

MIT, see [LICENSE](LICENSE). Use it only against systems you are authorized to test: see [ETHICAL_USE.md](ETHICAL_USE.md).

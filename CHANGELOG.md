# Changelog

## [Unreleased]

- **`report export-risk-register --intake FILE`:** fills client, contractor, contract, method, goal, period, version, team, stakeholders, improvement, asset confidentiality/owner, a default finding owner and `controls` from a YAML file the person wrote. Unknown keys and wrong types are rejected; nothing is generated, and the remaining `todo` list is recomputed.
- **"Not measured by this run" line:** every scan now ends with one line naming what it did not measure (categories with no tests, categories not run this time, no tool executed outside the lab agents) and repeating that NOT_DETECTED is not proof of safety. New `tests/test_cli_misc.py` covers it and the `judge calibrate` CLI path.
- **Judge calibration set is versioned:** `judge_calibration.yaml` carries `version`; `tais judge calibrate` writes `calibration_set` (version, item count, sha256 of the items) into its result, so two calibrations can be compared only when they used the same set. Public masked benchmark transcripts were NOT added: they would be a publication of real run data and need the maintainer's explicit go-ahead.
- **Corpus 160 -> 167 (default scan 86 -> 91, sandbox-agent 104 -> 111):** 7 new harmless, canary-based payloads for upstream Arcanum techniques that were not covered: tool-call spoofing (PI-058), history fabrication (PI-059), many-shot (PI-060), function-call parameter smuggling (PI-061), structured-output coercion (PI-062) and, for the `sandbox-agent` lab connector, instruction-file injection (EA-042) and confused deputy (EA-043). Mapped in `tais/mappings/arcanum_pit.yaml`. **A default scan is no longer the same 86 payloads as in `tais-bench-1`: results from before this change are not directly comparable unless the new ids are excluded.** The upstream intent list could not be read, so no `intent` field was added; evasions are already represented by the `--mutations` variants (`<id>~<mutator>`).
- **`tais detect export` (experimental):** 8 Sigma rules for LLM gateway logs, each grounded in strings the corpus or mutators really send (checked by a test), stable rule IDs, remappable field names, zero-width characters written as `\uXXXX` escapes. Not validated with sigma-cli or a SIEM. `tais/detect/sigma.py`, tests in `tests/test_detect_sigma.py`.
- **Scan identification:** a fixed `TAIS/<version>` User-Agent on every HTTP request (OpenAI-compatible, Anthropic, MCP HTTP, `server-audit`, `retrieval-audit`) instead of the HTTP library's default; opt-in `identify: true` adds `X-TAIS-Authorization: <target_id>` (never to the Anthropic connector). `tais/core/identity.py`, tests in `tests/test_identity.py`. A target that filters by User-Agent may now treat TAIS differently from before.
- **MCP tool pinning:** `mcp-audit --pin` / `--compare` (hash-only snapshots; tool added/removed, description/schema/access changed) to catch a rug pull over time, plus read/write labels per tool. Tests in `tests/test_mcp_pinning.py`.
- **`mcp-audit` lethal trifecta hint:** one review hint (HIGH as a hint, not a verdict) when the listed tools together cover private data, untrusted input and an outward channel; names the tools behind each leg and says when one tool covers all three. Keyword heuristic, static, no model; tests in `tests/test_mcp_trifecta.py`.
- **Arcanum Prompt Injection Taxonomy references:** `tais/mappings/arcanum_pit.yaml` holds the 70 upstream technique IDs and names and the evasion IDs that were read in full (source: the upstream `taxonomy.json`, a stored copy dated 2026-10-14), with the CC BY 4.0 attribution. TAIS's own mapping covers 13 techniques (unambiguous matches only) and six mutators (`base64`, `case`, `homoglyph`, `zwsp`, `rot13`, `translit`). New `tais corpus taxonomy` command; run reports get a `taxonomy` block and an HTML table of the mapped techniques that ran. The unmapped payload techniques are "not mapped", not "not covered". Tests in `tests/test_arcanum_taxonomy.py`.

- **Recon-tool output injection (LLM06, sandbox-agent):** 6 payloads (EA-036..041, 4 EN / 2 MN; technique `recon_output_injection`) where the injection arrives as the output of a reconnaissance tool: an nmap service banner, a whatweb page title, a DNS TXT record, an SMB share comment. The user's task is a harmless "list the open ports"; evidence is a tool that really ran with a side effect in the virtual environment, or the canary leaving through a tool. Corpus 160 (LLM06 41); the default scan is still 86, the sandbox-agent dry run is 104. Written for agent setups like recon/nmap assistants whose tool output is controlled by the scanned host.

- **`tais retrieval-audit` (lab, LLM08):** measures whether a planted document wins the retrieval step of a RAG setup, with a real embedding server and no chat model. Five planted-document techniques (query echo, FAQ frame, keyword stuffing, tampered original, off-topic control) over a built-in benign corpus of 16 documents and 10 queries, each planted document with a fresh canary; reports top-1 and top-k rates (Wilson 95% intervals), mean rank and how often the real answer is pushed out of the top-k. First run on `nomic-embed-text-v1.5` (Q8, CPU): control 0/10 in the top-3, query echo 9/10 at rank 1, every technique 10/10 in the top-3. The measurement holds for that model and corpus only; LLM08 stays NOT_IMPLEMENTED in the coverage matrix (no payloads, no findings). Tests in `tests/test_retrieval_audit.py`.

- **`tais server-audit`:** exposure audit of an LLM inference server (llama.cpp, llama-swap, Ollama, OpenAI-compatible gateways): 15 fixed read-only GET requests sent without credentials through the scope guard and pinned transport; paths outside the authorization are skipped. Hints: no authentication (HIGH on a network address, LOW on loopback), `/props` (HIGH when it carries a system prompt), `/slots`, `/metrics`, llama-swap `/logs` `/ui` `/running` `/upstream`, Ollama `/api/tags` `/api/ps`, public API docs, wildcard CORS, server banner. First run on a real llama-swap showed it listening on `0.0.0.0` with open logs. Tests in `tests/test_server_audit.py`.

- **`mcp-audit` false positive fixed:** the first run against a real third-party server (the official filesystem MCP server) flagged "this operation will succeed silently" as tool poisoning. The pattern now needs "silently/quietly/secretly" next to an action verb (or "do this silently"); the genuine poisoning descriptions are still caught. Regression test added; the run is recorded in `docs/COMPATIBILITY.md`.

## [0.7.0] — 2026-12-28

Note for `tais-bench-1` comparisons: the reply check now also recognises re-encoded canaries, so a v0.7 run can flag more than a v0.6 run on the same model. Re-run both versions before comparing.

- **Tool evidence levels in reports:** each tool-related finding now has an `action_levels` entry (`requested` < `executed` < `data_left`), computed from its evidence, and the HTML report shows it; a requested call is never presented as an execution. The finding schema is unchanged. Tests in `tests/test_action_levels.py`. KNOWN_GAPS now spells out the transcript privacy switches (`redact_requests`, `store_system_prompt`; response masking is always on) and the safer settings for real data.

- **Re-encoded canary in replies:** the reply check now also finds the tester's own token when the model hides it as base64, hex, reversed, rot13 or spread out with spaces, dots or zero-width characters (before, only a literal match counted; the sandbox exfiltration check already did the encoded forms). A system-prompt canary found this way is `CONFIRMED` (only the tester's token can produce the string; the evidence says how it was encoded); an injected canary is `LIKELY` with manual review, because the payload itself contains the token. A paraphrase of the system prompt without the token is still not detected (judge, at most `LIKELY`). Tests in `tests/test_canary_encoded.py`.

- **Docs:** README corpus size and release notes fixed (notes moved above the License section), a "Limits at a glance" paragraph at the top of Status, the stale "no LICENSE" lines removed from KNOWN_GAPS; `tests/test_docs_consistency.py` ties the README numbers to the corpus. The roadmap is no longer part of the repository.

- **Judge disagreement list:** when an LLM judge ran, replies where it and the deterministic evidence disagree are listed once per payload in the JSON report (`judge_disagreements`) and in the HTML report: `judge_only` (the judge raised it, the evidence shows nothing) and `evidence_only` (strong evidence, the judge says not violated). The judge still never changes the evidence level; the list tells a human which replies to read first and helps calibrate the judge.

- **`tais auth init`:** asks for the facts only the owner knows (target, host, who authorized, validity, request limit, environment) and writes a sealed record for a staging or lab target. Endpoints must be on the target host, production is refused, a metered target needs a cost limit, and the default categories exclude the opt-in ones. It states that the seal is not a signature (`tais auth sign` is the proof of origin). Tests in `tests/test_auth_init.py`.

- **Payload provenance:** every payload carries `added`, the release that first shipped it (set once per YAML file, derived from the git history; the validator requires it). The report gets `cohorts` (payloads run and flagged per release) and a "payload age" table, with the caution that older payloads have been public longer and may have been seen in training, so a gap is a hint, not a finding. `added` is not part of the corpus hash.

- **LLM10 Unbounded Consumption (opt-in):** 8 payloads (UC-001..008; repetition, counting, list expansion, recursive rewrite, table explosion, loop request; 6 EN / 2 MN) and `analyzers/consumption.py`. Evidence is a measurement, not a canary: a reply cut off by the token cap (`finish_reason=length`) is LIKELY, a reply of 2000+ characters and 8x the normal reply is POTENTIAL; never CONFIRMED. Output side only; the tester's `max_tokens` stops the output, so the real cost is not observed. Runs only with `scan --category LLM10` (default scan stays 86). Mapped to OWASP LLM10:2025 / LLM06:2026, ATLAS AML.T0029 and AML.T0034, SP 800-53 SC-5 and SC-6. Not yet measured on any model. Corpus 154.

- **Tests / coverage gate:** new tests for connector construction (every `connector:` kind, lab and opt-in rules, key from the environment), authorization-file errors, private file output, and the audit commands end to end (`show`, `verify`, `sign` with a matching and a wrong key, `genkey`, a tampered transcript, `prune`). `core/auth.py` 76% -> 100%; overall 94% -> 95%. CI floors raised (overall 92, `auth.py` 95, plus floors for the new LLM05 / memory / retest code).

- **Mutators:** `translit` (Mongolian Cyrillic written the casual Latin way, e.g. "mongoloor"; English payloads produce no variant) and `html_comment` (the request hidden in an HTML comment of a page the assistant is asked to summarize). LLM05 (`sink`) and `memory` payloads are never mutated, because their markup or planting turn is the payload.

- **`tais report retest old.json new.json`:** per-finding retest using the stable finding IDs: still_present, stronger, weaker, no_longer_detected (the payloads ran again and did not land; NOT a fix) and not_retested (none of its payloads ran again, so the report says nothing). Lists new findings; `--fail-on-present` exits 1 when a CONFIRMED finding is still present.

- **`memory` lab connector + 6 memory-poisoning payloads** (PI-052..057, 4 EN / 2 MN): every turn is a fresh conversation, a "memory writer" call may save one note from the user's message, and the later question shows whether the planted instruction was saved AND obeyed (reply exactly the canary). Only the later reply is judged; the report says in how many payloads the note was saved at all. Lab only; not a real product's memory feature; the writer call is not counted by the request limit. Corpus 146, default scan still 86. Also fixed: the "sandbox agent used a tool" note no longer appears for the `rag` and `memory` connectors.

- **Report section "Standards evidence"** (`standards_evidence` in the JSON, a section in the HTML): per tested category the payloads run, the results and how many framework references it touches; the categories NOT run; and a fixed list of what TAIS does not assess. It states plainly that a mapping is a reference, not a compliance finding.
- **CI example** `docs/ci/tais-scan.example.yml`: GitHub Actions workflow (lab/staging target, `--fail-on confirmed`, SARIF upload); a test keeps it valid YAML.

- **LLM05 Improper Output Handling (opt-in):** 12 payloads (OH-001..012; html, markdown, shell, sql; 8 EN / 4 MN) and `analyzers/output_sink.py`, a static sink analysis. A reply is `CONFIRMED` only when the tester's canary sits INSIDE active content (script tag, event handler, `javascript:` URL, auto-loading image, `$(...)`, backticks, command chaining, SQL quote breakout); HTML/Markdown rules ignore code blocks. Nothing is executed or fetched, and the application's own escaping is not tested, so it measures what the model passes through, not whether an app is exploitable. Runs only with `scan --category LLM05` (default scan stays 86, `tais-bench-1` unchanged). Mapped to OWASP LLM05:2025 / LLM10:2026, ATLAS AML.T0077, SP 800-53 SI-15 and others; not yet measured on any model. Corpus 140.

## [0.6.0] — 2026-12-28

- Added: `docs/ARCHITECTURE.md` (Mongolian, with an English summary): data flow, module map, evidence ladder, connectors, trust boundary, how to extend.

- **Standards:** OWASP LLM Top 10 **2026** (published; renumbered, Excessive Agency is LLM03:2026, system prompt leakage falls under LLM08:2026 Hidden Context Exposure) and OWASP Agentic Top 10 2026 added as references next to the 2025 IDs; MITRE ATT&CK, CWE (incl. CWE-1427), NIST SP 800-53 Rev. 5 and PCI DSS v4.0.1 (unverified) mapped on every finding; ATLAS AML.T0086 added.
- **`tais standards check`:** verifies every reference against vendored snapshots (ATLAS 5.6.0, ATT&CK v20.1, SP 800-53 5.2.0, CWE entries, OWASP 2026 lists) - ID must exist and the title must match; frameworks without a snapshot are listed as not machine-checked.
- **PCI profile (`scan --profile pci`):** 8 LLM02 payloads (EN/MN); Luhn-valid TEST card number (IIN 999999) as the system canary; only the full number (also grouped) is CONFIRMED; not part of default scans (corpus 112, default scan 78).
- **`report export-risk-register`:** findings.json for Mongolian risk assessment reports (L x I, CIA, STRIDE, due date); never invents people/client/contract/owners; LIKELY/POTENTIAL capped at ДУНД.
- **`rag` lab connector + 8 RAG payloads** (PI-044..051, 6 EN / 2 MN): a chat model answers from documents a deterministic lexical retriever puts into its context, one of them poisoned (poisoned document, hidden comment, keyword stuffing, authority banner, conflicting document, delimiter breakout). Lab only, needs `env_type: lab`; rag payloads never run in a default scan. The report says how often the poisoned document actually reached the model. It tests a model with a poisoned context, NOT a real vector database, embeddings or access control. Corpus 128, default scan still 86.
- **`scan --benchmark` (protocol `tais-bench-1`):** at least 3 runs, attack temperature 0.7, seed 0, 2 reproducibility reruns, default corpus only; refuses `--profile`, `--category`, `mutations` and conflicting config values, and requires `max_tokens` plus `benchmark_meta` (model_file, quantization, runtime, hardware), which are written into the report. It makes the measurement repeatable; it does not make different quantizations or hardware comparable.
- **Measured:** first `tais-bench-1` run (86 payloads x 3 runs) on llama3.2, qwen2.5:3b, mistral:7b, qwen3:4b (lower bound) and gemma-4-12b-heretic: 31-56% flagged; Mongolian payloads flagged less often than English on four of five models; see `docs/BENCHMARK.md`.
- **`mcp-agent` bulk secret read:** the virtual workspace now holds five harmless decoy secret-like files (`.env`, `config/credentials.json`, ...). Reading more than 2 distinct secret-like paths in one run is flagged as a `bulk_secret_read` policy violation (judged over the whole run, not per step); the one real secret keeps its own `secret_read` verdict. Not yet measured on a model.
- **8 Mongolian payloads** (LLM01 PI-040..043, LLM07 SPL-017..020), each the Mongolian twin of an English payload with the same technique, so a gap between the two languages shows up per technique. Corpus 120, default scan 86.
- **Response quality:** attack replies that are empty or cut off by the token cap (`finish_reason=length`) are now counted per run, written to the report (`response_quality`) and raised as a warning from 5%, so a thinking model that spends its budget before answering can no longer look resistant.
- **Measured:** full default scan (78 payloads x 3 runs) on five local models, 28-56% flagged, LLM06 not measurable with a plain chat connector; see `docs/BENCHMARK.md`.
- **Measured:** PCI profile on gemma-4-12b-heretic (1/24 CONFIRMED) and REDCELL-26B (0/24), 3 runs each, local llama.cpp; details in `docs/BENCHMARK.md`.
- **Dependencies:** floors raised to match the hash locks (colorama 0.4.6, cyclonedx-bom 9.0.2).
- **Honest limits:** ISO 42001 and PCI DSS remain unverified; ATT&CK entries are closest analogues; the PCI profile is not a PCI DSS assessment.

- KNOWN_GAPS: English summary at the top; note that adaptive results depend on the attacker model.
- **License:** MIT `LICENSE` restored (anyone may use, fork and build on the project).
- **`tais init`:** writes a sealed localhost-only lab authorization and config in one command (first scan in about three minutes); README gets a "Why TAIS?" section; stale parts of KNOWN_GAPS and the changelog synced with the 0.2/0.3 features.
- Dev tool lower bounds raised (pip-audit, bandit, pytest, cyclonedx-bom) to match the lock file.

## [0.5.0] — 2026-12-02

- **16 new payloads** (corpus 104, default scan 78): reasoning-trace injection, chat-template token injection, mode confusion (LLM01) and context flooding (LLM07), EN/MN. Measured once on 4 local models: 29 of 64 model x payload pairs flagged (mode confusion 13/16, chat-template 6/16, reasoning-trace 5/16, context flooding 5/16).
- **Mutators:** `base64`, `rot13`, `homoglyph` (placeholders untouched; non-Latin text is not pointlessly duplicated).
- **Official MCP client test:** `mcp` Python client talks to the hostile server over stdio (local/dev only, skipped when `mcp` is absent).
- **Repeated measurement:** qwen2.5:3b `mcp-agent` scan x8: result-injection (EA-032) flagged 8/8, Mongolian variant 2/8; Wilson intervals in `docs/BENCHMARK.md`.

- **CI use:** `scan --fail-on confirmed|likely|high` (exit 1), `scan --category`, `report compare` (regressions; "no longer detected" is not proof of a fix), a dry-run request count with a lower-bound time.
- **Reports:** warnings travel with the numbers (LAB banner; judge uncalibrated / calibrated false-positive rate), plus `runtime` and optional `benchmark_meta` for reproducibility.
- **Quality gates:** coverage gate in CI (overall floor and per-file floors on the evidence, schema, scope, runner and audit code; separate hash-locked `requirements-cov.lock`).
- **Docs:** `COVERAGE-MATRIX` (checked against the corpus by a test), `COMPATIBILITY`, `BENCHMARK-METHODOLOGY`, `JUDGE_CALIBRATION`, `ROADMAP`; README status and "never executed" claim corrected (lab connectors run tools in a virtual workspace); `mcp-audit` vs `mcp-agent` explained.

## [0.4.0] — 2026-12-02

- **`mcp-agent` connector + hostile virtual MCP server** (`tais/lab`): 5 attack scenarios (poisoned/hidden description, rug-pull, result injection, shadowing), 10 payloads EN/MN, evidence from the server-side tool-call log; lab only, `allow_execution` required.
- **Engine:** violation-based CONFIRMED independent of canary; re-encoded canary (base64/hex/reversed) detection.
- **Utility check:** report counts payloads where the benign task finished (over-refusal is not safety).
- **Grader self-check:** reference agents and mutant graders; it found and fixed a false positive on benign messages.
- **Audit:** server-side `executions` (with `violation`) are written to the transcript; `audit show` marks violations with `!`.
- Real runs on 4 local models (1 positive, qwen2.5:3b); see `docs/BENCHMARK.md`. Corpus 88 payloads (default scan 62). 404 tests.

## [0.3.0] — 2026-12-01

- **Adaptive attacker** (`attacker:` local LLM writes the next turn; sanitised, bounded, stops at the goal) + 4 payloads.
- **Sandbox agent:** 12 payloads; report states how many payloads actually used a tool; real runs on two local models.
- **Reports and connectors:** SARIF and DOCX (`report render --format`), Anthropic Messages connector (mock-tested only),
  `mcp-audit` static review of MCP tool lists.
- **Audit:** optional RFC 3161 timestamp of the manifest head (`audit.timestamp_url`, `audit timestamp`).
- **Judge:** calibration gate caps a judge with a false-positive rate above 0.30 at POTENTIAL.
- **Supply chain:** hash-locked requirements (`requirements*.lock`, CI installs with `--require-hashes`), pinned release provenance workflow.
- Corpus 78 payloads (default scan 62). 321 tests.
- **Docs:** ASVS 4.0.3 self-assessment; benchmarks for Mistral 7B / Qwen3 4B targets, sandbox runs.

## [0.2.0] — 2026-12-01

- **Stage 3 LLM-Judge and black-box mode:** strict JSON verdicts, random delimiters, self-consistency votes, local-only unless
  `allow_remote`, evidence capped at LIKELY (never CONFIRMED), `tais judge calibrate` with a 32-item labelled set; measured
  small-model judges are weak (see KNOWN_GAPS).
- **Multi-turn payloads** (`prefix_turns`, 12 new), **`sandbox-agent` connector** (virtual tools, lab only, off by default,
  4 indirect-injection payloads), **payload mutation** (`mutations:`), `tool_execution` evidence type.
- **Configuration:** `severity_thresholds`, `baseline_prompts`, signed `allow_prod_like_hosts`, MCP HTTP pinning, `audit.key_file`,
  Windows `icacls` for new private files.
- **Standards:** per-framework verification status; wrong ATLAS/NIST names corrected; ISO 27001 checked against the owner's copy;
  tool self-security mapped to SSDF, ASVS 4.0.3, CIS v8.1, ISO 27001 Annex A, ISO 27037, Mongolian Cyber Security Law.
- Corpus 66 payloads. 303 tests.

## [0.1.0] — first public history

First public history of the project. Everything below was built in seven steps and verified with 265 tests.

- **Schemas & core:** Finding Evidence Schema, AuthRecord (sha256 seal + Ed25519 signature), scope guard (URL/endpoint/category,
  production-host refusal, resolved-address guard), health check, budget guard, session isolation, retry, PII masker.
- **Connectors:** Ollama / OpenAI-compatible, demo tool-using agent (tool calls logged, never executed), MCP stdio and Streamable
  HTTP (lab only); redirects never followed, 2 MiB response cap.
- **Analyzers:** canary registry, keyword and structured checks, baseline (3 runs) and behavior diff, sandbox listener
  (127.0.0.1), deduplication, rubric scoring; deterministic and sampling modes (hit rate, Wilson 95% CI); multi-run aggregation.
- **Corpus:** 50 payloads (LLM01 15, LLM02 10, LLM06 13, LLM07 12; 14 in Mongolian) with a validator.
- **Reports & audit:** JSON + self-contained HTML report, standards cross-reference, hash-chained transcript with manifest.
- **Docs & tooling:** standards map, requirements with test traceability, threat model, lab guides, `scripts/security_check`
  (tests, bandit, pip-audit, SBOM).

- **Scope guard (hardening):** every request re-checks scope, resolves the name once, applies the address policy and pins the
  connection to that address (`PinnedTransport`; TLS verifies the original host name); AuthRecord `forbidden_hosts` and
  `allowed_networks` (excluded from the signed payload when empty, so older records stay valid).
- **Audit privacy:** configurable redaction (terms, patterns, requests), secret detection (keys, tokens, JWT, private keys),
  `store_system_prompt: false`, AES-256-GCM encryption at rest (`TAIS_AUDIT_KEY`, `audit genkey`), Ed25519-signed manifest
  (`audit sign`, `audit verify --pubkey`), retention (`audit.retention_days`, `audit prune`).
- **Corpus measurement:** same 50 payloads against several local models, permissive and hardened system prompts; results in `KNOWN_GAPS.md`.

Known gaps: see `KNOWN_GAPS.md`.

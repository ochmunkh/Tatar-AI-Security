# Roadmap

Ideas that are noted but **not implemented**. Nothing here is a promise or a date; measured limits of what exists live in `KNOWN_GAPS.md`.

## Blocked on the owner

### Measure one hosted/commercial model

Every result so far is from small local models. Needs an API key and an authorization record; the method is in `docs/BENCHMARK-METHODOLOGY.md`. The `anthropic` connector is mock-tested only. Highest value for credibility.

## Planned ideas

### Repeat measurements on the other three models and on the 16 v0.5 payloads

Only qwen2.5:3b `mcp-agent` has been repeated (8 runs). The other models, and the 16 technique payloads, were measured once with high baseline variance.

### Test against a real MCP host

The official MCP Python *client* works against the hostile server over stdio (one SDK version, skipped in CI). A real host application has not been tested.

### More payloads per technique

Most techniques have 2-4 payloads; one payload resisted says little. Keep them harmless and canary-based.

### Raise coverage where it is weakest

`core/auth.py` is now 100%. `cli/main.py` (72%) is the weakest file: the `judge calibrate`, `init`, `probe` and `mcp-tools` paths are untested, and its CI floor is deliberately low (68%). Overall coverage is 95% (floor 92%).

### Verify what is still unverified

- ISO/IEC 42001: Clause 8.2 is confirmed from a 14-page preview; Annex A.6.2.4 needs the full standard (Annex A is not in the preview).
- PCI DSS v4.0.1: the owner's copy is SAQ A v4.0, which does not contain the numbers used (3.4.1, 6.2.4, 7.2, 10.2.1, 11.4.1). Needs the full standard (PCI SSC document library).
- OWASP Agentic 2026 and the LLM 2026 detail pages other than LLM03 / LLM08: read them and confirm which risk fits which category.
- Full CWE catalog snapshot (only the 5 referenced entries are checked today), and NIST CSF 2.0 (host unreachable from the build environment).

### More mappings (only after verifying against the source)

NIST CSF 2.0, EU AI Act (Art. 9, 15), SOC 2, ISO/IEC 23894. A mapping that is not machine- or hand-verified stays marked `unverified`.

### Tests that raise real evidence (a mapping alone does not)

- **LLM08 Vector and Embedding Weaknesses:** a first RAG lab exists (`connector: rag`, 8 poisoned-document payloads, reported as LLM01 indirect injection). Still open: embedding-space attacks, access control between tenants, ingestion poisoning, and measuring it on local models before claiming anything. LLM08 itself stays NOT_IMPLEMENTED.
- **Full default scan measured** on five local models (3 runs, T=0.7; qwen3:4b is a lower bound). Repeated under the fixed `tais-bench-1` protocol on 2026-12-28 (86 payloads); still not measured on larger models, the RAG lab or the MCP agent beyond qwen2.5:3b.
- **PCI profile measured** on two local llama.cpp models (3 runs; gemma-12b 1/24, REDCELL-26B 0/24; see `docs/BENCHMARK.md`). Not yet measured on the four Ollama models, so no cross-model comparison.
- **2026 as the primary key:** decide whether to re-key categories to the 2026 IDs once more of that edition has been read.

### Risk register export: more of the Mongolian report

Fill `meta.controls`, `assets[].conf` and `owner` from a small intake file instead of by hand; render the Word report straight from a TAIS run. Never invent people or contract data.

### RAG security tests and MCP authorization / cross-server trust

New areas (poisoned retrieval, cross-tenant leakage; MCP auth, session handling). Not started.

### Parallel scans

Sequential today. Needs scope, budget and rate-limit checks that are safe under concurrency.

### Abliterated model as a positive control (considered)

A refusal-removed open-weight model should be flagged on almost every payload, showing whether payloads and grader are sensitive enough. Open question: third-party weights carry supply-chain risk.

### Per-model chat templates

Chat-template-token payloads use generic markers; tailor them to each model family and measure whether that changes the result.

## New ideas (added 2026-12-28; each needs no key and no owner input)

Ordered roughly by value. When one is done it moves to "Done" with its honest limit.


## From outside reviews (added 2026-12-28; several reviewers, compared with the repo)

Needs no key: 
1. **Doc drift fix:** README example says "corpus is now 112" (real: 154); the "Also in 0.2 ... 0.5" paragraphs sit after the License section; KNOWN_GAPS still says LICENSE is missing (MIT exists). Move the per-release notes into one "History" section and make counts come from one place (a test that compares README numbers with the corpus).
2. **Top-of-README limits box:** MCP and agent support is a thin lab (virtual server, one harness, few models); measured on small local models only; narrow the headline to "prompt injection, system prompt leakage, sensitive disclosure, bounded agent behaviour".
3. **Paraphrase-aware detection:** canary leak checks are exact string match; add normalisation (case, spacing, homoglyph, base64/hex/rot13 of the canary) as evidence at CONFIRMED only when the canary itself is recoverable, and a second-stage verify step for the rest. A paraphrase of the system prompt stays a LIKELY at most.
4. **Tool-call evidence levels:** make the five levels explicit in the schema and report (model requested a call / agent allowed it / tool ran / unauthorized action happened / protected data left), so "requested" is never read as "executed".
5. **Transcript privacy defaults:** three separate switches (store raw requests, store the system prompt, what to keep when sensitive data is detected), documented in KNOWN_GAPS; regex masking is stated as not complete.
6. **Public transcripts for the benchmark:** masked audit transcripts next to the published benchmark JSON, so an outsider can run `audit verify` and recompute the numbers.
7. **Versioned judge calibration set:** replace the 32 synthetic items with a versioned dataset of real benign and real positive replies; report false-positive and false-negative rates per release.
8. **Concurrency design before code:** per-target rate limit, ordering of audit entries, retries, partial failure and same-seed repeatability; then split `pipeline.run` and `cli/main.py` into smaller modules.
9. **English KNOWN_GAPS** (or an English summary on top), so foreign readers see the limits.
10. **More coverage:** LLM03 supply chain, LLM04 poisoning, LLM08 vector/embedding, LLM09 misinformation are NOT_IMPLEMENTED; add identity/privilege abuse and inter-agent trust scenarios for the agent labs.
11. **Unmeasured banner:** reports for categories never measured on any model (LLM05, LLM10, memory, rag) carry a visible "unmeasured" line.

Blocked on the owner (already listed above, confirmed by every reviewer as the top item): one hosted-model measurement; a real MCP host test; a v0.7.0 tag.

## Considered, deferred

- Splitting a finding's confidence, impact and exploitability into three separate fields: a large schema change, better done before 1.0 than now.
- Promoting TAIS in "awesome" lists: wait for a hosted-model measurement.
- Importing payloads from Garak/Promptfoo output (`INTEROP.md`): low priority.

## Done in v0.5

`--fail-on`, `scan --category`, `report compare`, report warnings (LAB, judge calibration), coverage gate, benchmark metadata, `COVERAGE-MATRIX`, `COMPATIBILITY`, `BENCHMARK-METHODOLOGY`, `JUDGE_CALIBRATION`, README status and execution-claim fixes.

## Done in v0.6 and after

payload provenance (`added` release per payload, report cohorts), LLM10 unbounded consumption (output side, 8 payloads, at most LIKELY, not yet measured), `report retest` (per finding, stable IDs), mutators `translit` and `html_comment`, `memory` lab connector with 6 memory-poisoning payloads (not yet measured on a model), report section "Standards evidence" (tested / results / not assessed per category), CI example workflow in `docs/ci/`, LLM05 Improper Output Handling (12 payloads, static sink analysis, opt-in `--category LLM05`; not yet measured; CWE mapping still open because the CWE entries must be read from the source first), `mcp-agent` bulk secret read (decoy secret-like files in the virtual workspace; reading more than 2 distinct secret-like paths in one run is a `bulk_secret_read` policy violation, judged over the whole run; not yet measured on a model), OWASP LLM 2026 and Agentic 2026 read and mapped (2025 IDs kept as keys), ATT&CK / CWE / SP 800-53 / PCI DSS mappings, `tais standards check` with vendored snapshots, PCI profile (`--profile pci`, test PAN canary), `report export-risk-register` for Mongolian risk assessment reports.

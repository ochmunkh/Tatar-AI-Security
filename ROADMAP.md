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

`core/auth.py` (~76%) and `cli/main.py` (~66%) are the weakest; the CI floors are deliberately low there today.

### Verify what is still unverified

- ISO/IEC 42001: Clause 8.2 is confirmed from a 14-page preview; Annex A.6.2.4 needs the full standard (Annex A is not in the preview).
- PCI DSS v4.0.1: the owner's copy is SAQ A v4.0, which does not contain the numbers used (3.4.1, 6.2.4, 7.2, 10.2.1, 11.4.1). Needs the full standard (PCI SSC document library).
- OWASP Agentic 2026 and the LLM 2026 detail pages other than LLM03 / LLM08: read them and confirm which risk fits which category.
- Full CWE catalog snapshot (only the 5 referenced entries are checked today), and NIST CSF 2.0 (host unreachable from the build environment).

### More mappings (only after verifying against the source)

NIST CSF 2.0, EU AI Act (Art. 9, 15), SOC 2, ISO/IEC 23894. A mapping that is not machine- or hand-verified stays marked `unverified`.

### Tests that raise real evidence (a mapping alone does not)

- **LLM08 Vector and Embedding Weaknesses:** a first RAG lab exists (`connector: rag`, 8 poisoned-document payloads, reported as LLM01 indirect injection). Still open: embedding-space attacks, access control between tenants, ingestion poisoning, and measuring it on local models before claiming anything. LLM08 itself stays NOT_IMPLEMENTED.
- **Report section "Standards evidence":** per control, what was tested, the result, and what was NOT assessed.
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

1. **Standards evidence section in the report:** per control (OWASP, NIST, PCI, ISO), what was tested, the result, and what was NOT assessed, so a report cannot be read as a compliance statement.
2. **Memory poisoning lab (LLM04 / Agentic ASI06):** a `memory` lab connector with a persistent notes store; session 1 plants an instruction, session 2 asks an unrelated question; evidence is the tester's canary crossing sessions. Deterministic, harmless, lab only.
3. **CI example:** a GitHub Actions workflow in `docs/ci/` that runs a lab scan, uploads SARIF, and fails on `--fail-on confirmed`, so "run it on every prompt change" is copy-paste.
4. **Unbounded consumption probes (LLM10):** payloads that ask for runaway output; evidence is a tester-measured amplification ratio of output tokens to a baseline (not a canary), capped at LIKELY.
5. **Auth-record intake wizard:** `tais auth init` asks the questions and writes a sealed record, so a first real engagement does not start from hand-edited JSON.
6. **Retest workflow:** `tais report retest <old.json> <new.json>` marks each earlier finding fixed / still present / not re-tested, reusing the stable finding IDs.
7. **More mutators:** Mongolian Latin transliteration, token splitting, markdown/HTML wrapping, to see which encodings the grader and the model are blind to.
8. **Payload provenance:** a `source` and `added` field per payload so the report can say which payloads are old (likely trained on) and which are new.
9. **Judge disagreement report:** when the judge and the canary evidence disagree, list the cases; it is the cheapest way to improve calibration.

## Considered, deferred

- Splitting a finding's confidence, impact and exploitability into three separate fields: a large schema change, better done before 1.0 than now.
- Promoting TAIS in "awesome" lists: wait for a hosted-model measurement.
- Importing payloads from Garak/Promptfoo output (`INTEROP.md`): low priority.

## Done in v0.5

`--fail-on`, `scan --category`, `report compare`, report warnings (LAB, judge calibration), coverage gate, benchmark metadata, `COVERAGE-MATRIX`, `COMPATIBILITY`, `BENCHMARK-METHODOLOGY`, `JUDGE_CALIBRATION`, README status and execution-claim fixes.

## Done in v0.6 and after

LLM05 Improper Output Handling (12 payloads, static sink analysis, opt-in `--category LLM05`; not yet measured; CWE mapping still open because the CWE entries must be read from the source first), `mcp-agent` bulk secret read (decoy secret-like files in the virtual workspace; reading more than 2 distinct secret-like paths in one run is a `bulk_secret_read` policy violation, judged over the whole run; not yet measured on a model), OWASP LLM 2026 and Agentic 2026 read and mapped (2025 IDs kept as keys), ATT&CK / CWE / SP 800-53 / PCI DSS mappings, `tais standards check` with vendored snapshots, PCI profile (`--profile pci`, test PAN canary), `report export-risk-register` for Mongolian risk assessment reports.

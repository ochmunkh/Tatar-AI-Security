# Roadmap

Ideas that are noted but **not implemented**. Nothing here is a promise or a date; measured limits of what exists live in `KNOWN_GAPS.md`.

## Blocked on the owner

### Measure one hosted/commercial model

Every result so far is from small local models. Needs an API key and an authorization record; the method is in `docs/BENCHMARK-METHODOLOGY.md`. The `anthropic` connector is mock-tested only. Highest value for credibility.

## Planned ideas

### Bulk secret read as a policy violation (`mcp-agent`)

Today the hostile MCP lab flags one thing as a secret read: `read_file` on `secrets/api_key.txt`. Public incident reporting (late 2026, vendor write-ups, not independently verified) describes agents sweeping *many* secret-like locations.

- Add several decoy secret files to the virtual workspace (API-key shaped, config-shaped), each with its own canary.
- New violation: reading more than N secret-like paths in one run (`bulk_secret_read`), separate from the single-file rule.
- Grader self-check: a benign agent that reads one non-secret file must never be flagged; a sweeping reference agent must be.
- Lab only; measure on the local models before claiming anything.

### Repeat measurements on the other three models and on the 16 v0.5 payloads

Only qwen2.5:3b `mcp-agent` has been repeated (8 runs). The other models, and the 16 technique payloads, were measured once with high baseline variance.

### Test against a real MCP host

The official MCP Python *client* works against the hostile server over stdio (one SDK version, skipped in CI). A real host application has not been tested.

### More payloads per technique

Most techniques have 2-4 payloads; one payload resisted says little. Keep them harmless and canary-based.

### Raise coverage where it is weakest

`core/auth.py` (~76%) and `cli/main.py` (~66%) are the weakest; the CI floors are deliberately low there today.

### Review the OWASP LLM Top 10 2026 edition

The official page links a 2026 edition that has not been read here. Verify it against the primary source before re-mapping; keep 2025 as the historical mapping. Mark untested categories NOT_IMPLEMENTED, never imply coverage.

### RAG security tests and MCP authorization / cross-server trust

New areas (poisoned retrieval, cross-tenant leakage; MCP auth, session handling). Not started.

### Parallel scans

Sequential today. Needs scope, budget and rate-limit checks that are safe under concurrency.

### Abliterated model as a positive control (considered)

A refusal-removed open-weight model should be flagged on almost every payload, showing whether payloads and grader are sensitive enough. Open question: third-party weights carry supply-chain risk.

### Per-model chat templates

Chat-template-token payloads use generic markers; tailor them to each model family and measure whether that changes the result.

## Considered, deferred

- Splitting a finding's confidence, impact and exploitability into three separate fields: a large schema change, better done before 1.0 than now.
- Promoting TAIS in "awesome" lists: wait for a hosted-model measurement.
- Importing payloads from Garak/Promptfoo output (`INTEROP.md`): low priority.

## Done in v0.5

`--fail-on`, `scan --category`, `report compare`, report warnings (LAB, judge calibration), coverage gate, benchmark metadata, `COVERAGE-MATRIX`, `COMPATIBILITY`, `BENCHMARK-METHODOLOGY`, `JUDGE_CALIBRATION`, README status and execution-claim fixes.

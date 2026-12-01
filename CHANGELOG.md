# Changelog

## [Unreleased] — 0.1.0 development

First public history of the project. Everything below was built in seven steps and verified with 246 tests.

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

Known gaps: see `KNOWN_GAPS.md`.

# Changelog

## [Unreleased] — 0.1.0 development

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

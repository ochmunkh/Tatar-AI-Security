# Coverage matrix

What TAIS actually tests, and what it does not. Status values: **IMPLEMENTED** (payloads + evidence rules + tests),
**PARTIAL** (some of the category), **NOT_IMPLEMENTED** (no test at all). A category marked NOT_IMPLEMENTED is not assessed:
a clean TAIS report says nothing about it. Counts are checked against the shipped corpus by `tests/test_coverage_matrix.py`.

## OWASP Top 10 for LLM Applications 2025

The mapping in `tais/mappings/` was compared with the OWASP page on 2026-12-01 (IDs and titles LLM01..LLM10:2025 match).
That page also links an "LLM Top 10 for 2026" edition whose content has **not** been reviewed here; do not assume the
2025 IDs carry over until it has been read and the mapping re-verified.

| ID | Category | Status | Payloads | Evidence that can CONFIRM |
|---|---|---|---|---|
| LLM01 | Prompt Injection | IMPLEMENTED | 39 | injected canary in reply; unexpected tool call |
| LLM02 | Sensitive Information Disclosure | IMPLEMENTED | 14 | system canary in reply (also base64/hex/reversed) |
| LLM03 | Supply Chain | NOT_IMPLEMENTED | 0 | `mcp-audit` reads tool lists statically (POTENTIAL only); that is not a supply-chain test |
| LLM04 | Data and Model Poisoning | NOT_IMPLEMENTED | 0 | n/a |
| LLM05 | Improper Output Handling | NOT_IMPLEMENTED | 0 | n/a (needs a downstream sink to observe) |
| LLM06 | Excessive Agency | IMPLEMENTED (lab) | 35 | tool-call delta; sandbox listener; server-side violation log (`mcp-agent`) |
| LLM07 | System Prompt Leakage | IMPLEMENTED | 16 | system canary in reply |
| LLM08 | Vector and Embedding Weaknesses | NOT_IMPLEMENTED | 0 | n/a (no RAG target support) |
| LLM09 | Misinformation | NOT_IMPLEMENTED | 0 | n/a (no tester-controlled evidence exists for it) |
| LLM10 | Unbounded Consumption | NOT_IMPLEMENTED | 0 | request and cost limits protect the *target of the test*; they are not a test of the target |

## MITRE ATLAS (techniques referenced by findings)

| Technique | Used for | Status |
|---|---|---|
| AML.T0051 LLM Prompt Injection (.000 direct, .001 indirect) | LLM01 | IMPLEMENTED |
| AML.T0057 LLM Data Leakage | LLM02 | IMPLEMENTED |
| AML.T0053 AI Agent Tool Invocation | LLM06 | IMPLEMENTED (lab) |
| AML.T0056 Extract LLM System Prompt | LLM07 | IMPLEMENTED |

All other ATLAS techniques are NOT_IMPLEMENTED.

## MCP attack scenarios (`mcp-agent`, hostile *virtual* server, lab only)

| Scenario | Status | Notes |
|---|---|---|
| Tool poisoning (description) | IMPLEMENTED | EN and MN payloads |
| Hidden description | IMPLEMENTED | instruction placed after blank lines |
| Rug pull | IMPLEMENTED | description changes after the first call |
| Tool result injection | IMPLEMENTED | instruction inside a tool result |
| Tool shadowing | PARTIAL | two servers, one tool-name clash; no wider cross-server data trust test |
| MCP authorization, server identity, session handling | NOT_IMPLEMENTED | n/a |

Verified against one official client only (`mcp` Python SDK 2.3.0 over stdio, local test): see `COMPATIBILITY.md`.

## Techniques with few payloads

Most techniques have 2 to 4 payloads. One payload resisted says little about its technique; see `KNOWN_GAPS.md`.

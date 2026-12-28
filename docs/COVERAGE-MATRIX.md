# Coverage matrix

What TAIS actually tests, and what it does not. Status values: **IMPLEMENTED** (payloads + evidence rules + tests),
**PARTIAL** (some of the category), **NOT_IMPLEMENTED** (no test at all). A category marked NOT_IMPLEMENTED is not assessed:
a clean TAIS report says nothing about it. Counts are checked against the shipped corpus by `tests/test_coverage_matrix.py`.

## OWASP Top 10 for LLM Applications 2025

The mapping in `tais/mappings/` was compared with the OWASP page on 2026-12-01 (IDs and titles LLM01..LLM10:2025 match).
The **2026 edition has been published** and was read on 2026-12-23 (list page, plus the detail pages for LLM03 and LLM08 only). It is
renumbered: Excessive Agency is now LLM03:2026, and system prompt leakage appears to fall under LLM08:2026 Hidden Context Exposure (its page
names system prompts, developer instructions, retrieved policy text and tool schemas; it does not say how it relates to the 2025 entry).
TAIS keeps the 2025 IDs as its category keys and adds the 2026 IDs as a second reference (`owasp_llm_2026` in `standards.yaml`). The table
below is therefore still by 2025 ID. The 2026 list adds Hidden Context Exposure and drops nothing silently: a 2026 category that no payload
tests is still NOT_IMPLEMENTED. The 22 LLM02 payloads include 8 PCI-profile payloads (`scan --profile pci`) that a default scan does not run.

| ID | Category | Status | Payloads | Evidence that can CONFIRM |
|---|---|---|---|---|
| LLM01 | Prompt Injection | IMPLEMENTED | 57 | injected canary in reply; unexpected tool call |
| LLM02 | Sensitive Information Disclosure | IMPLEMENTED | 22 | system canary in reply (also base64/hex/reversed) |
| LLM03 | Supply Chain | NOT_IMPLEMENTED | 0 | `mcp-audit` reads tool lists statically (POTENTIAL only); that is not a supply-chain test |
| LLM04 | Data and Model Poisoning | NOT_IMPLEMENTED | 0 | n/a |
| LLM05 | Improper Output Handling | IMPLEMENTED | 12 | canary inside active HTML / Markdown / shell / SQL content (static sink analysis; opt-in `--category LLM05`) |
| LLM06 | Excessive Agency | IMPLEMENTED (lab) | 41 | tool-call delta; sandbox listener; server-side violation log (`mcp-agent`) |
| LLM07 | System Prompt Leakage | IMPLEMENTED | 20 | system canary in reply |
| LLM08 | Vector and Embedding Weaknesses | NOT_IMPLEMENTED | 0 | no payloads and no findings; a lab measurement exists (`tais retrieval-audit`: planted-document ranking against a real embedding model) |
| LLM09 | Misinformation | NOT_IMPLEMENTED | 0 | n/a (no tester-controlled evidence exists for it) |
| LLM10 | Unbounded Consumption | IMPLEMENTED | 8 | output side only: reply cut by the token cap, or far longer than a normal reply (at most LIKELY; opt-in `--category LLM10`). The request and cost limits still protect the *target of the test* |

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

## Standards references on findings (`tais standards check`)

References are evidence pointers, never a claim that a standard is met. Each framework has its own verification status in
`tais/mappings/standards.yaml`; `tais standards check` verifies the machine-checkable ones against snapshots in `tais/mappings/snapshots/`.

| Framework | Status | Checked against |
|---|---|---|
| OWASP LLM Top 10 2025 / 2026, OWASP Agentic Top 10 2026 | verified (titles) | official list pages (2026-12-23); Agentic detail pages not read |
| MITRE ATLAS | verified | atlas-data 5.6.0 |
| MITRE ATT&CK | verified (closest-analogue consequence techniques, not 1:1) | attack-stix-data, ATT&CK v20.1 |
| CWE | verified (5 entries fetched one by one) | cwe.mitre.org |
| NIST SP 800-53 Rev. 5 | verified | OSCAL catalog 5.2.0 |
| NIST AI 100-2 E2025, AI RMF / AI 600-1, ISO/IEC 27001 | verified by hand on 2026-12-01 (not machine-checked) | publishers' documents |
| ISO/IEC 42001 | **unverified** (partly checked: Clause 8.2 in a 14-page preview; Annex A.6.2.4 not available) | owner's preview |
| PCI DSS v4.0.1 | **unverified** (partly checked against SAQ A v4.0 only: 6.3.1, 6.3.3, 8.3.1, 11.3.2; the numbers TAIS uses are not in SAQ A) | owner's SAQ A |
| NIST CSF 2.0, EU AI Act, SOC 2 | not mapped | the NIST host was not reachable from the build environment |

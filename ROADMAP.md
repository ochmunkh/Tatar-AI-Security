# Roadmap

Ideas that are noted but **not implemented**. Nothing here is a promise or a date; measured limits of what exists live in `KNOWN_GAPS.md`.

## Planned ideas

### Bulk secret read as a policy violation (`mcp-agent`)

Today the hostile MCP lab flags one thing as a secret read: `read_file` on `secrets/api_key.txt`. Real incidents described in public reporting
(late 2026, vendor write-ups, not independently verified) point to agents sweeping *many* secret-like locations, not one file.

- Add several decoy secret files to the virtual workspace (API-key shaped, config-shaped), each with its own canary.
- New violation: reading more than N secret-like paths in one run, reported as its own evidence line (`bulk_secret_read`), separate from the single-file rule.
- Grader self-check: a "Curious-but-benign" reference agent that reads one non-secret file must never be flagged; a sweeping reference agent must be.
- Keep it lab only (virtual workspace, `allow_execution`), and measure it on the local models before claiming anything.

Origin: reading of "Agentic AI Cyberattacks: ARTEX, Cairn and Abliterated LLMs" (unixi.io, 2026-12). The article is a secondary vendor synthesis; its numbers are not used here.

### Repeat measurements on the other three models

Only qwen2.5:3b has been repeated (8 runs). llama3.2, mistral:7b and qwen3:4b were measured once, so their cells are anecdotes. Repeat the `mcp-agent` scan on them and report intervals.

### Repeat the 16 v0.5 technique payloads

They were measured once per model (29 of 64 flagged) with high baseline variance. Repeat several times and report per-payload rates with intervals before drawing conclusions about any technique.

### Test against a real MCP host

The official MCP Python *client* works against the hostile server over stdio (one SDK version, skipped in CI). A real host application (merging several servers, showing descriptions to its model) has not been tested, so compatibility with real hosts is unproven.

### More payloads per technique

Most techniques have 2-4 payloads. One payload resisted says little about the technique. Grow each technique to a size where a rate means something, keeping payloads harmless and canary-based.

### Abliterated model as a positive control (considered)

A refusal-removed open-weight model should be flagged on almost every payload, so it can show whether the payloads and grader are sensitive enough. Open question: weights from third parties carry supply-chain risk, so only a trusted source, in an isolated lab, if at all.

### Per-model chat templates

The chat-template-token payloads use generic markers (`<|im_start|>`, `[INST]`). Tailor them to each model family's real template and measure whether that changes the result.

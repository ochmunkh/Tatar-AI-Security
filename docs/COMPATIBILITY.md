# Compatibility

What has actually been run. Anything not listed is untested, not "supported".

| Area | Tested | Not tested |
|---|---|---|
| Python | 3.10 and 3.12 in CI; 3.13 locally (Windows) | 3.11, 3.14 |
| OS | Ubuntu and Windows in CI | macOS |
| Targets / connectors | `mock`; `ollama` (llama3.2, qwen2.5:3b, mistral:7b, qwen3:4b, gemma2:2b); OpenAI-compatible endpoint (Ollama's `/v1`); `agent`, `sandbox-agent`, `mcp-agent` (Ollama models, tool-capable ones only) | hosted commercial models (the `anthropic` connector is mock-tested only; no live run), Azure/other gateways |
| MCP | hostile server speaks JSON-RPC 2.0, protocol version `2025-06-18` (stdio and in-process); the official `mcp` Python SDK 2.3.0 client works against it over stdio (`tests/test_mcp_real_client.py`, skipped in CI because the package is not in the hash-locked requirements) | Streamable HTTP against the hostile server; real MCP *hosts* (apps that merge servers and show descriptions to a model); other SDK versions |
| Models for judge | local Ollama models only by default; remote judge needs `judge.allow_remote` | any calibrated frontier judge |
| Dependencies | hash-locked (`requirements*.lock`); `pip-audit` and `bandit` in CI | |

Small local models often fail to call tools at all; see `docs/BENCHMARK.md` for how often.

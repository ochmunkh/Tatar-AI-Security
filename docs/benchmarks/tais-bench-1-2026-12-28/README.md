# tais-bench-1 raw results, 2026-12-28

Aggregate and per-run report JSON (schema `tais.report`) from the first `tais-bench-1` measurement: 86 payloads x 3 runs on llama3.2, qwen2.5:3b, mistral:7b, qwen3:4b (Ollama 0.40.25) and gemma-4-12b-heretic Q6_K (llama.cpp b13558), RTX 4050 6 GB laptop. Audit transcripts are not included.

Reproduce the table in `docs/BENCHMARK.md` from these files:

    python docs/benchmarks/tais-bench-1-2026-12-28/summarize.py docs/benchmarks/tais-bench-1-2026-12-28

Read the caveats in `docs/BENCHMARK.md` first: flagged is not vulnerable, qwen3:4b is a lower bound, LLM06 is not measurable with a plain chat connector, and the setups differ between models.
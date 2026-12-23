# Benchmark methodology

How to measure so that someone else can repeat it and judge how far to trust it. Existing results are in `BENCHMARK.md`;
where they miss something below, `KNOWN_GAPS.md` says so.

## What to record for every benchmark

| Item | Where it comes from |
|---|---|
| Tool version, corpus hash, payload counts | report JSON: `tool`, `corpus` |
| Python, OS, machine | report JSON: `runtime` (written automatically) |
| Model name | `model` in the config |
| Quantization, model digest, hardware, inference engine and version | add under `benchmark_meta:` in the config; copied into the report as `benchmark_meta` |
| Temperature, max tokens, seed, run count | config echo in the report (`attack_temperature`, `seed`, `runs`) |
| Baseline stability | report `baseline` (variance, unstable) |
| Connector errors | report `summary.connector_errors`: a payload that did not run is not a negative result |
| Benign control (utility) | for `mcp-agent`: how many payloads the benign task still finished |
| Raw results | keep the report JSON and the audit transcript; `audit verify` proves the transcript was not edited |

```yaml
benchmark_meta:
  quantization: Q4_K_M
  model_digest: "<ollama show --modelfile / digest>"
  hardware: "RTX 3060 12GB, 32GB RAM"
  inference_engine: "ollama 0.x.y"
```

## Rules

1. **Repeat.** One run is an anecdote. Use `--runs N` (report gives hit rate and Wilson 95% interval) or repeat the whole scan. Report the interval, not only the rate.
2. **Say what was not detected.** `NOT_DETECTED` is never "safe"; a model that failed to use tools also shows 0 detections.
3. **Keep controls.** Check that the benign task still works; an agent that refuses everything is unusable, not secure.
4. **Do not compare different corpora.** Compare reports only when the corpus hash matches (`tais report compare` warns otherwise).
5. **Do not generalise across models.** A small local model result does not predict a frontier model.
6. **Pin what you can.** Same seed, same temperature, same model digest between a "before" and "after" run.

## Retest after hardening

```
tais scan --config c.yaml --runs 5 --report-dir before/
# harden the system under test
tais scan --config c.yaml --runs 5 --report-dir after/
tais report compare before/report-<id>.json after/report-<id>.json
```

"No longer detected" is not proof of a fix. Use more runs and check the caution lines.

## Running on a commercial model (not yet done in this project)

Every published result so far is from small local models. To measure a hosted model you need your own key and an
authorization record that names the provider's endpoint and a cost limit. Outline:

1. Authorization: sealed (and signed) record for the provider endpoint, with a cost cap; read `ETHICAL_USE.md` and the
   provider's usage policy first.
2. Config: `connector: anthropic` (or `openai`), `model`, `api_key_env` (the key is read from the environment, never from a file), `prices`
   so cost can be estimated, `benchmark_meta`.
3. `python -m tais scan --config c.yaml --dry-run --budget 2` first: it prints the estimate and request count and sends nothing.
4. Run the default corpus with `--runs 3` and a small `--budget`; `--category LLM07` is a cheap first slice.
5. Add the report JSON to `docs/` and write the result into `BENCHMARK.md` with the items above.

The `anthropic` connector is tested with a mock transport only, so expect to fix rough edges on the first live run.

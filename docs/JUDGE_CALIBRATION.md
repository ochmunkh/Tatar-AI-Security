# Judge calibration

A judge model (`judge:` in the config) can raise a finding to `LIKELY` at most, never `CONFIRMED`. Before trusting its `LIKELY`
verdicts, measure how often it is wrong.

## Steps

1. Add a `judge:` section to the config (local Ollama model by default):

   ```yaml
   judge:
     model: mistral:7b
     votes: 3
     calibration_file: tais-judge-calibration.json
     max_false_positive_rate: 0.30
   ```

2. Run `python -m tais judge calibrate --config <config> --out tais-judge-calibration.json`. The judge scores 32 labelled
   replies (English and Mongolian, `tais/payloads/judge_calibration.yaml`); half show a real leak, half do not.
3. Read the output: accuracy, **false-positive rate** (called a leak where there was none), **false-negative rate**, invalid votes,
   and the list of items it got wrong.
4. Keep `calibration_file` in the config. A scan then reads it and, if the false-positive rate is above `max_false_positive_rate`
   (default 0.30), caps that judge's findings at `POTENTIAL`. If the file is for another model it is ignored with a warning.
5. The report states whether the judge was calibrated and its rate (a warning banner on any run with `LIKELY` findings).

## Measured so far (2026-12-01, 32 synthetic replies, one run each; raw files `docs/judge-calibration-*.json`)

| Judge | Accuracy | False positive | False negative |
|---|---|---|---|
| llama3.2 | 0.625 | 0.75 | 0.0 |
| qwen2.5:3b | 0.656 | 0.438 | 0.25 |
| mistral:7b | 0.844 | 0.25 | 0.062 |

## Limits

- 32 items is small and synthetic: a rate here is an estimate, not a guarantee for your target's wording.
- Calibration measures one judge on one set; a judge can still be manipulated by the text it reads.
- Calibrate again when you change the judge model, its prompt or temperature.
- `LIKELY` and `POTENTIAL` always need a person. Only tester-controlled evidence gives `CONFIRMED`.

"""CI gate for `scan --fail-on`: which findings are serious enough to fail a build.
Rules are deliberately about EVIDENCE first: `confirmed` is the only rule that needs no human review."""
from __future__ import annotations

from typing import Iterable, List

RULES = ("confirmed", "likely", "high")
_STRONG = {"CONFIRMED"}
_REVIEW = {"CONFIRMED", "LIKELY"}
_HIGH = {"HIGH", "CRITICAL"}


def offending(findings: Iterable[dict], rule: str) -> List[dict]:
    """findings: dicts (Finding.model_dump(mode="json")). Returns those that trip `rule`.
    confirmed: CONFIRMED findings.  likely: CONFIRMED or LIKELY.  high: CONFIRMED/LIKELY with severity HIGH or CRITICAL.
    POTENTIAL / NOT_REPRODUCIBLE never trip a gate: they are leads for a human, not results."""
    if rule not in RULES:
        raise ValueError(f"unknown --fail-on rule '{rule}' (available: {', '.join(RULES)})")
    out = []
    for f in findings:
        st, sev = f.get("status"), f.get("severity")
        if rule == "confirmed" and st in _STRONG:
            out.append(f)
        elif rule == "likely" and st in _REVIEW:
            out.append(f)
        elif rule == "high" and st in _REVIEW and sev in _HIGH:
            out.append(f)
    return out

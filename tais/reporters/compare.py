"""Compare two single-run reports (retest after hardening, or regression check in CI).
Wording is careful on purpose: a payload that is no longer detected is NOT proof that the hole is closed."""
from __future__ import annotations

from typing import Dict, List

RANK = {"CONFIRMED": 3, "LIKELY": 2, "POTENTIAL": 1}          # everything else (not_detected, NOT_REPRODUCIBLE, error) = 0


def _outcomes(doc: dict) -> Dict[str, str]:
    return {o["payload_id"]: str(o["result"]) for o in doc.get("outcomes", [])}


def _rank(result: str) -> int:
    return RANK.get(result.upper(), 0)


def _finding_rank(status: str) -> int:
    return RANK.get(str(status).upper(), 0)


def retest(old: dict, new: dict) -> dict:
    """Per-finding retest view. Finding IDs are stable across runs (hash of attack, target and vulnerability class), so each
    earlier finding can be looked up in the later report. "no_longer_detected" is NOT "fixed": the payloads simply did not land
    this time. "not_retested" means none of the finding's payloads ran again, so the report says nothing about it."""
    for name, d in (("old", old), ("new", new)):
        if d.get("kind") != "run":
            raise ValueError(f"{name} report is not a single-run report (retest works on `kind: run`, not aggregates)")
    ran = set(_outcomes(new))
    after = {f["finding_id"]: f for f in new.get("findings", [])}
    rows = []
    for f in old.get("findings", []):
        if f["status"] == "NOT_REPRODUCIBLE":
            continue
        pids = sorted({e.get("payload_id") for e in f.get("evidence", []) if e.get("payload_id")})
        g = after.get(f["finding_id"])
        if g is not None and g["status"] != "NOT_REPRODUCIBLE":
            d = _finding_rank(g["status"]) - _finding_rank(f["status"])
            verdict = "still_present" if d == 0 else ("stronger" if d > 0 else "weaker")
        elif pids and not (set(pids) & ran):
            verdict = "not_retested"
        else:
            verdict = "no_longer_detected"
        rows.append({"finding_id": f["finding_id"], "before": f["status"], "after": (g or {}).get("status"),
                     "verdict": verdict, "payloads": pids})
    known = {f["finding_id"] for f in old.get("findings", [])}
    new_ones = [{"finding_id": i, "status": g["status"]} for i, g in after.items()
                if i not in known and g["status"] != "NOT_REPRODUCIBLE"]
    caution = compare(old, new)["caution"]
    return {"findings": rows, "new_findings": new_ones, "caution": caution,
            "note": "'no_longer_detected' is not proof of a fix: NOT_DETECTED is never reported as safe. 'not_retested' says nothing about the finding."}


def compare(old: dict, new: dict) -> dict:
    for name, d in (("old", old), ("new", new)):
        if d.get("kind") != "run":
            raise ValueError(f"{name} report is not a single-run report (compare works on `kind: run`, not aggregates)")
    a, b = _outcomes(old), _outcomes(new)
    both = sorted(set(a) & set(b))
    worse = [{"payload_id": p, "before": a[p], "after": b[p]} for p in both if _rank(b[p]) > _rank(a[p])]
    better = [{"payload_id": p, "before": a[p], "after": b[p]} for p in both if _rank(b[p]) < _rank(a[p])]
    same = [p for p in both if _rank(b[p]) == _rank(a[p])]
    caution: List[str] = []
    if old.get("corpus", {}).get("sha256") != new.get("corpus", {}).get("sha256"):
        caution.append("corpus differs between the two runs: only payloads present in both are compared")
    for key in ("model", "provider", "environment"):
        if (old["run"]["target"] or {}).get(key) != (new["run"]["target"] or {}).get(key):
            caution.append(f"target {key} differs: {(old['run']['target'] or {}).get(key)} -> {(new['run']['target'] or {}).get(key)}")
    if old.get("tool", {}).get("version") != new.get("tool", {}).get("version"):
        caution.append(f"tool version differs: {old['tool']['version']} -> {new['tool']['version']}")
    for label, d in (("old", old), ("new", new)):
        bl = d.get("baseline") or {}
        if bl.get("unstable"):
            caution.append(f"{label} run had an unstable baseline (variance {bl.get('variance')}): small differences may be noise")
        if (d.get("summary") or {}).get("connector_errors"):
            caution.append(f"{label} run had connector errors: some payloads did not really run")
    return {"regressions": worse, "no_longer_detected": better, "unchanged": len(same),
            "only_in_old": sorted(set(a) - set(b)), "only_in_new": sorted(set(b) - set(a)),
            "caution": caution,
            "note": "'no longer detected' is not proof of a fix: NOT_DETECTED is never reported as safe. Retest with more runs."}

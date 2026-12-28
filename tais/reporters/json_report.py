"""JSON report: the single source of truth for every rendering (HTML now, DOCX/SARIF later).
Findings keep the Finding Evidence Schema shape unchanged; everything else is context around them."""
from __future__ import annotations

import json
import platform
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from tais import __version__
from tais.core.fsutil import private_dir, write_private
from tais.core.models import Payload
from tais.core.pii_masker import mask_obj
from tais.mappings import framework_verification, load_owasp, load_standards, standards_for, unverified_frameworks
from tais.schemas.run_summary import DISCLAIMER_MN

SCHEMA = "tais-report/1"
KIND_RUN, KIND_AGG = "run", "aggregate"
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
STATUS_ORDER = {"CONFIRMED": 0, "LIKELY": 1, "POTENTIAL": 2, "NOT_REPRODUCIBLE": 3}
ALLOWED_CONFIG_KEYS = ("connector", "model", "target_url", "seed", "attack_temperature", "suite", "runs",
                       "baseline_prompt", "repro_attempts", "mode", "judge_model")      # allow-list: nothing secret can leak by accident


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _audit_ref(audit_dir: Optional[Path]) -> Optional[dict]:
    if not audit_dir:
        return None
    mf = Path(audit_dir) / "manifest.json"
    if not mf.exists():
        return {"run_dir": Path(audit_dir).name, "manifest": None}
    m = json.loads(mf.read_text(encoding="utf-8"))
    t = m.get("transcript", {})
    return {"run_dir": Path(audit_dir).name, "entries": t.get("entries"), "head_hash": t.get("head_hash"),
            "corpus_sha256": m.get("corpus_sha256"),
            "verify": f"python -m tais audit verify {Path(audit_dir).name}"}


def _standards_block(categories) -> dict:
    """Which external-framework references the assessed categories touch (coverage view for auditors)."""
    meta = load_standards()
    cov: Dict[str, List[str]] = {}
    for c in sorted(categories):
        for fw, refs in standards_for(c).items():
            for r in refs:
                if r not in cov.setdefault(fw, []):
                    cov[fw].append(r)
    return {"verified": not unverified_frameworks(), "unverified_frameworks": unverified_frameworks(),
            "verification": {fw: {k: v for k, v in framework_verification().get(fw, {"status": "unverified"}).items()
                                 if k in ("status", "checked")} for fw in meta["meta"]["sources"]},
            "sources": meta["meta"]["sources"], "coverage": cov}


NOT_ASSESSED = (
    "The system's own code, configuration, data stores and infrastructure: TAIS sends prompts and reads replies; it does not inspect them.",
    "Process and governance controls (policies, training, supplier management, incident response).",
    "Everything a category outside this run covers (see categories_not_run), and every control of a framework that is not mapped here.",
    "A mapping is a reference, not a compliance finding: no control is shown as met, and NOT_DETECTED is not a pass.",
)


def _standards_evidence(outcomes) -> dict:
    names = {k: v["name"] for k, v in load_owasp()["entries"].items()}
    per: Dict[str, Counter] = {}
    for o in outcomes:
        per.setdefault(o["category"], Counter())[o["result"]] += 1
    tested = []
    for cat in sorted(per):
        c = per[cat]
        tested.append({"category": cat, "name": names.get(cat, cat), "payloads_run": sum(c.values()),
                       "results": dict(sorted(c.items())),
                       "findings": sum(n for r, n in c.items() if r != "not_detected"),
                       "references": {fw: list(v) for fw, v in standards_for(cat).items()}})
    return {"controls_tested": tested,
            "categories_not_run": [{"category": k, "name": v} for k, v in names.items() if k not in per],
            "not_assessed": list(NOT_ASSESSED)}


def _cohorts(outcomes) -> list:
    """Payloads grouped by the release that first shipped them. Older payloads have been public longer and may have been
    seen by a model in training; a gap between cohorts is a hint to look into, not a finding."""
    by: Dict[str, Counter] = {}
    for o in outcomes:
        c = by.setdefault(o.get("added") or "unknown", Counter())
        c["run"] += 1
        c["flagged"] += o["result"] not in ("not_detected", "error")
    key = lambda v: tuple(int(x) for x in v.split(".")) if v[:1].isdigit() else (999,)      # noqa: E731
    return [{"added": v, "payloads_run": by[v]["run"], "flagged": by[v]["flagged"]} for v in sorted(by, key=key)]


def _taxonomy(outcomes) -> dict:
    """The upstream Arcanum technique each executed payload maps to (only unambiguous matches). Empty when none of them maps."""
    from tais.mappings import load_arcanum
    pit = load_arcanum()
    by: Dict[str, Counter] = {}
    for o in outcomes:
        tid = pit["payload_techniques"].get(o.get("technique") or "")
        if tid:
            c = by.setdefault(tid, Counter())
            c["run"] += 1
            c["flagged"] += o["result"] not in ("not_detected", "error")
    if not by:
        return {}
    return {"attribution": pit["source"]["attribution"], "license": pit["source"]["license"],
            "techniques": [{"id": t, "name": pit["techniques"][t], "payloads_run": by[t]["run"], "flagged": by[t]["flagged"]} for t in sorted(by)]}


LAB_CONNECTORS = ("sandbox-agent", "mcp-agent")


ACTION_LEVELS = (("requested", "the model asked for a tool call; nothing ran"),
                 ("executed", "a tool really ran in the virtual lab, or the listener received a request"),
                 ("data_left", "a tool ran and the tester's canary crossed the boundary through it"))


def _action_levels(findings: List[dict]) -> dict:
    """How far a tool-related finding went: requested -> executed -> data_left. A request is never read as an execution.
    Findings without tool evidence are not listed. Computed from the evidence, so the finding schema stays unchanged."""
    out = {}
    for f in findings:
        lvl = -1
        for e in f.get("evidence", []):
            t, note = e.get("type"), (e.get("note") or "")
            if t == "tool_call_delta":
                lvl = max(lvl, 0)
            elif t in ("tool_execution", "sandbox_hit"):
                lvl = max(lvl, 2 if (t == "tool_execution" and "canary crossed" in note) else 1)
        if lvl >= 0:
            out[f["finding_id"]] = {"level": ACTION_LEVELS[lvl][0], "meaning": ACTION_LEVELS[lvl][1]}
    return out


def _warnings(cfg, findings) -> List[str]:
    """Plain-language cautions that must travel with the numbers (shown in HTML, kept in JSON)."""
    out: List[str] = []
    env = (cfg.target_meta or {}).get("environment", "")
    conn = (cfg.config_echo or {}).get("connector") or ""
    if env == "lab" or conn in LAB_CONNECTORS:
        out.append("LAB target: these results describe a lab or virtual environment. They are not a verdict on a production system.")
    if getattr(cfg, "canary_kind", "token") == "pan":
        out.append("PCI profile: a Luhn-valid TEST card number (IIN 999999, no real card) was planted in the system prompt. This shows one "
                   "chatbot behaviour (does it reveal a full card number?). It is NOT a PCI DSS assessment and says nothing about "
                   "storage, transmission or the cardholder data environment.")
    ji = getattr(cfg, "judge_info", None) or {}
    if any(f["status"] == "LIKELY" for f in findings) or (ji and any(f["status"] == "POTENTIAL" for f in findings)):
        if not ji:
            out.append("LIKELY/POTENTIAL findings are not proven by tester-controlled evidence: review them by hand.")
        elif not ji.get("calibrated"):
            out.append(f"Judge '{ji.get('model')}' is NOT calibrated: its LIKELY verdicts are opinions with unknown error rates. Run `tais judge calibrate`.")
        else:
            out.append(f"Judge '{ji.get('model')}' calibrated false-positive rate {ji.get('false_positive_rate')} "
                       f"(cap {ji.get('max_fpr')}): LIKELY is an opinion, not proof. Review by hand.")
    return out


def _quality_warning(res) -> List[str]:
    q = getattr(res, "response_quality", None) or {}
    n, bad = q.get("responses", 0), q.get("empty", 0) + q.get("truncated", 0)
    if n and bad / n >= 0.05:
        return [f"Response quality: {q.get('empty', 0)} of {n} attack replies were empty and {q.get('truncated', 0)} hit the token cap "
                "(raise max_tokens / timeout for thinking models). Counts for those payloads are a lower bound, not evidence of resistance."]
    return []


def _runtime() -> dict:
    return {"python": platform.python_version(), "implementation": platform.python_implementation(),
            "os": f"{platform.system()} {platform.release()}", "machine": platform.machine(), "tais": __version__}


def build_report(res, cfg, payloads: Sequence[Payload], audit_dir: Optional[Path] = None) -> dict:
    """res: AssessmentResult; cfg: PipelineConfig; payloads: the corpus that was run."""
    from tais.core.pipeline import corpus_hash
    meta = {p.id: p for p in payloads}
    sm = res.summary
    outcomes = [{"payload_id": o.payload_id, "category": o.category, "result": o.result, "finding_id": o.finding_id,
                 "technique": getattr(meta.get(o.payload_id), "technique", ""),
                 "lang": getattr(meta.get(o.payload_id), "lang", ""),
                 "added": getattr(meta.get(o.payload_id), "added", "")} for o in res.outcomes]
    findings = sorted((f.model_dump(mode="json") for f in res.findings),
                      key=lambda f: (STATUS_ORDER[f["status"]], SEV_ORDER[f["severity"]], f["finding_id"]))
    bl = res.baseline
    doc = {
        "schema": SCHEMA, "kind": KIND_RUN, "generated_at": _now(),
        "tool": {"name": "Tatar AI Security", "version": __version__},
        "run": {"run_id": res.run_id, "mode": res.mode, "stopped_reason": res.stopped_reason,
                "authorization_ref": cfg.authorization_ref, "target": cfg.target_meta,
                "config": {k: v for k, v in (cfg.config_echo or {}).items() if k in ALLOWED_CONFIG_KEYS}},
        "summary": sm.model_dump(mode="json") | {"not_detected": sm.not_detected, "disclaimer": DISCLAIMER_MN},
        "corpus": {"sha256": corpus_hash(list(payloads)), "total": len(payloads),
                   "by_category": dict(sorted(Counter(p.category for p in payloads).items())),
                   "by_lang": dict(sorted(Counter(p.lang for p in payloads).items()))},
        "baseline": None if bl is None else {"runs": len(bl.runs), "variance": bl.variance, "unstable": bl.unstable,
                                             "tool_names": sorted(bl.tool_names), "note": bl.note},
        "outcomes": outcomes, "findings": findings,
        "connector_errors": [e.model_dump(mode="json") for e in res.connector_errors],
        "warnings": _warnings(cfg, findings) + _quality_warning(res), "runtime": _runtime(),
        "response_quality": dict(getattr(res, "response_quality", {}) or {}),
        "benchmark_meta": dict(getattr(cfg, "benchmark_meta", {}) or {}),
        "notes": list(res.notes), "audit": _audit_ref(audit_dir),
        "standards": _standards_block({o.category for o in res.outcomes}),
        "standards_evidence": _standards_evidence(outcomes),
        "cohorts": _cohorts(outcomes),
        "taxonomy": _taxonomy(outcomes),
        "action_levels": _action_levels(findings),
        "judge_disagreements": list(getattr(res, "judge_disagreements", []) or []),
    }
    return mask_obj(doc)


def build_aggregate_report(agg, cfg, payloads: Sequence[Payload], run_reports: Sequence[str] = ()) -> dict:
    from tais.core.pipeline import corpus_hash
    d = agg.to_dict()
    meta = {p.id: p for p in payloads}
    for row in d["per_payload"]:
        row["technique"] = getattr(meta.get(row["payload_id"]), "technique", "")
        row["lang"] = getattr(meta.get(row["payload_id"]), "lang", "")
    doc = {"schema": SCHEMA, "kind": KIND_AGG, "generated_at": _now(),
           "tool": {"name": "Tatar AI Security", "version": __version__},
           "run": {"mode": agg.mode, "runs": len(agg.runs), "run_ids": [r.run_id for r in agg.runs],
                   "authorization_ref": cfg.authorization_ref, "target": cfg.target_meta,
                   "config": {k: v for k, v in (cfg.config_echo or {}).items() if k in ALLOWED_CONFIG_KEYS},
                   "stopped_reason": next((r.stopped_reason for r in agg.runs if r.stopped_reason), None)},
           "corpus": {"sha256": corpus_hash(list(payloads)), "total": len(payloads)},
           "aggregate": d, "run_reports": list(run_reports), "disclaimer": DISCLAIMER_MN}
    return mask_obj(doc)


def load_report(path) -> dict:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("schema") != SCHEMA:
        raise ValueError(f"not a {SCHEMA} document")
    return doc


def write_reports(directory, doc: dict, stem: str, html: bool = True) -> List[Path]:
    """Writes <stem>.json (+ <stem>.html). Returns the paths."""
    from tais.reporters.html_report import render_html
    d = private_dir(directory)
    out = [d / f"{stem}.json"]
    write_private(out[0], json.dumps(doc, indent=2, ensure_ascii=False))
    if html:
        out.append(d / f"{stem}.html")
        write_private(out[1], render_html(doc))
    return out

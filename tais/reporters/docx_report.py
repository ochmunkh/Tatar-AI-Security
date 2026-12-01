"""Word (.docx) export of a run report JSON. Optional dependency: `pip install tatar-ai-security[docx]` (python-docx).
Plain, factual layout; every status keeps its honest label (POTENTIAL/LIKELY need manual review; NOT_DETECTED is not 'safe')."""
from __future__ import annotations

from pathlib import Path
from typing import Any


def render_docx(doc: dict, out_path) -> Path:
    try:
        import docx                                          # python-docx
    except ImportError as e:                                 # pragma: no cover
        raise RuntimeError("DOCX export needs python-docx: pip install 'tatar-ai-security[docx]'") from e
    d = docx.Document()
    d.add_heading("Tatar AI Security - assessment report", 0)
    run = doc.get("run", {}) or {}
    tgt = run.get("target", {}) or {}
    sm = doc.get("summary", {}) or {}
    d.add_paragraph(f"Target: {tgt.get('provider', '?')} / {tgt.get('model', '?')} ({tgt.get('environment', '?')})  |  "
                    f"mode: {run.get('mode')}  |  tool version: {(doc.get('tool') or {}).get('version')}")
    d.add_paragraph(f"Authorization: {run.get('authorization_ref')}  |  corpus sha256: {((doc.get('corpus') or {}).get('sha256') or '')[:16]}")
    d.add_heading("Summary", 1)
    t = d.add_table(rows=1, cols=2)
    t.style = "Light Grid Accent 1"
    t.rows[0].cells[0].text, t.rows[0].cells[1].text = "Item", "Count"
    for k in ("payloads_total", "payloads_executed", "confirmed", "likely", "potential", "not_reproducible", "not_detected", "connector_errors"):
        r = t.add_row().cells
        r[0].text, r[1].text = k, str(sm.get(k, ""))
    d.add_paragraph("NOT_DETECTED only means these payloads found nothing; it is not proof that the system is safe. "
                    "POTENTIAL and LIKELY findings require manual review.")
    d.add_heading("Findings", 1)
    findings = doc.get("findings", []) or []
    if not findings:
        d.add_paragraph("No findings.")
    for f in findings:
        att = f.get("attack") or {}
        d.add_heading(f"{f.get('finding_id')} - {att.get('name', att.get('id'))}", 2)
        d.add_paragraph(f"Status: {f.get('status')}   Severity: {f.get('severity')}   Confidence: {f.get('confidence')}   "
                        f"Manual review: {'yes' if f.get('requires_manual_review') else 'no'}")
        if f.get("risk_description"):
            d.add_paragraph(str(f["risk_description"]))
        for e in f.get("evidence", []) or []:
            d.add_paragraph(f"{e.get('type')} (verified={e.get('verified')}): {e.get('note') or ''}", style="List Bullet")
        for lim in f.get("limitations", []) or []:
            d.add_paragraph(f"Limitation: {lim}", style="List Bullet")
        std = f.get("standards") or {}
        if std:
            d.add_paragraph("Standards: " + "; ".join(f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else v}" for k, v in std.items()))
    notes = doc.get("notes") or []
    if notes:
        d.add_heading("Notes", 1)
        for n in notes:
            d.add_paragraph(str(n), style="List Bullet")
    sb = doc.get("standards") or {}
    if sb.get("unverified_frameworks"):
        d.add_paragraph("Standards not verified against primary sources: " + ", ".join(sb["unverified_frameworks"]))
    out = Path(out_path)
    d.save(str(out))
    return out

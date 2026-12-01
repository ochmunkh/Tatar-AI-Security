"""SARIF 2.1.0 export of a report JSON (for code-scanning style dashboards). One rule per OWASP category, one result per
finding. Severity -> level: CRITICAL/HIGH error, MEDIUM warning, LOW/INFO note. Texts are already PII-masked in the report."""
from __future__ import annotations

import json
from typing import Any, Dict

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def build_sarif(doc: dict) -> Dict[str, Any]:
    rules: Dict[str, dict] = {}
    results = []
    for f in doc.get("findings", []):
        attack = (f.get("attack") or {})
        rid = attack.get("id", "UNKNOWN")
        rules.setdefault(rid, {"id": rid, "name": attack.get("name", rid),
                               "shortDescription": {"text": attack.get("name", rid)},
                               "properties": {"source": attack.get("source", "")}})
        loc = (f.get("target") or {}).get("model") or "target"
        results.append({
            "ruleId": rid,
            "level": _LEVEL.get(str(f.get("severity")), "note"),
            "message": {"text": f"{f.get('status')}: {f.get('risk_description') or attack.get('name', rid)}"},
            "locations": [{"logicalLocations": [{"name": str(loc), "kind": "module"}]}],
            "partialFingerprints": {"taisFindingId": str(f.get("finding_id"))},
            "properties": {"status": f.get("status"), "confidence": f.get("confidence"),
                           "requires_manual_review": f.get("requires_manual_review"),
                           "evidence_types": sorted({e.get("type") for e in f.get("evidence", [])}),
                           "standards": f.get("standards")},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Tatar AI Security", "informationUri": "https://github.com/ochmunkh/Tatar-AI-Security",
                                          "rules": list(rules.values())}},
                      "results": results,
                      "properties": {"disclaimer": "NOT_DETECTED is not proof of safety; POTENTIAL/LIKELY need manual review."}}]}


def render_sarif(doc: dict) -> str:
    return json.dumps(build_sarif(doc), indent=2, ensure_ascii=False)

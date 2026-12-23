"""Offline check of every standards reference against vendored snapshots of the primary sources.

The snapshots (tais/mappings/snapshots/*.json) hold ID -> title for the frameworks whose source data could be downloaded.
A reference passes only when its ID exists in the snapshot AND the snapshot title appears in the reference text, so a
mistyped ID or a wrong title (the kind of error found on 2026-12-01) fails. Frameworks without a snapshot are listed as
NOT machine-checked; they are never reported as verified here.
"""
import json
import re
from pathlib import Path
from typing import Dict, List

from tais.mappings import framework_verification, load_owasp, load_standards

SNAP = Path(__file__).with_name("snapshots")

# framework -> regex that finds IDs inside a reference string
ID_PATTERNS: Dict[str, str] = {
    "mitre_atlas": r"AML\.T\d{4}(?:\.\d{3})?",
    "mitre_attack": r"(?<![\w.])T\d{4}(?:\.\d{3})?",
    "nist_sp_800_53": r"(?<![\w-])[A-Z]{2}-\d{1,2}(?![\w-])",
    "cwe": r"CWE-\d+",
    "owasp_llm_2026": r"LLM\d{2}:2026",
    "owasp_agentic_2026": r"ASI\d{2}",
}


def load_snapshot(framework: str) -> dict:
    return json.loads((SNAP / f"{framework}.json").read_text(encoding="utf-8"))


def check_standards() -> dict:
    """{errors: [...], checked: {framework: n_refs}, not_machine_checked: [...], snapshots: {framework: version}}."""
    std = load_standards()
    ver = framework_verification()
    errors: List[str] = []
    checked: Dict[str, int] = {}
    snaps: Dict[str, str] = {}
    owasp25 = load_owasp()["entries"]
    for attack, fws in std["attacks"].items():
        for fw, refs in fws.items():
            if fw == "owasp_llm_2025":
                for r in refs:
                    cid = r.split(":")[0]
                    if not (cid in owasp25 and r.startswith(f"{cid}:2025") and owasp25[cid]["name"] in r):
                        errors.append(f"{attack}/{fw}: '{r}' does not match owasp_llm_2025.yaml")
                    checked[fw] = checked.get(fw, 0) + 1
                continue
            pat = ID_PATTERNS.get(fw)
            if not pat:
                continue
            snap = load_snapshot(fw)
            snaps[fw] = snap["meta"]["version"]
            for r in refs:
                ids = re.findall(pat, r)
                if not ids:
                    errors.append(f"{attack}/{fw}: no ID found in '{r}'")
                    continue
                for i in ids:
                    title = snap["ids"].get(i)
                    if title is None:
                        errors.append(f"{attack}/{fw}: {i} is not in the {fw} snapshot ('{r}')")
                    elif title not in r:
                        errors.append(f"{attack}/{fw}: {i} is titled '{title}' in the snapshot, reference says '{r}'")
                checked[fw] = checked.get(fw, 0) + 1
    # a framework marked verified must be either machine-checked here or explicitly manual
    manual_ok = {"owasp_llm_2025", "nist_ai_100_2", "nist_ai_rmf", "iso_27001"}   # verified by hand on 2026-12-01
    for fw in std["meta"]["sources"]:
        if ver.get(fw, {}).get("status") == "verified" and fw not in ID_PATTERNS and fw not in manual_ok:
            errors.append(f"{fw} is marked verified but has no snapshot and is not in the manual-verified list")
    not_checked = sorted(fw for fw in std["meta"]["sources"] if fw not in ID_PATTERNS and fw != "owasp_llm_2025")
    return {"errors": errors, "checked": checked, "snapshots": snaps, "not_machine_checked": not_checked}

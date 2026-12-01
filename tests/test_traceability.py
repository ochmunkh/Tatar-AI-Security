"""docs/REQUIREMENTS.md must not rot: every cited test exists, every non-GAP/MANUAL requirement cites at least one."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "REQUIREMENTS.md").read_text(encoding="utf-8")
ROWS = [l for l in DOC.splitlines() if re.match(r"\|\s*N?FR-\d+", l)]
REF = re.compile(r"`(tests/[\w]+\.py)::(\w+)`")


def test_requirements_table_is_present():
    ids = [re.match(r"\|\s*(N?FR-\d+)", l).group(1) for l in ROWS]
    assert len(ids) == len(set(ids)) >= 30 and any(i.startswith("NFR") for i in ids) and any(i.startswith("FR") for i in ids)


def test_every_cited_test_exists():
    missing = []
    for row in ROWS:
        for f, name in REF.findall(row):
            src = (ROOT / f).read_text(encoding="utf-8") if (ROOT / f).exists() else ""
            if not re.search(rf"^(async )?def {name}\b", src, re.M):
                missing.append(f"{f}::{name}")
    assert not missing, missing


def test_every_requirement_has_evidence_or_an_honest_status():
    bad = []
    for row in ROWS:
        rid = re.match(r"\|\s*(N?FR-\d+)", row).group(1)
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        status = cells[3].upper()
        if REF.search(row):
            continue
        if not (status.startswith("GAP") or status.startswith("MANUAL")):
            bad.append(rid)
    assert not bad, f"requirements without tests and not marked GAP/MANUAL: {bad}"


def test_cited_scripts_exist():
    for s in set(re.findall(r"`(scripts/[\w.]+)`", DOC)):
        assert (ROOT / s).exists(), s

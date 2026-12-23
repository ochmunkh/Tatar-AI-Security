"""The coverage matrix is a claim about the tool: its numbers must match the shipped corpus and mapping."""
import re
from collections import Counter
from pathlib import Path

from tais.mappings import load_standards
from tais.payloads import load_payloads

BUILTIN_PAYLOADS = Path(__file__).resolve().parents[1] / "tais" / "payloads"

DOC = (Path(__file__).resolve().parents[1] / "docs" / "COVERAGE-MATRIX.md").read_text(encoding="utf-8")
ROWS = {m.group(1): m for m in re.finditer(r"^\| (LLM\d\d) \| ([^|]+) \| ([A-Z_]+)(?: \(lab\))? \| (\d+) \|", DOC, re.M)}


def test_matrix_counts_and_status_match_the_corpus():
    cats = Counter(p.category for p in load_payloads(BUILTIN_PAYLOADS, [f"LLM{i:02d}" for i in range(1, 11)]))
    assert len(ROWS) == 10, "all ten OWASP 2025 categories must be listed"
    for cat, m in ROWS.items():
        assert int(m.group(4)) == cats.get(cat, 0), cat
        assert (m.group(3) == "IMPLEMENTED") == (cats.get(cat, 0) > 0), f"{cat}: status must follow the payload count"


def test_matrix_only_marks_categories_implemented_that_the_mapping_knows():
    known = set(load_standards()["attacks"])
    assert {c for c, m in ROWS.items() if m.group(3) == "IMPLEMENTED"} <= known


def test_the_2026_edition_is_not_silently_assumed():
    flat = DOC.replace("\n", " ")
    assert "2026 edition has been published" in flat and "LLM08:2026" in flat and "NOT_IMPLEMENTED" in flat

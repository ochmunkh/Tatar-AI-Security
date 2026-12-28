"""The docs state numbers and facts that drift; these checks keep them tied to the repo."""
import re
from pathlib import Path

from tais.payloads import load_payloads

ROOT = Path(__file__).resolve().parent.parent
TOTAL = len(load_payloads(ROOT / "tais" / "payloads"))


def test_readme_corpus_size_matches_the_corpus():
    for name in ("README.md", "README.mn.md"):
        for n in re.findall(r"corpus is now (\d+)", (ROOT / name).read_text(encoding="utf-8")):
            assert int(n) == TOTAL, (name, n, TOTAL)
    assert f"{TOTAL} payloads" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_known_gaps_does_not_claim_a_missing_license_that_exists():
    assert (ROOT / "LICENSE").exists()
    assert "LICENSE:** байхгүй" not in (ROOT / "KNOWN_GAPS.md").read_text(encoding="utf-8")


def test_readme_release_notes_come_before_the_license_section_and_roadmap_is_not_linked():
    s = (ROOT / "README.md").read_text(encoding="utf-8")
    assert not re.search(r"^Also in 0\.", s.split("\n## License")[1], re.M)
    assert "ROADMAP" not in s                                                    # the roadmap is a private working file, not in the repository
    assert "Limits at a glance" in s.split("## Status")[1]
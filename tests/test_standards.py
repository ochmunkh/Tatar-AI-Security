import pytest
from helpers import SPL, Target, go, leaky, pipe

from tais.mappings import (framework_verification, load_owasp, load_standards, standards_for, standards_verified,
                           unverified_frameworks, v01_categories)
from tais.reporters import build_report, render_html

FRAMEWORKS = {"owasp_llm_2025", "mitre_atlas", "nist_ai_100_2", "nist_ai_rmf", "iso_42001", "iso_27001"}


def test_every_v01_category_is_mapped_to_every_framework():
    for c in v01_categories():
        m = standards_for(c)
        assert set(m) == FRAMEWORKS and all(m[f] for f in FRAMEWORKS), c


def test_owasp_reference_matches_the_canonical_file():
    owasp = load_owasp()["entries"]
    for c in v01_categories():
        ref = standards_for(c)["owasp_llm_2025"][0]
        assert ref.startswith(f"{c}:2025") and owasp[c]["name"] in ref, (c, ref)


def test_sources_cover_all_frameworks_and_unverified_flag_is_honest():
    assert set(load_standards()["meta"]["sources"]) == FRAMEWORKS
    ver = framework_verification()
    assert set(ver) == FRAMEWORKS and all(v["status"] in ("verified", "unverified") for v in ver.values())
    # ISO 42001 is paywalled and no copy was available: they must stay honest until somebody checks them
    assert unverified_frameworks() == ["iso_42001"] and standards_verified() is False
    assert all(v["status"] != "verified" or (v["source"] and v["checked"]) for v in ver.values())


def test_findings_carry_standards_and_report_shows_them(make_auth):
    p = pipe(make_auth(), Target(leaky))
    res = go(p.run(SPL))
    f = res.findings[0]
    assert f.standards == standards_for("LLM07")
    doc = build_report(res, p.cfg, SPL)
    assert doc["standards"]["verified"] is False and doc["standards"]["unverified_frameworks"] == ["iso_42001"] and "AML.T0056 Extract LLM System Prompt" in doc["standards"]["coverage"]["mitre_atlas"]
    html = render_html(doc)
    assert "Стандарттай холбогдол" in html and "Стандартын хамрах хүрээ" in html and "гараар баталгаажуулаагүй" in html
    assert "нийцсэн</i> гэсэн гэрчилгээ биш" in html


def test_unknown_category_has_no_mapping():
    assert standards_for("LLM99") == {}

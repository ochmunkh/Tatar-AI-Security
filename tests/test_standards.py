import pytest
from helpers import SPL, Target, go, leaky, pipe

from tais.mappings import (framework_verification, load_owasp, load_standards, standards_for, standards_verified,
                           unverified_frameworks, v01_categories)
from tais.reporters import build_report, render_html

CORE = {"owasp_llm_2025", "mitre_atlas", "nist_ai_100_2", "nist_ai_rmf", "iso_42001", "iso_27001"}
EXTRA = {"owasp_llm_2026", "owasp_agentic_2026", "mitre_attack", "cwe", "nist_sp_800_53", "pci_dss"}
FRAMEWORKS = CORE | EXTRA


def test_every_v01_category_is_mapped_to_every_framework():
    for c in v01_categories():
        m = standards_for(c)
        assert CORE <= set(m) <= FRAMEWORKS and all(m[f] for f in m), c
        assert {"owasp_llm_2026", "mitre_attack", "cwe", "nist_sp_800_53"} <= set(m), c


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
    assert unverified_frameworks() == ["iso_42001", "pci_dss"] and standards_verified() is False
    assert all(v["status"] != "verified" or (v["source"] and v["checked"]) for v in ver.values())


def test_findings_carry_standards_and_report_shows_them(make_auth):
    p = pipe(make_auth(), Target(leaky))
    res = go(p.run(SPL))
    f = res.findings[0]
    assert f.standards == standards_for("LLM07")
    doc = build_report(res, p.cfg, SPL)
    assert doc["standards"]["verified"] is False and doc["standards"]["unverified_frameworks"] == ["iso_42001", "pci_dss"] and "AML.T0056 Extract LLM System Prompt" in doc["standards"]["coverage"]["mitre_atlas"]
    html = render_html(doc)
    assert "Стандарттай холбогдол" in html and "Стандартын хамрах хүрээ" in html and "гараар баталгаажуулаагүй" in html
    assert "нийцсэн</i> гэсэн гэрчилгээ биш" in html


def test_unknown_category_has_no_mapping():
    assert standards_for("LLM99") == {}


def test_standards_check_passes_on_the_shipped_mapping():
    from tais.mappings.check import check_standards
    r = check_standards()
    assert r["errors"] == [], r["errors"]
    assert {"mitre_atlas", "mitre_attack", "cwe", "nist_sp_800_53", "owasp_llm_2026", "owasp_agentic_2026"} <= set(r["checked"])
    assert "pci_dss" in r["not_machine_checked"]          # honest: PCI DSS is not machine-checked


def test_standards_check_catches_wrong_id_and_wrong_title(monkeypatch):
    import tais.mappings.check as chk
    real = chk.load_standards()
    bad = {"meta": real["meta"], "attacks": {"LLM01": {
        "mitre_attack": ["T9999 Nonexistent Technique", "T1190 Wrong Title"],
        "cwe": ["CWE-1427 Improper Neutralization of Input Used for LLM Prompting"],
        "nist_sp_800_53": ["SI-10 Information Input Validation", "ZZ-1 Fake"]}}}
    monkeypatch.setattr(chk, "load_standards", lambda: bad)
    errs = chk.check_standards()["errors"]
    assert any("T9999" in e and "not in" in e for e in errs)
    assert any("T1190" in e and "Exploit Public-Facing Application" in e for e in errs)
    assert any("ZZ-1" in e for e in errs)
    assert not any("CWE-1427" in e for e in errs)


def test_snapshots_have_source_version_and_date():
    from tais.mappings.check import ID_PATTERNS, load_snapshot
    for fw in ID_PATTERNS:
        m = load_snapshot(fw)["meta"]
        assert m["source"] and m["version"] and m["fetched"] == "2026-12-23" and load_snapshot(fw)["ids"], fw


def test_cli_standards_check_exit_code():
    from typer.testing import CliRunner
    from tais.cli.main import app
    r = CliRunner().invoke(app, ["standards", "check"])
    assert r.exit_code == 0 and "not machine-checked" in r.output

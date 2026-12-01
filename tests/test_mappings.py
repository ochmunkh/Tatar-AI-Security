from tais.mappings import load_owasp, v01_categories


def test_owasp_has_ten_entries():
    assert sorted(load_owasp()["entries"]) == [f"LLM{i:02d}" for i in range(1, 11)]


def test_v01_scope():
    assert v01_categories() == ["LLM01", "LLM02", "LLM06", "LLM07"]


def test_custom_ids_not_owasp_shaped():
    assert all(k.startswith("TAIS-") for k in load_owasp()["custom"])

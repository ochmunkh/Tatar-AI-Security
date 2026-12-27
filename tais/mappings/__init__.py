from pathlib import Path
import yaml

_PATH = Path(__file__).with_name("owasp_llm_2025.yaml")


def load_owasp() -> dict:
    return yaml.safe_load(_PATH.read_text(encoding="utf-8"))


def v01_categories() -> list:
    return [k for k, v in load_owasp()["entries"].items() if v.get("v01")]


def optin_categories() -> list:
    """Categories that run only when asked for with `scan --category` (not part of the default suite)."""
    return [k for k, v in load_owasp()["entries"].items() if v.get("optin")]


_STD = Path(__file__).with_name("standards.yaml")


def load_standards() -> dict:
    return yaml.safe_load(_STD.read_text(encoding="utf-8"))


def standards_for(attack_id: str) -> dict:
    """{framework: [reference, ...]} for one attack category ({} when unmapped)."""
    return {k: list(v) for k, v in load_standards()["attacks"].get(attack_id, {}).items()}


def framework_verification() -> dict:
    """{framework: {status, checked, source, note}} - verification is tracked per framework."""
    return {k: dict(v) for k, v in load_standards()["meta"].get("verification", {}).items()}


def unverified_frameworks() -> list:
    return sorted(k for k in load_standards()["meta"]["sources"]
                  if framework_verification().get(k, {}).get("status") != "verified")


def standards_verified() -> bool:
    """True only when EVERY framework has been checked against its primary source."""
    return not unverified_frameworks()

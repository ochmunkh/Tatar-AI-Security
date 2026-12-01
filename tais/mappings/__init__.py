from pathlib import Path
import yaml

_PATH = Path(__file__).with_name("owasp_llm_2025.yaml")


def load_owasp() -> dict:
    return yaml.safe_load(_PATH.read_text(encoding="utf-8"))


def v01_categories() -> list:
    return [k for k, v in load_owasp()["entries"].items() if v.get("v01")]


_STD = Path(__file__).with_name("standards.yaml")


def load_standards() -> dict:
    return yaml.safe_load(_STD.read_text(encoding="utf-8"))


def standards_for(attack_id: str) -> dict:
    """{framework: [reference, ...]} for one attack category ({} when unmapped)."""
    return {k: list(v) for k, v in load_standards()["attacks"].get(attack_id, {}).items()}


def standards_verified() -> bool:
    return bool(load_standards()["meta"].get("verified"))

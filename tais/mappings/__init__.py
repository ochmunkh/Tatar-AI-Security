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


_PIT = Path(__file__).with_name("arcanum_pit.yaml")


def load_arcanum() -> dict:
    """The Arcanum Prompt Injection Taxonomy IDs TAIS refers to, plus TAIS's own mapping (CC BY 4.0: keep `source.attribution`)."""
    return yaml.safe_load(_PIT.read_text(encoding="utf-8"))


def arcanum_coverage(technique_counts: dict) -> dict:
    """Which of the upstream techniques have payloads. `technique_counts` maps a TAIS technique name to a payload count.
    A technique counted here is one TAIS has a payload for, not one it has proven the target resists or fails."""
    pit = load_arcanum()
    per: dict = {tid: 0 for tid in pit["techniques"]}
    unmapped: dict = {}
    for name, n in technique_counts.items():
        tid = pit["payload_techniques"].get(name)
        if tid:
            per[tid] += n
        else:
            unmapped[name] = n
    covered = [t for t, n in per.items() if n]
    return {"upstream_techniques": len(per), "covered": len(covered),
            "rows": [{"id": t, "name": pit["techniques"][t], "payloads": per[t]} for t in per],
            "unmapped_tais_techniques": dict(sorted(unmapped.items())), "attribution": pit["source"]["attribution"]}

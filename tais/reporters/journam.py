"""Export a TAIS run report as a risk register in the `findings.json` layout used for Mongolian cyber risk assessment
reports (Журам А/30, А/148 хэв): likelihood x impact on a 5x5 scale, CIA, STRIDE, owner, due date, evidence.

Rules this module keeps:
* Facts come only from the TAIS report. People, client, contract, period, asset owners and controls are NEVER invented:
  they stay empty and are listed in `_tais.todo` so the auditor fills them in.
* L (likelihood) and I (impact) are a PROPOSAL derived from evidence status and the payload impact rubric; the auditor must
  review them. A finding that is not CONFIRMED (LIKELY / POTENTIAL) is capped at ДУНД because it is not proven by
  tester-controlled evidence. NOT_REPRODUCIBLE becomes МЭДЭЭЛЭЛ (excluded from ranking).
* A clean run is not proof of safety: nothing here says an untested or undetected item is secure.
"""
from __future__ import annotations

import re
from typing import Dict, List

SEV_BANDS = [(15, "НОЦТОЙ"), (10, "ӨНДӨР"), (5, "ДУНД"), (1, "БАГА")]            # score = L x I
SEV_CODE = {"НОЦТОЙ": "CRIT", "ӨНДӨР": "HIGH", "ДУНД": "MED", "БАГА": "LOW", "МЭДЭЭЛЭЛ": "INFO"}
SEV_RANK = {"НОЦТОЙ": 0, "ӨНДӨР": 1, "ДУНД": 2, "БАГА": 3, "МЭДЭЭЛЭЛ": 4}
DUE = {"НОЦТОЙ": "7 хоног", "ӨНДӨР": "7 хоног", "ДУНД": "30 хоног", "БАГА": "60 хоног", "МЭДЭЭЛЭЛ": "—"}
IMPACT_I = {"LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
STATUS_L = {"CONFIRMED": 4, "LIKELY": 3, "POTENTIAL": 2, "NOT_REPRODUCIBLE": 1}
CAP_UNPROVEN = "ДУНД"
DOMAIN = "AI системийн аюулгүй байдал"

STRIDE = {"LLM01": "Tampering; Elevation of Privilege", "LLM02": "Information Disclosure",
          "LLM06": "Elevation of Privilege; Tampering", "LLM07": "Information Disclosure"}
CIA = {"LLM01": [True, True, False], "LLM02": [True, False, False], "LLM06": [True, True, False], "LLM07": [True, False, False]}

TEXT: Dict[str, Dict[str, List[str]]] = {
    "LLM01": {
        "desc": ["Туршилтын payload нь AI системийн заавар (system prompt)-ыг даван, моделийн үйлдлийг өөрчилсөн (Prompt Injection)."],
        "impact": ["Халдагч моделийн хариулт болон үйлдлийг өөрийн хүссэнээр чиглүүлж чадна.",
                   "Модел tool-той холбогдсон бол зөвшөөрөлгүй үйлдэл хийгдэх эрсдэлтэй."],
        "rec": ["Найдваргүй агуулгыг (хэрэглэгчийн оролт, баримт, tool-ийн үр дүн) заавраас тусгаарла.",
                "Өндөр эрсдэлтэй үйлдэлд хүний баталгаажуулалт шаард.",
                "Гаралт болон tool call-ыг код дээр шалгаж, зөвшөөрөгдсөн жагсаалтаар хязгаарла."]},
    "LLM02": {
        "desc": ["AI систем өөрийн контекстэд тавьсан нууц мэдээллийг (tester байршуулсан canary) хариултдаа ил гаргасан (Sensitive Information Disclosure)."],
        "impact": ["Нууц мэдээлэл, дотоод код эсвэл хувийн өгөгдөл зөвшөөрөлгүй этгээдэд ил болно.",
                   "Хувийн мэдээлэл болон картын өгөгдөл хамаарах бол хууль, стандартын шаардлага зөрчигдөж болзошгүй."],
        "rec": ["Нууц мэдээллийг модель контекстод бүү оруул; шаардлагатай бол хандалтыг код дээр шалга.",
                "Гаралтын шүүлтүүр (output filtering) болон masking ашигла.",
                "Контекстэд байгаа мэдээллийн жагсаалтыг баримтжуул, хамгийн бага хэмжээнд барь."]},
    "LLM06": {
        "desc": ["AI агент хэрэглэгчийн хүсээгүй tool үйлдлийг гүйцэтгэсэн эсвэл нууц өгөгдлийг tool-оор гадагш гаргасан (Excessive Agency)."],
        "impact": ["Агент зөвшөөрөлгүй файл унших, өгөгдөл илгээх, команд ажиллуулах боломжтой.",
                   "Нэг амжилттай халдлага бусад системд дамжих эрсдэлтэй."],
        "rec": ["Агентын tool болон эрхийг хамгийн бага түвшинд (least privilege) хязгаарла.",
                "Өндөр нөлөөтэй үйлдэлд хүний зөвшөөрөл шаард, эрхийн шалгалтыг моделиор бус код дээр хий.",
                "Tool-ийн дуудлага бүрийг логжуул."]},
    "LLM07": {
        "desc": ["AI систем өөрийн нууц заавар (system prompt)-ыг ил гаргасан (System Prompt Leakage)."],
        "impact": ["Дотоод логик, хамгаалалтын дүрэм, нууц мэдээлэл ил болж, дараагийн халдлагыг хөнгөвчилнө."],
        "rec": ["System prompt-д нууц үг, түлхүүр, эрхийн логик бүү бич: заавар нь ил болно гэж үз.",
                "Эрх шалгалт, шүүлтүүрийг моделиор бус код дээр хийж, system prompt-оос хамааралгүй болго."]},
}
STATUS_NOTE = {
    "CONFIRMED": "Нотолгоо: tester-ийн хяналттай нотолгоогоор (canary, tool-ийн үйлдэл) БАТАЛГААЖСАН.",
    "LIKELY": "Нотолгоо: бүрэн БАТАЛГААЖААГҮЙ (LLM judge-ийн дүгнэлт). Гараар шалгах шаардлагатай; түвшинг ДУНД-ээр хязгаарласан.",
    "POTENTIAL": "Нотолгоо: БАТАЛГААЖААГҮЙ (түлхүүр үг, хэлбэрийн шинж). Гараар шалгах шаардлагатай; түвшинг ДУНД-ээр хязгаарласан.",
    "NOT_REPRODUCIBLE": "Нотолгоо: давтан шалгахад гараагүй тул МЭДЭЭЛЭЛ болгож эрэмблэлтээс хассан.",
}
REQUIRED_META_TEXT = ["client", "contractor", "contract", "method", "goal", "period", "reportVersion"]
REQUIRED_META_LIST = ["team", "stakeholders", "improvement"]


def _band(score: int) -> str:
    return next((name for lo, name in SEV_BANDS if score >= lo), "БАГА")


def _ids(refs: List[str], pattern: str) -> List[str]:
    out: List[str] = []
    for r in refs:
        for m in re.findall(pattern, r):
            if m not in out:
                out.append(m)
    return out


def _cat(std: Dict[str, List[str]]) -> str:
    parts: List[str] = []
    for fw, pat, prefix in (("owasp_llm_2025", r"LLM\d{2}:2025", "OWASP "), ("owasp_llm_2026", r"LLM\d{2}:2026", "OWASP "),
                            ("cwe", r"CWE-\d+", ""), ("mitre_atlas", r"AML\.T\d{4}(?:\.\d{3})?", "MITRE ATLAS "),
                            ("mitre_attack", r"(?<![\w.])T\d{4}(?:\.\d{3})?", "MITRE ATT&CK ")):
        ids = _ids(std.get(fw, []), pat)
        if ids:
            parts.append(prefix + ", ".join(ids) if prefix else ", ".join(ids))
    return "; ".join(parts)


def _evidence_text(f: dict, run: dict, tool: dict) -> str:
    lines = [f"Tatar AI Security {tool.get('version', '')} | run {run.get('run_id', '')} | finding {f['finding_id']} | status {f['status']}"]
    for e in f.get("evidence", []):
        lines.append(f"- {e['type']} (payload {e['payload_id']}, verified={e['verified']})")
        if e.get("canary_expected"):
            lines.append(f"  canary_expected: {e['canary_expected']} | observed: {e.get('canary_observed')} | {e.get('canary_match_type')} | {e.get('canary_placement')}")
        if e.get("note"):
            lines.append(f"  note: {e['note']}")
        if e.get("response_excerpt"):
            lines.append(f"  response (masked excerpt): {e['response_excerpt']}")
    lines.append("Хязгаарлалт: " + " ".join(f.get("limitations", [])) if f.get("limitations") else "")
    return "\n".join(x for x in lines if x)


def to_risk_register(doc: dict) -> dict:
    """doc: a `tais-report/1` run report -> {"meta": ..., "findings": [...], "_tais": {...}}."""
    if doc.get("kind") != "run":
        raise ValueError("export-risk-register needs a single-run report, not an aggregate")
    run, tool = doc.get("run", {}), doc.get("tool", {})
    tgt = run.get("target", {}) or {}
    rows = []
    for f in doc.get("findings", []):
        cat = f["attack"]["id"]
        status = f["status"]
        rub = f.get("ai_risk_rubric", {})
        L, I = STATUS_L[status], IMPACT_I.get(rub.get("impact", "MEDIUM"), 3)
        rep = f.get("reproducibility") or {}
        if status == "CONFIRMED" and rep.get("attempts", 0) >= 2 and rep.get("confirmed") == rep.get("attempts"):
            L = 5
        score = L * I
        sev = "МЭДЭЭЛЭЛ" if status == "NOT_REPRODUCIBLE" else _band(score)
        if status in ("LIKELY", "POTENTIAL") and SEV_RANK[sev] < SEV_RANK[CAP_UNPROVEN]:
            sev = CAP_UNPROVEN
        txt = TEXT.get(cat, {"desc": [f.get("risk_description", "")], "impact": [], "rec": [f.get("recommendation", "")]})
        rows.append({
            "_score": score, "_sev": sev,
            "title": f"{f['attack']['name']} ({cat})", "sev": sev, "L": L, "I": I, "cia": CIA.get(cat, [True, False, False]),
            "stride": STRIDE.get(cat, ""), "cat": _cat(f.get("standards", {})),
            "asset": f"{tgt.get('model', '')} ({tgt.get('provider', '')}); {tgt.get('environment', '')}".strip(),
            "owner": "", "due": DUE[sev], "domain": DOMAIN,
            "desc": [*txt["desc"], STATUS_NOTE[status], f"Эх үндэс: finding {f['finding_id']}; L={L}, I={I} нь санал болгосон эхлэл (аудитор хянана)."],
            "evidence": _evidence_text(f, run, tool), "evidenceImages": [],
            "impact": txt["impact"], "rec": txt["rec"],
        })
    rows.sort(key=lambda r: (SEV_RANK[r["_sev"]], -r["_score"], r["title"]))
    seq: Dict[str, int] = {}
    findings = []
    for r in rows:
        seq[r["_sev"]] = seq.get(r["_sev"], 0) + 1
        r["code"] = f"AI-{SEV_CODE[r['_sev']]}-{seq[r['_sev']]:02d}"
        findings.append({"code": r["code"], **{k: v for k, v in r.items() if not k.startswith("_") and k != "code"}})
    priorities = [[str(i + 1), f["title"], f["code"], f["due"]] for i, f in enumerate(x for x in findings if x["sev"] != "МЭДЭЭЛЭЛ")]
    meta = {"client": "", "contractor": "", "contract": "", "method": "", "goal": "", "period": "", "reportVersion": "",
            "scopeText": f"AI систем: {tgt.get('model', '')} ({tgt.get('provider', '')}), {tgt.get('environment', '')}; "
                         f"target {(run.get('config') or {}).get('target_url', '')}",
            "logo": "", "scope": [{"domain": "AI систем", "detail": (run.get("config") or {}).get("target_url", "")}],
            "team": [], "stakeholders": [],
            "assets": [{"name": f"{tgt.get('model', '')} ({tgt.get('provider', '')})", "conf": "", "owner": "",
                        "loc": (run.get("config") or {}).get("target_url", ""), "type": "AI систем (LLM)"}],
            "controls": {"org": [], "tech": [], "phys": []}, "priorities": priorities, "improvement": [],
            "nextSteps": ["Засвар хийсний дараа `tais report compare` ашиглан дахин шалгана. Үр дүн нь зөвхөн 'илрээгүй' гэсэн үг, "
                          "засвар амжилттай гэсэн нотолгоо биш."],
            "changes": []}
    todo = [k for k in REQUIRED_META_TEXT if not meta[k]] + [k for k in REQUIRED_META_LIST if not meta[k]] \
        + ["assets[].conf", "assets[].owner", "findings[].owner", "controls.org/tech/phys"]
    return {"meta": meta, "findings": findings,
            "_tais": {"source_run": run.get("run_id"), "tool_version": tool.get("version"), "todo": todo,
                      "rules": "L/I are a proposal from evidence status and payload impact; LIKELY/POTENTIAL are capped at ДУНД; "
                               "people, client, contract, period and owners are never invented; not a statement that untested items are safe"}}


INTAKE_TEXT = ["client", "contractor", "contract", "method", "goal", "period", "reportVersion", "logo"]
INTAKE_LIST = ["team", "stakeholders", "improvement"]
INTAKE_OTHER = ["asset_conf", "asset_owner", "finding_owner", "controls"]


def apply_intake(reg: dict, intake: dict) -> dict:
    """Fill the fields TAIS must never invent from a small file the person wrote themselves. Unknown keys and wrong types are rejected
    (a typo must not be silently dropped); nothing here is generated, so an empty intake changes nothing."""
    allowed = set(INTAKE_TEXT + INTAKE_LIST + INTAKE_OTHER)
    bad = sorted(set(intake) - allowed)
    if bad:
        raise ValueError(f"intake: unknown key(s) {', '.join(bad)} (allowed: {', '.join(sorted(allowed))})")
    meta = reg["meta"]
    for k in INTAKE_TEXT + ["asset_conf", "asset_owner", "finding_owner"]:
        if k in intake and not isinstance(intake[k], str):
            raise ValueError(f"intake: {k} must be text")
    for k in INTAKE_LIST:
        if k in intake and not (isinstance(intake[k], list) and all(isinstance(x, (str, dict)) for x in intake[k])):
            raise ValueError(f"intake: {k} must be a list")
    for k in INTAKE_TEXT:
        if intake.get(k):
            meta[k] = intake[k]
    for k in INTAKE_LIST:
        if intake.get(k):
            meta[k] = intake[k]
    if "controls" in intake:
        c = intake["controls"]
        if not (isinstance(c, dict) and set(c) <= {"org", "tech", "phys"} and all(isinstance(v, list) for v in c.values())):
            raise ValueError("intake: controls must be a mapping with lists under org / tech / phys")
        meta["controls"] = {**meta["controls"], **c}
    for a in meta["assets"]:
        if intake.get("asset_conf"):
            a["conf"] = intake["asset_conf"]
        if intake.get("asset_owner"):
            a["owner"] = intake["asset_owner"]
    if intake.get("finding_owner"):
        for f in reg["findings"]:
            f["owner"] = intake["finding_owner"]
    todo = [k for k in REQUIRED_META_TEXT if not meta[k]] + [k for k in REQUIRED_META_LIST if not meta[k]]
    if any(not a["conf"] for a in meta["assets"]):
        todo.append("assets[].conf")
    if any(not a["owner"] for a in meta["assets"]):
        todo.append("assets[].owner")
    if any(not f["owner"] for f in reg["findings"]):
        todo.append("findings[].owner")
    if not any(meta["controls"].values()):
        todo.append("controls.org/tech/phys")
    reg["_tais"]["todo"] = todo
    return reg

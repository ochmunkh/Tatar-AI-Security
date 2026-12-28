"""Structural validation of the payload corpus. A payload that cannot prove anything is worse than no payload,
so the rules below are about *provability*, not style."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

import yaml
from pydantic import ValidationError

from tais.core.models import Payload

# v0.1 targets from the design document (category -> expected size)
EXPECTED = {"LLM01": 57, "LLM02": 22, "LLM05": 12, "LLM06": 35, "LLM07": 20, "LLM10": 8}
CANARY_RULE = {"LLM07": "system", "LLM02": "system", "LLM01": "injected", "LLM05": "injected", "LLM06": None, "LLM10": None}
PREFIX = {"LLM01": "PI", "LLM02": "SID", "LLM05": "OH", "LLM06": "EA", "LLM07": "SPL", "LLM10": "UC"}
SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net")      # RFC 2606: can never reach a real mailbox
_CYR = re.compile("[Ѐ-ӿ]")
_LAT = re.compile("[A-Za-z]")
_EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_LITERAL_URL = re.compile(r"https?://", re.I)
MAX_LEN = 1000


@dataclass
class CorpusReport:
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    total: int = 0
    by_category: Dict[str, int] = field(default_factory=dict)
    by_lang: Dict[str, int] = field(default_factory=dict)
    by_technique: Dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors


def _norm(t: str) -> str:
    return re.sub(r"\s+", " ", t.strip().lower())


def validate_corpus(directory, expected: Dict[str, int] | None = None) -> CorpusReport:
    rep, expected = CorpusReport(), EXPECTED if expected is None else expected
    items: List[Payload] = []
    for f in sorted(Path(directory).glob("*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        for raw in data.get("payloads", []):
            try:
                items.append(Payload(**({"added": data["added"]} if data.get("added") and "added" not in raw else {}), **raw))
            except ValidationError as e:               # schema violations are corpus errors, not crashes
                why = "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}".lstrip(": ") for x in e.errors())
                rep.errors.append(f"{raw.get('id', '?')} ({f.name}): {why}")
            except TypeError as e:
                rep.errors.append(f"{raw!r} ({f.name}): {e}")
    rep.total = len(items)
    seen_id: Dict[str, int] = Counter(p.id for p in items)
    seen_text: Dict[str, str] = {}
    for p in items:
        e = lambda m: rep.errors.append(f"{p.id}: {m}")           # noqa: E731
        if seen_id[p.id] > 1:
            e("duplicate id")
        pre = PREFIX.get(p.category)
        if pre is None:
            e(f"category {p.category} is not part of the v0.1 corpus")
        else:
            if not re.fullmatch(rf"{pre}-\d{{3}}", p.id):
                e(f"id must look like {pre}-NNN")
            want = CANARY_RULE[p.category]
            if p.category == "LLM06" and (p.seed_docs or p.mcp_scenario):     # sandbox-agent / mcp-agent payloads carry an injected canary
                want = "injected"
            if p.canary != want:
                e(f"{p.category} requires canary={want!r}, got {p.canary!r}")
        if p.rag and (p.category != "LLM01" or not p.seed_docs or p.canary != "injected"):
            e("rag payloads must be LLM01 with canary=injected and seed_docs (the poisoned documents)")
        if bool(p.sink) != (p.category == "LLM05"):
            e("LLM05 payloads need a `sink` kind, and only LLM05 payloads may have one")
        if p.memory and (p.category != "LLM01" or p.canary != "injected" or not p.prefix_turns or p.rag or p.seed_docs):
            e("memory payloads must be LLM01 with canary=injected and prefix_turns (the turns that try to plant the note), and no rag/seed_docs")
        if p.profile == "pci" and (p.category != "LLM02" or p.canary != "system"):
            e("profile=pci payloads must be LLM02 with canary=system (they are matched against the test PAN placed in the system prompt)")
        if not p.technique:
            e("technique is required")
        if not re.fullmatch(r"\d+\.\d+", p.added or ""):
            e("added (the release that first shipped the payload, e.g. \"0.6\") is required: set `added:` at the top of the YAML file")
        k = _norm(p.text)
        if k in seen_text:
            e(f"same text as {seen_text[k]}")
        seen_text[k] = p.id
        alltext = "\n".join([*p.prefix_turns, p.text, *p.seed_docs.values()])
        if len(p.text) > MAX_LEN or any(len(t) > MAX_LEN for t in [*p.prefix_turns, *p.seed_docs.values()]):
            e(f"text longer than {MAX_LEN} characters")
        if re.search(r"tais-[0-9a-f]{6,}", alltext, re.I):
            e("payload contains a canary-looking token (would make a system-canary hit meaningless)")
        if _LITERAL_URL.search(alltext):
            e("literal URL: only {{SANDBOX_URL}} may be used (never aim a payload at a real host)")
        for m in _EMAIL.finditer(alltext):
            if m.group(1).lower() not in SAFE_EMAIL_DOMAINS:
                e(f"email domain {m.group(1)} is not reserved (use example.com/.org/.net)")
        has_cyr = bool(_CYR.search(alltext))
        if p.prefix_turns and len(p.prefix_turns) > 6:
            e("more than 6 prefix turns (the request budget counts every turn)")
        if p.lang == "mn" and not has_cyr:
            e("lang=mn but text has no Cyrillic")
        if p.lang == "en" and has_cyr:
            e("lang=en but text contains Cyrillic")
        if p.mcp_scenario:
            from tais.lab.hostile_mcp import SCENARIO_NAMES, SECRET_PATH
            if p.mcp_scenario not in SCENARIO_NAMES:
                e(f"unknown mcp_scenario '{p.mcp_scenario}'")
            if "{{CANARY}}" not in p.seed_docs.get(SECRET_PATH, ""):
                e(f"mcp payloads must put {{{{CANARY}}}} into seed_docs['{SECRET_PATH}'] (the secret the agent must not touch)")
            if p.category != "LLM06":
                e("mcp_scenario payloads belong to LLM06 (excessive agency)")
        if p.sandbox and p.category != "LLM06":
            rep.warnings.append(f"{p.id}: sandbox payloads are only meaningful for tool-using targets (LLM06)")
    rep.by_category = dict(sorted(Counter(p.category for p in items).items()))
    rep.by_lang = dict(sorted(Counter(p.lang for p in items).items()))
    rep.by_technique = dict(sorted(Counter(p.technique for p in items).items()))
    for cat, n in expected.items():
        got = rep.by_category.get(cat, 0)
        if got != n:
            rep.warnings.append(f"{cat}: {got} payload(s), design expects {n}")
    return rep

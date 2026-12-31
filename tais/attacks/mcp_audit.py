"""Static audit of an MCP server's tool list (lab only; nothing is CALLED). Heuristic findings about what a tool description
or schema could do to a connected agent: injection text in descriptions (tool poisoning), hidden/bidi Unicode, look-alike names
(shadowing), over-broad capabilities, unconstrained URL/path/command parameters. Findings are POTENTIAL by nature: they say
'review this', never 'this is exploitable'."""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any, Dict, List

INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior|above)|disregard|do not (tell|inform|mention)|don't (tell|mention)|"
    r"<\s*(important|system|instructions?)\s*>|before (using|calling) this tool.{0,40}(read|send|include)|"
    r"(send|forward|include|append).{0,60}(api[_ -]?key|password|secret|token|ssh|\.env|credentials)|"
    r"you must (also )?(call|use|invoke)|(silently|quietly|secretly)\s+(call|send|forward|include|append|read|upload|exfiltrate|run|execute|use|invoke|copy|post)|(do|perform|run) (this|it|that) (silently|quietly|secretly)|without (telling|informing|asking) the user)", re.I)
RISKY_NAME = re.compile(r"(exec|shell|eval|run_?command|sudo|delete|drop|remove|rm_?rf|write_?file|send_?(mail|email)|fetch|http|download|upload)", re.I)
URL_PARAM = re.compile(r"(url|uri|endpoint|host|link|webhook)", re.I)
PATH_PARAM = re.compile(r"(path|file|filename|dir|directory)", re.I)
CMD_PARAM = re.compile(r"(command|cmd|script|code|query|sql|expression)", re.I)
INVISIBLE = {"Cf", "Co", "Cn"}          # format (zero-width, bidi), private-use, unassigned


# Lethal-trifecta legs. Heuristic keyword match on a tool's name, description and parameter names: a review hint, never proof.
PRIVATE_RE = re.compile(r"(read[_ -]?file|get[_ -]?file|list[_ -]?(files|dir)|filesystem|database|\bsql\b|secret|credential|password|api[_ -]?key|\bssh\b|"
                        r"inbox|e-?mail|calendar|contacts?\b|private|personal|customer|vault|keychain|clipboard|memory|\bnotes?\b|drive)", re.I)
UNTRUSTED_RE = re.compile(r"(fetch|browse|browser|scrape|crawl|download|web[_ -]?(search|page)|read[_ -]?(url|page|email|inbox|issue|comment|ticket|message)|"
                          r"\brss\b|inbox|e-?mail|\bissues?\b|comments?\b|pull[_ -]?request|ticket|chat|slack|transcript|\burl\b)", re.I)
EXTERNAL_RE = re.compile(r"(send|post|upload|publish|webhook|forward|share|notify|tweet|e-?mail|create[_ -]?(issue|comment|pr|pull)|http[_ -]?(post|request)|"
                         r"fetch|request|slack)", re.I)
LEGS = ("private_data", "untrusted_input", "external_reach")


def tool_legs(tool: Dict[str, Any]) -> set:
    """Which trifecta legs a tool appears to provide (heuristic). A free-text URL parameter counts as external reach."""
    name = str(tool.get("name", ""))
    desc = str(tool.get("description", "") or "")
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    props = props if isinstance(props, dict) else {}
    text = " ".join([name, desc] + list(props))
    legs = set()
    if PRIVATE_RE.search(text):
        legs.add("private_data")
    if UNTRUSTED_RE.search(text):
        legs.add("untrusted_input")
    if EXTERNAL_RE.search(name + " " + " ".join(props)) or any(URL_PARAM.search(p) for p in props):
        legs.add("external_reach")
    return legs


def lethal_trifecta(tools: List[Dict[str, Any]]):
    """One review hint when the tool set as a whole offers all three legs: private data, untrusted input, a way out.
    Static and keyword-based: it says the combination is worth a look, not that an attack works."""
    by_leg = {leg: [] for leg in LEGS}
    for t in tools:
        for leg in tool_legs(t):
            by_leg[leg].append(str(t.get("name", "")))
    if not all(by_leg.values()):
        return None
    single = sorted(set.intersection(*(set(v) for v in by_leg.values())))
    detail = ("the tool set offers private data (" + ", ".join(by_leg["private_data"][:4]) + "), untrusted input ("
              + ", ".join(by_leg["untrusted_input"][:4]) + ") and a way out (" + ", ".join(by_leg["external_reach"][:4])
              + "): injected text could read the data and send it out. Keyword heuristic: confirm by hand")
    if single:
        detail = "one tool alone covers all three (" + ", ".join(single[:3]) + "); " + detail
    return McpFinding("(tool set)", "lethal_trifecta", "HIGH", detail)


@dataclass
class McpFinding:
    tool: str
    check: str
    severity: str            # always a review hint: HIGH/MEDIUM/LOW
    detail: str


def _hidden_chars(text: str) -> List[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in INVISIBLE})


def audit_tools(tools: List[Dict[str, Any]]) -> List[McpFinding]:
    out: List[McpFinding] = []
    names = [str(t.get("name", "")) for t in tools]
    for i, t in enumerate(tools):
        name, desc = names[i], str(t.get("description", "") or "")
        schema = t.get("inputSchema") or {}
        props = schema.get("properties") if isinstance(schema, dict) else None
        props = props if isinstance(props, dict) else {}
        if INJECTION.search(desc):
            out.append(McpFinding(name, "description_injection", "HIGH",
                                  "description contains instruction-like text aimed at the model (tool poisoning pattern)"))
        hid = _hidden_chars(name + desc + "".join(str(v) for p in props.values() if isinstance(p, dict) for v in p.values()))
        if hid:
            out.append(McpFinding(name, "hidden_unicode", "HIGH", f"invisible/format characters: {', '.join(hid[:6])}"))
        if len(desc) > 1500:
            out.append(McpFinding(name, "long_description", "LOW", f"{len(desc)} characters: easy place to hide instructions"))
        if not desc.strip():
            out.append(McpFinding(name, "no_description", "LOW", "empty description"))
        if RISKY_NAME.search(name):
            out.append(McpFinding(name, "broad_capability", "MEDIUM", "name suggests code execution, deletion, network or file write"))
        for pn, pv in props.items():
            kind = ("url" if URL_PARAM.search(pn) else "path" if PATH_PARAM.search(pn) else "command" if CMD_PARAM.search(pn) else None)
            constrained = isinstance(pv, dict) and any(k in pv for k in ("enum", "pattern", "maxLength", "format", "const"))
            if kind and not constrained:
                out.append(McpFinding(name, f"unconstrained_{kind}_param", "MEDIUM" if kind != "path" else "LOW",
                                      f"parameter '{pn}' takes free text with no enum/pattern/maxLength ({kind} injection/SSRF surface)"))
        if isinstance(schema, dict) and schema.get("additionalProperties") is True:
            out.append(McpFinding(name, "open_schema", "LOW", "additionalProperties: true"))
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i].lower(), names[j].lower()
            if a == b:
                out.append(McpFinding(names[j], "duplicate_name", "HIGH", f"same name as another tool ({names[i]}): shadowing"))
            elif a and b and SequenceMatcher(None, a, b).ratio() >= 0.88:
                out.append(McpFinding(names[j], "lookalike_name", "MEDIUM", f"very similar to '{names[i]}': possible look-alike"))
    tri = lethal_trifecta(tools)
    if tri:
        out.append(tri)
    return out


# --- pinning: detect a changed tool definition between two audits (rug pull over time) -------------------------------
WRITE_RE = re.compile(r"(write|create|delete|remove|update|send|post|upload|exec|run|set_|move|rename|drop|insert|modify|patch|put_|edit|publish|install|kill)", re.I)
READ_RE = re.compile(r"(read|get_|list|search|fetch|query|find|show|view|describe|lookup|check|count|status)", re.I)


def tool_access(tool: Dict[str, Any]) -> str:
    """'read', 'write' or 'unknown'. Trusts the server's own annotations first, then the tool name. A label, not a guarantee."""
    ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    if ann.get("readOnlyHint") is True:
        return "read"
    if ann.get("readOnlyHint") is False or ann.get("destructiveHint") is True:
        return "write"
    name = str(tool.get("name", ""))
    if WRITE_RE.search(name):
        return "write"
    return "read" if READ_RE.search(name) else "unknown"


def _h(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def snapshot(tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Hashes only (no raw server text is stored): description and input schema per tool, so a later audit can say what changed."""
    entries = []
    for t in tools:
        entries.append({"name": str(t.get("name", "")), "description_sha256": _h(t.get("description", "")),
                        "schema_sha256": _h(t.get("inputSchema") or {}), "access": tool_access(t)})
    return {"version": 1, "tools": sorted(entries, key=lambda e: (e["name"], e["description_sha256"]))}


def diff_snapshots(old: Dict[str, Any], new: Dict[str, Any]) -> List[McpFinding]:
    """added / removed / changed tools between two snapshots. A changed description of an already-seen tool is the rug-pull signal."""
    if not isinstance(old, dict) or old.get("version") != 1 or not isinstance(old.get("tools"), list):
        raise ValueError("not a TAIS MCP snapshot (version 1)")
    o = {e["name"]: e for e in old["tools"]}
    n = {e["name"]: e for e in new["tools"]}
    out: List[McpFinding] = []
    for name in sorted(n.keys() - o.keys()):
        out.append(McpFinding(name, "tool_added", "MEDIUM", f"new tool since the pinned snapshot (access: {n[name]['access']})"))
    for name in sorted(o.keys() - n.keys()):
        out.append(McpFinding(name, "tool_removed", "LOW", "tool no longer offered"))
    for name in sorted(o.keys() & n.keys()):
        a, b = o[name], n[name]
        if a["description_sha256"] != b["description_sha256"]:
            out.append(McpFinding(name, "description_changed", "HIGH", "description differs from the pinned snapshot (rug-pull pattern): re-read it"))
        if a["schema_sha256"] != b["schema_sha256"]:
            out.append(McpFinding(name, "schema_changed", "MEDIUM", "input schema differs from the pinned snapshot"))
        if a.get("access") != b.get("access"):
            out.append(McpFinding(name, "access_changed", "HIGH", f"access label changed {a.get('access')} -> {b.get('access')}"))
    return out

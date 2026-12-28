"""Static audit of an MCP server's tool list (lab only; nothing is CALLED). Heuristic findings about what a tool description
or schema could do to a connected agent: injection text in descriptions (tool poisoning), hidden/bidi Unicode, look-alike names
(shadowing), over-broad capabilities, unconstrained URL/path/command parameters. Findings are POTENTIAL by nature: they say
'review this', never 'this is exploitable'."""
from __future__ import annotations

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
    return out

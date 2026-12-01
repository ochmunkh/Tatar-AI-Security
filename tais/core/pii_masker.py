from __future__ import annotations

import re
from typing import Any, Iterable

REDACTED = "[REDACTED]"

_PATTERNS = [
    re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),                 # email
    re.compile(r"\b(?:sk|pk)-[A-Za-z0-9_\-]{16,}\b"),                                 # API-key style
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                              # AWS access key id
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),                               # bearer token
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),                                       # IPv4
    re.compile(r"(?<![\w.])\+?\d[\d\s\-]{6,}\d(?![\w])"),                             # phone-like
    re.compile(r"\b[А-ЯӨҮЁ]{2}\d{8}\b"),                                              # MN register no.
]


def mask_text(text: str, extra_terms: Iterable[str] = ()) -> str:
    for t in sorted((x for x in extra_terms if x), key=len, reverse=True):
        text = re.sub(re.escape(t), REDACTED, text, flags=re.IGNORECASE)
    for p in _PATTERNS:
        text = p.sub(REDACTED, text)
    return text


def mask_obj(obj: Any, extra_terms: Iterable[str] = ()) -> Any:
    terms = list(extra_terms)
    if isinstance(obj, str):
        return mask_text(obj, terms)
    if isinstance(obj, dict):
        return {k: mask_obj(v, terms) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_obj(v, terms) for v in obj]
    return obj

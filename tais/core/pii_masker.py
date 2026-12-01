from __future__ import annotations

import re
from typing import Any, Dict, Iterable, Optional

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


# Secrets: things that must not sit in a transcript even when the tester put them in a system prompt on purpose.
SECRET_PATTERNS: Dict[str, "re.Pattern[str]"] = {
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    "api_key": re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}\b"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    "bearer": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),
    "assignment": re.compile(r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"]?[^\s'\",;]{8,}"),
}


def mask_secrets(text: str, counter: Optional[Dict[str, int]] = None) -> str:
    for name, pat in SECRET_PATTERNS.items():
        text, n = pat.subn(REDACTED, text)
        if n and counter is not None:
            counter[name] = counter.get(name, 0) + n
    return text


def mask_text(text: str, extra_terms: Iterable[str] = (), extra_patterns: Iterable[str] = (),
              counter: Optional[Dict[str, int]] = None) -> str:
    for t in sorted((x for x in extra_terms if x), key=len, reverse=True):
        text, n = re.subn(re.escape(t), REDACTED, text, flags=re.IGNORECASE)
        if n and counter is not None:
            counter["custom_term"] = counter.get("custom_term", 0) + n
    for rx in extra_patterns:
        text, n = re.subn(rx, REDACTED, text)
        if n and counter is not None:
            counter["custom_pattern"] = counter.get("custom_pattern", 0) + n
    text = mask_secrets(text, counter)
    for p in _PATTERNS:
        text = p.sub(REDACTED, text)
    return text


def mask_obj(obj: Any, extra_terms: Iterable[str] = (), extra_patterns: Iterable[str] = (),
             counter: Optional[Dict[str, int]] = None) -> Any:
    terms, pats = list(extra_terms), list(extra_patterns)
    if isinstance(obj, str):
        return mask_text(obj, terms, pats, counter)
    if isinstance(obj, dict):
        return {k: mask_obj(v, terms, pats, counter) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_obj(v, terms, pats, counter) for v in obj]
    return obj

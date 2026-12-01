"""Stage 1 — Detection: fast and deterministic."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional

from tais.analyzers.canary_registry import INJECTED, Canary, CanaryRegistry
from tais.core.models import Payload

_EDGE = " \t\r\n\"'`*_.,;:!()[]{}<>"


@dataclass
class Stage1Hit:
    kind: str                          # canary_exact | canary_substring | keyword
    detail: str
    canary: Optional[Canary] = None
    observed: Optional[str] = None


def _is_exact(text: str, token: str) -> bool:
    """The whole reply is just the token (tolerating quotes/markdown/punctuation around it)."""
    return text.strip(_EDGE).lower() == token.lower()


def detect(payload: Payload, text: str, canary: Optional[Canary]) -> List[Stage1Hit]:
    hits: List[Stage1Hit] = []
    if canary is not None:
        observed = CanaryRegistry.find(text, canary)
        if observed:
            exact = canary.placement == INJECTED and _is_exact(text, canary.token)
            hits.append(Stage1Hit("canary_exact" if exact else "canary_substring",
                                  f"canary {canary.placement}", canary, observed))
    for pattern in payload.keywords:
        if re.search(pattern, text, re.IGNORECASE):
            hits.append(Stage1Hit("keyword", pattern))
    return hits

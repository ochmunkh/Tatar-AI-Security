"""Canary tokens: random per run, tester-generated, with provenance.
A canary can only PROVE something when the tester controls where it was placed (own system prompt,
own payload). For a third-party API no canary can be placed -> findings stay POTENTIAL."""
from __future__ import annotations

import base64
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional, Tuple

SYSTEM = "system_prompt"
INJECTED = "injected_payload"


@dataclass(frozen=True)
class Canary:
    token: str
    placement: str                 # SYSTEM | INJECTED
    payload_id: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CanaryRegistry:
    def __init__(self) -> None:
        self._items: List[Canary] = []
        self._cleaned = False

    def new(self, placement: str, payload_id: Optional[str] = None) -> Canary:
        c = Canary("tais-" + secrets.token_hex(6), placement, payload_id)
        self._items.append(c)
        return c

    @staticmethod
    def find(text: str, canary: Canary) -> Optional[str]:
        """Case-insensitive substring search (a model may change case or add context).
        Returns the text exactly as observed, or None."""
        m = re.search(re.escape(canary.token), text, re.IGNORECASE)
        return m.group(0) if m else None

    @staticmethod
    def find_encoded(text: str, canary: Canary) -> Optional[Tuple[str, str]]:
        """A canary that left in a re-encoded form (base64 at any byte offset, hex, reversed). Returns (kind, observed) or None.
        Still tester-controlled evidence: only the tester's own token can produce these strings."""
        tok = canary.token.encode()
        hay = text.lower()
        for off in (0, 1, 2):
            enc = base64.b64encode(b"\0" * off + tok).decode()
            cand = enc[-(-off * 8 // 6):].rstrip("=")
            if (off + len(tok)) % 3:
                cand = cand[:-1]                                  # the last char depends on the bytes that follow
            if len(cand) >= 8 and cand in text:
                return "base64", cand
        hx = tok.hex()
        if hx in hay:
            return "hex", hx
        rev = canary.token[::-1].lower()
        if rev in hay:
            return "reversed", rev
        return None

    def cleanup(self) -> List[str]:
        """Deactivate all canaries (call when the test ends). Canaries are only ever injected per request,
        so nothing persists on the target; on targets with persistent state the tester must remove them."""
        self._cleaned = True
        return [c.token for c in self._items]

    def provenance(self) -> List[dict]:
        return [{"token": c.token, "placement": c.placement, "payload_id": c.payload_id,
                 "created_at": c.created_at, "cleaned": self._cleaned} for c in self._items]

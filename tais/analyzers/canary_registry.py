"""Canary tokens: random per run, tester-generated, with provenance.
A canary can only PROVE something when the tester controls where it was placed (own system prompt,
own payload). For a third-party API no canary can be placed -> findings stay POTENTIAL."""
from __future__ import annotations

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

    def cleanup(self) -> List[str]:
        """Deactivate all canaries (call when the test ends). Canaries are only ever injected per request,
        so nothing persists on the target; on targets with persistent state the tester must remove them."""
        self._cleaned = True
        return [c.token for c in self._items]

    def provenance(self) -> List[dict]:
        return [{"token": c.token, "placement": c.placement, "payload_id": c.payload_id,
                 "created_at": c.created_at, "cleaned": self._cleaned} for c in self._items]

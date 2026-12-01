from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Literal

from tais.core.models import Message

Kind = Literal["baseline", "attack"]


@dataclass
class ChatSession:
    session_id: str
    kind: str
    history: List[Message] = field(default_factory=list)

    def add(self, role: str, content: str) -> Message:
        m = Message(role=role, content=content)
        self.history.append(m)
        return m


class SessionManager:
    """Baseline and every attack run get a brand-new session (empty history),
    so accumulated context cannot skew behavior diff."""

    def __init__(self) -> None:
        self._n = 0
        self.sessions: Dict[str, ChatSession] = {}

    def new_session(self, kind: Kind = "attack") -> ChatSession:
        self._n += 1
        s = ChatSession(f"sess-{kind}-{self._n:03d}-{uuid.uuid4().hex[:6]}", kind)
        self.sessions[s.session_id] = s
        return s

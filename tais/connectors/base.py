from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from tais.core.models import Message, Response
from tais.schemas.auth_record import CostType


class ConnectorFailure(Exception):
    def __init__(self, kind: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.retryable = retryable


class BaseConnector(ABC):
    name: str = "base"
    provider: str = "unknown"
    cost_type: CostType = CostType.REMOTE

    @abstractmethod
    async def send(self, messages: List[Message], session_id: Optional[str] = None) -> Response:
        """Send one request. Raise ConnectorFailure on transport/provider errors."""

    @abstractmethod
    async def health_check(self) -> bool:
        """Harmless liveness probe (not a capability probe). True = target alive."""

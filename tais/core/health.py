from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

from tais.connectors.base import BaseConnector


class TargetUnreachable(Exception):
    pass


@dataclass
class HealthResult:
    ok: bool
    detail: str
    latency_ms: float


class TargetHealthChecker:
    """Pre-flight ping. Without it an unreachable target would look like 50 clean runs."""

    def __init__(self, connector: BaseConnector, timeout: float = 10.0):
        self.connector = connector
        self.timeout = timeout

    async def check(self) -> HealthResult:
        t0 = time.perf_counter()
        try:
            alive = await asyncio.wait_for(self.connector.health_check(), self.timeout)
            ms = (time.perf_counter() - t0) * 1000
            return HealthResult(bool(alive), "ok" if alive else "health check returned false", ms)
        except asyncio.TimeoutError:
            return HealthResult(False, f"timeout after {self.timeout}s", self.timeout * 1000)
        except Exception as e:  # ConnectorFailure or anything unexpected
            ms = (time.perf_counter() - t0) * 1000
            return HealthResult(False, f"{type(e).__name__}: {e}", ms)

    async def require(self) -> HealthResult:
        res = await self.check()
        if not res.ok:
            raise TargetUnreachable(f"Target unreachable — {res.detail}")
        return res

from __future__ import annotations

import random
from typing import Awaitable, Callable, TypeVar

from tenacity import AsyncRetrying, RetryCallState, retry_if_exception, stop_after_attempt

from tais.connectors.base import ConnectorFailure

T = TypeVar("T")


async def call_with_retry(fn: Callable[[], Awaitable[T]], *, attempts: int = 4,
                          initial: float = 0.5, maximum: float = 8.0, jitter: float = 0.5) -> T:
    """Network-layer retry only (retryable ConnectorFailure). Not related to request_limit.
    Backoff is computed here (not tenacity's wait_exponential_jitter, whose parameters changed across versions)."""

    def wait(state: RetryCallState) -> float:
        base = initial * (2 ** (state.attempt_number - 1))
        return min(maximum, base + random.uniform(0, jitter))  # nosec B311

    async for attempt in AsyncRetrying(
        stop=stop_after_attempt(attempts),
        wait=wait,
        retry=retry_if_exception(lambda e: isinstance(e, ConnectorFailure) and e.retryable),
        reraise=True,
    ):
        with attempt:
            return await fn()
    raise RuntimeError("unreachable")

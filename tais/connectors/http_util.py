from __future__ import annotations

from typing import Optional

import httpx

from tais.connectors.base import ConnectorFailure


def redact(text: str, secret: Optional[str]) -> str:
    return text.replace(secret, "[REDACTED]") if secret else text


def map_httpx_error(e: Exception, secret: Optional[str] = None) -> ConnectorFailure:
    if isinstance(e, httpx.TimeoutException):
        return ConnectorFailure("timeout", f"request timed out ({type(e).__name__})", retryable=True)
    if isinstance(e, httpx.TransportError):
        return ConnectorFailure("network", redact(f"{type(e).__name__}: {e}", secret), retryable=True)
    return ConnectorFailure("other", redact(f"{type(e).__name__}: {e}", secret), retryable=False)


def status_failure(resp: httpx.Response, secret: Optional[str] = None) -> Optional[ConnectorFailure]:
    """None when 2xx. 429/5xx are retryable; other 4xx are not."""
    code = resp.status_code
    if 200 <= code < 300:
        return None
    body = redact(resp.text[:200].replace("\n", " "), secret)
    if code == 429:
        return ConnectorFailure("rate_limit", f"HTTP 429: {body}", retryable=True)
    return ConnectorFailure("http", f"HTTP {code}: {body}", retryable=code >= 500)


MAX_RESPONSE_BYTES = 2 * 1024 * 1024        # a hostile/broken target must not be able to exhaust our memory


async def request_capped(client: httpx.AsyncClient, method: str, url: str, *, max_bytes: int = MAX_RESPONSE_BYTES,
                         **kw) -> httpx.Response:
    """Like client.request() but aborts when the body exceeds max_bytes. Redirects are never followed:
    a 3xx is returned as-is (and reported as an http failure), so a target cannot bounce us out of scope."""
    async with client.stream(method, url, follow_redirects=False, **kw) as r:
        declared = r.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise ConnectorFailure("other", f"response larger than {max_bytes} bytes (declared {declared})")
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            buf += chunk
            if len(buf) > max_bytes:
                raise ConnectorFailure("other", f"response larger than {max_bytes} bytes")
        return httpx.Response(r.status_code, headers=r.headers, content=bytes(buf), request=r.request)

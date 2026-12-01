"""Connect-time address pinning.

The scope guard checks what a host name resolves to, but a name can resolve differently a moment later (DNS rebinding:
public IP at the check, 169.254.169.254 or 127.0.0.1 at the connect). `PinnedTransport` closes that window: for every
request it resolves the name ONCE, applies the address policy to exactly those addresses, and then connects to that
address. TLS still verifies the certificate against the original host name (SNI / `sni_hostname`), and the Host header
is unchanged.
"""
from __future__ import annotations

from typing import Callable, List, Optional

import httpx

from tais.core.scope import ScopeGuard, ScopeViolation, default_resolver


class PinnedTransport(httpx.AsyncBaseTransport):
    def __init__(self, guard: ScopeGuard, inner: Optional[httpx.AsyncBaseTransport] = None,
                 resolver: Callable[[str], List[str]] = default_resolver):
        self.guard = guard
        self.inner = inner or httpx.AsyncHTTPTransport()
        self.resolver = resolver

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.guard.check_url(url)                           # scope is re-checked on every request
        host = request.url.host
        if not _is_ip(host):
            addrs = self.resolver(host)
            if not addrs:
                raise httpx.ConnectError(f"cannot resolve {host}", request=request)
            self.guard.check_addresses(host, addrs)         # policy applied to exactly the addresses we may use
            pinned = next((a for a in addrs if ":" not in a), addrs[0])      # prefer IPv4
            request.url = request.url.copy_with(host=pinned)
            request.extensions = {**request.extensions, "sni_hostname": host}
        else:
            self.guard.check_addresses(host, [host])
        return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self.inner.aclose()


def _is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


__all__ = ["PinnedTransport", "ScopeViolation"]

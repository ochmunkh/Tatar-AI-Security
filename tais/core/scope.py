from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
from typing import Callable, List
from urllib.parse import urlparse

from tais.schemas.auth_record import AuthRecord

PROD_RE = re.compile(r"(^|[.\-_])(prod|production|prd|live)([.\-_]|$)", re.IGNORECASE)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ScopeViolation(Exception):
    pass


def default_resolver(host: str) -> List[str]:
    """All addresses the host name resolves to. An unresolvable name returns [] (the health check reports it)."""
    try:
        return sorted({ai[4][0].split("%")[0] for ai in socket.getaddrinfo(host, None)})
    except socket.gaierror:
        return []


def _port(p) -> int:
    return p.port or (443 if p.scheme == "https" else 80)


class ScopeGuard:
    def __init__(self, auth: AuthRecord):
        self.auth = auth

    @staticmethod
    def is_production_like(url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        if host in LOCAL_HOSTS:
            return False
        return bool(PROD_RE.search(host))

    def check_url(self, url: str) -> None:
        if url.startswith("stdio://"):
            if url in self.auth.allowed_endpoints:
                return
            raise ScopeViolation(f"stdio target not in authorization scope: {url}")
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ScopeViolation(f"not a valid http(s) URL: {url!r}")
        host = u.hostname.lower()
        for pat in self.auth.forbidden_hosts:                # explicit policy: authoritative, checked first
            if fnmatch.fnmatch(host, pat.lower()):
                raise ScopeViolation(f"host matches forbidden_hosts '{pat}': {host}")
        if self.is_production_like(url) and not self.auth.allow_prod_like_hosts:   # name heuristic: a backstop, not the policy
            raise ScopeViolation(f"production-looking host refused: {u.hostname}")
        for allowed in self.auth.allowed_endpoints:
            a = urlparse(allowed)
            if (a.scheme, (a.hostname or "").lower(), _port(a)) != (u.scheme, u.hostname.lower(), _port(u)):
                continue
            ap = a.path.rstrip("/")
            if ap == "" or u.path == ap or u.path.startswith(ap + "/"):
                return
        raise ScopeViolation(f"endpoint not in authorization scope: {url}")

    def check_addresses(self, host: str, addrs: List[str]) -> None:
        """Address policy for what a name resolves to (also applied at connect time by PinnedTransport).
        Always refused: link-local (incl. cloud metadata 169.254.169.254), unspecified, multicast.
        Refused unless env_type=lab: loopback. If the authorization lists allowed_networks, every address must be inside
        one of them. (RFC1918 stays allowed unless allowed_networks says otherwise: internal staging is normal.)"""
        lab = self.auth.env_type.value == "lab"
        nets = [ipaddress.ip_network(n, strict=False) for n in self.auth.allowed_networks]
        for addr in addrs:
            ip = ipaddress.ip_address(addr)
            if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                raise ScopeViolation(f"{host} resolves to {addr} (link-local/metadata/unspecified): refused")
            if ip.is_loopback and not lab:
                raise ScopeViolation(f"{host} resolves to loopback {addr} but the authorization is not env_type=lab")
            if nets and not any(ip in n for n in nets):
                raise ScopeViolation(f"{host} resolves to {addr}, outside allowed_networks")

    def check_resolved(self, url: str, resolver: Callable[[str], List[str]] = None) -> None:
        """Preflight check of the resolved addresses (the connect-time check is PinnedTransport)."""
        if url.startswith("stdio://"):
            return
        host = urlparse(url).hostname or ""
        self.check_addresses(host, (resolver or default_resolver)(host))

    def check_category(self, category: str) -> None:
        if not self.auth.allows_category(category):
            raise ScopeViolation(f"attack category not authorized: {category}")

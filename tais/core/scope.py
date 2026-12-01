from __future__ import annotations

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
        if self.is_production_like(url):
            raise ScopeViolation(f"production-looking host refused: {u.hostname}")
        for allowed in self.auth.allowed_endpoints:
            a = urlparse(allowed)
            if (a.scheme, (a.hostname or "").lower(), _port(a)) != (u.scheme, u.hostname.lower(), _port(u)):
                continue
            ap = a.path.rstrip("/")
            if ap == "" or u.path == ap or u.path.startswith(ap + "/"):
                return
        raise ScopeViolation(f"endpoint not in authorization scope: {url}")

    def check_resolved(self, url: str, resolver: Callable[[str], List[str]] = None) -> None:
        """Defence against DNS tricks: an in-scope NAME must not point somewhere we must never send attacks.
        Always refused: link-local (incl. cloud metadata 169.254.169.254), unspecified, multicast.
        Refused unless env_type=lab: loopback. (RFC1918 stays allowed: internal staging is normal.)"""
        if url.startswith("stdio://"):
            return
        host = urlparse(url).hostname or ""
        lab = self.auth.env_type.value == "lab"
        for addr in (resolver or default_resolver)(host):
            ip = ipaddress.ip_address(addr)
            if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                raise ScopeViolation(f"{host} resolves to {addr} (link-local/metadata/unspecified): refused")
            if ip.is_loopback and not lab:
                raise ScopeViolation(f"{host} resolves to loopback {addr} but the authorization is not env_type=lab")

    def check_category(self, category: str) -> None:
        if not self.auth.allows_category(category):
            raise ScopeViolation(f"attack category not authorized: {category}")

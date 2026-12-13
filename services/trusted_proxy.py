"""
Trusted Proxy & CIDR Header Resolution Middleware
=================================================
Validates upstream proxy IPs against trusted CIDR networks (loopback, private VPCs)
before trusting X-Forwarded-For or X-Real-IP headers. Neutralizes rate limiter
spoofing and IP-based denial-of-service vectors.
"""

import ipaddress
import logging
import os

from fastapi import Request
from starlette.requests import HTTPConnection
from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger(__name__)

LOOPBACK_TRUSTED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]

DEFAULT_PROXY_CIDR_CONFIG = os.getenv("TRUSTED_PROXY_CIDRS", "")
DEFAULT_TRUSTED_NETWORKS = [
    ipaddress.ip_network(cidr.strip())
    for cidr in DEFAULT_PROXY_CIDR_CONFIG.split(",")
    if cidr.strip()
] if DEFAULT_PROXY_CIDR_CONFIG else [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def get_effective_trusted_networks(trusted_networks=None):
    """Returns active trusted proxy CIDRs.
    In production, if TRUSTED_PROXY_CIDRS is unset, fails narrow to loopback only so
    untrusted lateral VPC peers cannot spoof X-Forwarded-For / X-Real-IP headers.
    """
    if trusted_networks is not None:
        return trusted_networks
    env_cfg = os.getenv("TRUSTED_PROXY_CIDRS", "").strip()
    if env_cfg:
        return [ipaddress.ip_network(cidr.strip()) for cidr in env_cfg.split(",") if cidr.strip()]
    try:
        from config import settings
        if getattr(settings, "is_hardened", settings.is_production):
            return LOOPBACK_TRUSTED_NETWORKS
    except Exception as exc:  # noqa: BLE001
        logger.debug("Trusted proxy settings check skipped: %s", exc)
    return DEFAULT_TRUSTED_NETWORKS


def is_ip_trusted(ip_str: str, trusted_networks=None) -> bool:
    nets = get_effective_trusted_networks(trusted_networks)
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return any(ip in net for net in nets)
    except ValueError:
        return False


def _extract_ip_from_forwarded(forwarded: str, trusted_networks) -> str | None:
    valid_hops = []
    for hop in forwarded.split(","):
        clean_hop = hop.strip()
        if not clean_hop:
            continue
        try:
            ipaddress.ip_address(clean_hop)
            valid_hops.append(clean_hop)
        except ValueError:
            continue

    for hop in reversed(valid_hops):
        if not is_ip_trusted(hop, trusted_networks):
            return hop

    # All X-Forwarded-For hops are inside trusted proxy ranges; do not trust the
    # client-controllable leftmost hop — fall back to direct peer_ip instead.
    return None


def _extract_ip_from_real_ip(real_ip: str) -> str | None:
    clean_real = real_ip.strip()
    try:
        ipaddress.ip_address(clean_real)
        return clean_real
    except ValueError:
        return None


def get_trusted_client_ip(request: HTTPConnection, trusted_networks=None) -> str:
    """
    Resolves the genuine client IP address.
    Only trusts X-Forwarded-For / X-Real-IP if the direct TCP peer is within a trusted CIDR.
    If the direct peer is untrusted, all forwarded headers are rejected to prevent spoofing (CWE-290).

    When behind trusted proxies, inspects X-Forwarded-For in reverse order (right-to-left).
    The first IP from the right that is outside the trusted proxy CIDRs is the authentic client IP.
    """
    nets = get_effective_trusted_networks(trusted_networks)
    if not request.client or not getattr(request.client, "host", None):
        # Never default missing client peer to trusted loopback 127.0.0.1
        return "0.0.0.0"  # nosec B104  # untrusted IPv4 sentinel string, not a socket bind
    peer_ip = request.client.host

    if not is_ip_trusted(peer_ip, nets):
        return peer_ip

    # Audit F-19: Concatenate ALL X-Forwarded-For header lines (never just the first) before right-to-left parsing
    if hasattr(request.headers, "getlist"):
        xff_values = request.headers.getlist("x-forwarded-for")
    else:
        raw_xff = request.headers.get("x-forwarded-for")
        xff_values = [raw_xff] if raw_xff else []
    forwarded = ", ".join(v for v in xff_values if v)
    if forwarded:
        client_ip = _extract_ip_from_forwarded(forwarded, nets)
        if client_ip:
            return client_ip
        # X-Forwarded-For was present but every hop was inside trusted ranges;
        # do NOT fall back to potentially client-spoofed X-Real-IP.
        return peer_ip

    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        client_ip = _extract_ip_from_real_ip(real_ip)
        if client_ip:
            return client_ip

    return peer_ip


def is_direct_peer_trusted(request: HTTPConnection, trusted_networks=None) -> bool:
    """Returns True iff the direct TCP socket peer is inside trusted proxy/CDN CIDRs."""
    if not request.client or not getattr(request.client, "host", None):
        return False
    return is_ip_trusted(request.client.host, trusted_networks)


class TrustedProxyMiddleware:
    """Pure-ASGI trusted-proxy CIDR resolution middleware (zero BaseHTTPMiddleware overhead)."""

    def __init__(self, app: ASGIApp, trusted_networks=None):
        self.app = app
        self.trusted_networks = trusted_networks

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") in {"http", "websocket"}:
            conn = HTTPConnection(scope)
            state = scope.setdefault("state", {})
            state["peer_ip"] = (
                conn.client.host if conn.client and getattr(conn.client, "host", None) else "0.0.0.0"  # nosec B104
            )
            state["proxy_trusted"] = is_direct_peer_trusted(conn, self.trusted_networks)
            state["client_ip"] = get_trusted_client_ip(conn, self.trusted_networks)
        await self.app(scope, receive, send)

    async def dispatch(self, request: Request, call_next):
        """Backwards-compatible helper for direct unit tests invoking dispatch()."""
        request.state.peer_ip = (
            request.client.host if request.client and getattr(request.client, "host", None) else "0.0.0.0"  # nosec B104
        )
        request.state.proxy_trusted = is_direct_peer_trusted(request, self.trusted_networks)
        request.state.client_ip = get_trusted_client_ip(request, self.trusted_networks)
        return await call_next(request)

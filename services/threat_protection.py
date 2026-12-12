"""
Pure-ASGI Edge Threat Protection Middleware (Section 9)
=======================================================
Provides origin-layer defense-in-depth behind Cloudflare WAF & NGINX Ingress
with zero `BaseHTTPMiddleware` buffering overhead:
  1. IP Allowlist & Static CIDR Denylist (`IP_ALLOWLIST_CIDRS` / `IP_DENYLIST_CIDRS`).
  2. Dynamic Redis-backed IP Reputation & Temporary Auto-Ban store (bounded
     in-memory TTL fallback when Redis is unavailable).
  3. **Honeypot Deception Traps** (`/.env`, `/.git/config`, `/wp-login.php`,
     `/phpmyadmin`, `/actuator/env`, `/actuator/heapdump`, `/server-status`,
     `/api/v1/admin/debug-dump`, etc.) returning deceptive `404`, emitting a
     `CRITICAL` `HONEYPOT_TRIGGERED` audit log, and auto-banning ONLY the
     resolved end-client IP (NEVER banning trusted proxy/CDN CIDRs or loopback
     unless explicitly enabled via `THREAT_AUTOBAN_LOOPBACK=true`).
  4. **Trusted-Proxy Geo-Blocking** (`CF-IPCountry` / `X-Geo-Country` honored
     STRICTLY when `scope["state"]["proxy_trusted"] == True`, preventing header
     spoofing) blocking embargoed jurisdictions (`KP,IR,SY,CU` by default) with
     HTTP `451 Unavailable For Legal Reasons`.
  5. **Bot & Offensive Scanner Detection** (known offensive scanner User-Agents
     plus trusted-proxy `CF-Bot-Score` and `CF-Threat-Score` thresholds).
  6. **Per-IP Active Concurrency Cap** (application-layer DDoS / slowloris guard).
  7. **Hidden Form-Field Honeypot Helper** (`verify_form_honeypot`).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import threading
import time
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger("aml.threat_protection")

# Paths exempt from geo/bot/concurrency blocks so K8s probes & security.txt stay reachable
PROBE_EXEMPT_PATHS: frozenset[str] = frozenset({
    "/health/live",
    "/health/liveness",
    "/health/ready",
    "/health/readiness",
    "/health/startup",
    "/.well-known/security.txt",
})

# High-confidence attacker reconnaissance decoy paths (zero legitimate traffic)
HONEYPOT_EXACT_PATHS: frozenset[str] = frozenset({
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.backup",
    "/.env.old",
    "/.git/config",
    "/.git/head",
    "/.svn/entries",
    "/.aws/credentials",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma",
    "/adminer.php",
    "/actuator/env",
    "/actuator/heapdump",
    "/actuator/mappings",
    "/server-status",
    "/server-info",
    "/api/v1/admin/debug-dump",
    "/debug/pprof",
})

HONEYPOT_PREFIX_PATHS: tuple[str, ...] = (
    "/wp-admin/",
    "/wp-content/",
    "/wp-includes/",
    "/phpmyadmin/",
    "/cgi-bin/",
    "/.git/objects/",
)

# High-confidence offensive vulnerability scanner User-Agent tokens
_SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wfuzz|ffuf|"
    r"nuclei|acunetix|nessus|openvas|havij|wpscan|hydra|medusa|metasploit|"
    r"w3af|skipfish|burpcollaborator|jaeles|feroxbuster)\b",
    re.IGNORECASE,
)

_COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")
_MAX_LOCAL_ENTRIES = 4096

_state_lock = threading.Lock()
_local_bans: dict[str, dict[str, Any]] = {}  # ip -> {"expires_at": float, "reason": str, "banned_at": float}
_local_scores: dict[str, tuple[int, float]] = {}  # ip -> (score, expires_at)
_in_flight_by_ip: dict[str, int] = {}


def reset_threat_protection_state() -> None:
    """Clears in-memory IP bans, reputation scores, and concurrency counters (for tests)."""
    with _state_lock:
        _local_bans.clear()
        _local_scores.clear()
        _in_flight_by_ip.clear()


def _parse_cidrs(raw: str | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for part in str(raw or "").split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        try:
            nets.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid CIDR entry in threat protection config: %r", cleaned)
    return nets


def _parse_country_set(raw: str | None) -> set[str]:
    out: set[str] = set()
    for part in str(raw or "").split(","):
        code = part.strip().upper()
        if _COUNTRY_CODE_RE.fullmatch(code):
            out.add(code)
    return out


def _ip_matches_nets(ip_str: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in n for n in nets)


def _get_header(scope: Scope, target: bytes) -> str:
    for k, v in scope.get("headers") or ():
        if k.lower() == target:
            try:
                return v.decode("latin-1").strip()
            except (UnicodeDecodeError, AttributeError):
                return ""
    return ""


def is_honeypot_path(path: str) -> str | None:
    """Returns canonical normalized trap path if `path` matches a decoy honeypot, else None."""
    low = (path or "").strip().lower()
    if not low:
        return None
    stripped = low.rstrip("/") or "/"
    if stripped in HONEYPOT_EXACT_PATHS:
        return stripped
    for prefix in HONEYPOT_PREFIX_PATHS:
        if low.startswith(prefix) or (stripped + "/") == prefix:
            return prefix.rstrip("/")
    return None


def is_scanner_user_agent(user_agent: str) -> str | None:
    """Returns matched offensive scanner name if detected in User-Agent, else None."""
    if not user_agent:
        return None
    m = _SCANNER_UA_RE.search(user_agent)
    return m.group(0).lower() if m else None


def is_ip_bannable(
    ip_str: str,
    *,
    peer_ip: str | None = None,
    proxy_trusted: bool = False,
    allow_loopback: bool | None = None,
) -> tuple[bool, str]:
    """
    Guardrail enforcing that auto-banning and admin blocklisting ALWAYS target a
    genuine resolved client IP and NEVER ban:
      - Unspecified sentinels (`0.0.0.0`, `::`) or malformed strings
      - Trusted proxy / CDN / ingress CIDR IPs (`TrustedProxyMiddleware` networks)
      - The direct `peer_ip` when `proxy_trusted=True` and `client_ip == peer_ip`
        (missing/all-trusted `X-Forwarded-For` — prevents banning an upstream proxy)
      - Explicit `IP_ALLOWLIST_CIDRS`
      - Loopback (`127.0.0.0/8`, `::1`) unless `allow_loopback` / `THREAT_AUTOBAN_LOOPBACK=true`
    """
    from config import settings
    from services.trusted_proxy import is_ip_trusted

    cleaned = (ip_str or "").strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False, "invalid_ip"

    if addr.is_unspecified:
        return False, "unspecified_sentinel"

    loopback_allowed = (
        bool(allow_loopback)
        if allow_loopback is not None
        else (
            os.getenv("THREAT_AUTOBAN_LOOPBACK", "").strip().lower() == "true"
            or bool(getattr(settings, "threat_autoban_loopback", False))
        )
    )

    if addr.is_loopback:
        if loopback_allowed:
            return True, "ok_loopback_explicit"
        return False, "loopback_protected"

    # Never ban any non-loopback trusted proxy/CDN/ingress IP
    if is_ip_trusted(cleaned):
        return False, "trusted_proxy_protected"

    if proxy_trusted and peer_ip and cleaned == peer_ip.strip():
        return False, "direct_trusted_peer_protected"

    allowlist = _parse_cidrs(getattr(settings, "ip_allowlist_cidrs", ""))
    if any(addr in net for net in allowlist):
        return False, "allowlisted_ip"

    return True, "ok"


async def ban_ip(
    ip_str: str,
    *,
    reason: str,
    ttl_seconds: int = 3600,
    peer_ip: str | None = None,
    proxy_trusted: bool = False,
    allow_loopback: bool | None = None,
) -> tuple[bool, str]:
    """Bans a validated client IP in Redis (with local TTL mirror). Refuses trusted proxies."""
    ok, status_reason = is_ip_bannable(
        ip_str,
        peer_ip=peer_ip,
        proxy_trusted=proxy_trusted,
        allow_loopback=allow_loopback,
    )
    if not ok:
        logger.warning(
            "Refusing to ban IP %s (%s) for reason=%s — verify X-Forwarded-For / trusted proxy config.",
            ip_str,
            status_reason,
            reason,
        )
        return False, status_reason

    cleaned = str(ipaddress.ip_address(ip_str.strip()))
    safe_ttl = max(30, min(86400 * 30, int(ttl_seconds)))
    now = time.time()
    entry = {"reason": str(reason)[:120], "banned_at": now, "expires_at": now + safe_ttl}

    with _state_lock:
        if len(_local_bans) >= _MAX_LOCAL_ENTRIES:
            expired = [k for k, v in _local_bans.items() if v["expires_at"] <= now]
            for k in expired:
                del _local_bans[k]
            if len(_local_bans) >= _MAX_LOCAL_ENTRIES:
                del _local_bans[next(iter(_local_bans))]
        _local_bans[cleaned] = entry

    try:
        from database.redis_db import get_async_redis_client

        rc = await get_async_redis_client()
        if rc is not None:
            await rc.set(f"aml:sec:ip_ban:{cleaned}", json.dumps(entry), ex=safe_ttl)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Redis IP ban write skipped (local mirror active): %s", exc)

    return True, "banned"


async def unban_ip(ip_str: str) -> bool:
    """Removes a dynamic IP ban from local memory and Redis."""
    try:
        cleaned = str(ipaddress.ip_address(ip_str.strip()))
    except ValueError:
        return False

    removed = False
    with _state_lock:
        if cleaned in _local_bans:
            del _local_bans[cleaned]
            removed = True
        _local_scores.pop(cleaned, None)

    try:
        from database.redis_db import get_async_redis_client

        rc = await get_async_redis_client()
        if rc is not None:
            deleted = await rc.delete(f"aml:sec:ip_ban:{cleaned}", f"aml:sec:ip_rep:{cleaned}")
            if isinstance(deleted, int) and not isinstance(deleted, bool) and deleted > 0:
                removed = True
    except Exception as exc:  # noqa: BLE001
        logger.debug("Redis IP unban skipped: %s", exc)
    return removed


async def is_ip_banned(ip_str: str) -> tuple[bool, str]:
    """Checks whether `ip_str` is currently auto-banned or admin-blocked."""
    cleaned = (ip_str or "").strip()
    if not cleaned:
        return False, ""
    now = time.time()
    with _state_lock:
        local = _local_bans.get(cleaned)
        if local is not None:
            if local["expires_at"] > now:
                return True, str(local.get("reason", "ip_banned"))
            del _local_bans[cleaned]

    try:
        from database.redis_db import get_async_redis_client

        rc = await get_async_redis_client()
        if rc is not None:
            raw = await rc.get(f"aml:sec:ip_ban:{cleaned}")
            if isinstance(raw, (bytes, bytearray, str)) and raw:
                text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw
                try:
                    data = json.loads(text)
                    reason = str(data.get("reason", "ip_banned")) if isinstance(data, dict) else "ip_banned"
                except ValueError:
                    reason = "ip_banned"
                return True, reason
    except Exception as exc:  # noqa: BLE001
        logger.debug("Redis IP ban lookup skipped: %s", exc)
    return False, ""


async def list_banned_ips() -> list[dict[str, Any]]:
    """Lists active dynamically banned IPs from local cache (and Redis when reachable)."""
    now = time.time()
    merged: dict[str, dict[str, Any]] = {}
    with _state_lock:
        expired_ips: list[str] = []
        for ip, info in _local_bans.items():
            if info["expires_at"] <= now:
                expired_ips.append(ip)
            else:
                merged[ip] = {
                    "ip": ip,
                    "reason": info["reason"],
                    "ttl_remaining_seconds": max(0, int(info["expires_at"] - now)),
                }
        for ip in expired_ips:
            _local_bans.pop(ip, None)
    return sorted(merged.values(), key=lambda x: x["ip"])


async def record_ip_threat_event(
    ip_str: str,
    *,
    points: int,
    reason: str,
    peer_ip: str | None = None,
    proxy_trusted: bool = False,
    ban_threshold: int = 100,
    ban_ttl_seconds: int | None = None,
) -> tuple[int, bool]:
    """
    Adds `points` to `ip_str`'s 1-hour sliding threat score. When score >= `ban_threshold`,
    auto-bans ONLY if `is_ip_bannable()` approves (never banning trusted proxy/CDN IPs).
    """
    from config import settings

    cleaned = (ip_str or "").strip()
    if not cleaned:
        return 0, False

    now = time.time()
    score: int | None = None
    try:
        from database.redis_db import get_async_redis_client

        rc = await get_async_redis_client()
        if rc is not None:
            rkey = f"aml:sec:ip_rep:{cleaned}"
            val = await rc.incrby(rkey, int(points))
            if isinstance(val, int) and not isinstance(val, bool):
                if val == int(points):
                    await rc.expire(rkey, 3600)
                score = val
    except Exception as exc:  # noqa: BLE001
        logger.debug("Redis threat score update skipped: %s", exc)

    if score is None:
        with _state_lock:
            prev_score, exp = _local_scores.get(cleaned, (0, 0.0))
            if exp <= now:
                prev_score = 0
            score = prev_score + int(points)
            if len(_local_scores) >= _MAX_LOCAL_ENTRIES:
                _local_scores.clear()
            _local_scores[cleaned] = (score, now + 3600.0)

    banned = False
    if score >= ban_threshold:
        ttl = (
            int(ban_ttl_seconds)
            if ban_ttl_seconds is not None
            else int(getattr(settings, "honeypot_auto_ban_seconds", 3600))
        )
        banned, _ = await ban_ip(
            cleaned,
            reason=reason,
            ttl_seconds=ttl,
            peer_ip=peer_ip,
            proxy_trusted=proxy_trusted,
        )
    return score, banned


async def verify_form_honeypot(
    field_value: str | None,
    *,
    form_name: str,
    client_ip: str = "",
    peer_ip: str | None = None,
    proxy_trusted: bool = False,
) -> bool:
    """
    Validates an invisible decoy HTML form field (e.g. `website`).
    Returns True if clean (empty/None), False if populated by an automated bot.
    """
    if field_value is None or not str(field_value).strip():
        return True
    try:
        from observability.prometheus import record_honeypot_hit

        record_honeypot_hit(f"form:{form_name}")
    except Exception as exc:  # noqa: BLE001
        logger.debug("Form honeypot metric skipped: %s", exc)
    try:
        from observability.logging import log_audit_event

        log_audit_event(
            event_type="SECURITY_ALERT",
            actor_id=client_ip or "anonymous",
            actor_role="UNAUTHENTICATED",
            action="HONEYPOT_FORM_TRIGGERED",
            resource_type="HONEYPOT",
            resource_id=f"form:{form_name}",
            details={"client_ip": client_ip, "form": form_name},
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Form honeypot audit event skipped: %s", exc)
    if client_ip:
        await record_ip_threat_event(
            client_ip,
            points=60,
            reason=f"form_honeypot:{form_name}",
            peer_ip=peer_ip,
            proxy_trusted=proxy_trusted,
        )
    return False


async def _send_json(
    send: Send,
    status_code: int,
    detail: str,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps({"detail": detail}).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class EdgeThreatProtectionMiddleware:
    """Pure-ASGI edge threat defense (must run INSIDE `TrustedProxyMiddleware`)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        from config import settings

        if not getattr(settings, "threat_protection_enabled", True):
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")
        state = scope.get("state") or {}
        peer_tuple = scope.get("client")
        fallback_ip = str(peer_tuple[0]) if peer_tuple and peer_tuple[0] else ""
        client_ip = str(state.get("client_ip") or fallback_ip)
        peer_ip = str(state.get("peer_ip") or fallback_ip)
        proxy_trusted = bool(state.get("proxy_trusted", False))

        # 1. Decoy honeypot path check (always active, returns deceptive silent 404)
        trap = is_honeypot_path(path)
        if trap is not None:
            from observability.logging import log_audit_event
            from observability.prometheus import record_edge_block, record_honeypot_hit

            record_honeypot_hit(trap)
            record_edge_block("honeypot")
            _, did_ban = await record_ip_threat_event(
                client_ip,
                points=100,
                reason=f"honeypot:{trap}",
                peer_ip=peer_ip,
                proxy_trusted=proxy_trusted,
            )
            logger.critical(
                "HONEYPOT TRIGGERED: path=%s client_ip=%s peer_ip=%s proxy_trusted=%s auto_banned=%s",
                trap,
                client_ip,
                peer_ip,
                proxy_trusted,
                did_ban,
            )
            log_audit_event(
                event_type="SECURITY_ALERT",
                actor_id=client_ip,
                actor_role="UNAUTHENTICATED",
                action="HONEYPOT_TRIGGERED",
                resource_type="HONEYPOT",
                resource_id=trap,
                details={
                    "client_ip": client_ip,
                    "proxy_trusted": proxy_trusted,
                    "auto_banned": did_ban,
                },
            )
            await _send_json(send, 404, "Not Found")
            return

        # Keep K8s liveness/readiness probes and RFC 9116 security.txt always reachable
        if path in PROBE_EXEMPT_PATHS:
            await self.app(scope, receive, send)
            return

        allowlist = _parse_cidrs(getattr(settings, "ip_allowlist_cidrs", ""))
        if _ip_matches_nets(client_ip, allowlist):
            await self.app(scope, receive, send)
            return

        # 2. Static CIDR denylist
        denylist = _parse_cidrs(getattr(settings, "ip_denylist_cidrs", ""))
        if _ip_matches_nets(client_ip, denylist):
            from observability.prometheus import record_edge_block

            record_edge_block("ip_denylist")
            await _send_json(send, 403, "Access denied by IP security policy.")
            return

        # 3. Dynamic IP reputation / auto-ban store
        banned, ban_reason = await is_ip_banned(client_ip)
        if banned:
            from observability.prometheus import record_edge_block

            record_edge_block("ip_autobanned")
            logger.warning("Blocked banned IP %s on %s (reason=%s)", client_ip, path, ban_reason)
            await _send_json(send, 403, "Access temporarily blocked due to suspicious activity.")
            return

        # 4. Trusted-proxy edge signals (STRICTLY gated on `proxy_trusted == True` to prevent spoofing)
        if proxy_trusted:
            country = (_get_header(scope, b"cf-ipcountry") or _get_header(scope, b"x-geo-country")).upper()
            if _COUNTRY_CODE_RE.fullmatch(country):
                allowed_countries = _parse_country_set(getattr(settings, "geo_allowed_countries", ""))
                blocked_countries = _parse_country_set(getattr(settings, "geo_blocked_countries", "KP,IR,SY,CU"))
                if (allowed_countries and country not in allowed_countries) or (country in blocked_countries):
                    from observability.logging import log_audit_event
                    from observability.prometheus import record_edge_block

                    record_edge_block("geo_blocked")
                    log_audit_event(
                        event_type="SECURITY_ALERT",
                        actor_id=client_ip,
                        actor_role="UNAUTHENTICATED",
                        action="GEO_ACCESS_BLOCKED",
                        resource_type="HTTP_PERIMETER",
                        resource_id=country,
                        details={"client_ip": client_ip, "country": country, "path": path},
                    )
                    await _send_json(send, 451, "Service unavailable in your jurisdiction.")
                    return

            raw_threat = _get_header(scope, b"cf-threat-score")
            if raw_threat.isdigit():
                threat_threshold = int(getattr(settings, "ip_threat_score_block_threshold", 50))
                if int(raw_threat) >= threat_threshold:
                    from observability.prometheus import record_edge_block

                    record_edge_block("ip_threat_score")
                    await _send_json(send, 403, "Access denied due to elevated IP threat score.")
                    return

            raw_bot = _get_header(scope, b"cf-bot-score")
            if raw_bot.isdigit():
                bot_threshold = int(getattr(settings, "bot_score_block_threshold", 15))
                if 1 <= int(raw_bot) < bot_threshold:
                    from observability.prometheus import record_edge_block

                    record_edge_block("bot_score")
                    await _send_json(send, 403, "Automated traffic rejected.")
                    return

        # 5. Offensive scanner User-Agent detection
        ua = _get_header(scope, b"user-agent")
        matched_scanner = is_scanner_user_agent(ua)
        if matched_scanner:
            from observability.prometheus import record_edge_block

            record_edge_block("bot_scanner")
            await record_ip_threat_event(
                client_ip,
                points=40,
                reason=f"scanner_ua:{matched_scanner}",
                peer_ip=peer_ip,
                proxy_trusted=proxy_trusted,
            )
            await _send_json(send, 403, "Forbidden client signature.")
            return

        # 6. Per-IP active in-flight concurrency cap (DDoS / slowloris backstop)
        max_conc = int(getattr(settings, "per_ip_max_concurrent_requests", 100))
        track_conc = max_conc > 0 and client_ip not in {"127.0.0.1", "::1"}
        if track_conc:
            with _state_lock:
                cur = _in_flight_by_ip.get(client_ip, 0)
                if cur >= max_conc:
                    over = True
                else:
                    _in_flight_by_ip[client_ip] = cur + 1
                    over = False
            if over:
                from observability.prometheus import record_edge_block

                record_edge_block("ip_concurrency_limit")
                await _send_json(
                    send,
                    429,
                    "Too many concurrent requests from your IP address.",
                    extra_headers=[(b"retry-after", b"5")],
                )
                return

        try:
            await self.app(scope, receive, send)
        finally:
            if track_conc:
                with _state_lock:
                    rem = _in_flight_by_ip.get(client_ip, 1) - 1
                    if rem <= 0:
                        _in_flight_by_ip.pop(client_ip, None)
                    else:
                        _in_flight_by_ip[client_ip] = rem

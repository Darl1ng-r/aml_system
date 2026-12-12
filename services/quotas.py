"""
Enterprise Usage Quotas & Pure-ASGI API Quota Middleware (Section 15)
=====================================================================
Provides:
  1. `evaluate_tenant_quotas()`: Computes utilization ratios (`0.0..1.0+`),
     `WARNING_80` / `EXCEEDED_100` threshold states, and Prometheus gauge updates
     across 6 plan-tiered quota dimensions (`transactions_ingested`, `api_calls`,
     `storage_bytes`, `active_users`, `webhooks_count`, `active_api_keys`).
  2. `TenantApiQuotaMiddleware`: Pure-ASGI middleware (zero `BaseHTTPMiddleware`)
     tracking per-tenant monthly API calls in Redis (with bounded local fallback),
     stamping `X-API-Quota-Limit`, `X-API-Quota-Remaining`, `X-API-Quota-Reset`,
     and returning HTTP `429 Too Many Requests` + `Retry-After` when enforced.
"""

from __future__ import annotations

import calendar
import json
import logging
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from config import settings
from observability.prometheus import (
    record_api_quota_rejection,
    set_tenant_quota_utilization,
)

logger = logging.getLogger("aml.quotas")

_EXEMPT_PREFIXES = (
    "/api/v1/health",
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/enterprise/quotas",
    "/api/v1/security/csp-report",
)

# Short-TTL cache of (limit, plan_code, expires_at) per tenant
_TENANT_QUOTA_LIMIT_CACHE: dict[str, tuple[int, str, float]] = {}
# Bounded local fallback counter when Redis is unavailable: (tenant_id, YYYY-MM) -> count
_LOCAL_API_QUOTA_COUNTERS: dict[tuple[str, str], int] = {}


def set_tenant_api_quota_cache(
    tenant_id: str,
    monthly_limit: int,
    plan_code: str = "ENTERPRISE",
    ttl_seconds: float = 60.0,
) -> None:
    if len(_TENANT_QUOTA_LIMIT_CACHE) > 2000:
        _TENANT_QUOTA_LIMIT_CACHE.clear()
    _TENANT_QUOTA_LIMIT_CACHE[str(tenant_id)] = (
        max(1, int(monthly_limit)),
        str(plan_code or "ENTERPRISE").upper(),
        time.monotonic() + max(1.0, float(ttl_seconds)),
    )


def clear_api_quota_state(tenant_id: str | None = None) -> None:
    """Resets in-memory quota cache and fallback counters (used on plan updates & tests)."""
    if tenant_id is None:
        _TENANT_QUOTA_LIMIT_CACHE.clear()
        _LOCAL_API_QUOTA_COUNTERS.clear()
        return
    tid = str(tenant_id)
    _TENANT_QUOTA_LIMIT_CACHE.pop(tid, None)
    for key in [k for k in _LOCAL_API_QUOTA_COUNTERS if k[0] == tid]:
        _LOCAL_API_QUOTA_COUNTERS.pop(key, None)


def _month_window_info(now: datetime | None = None) -> tuple[str, int, int]:
    """Returns `(YYYY-MM, reset_unix_epoch, seconds_until_reset)` for the current UTC month."""
    cur = (now or datetime.now(UTC)).astimezone(UTC)
    period_month = cur.strftime("%Y-%m")
    last_day = calendar.monthrange(cur.year, cur.month)[1]
    if cur.month == 12:
        next_month = datetime(cur.year + 1, 1, 1, tzinfo=UTC)
    else:
        next_month = datetime(cur.year, cur.month + 1, 1, tzinfo=UTC)
    _ = last_day
    reset_epoch = int(next_month.timestamp())
    seconds_left = max(1, int(reset_epoch - cur.timestamp()))
    return period_month, reset_epoch, seconds_left


def evaluate_tenant_quotas(
    subscription: Mapping[str, Any],
    usage: Mapping[str, Any],
) -> dict[str, Any]:
    """Evaluates all 6 enterprise usage quota dimensions and emits Prometheus gauges."""
    specs = (
        ("transactions_ingested", int(usage.get("transactions_ingested") or 0), int(subscription.get("monthly_tx_quota") or 50000)),
        ("api_calls", int(usage.get("api_calls") or 0), int(subscription.get("monthly_api_quota") or 100000)),
        ("storage_bytes", int(usage.get("storage_bytes") or 0), int(subscription.get("max_storage_bytes") or 5368709120)),
        ("active_users", int(usage.get("active_users") or 0), int(subscription.get("seat_limit") or subscription.get("max_seats") or 10)),
        ("webhooks_count", int(usage.get("webhooks_count") or 0), int(subscription.get("max_webhooks") or 5)),
        ("active_api_keys", int(usage.get("active_api_keys") or 0), int(subscription.get("max_api_keys") or 10)),
    )

    metrics_out: dict[str, dict[str, Any]] = {}
    warning_metrics: list[str] = []
    breached_metrics: list[str] = []

    for metric_name, raw_used, raw_limit in specs:
        used_val = max(0, raw_used)
        limit_val = max(1, raw_limit)
        ratio = used_val / limit_val
        pct = round(ratio * 100.0, 2)
        if ratio >= 1.0:
            state = "EXCEEDED_100"
            breached_metrics.append(metric_name)
        elif ratio >= 0.8:
            state = "WARNING_80"
            warning_metrics.append(metric_name)
        else:
            state = "OK"

        set_tenant_quota_utilization(metric_name, ratio)
        metrics_out[metric_name] = {
            "used": used_val,
            "limit": limit_val,
            "remaining": max(0, limit_val - used_val),
            "utilization_pct": pct,
            "status": state,
        }

    period_month, reset_epoch, _ = _month_window_info()
    return {
        "tenant_id": str(subscription.get("tenant_id") or usage.get("tenant_id") or ""),
        "plan_code": str(subscription.get("plan_code") or "STARTER"),
        "period_month": str(usage.get("period_month") or period_month),
        "reset_epoch": reset_epoch,
        "enforcement_enabled": bool(getattr(settings, "api_quota_enforcement_enabled", False)),
        "warning_metrics": warning_metrics,
        "breached_metrics": breached_metrics,
        "metrics": metrics_out,
    }


def _extract_tenant_from_scope(scope: Scope) -> str | None:
    """Best-effort tenant extraction from validated JWT Bearer/cookie without extra DB calls."""
    headers = Headers(scope=scope)
    token: str | None = None
    auth_hdr = (headers.get("authorization") or "").strip()
    if auth_hdr.lower().startswith("bearer "):
        token = auth_hdr[7:].strip()
    if not token:
        cookie_hdr = headers.get("cookie") or ""
        for part in cookie_hdr.split(";"):
            part = part.strip()
            if part.startswith("access_token="):
                token = part[len("access_token="):].strip()
                break

    if token:
        try:
            from services.secrets_manager import decode_jwt_with_rotation

            payload = decode_jwt_with_rotation(token, algorithm=settings.jwt_algorithm)
            tid = payload.get("tenant_id") if isinstance(payload, Mapping) else None
            if tid:
                return str(tid)
        except Exception:  # noqa: BLE001
            return None

    # Security: never trust unverified X-Tenant-ID + X-API-Key header hints before
    # cryptographic API-key validation (prevents unauthenticated tenant quota exhaustion).
    return None


_ATOMIC_INCR_EXPIRE_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return current
"""


async def _increment_api_quota_counter(
    tenant_id: str,
    period_month: str,
    ttl_seconds: int,
) -> int:
    redis_key = f"aml:api_quota:{tenant_id}:{period_month}"
    ttl = max(60, int(ttl_seconds))
    try:
        from database.redis_db import get_async_redis_client

        redis = await get_async_redis_client()
        if redis is not None:
            if hasattr(redis, "eval"):
                return int(await redis.eval(_ATOMIC_INCR_EXPIRE_LUA, 1, redis_key, ttl))
            new_val = int(await redis.incr(redis_key))
            if new_val == 1:
                await redis.expire(redis_key, ttl)
            return new_val
    except Exception as exc:  # noqa: BLE001
        logger.debug("Redis API quota counter fallback active: %s", exc)

    if len(_LOCAL_API_QUOTA_COUNTERS) > 4000:
        _LOCAL_API_QUOTA_COUNTERS.clear()
    ck = (tenant_id, period_month)
    _LOCAL_API_QUOTA_COUNTERS[ck] = _LOCAL_API_QUOTA_COUNTERS.get(ck, 0) + 1
    return _LOCAL_API_QUOTA_COUNTERS[ck]


def _resolve_cached_limit(tenant_id: str) -> tuple[int, str]:
    now_mono = time.monotonic()
    cached = _TENANT_QUOTA_LIMIT_CACHE.get(tenant_id)
    if cached and cached[2] > now_mono:
        return cached[0], cached[1]
    default_limit = max(1, int(getattr(settings, "default_monthly_api_quota", 100_000)))
    return default_limit, "DEFAULT"


class TenantApiQuotaMiddleware:
    """
    Pure-ASGI per-tenant monthly API quota metering & enforcement middleware
    (zero `BaseHTTPMiddleware`).

    Always stamps `X-API-Quota-Limit`, `X-API-Quota-Remaining`, and
    `X-API-Quota-Reset` on authenticated `/api/v1/*` requests. When
    `API_QUOTA_ENFORCEMENT_ENABLED=true`, requests exceeding the tenant's plan
    monthly quota fail closed with HTTP `429 Too Many Requests` + `Retry-After`.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if not path.startswith("/api/v1/") or any(path.startswith(p) for p in _EXEMPT_PREFIXES):
            await self.app(scope, receive, send)
            return

        tenant_id = _extract_tenant_from_scope(scope)
        if not tenant_id:
            await self.app(scope, receive, send)
            return

        period_month, reset_epoch, retry_after = _month_window_info()
        limit, plan_code = _resolve_cached_limit(tenant_id)
        used = await _increment_api_quota_counter(tenant_id, period_month, retry_after)
        remaining = max(0, limit - used)

        enforce = bool(getattr(settings, "api_quota_enforcement_enabled", False))
        if enforce and used > limit:
            record_api_quota_rejection(plan_code)
            body = json.dumps(
                {
                    "detail": (
                        f"Monthly API quota exceeded for plan '{plan_code}' "
                        f"({limit:,} requests/month). Upgrade plan or wait for reset."
                    ),
                    "error_code": "API_QUOTA_EXCEEDED",
                    "plan_code": plan_code,
                    "quota_limit": limit,
                    "quota_reset": reset_epoch,
                }
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"x-api-quota-limit", str(limit).encode("ascii")),
                        (b"x-api-quota-remaining", b"0"),
                        (b"x-api-quota-reset", str(reset_epoch).encode("ascii")),
                        (b"retry-after", str(retry_after).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body, "more_body": False})
            return

        async def _send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                hdrs = MutableHeaders(scope=message)
                hdrs["X-API-Quota-Limit"] = str(limit)
                hdrs["X-API-Quota-Remaining"] = str(remaining)
                hdrs["X-API-Quota-Reset"] = str(reset_epoch)
            await send(message)

        await self.app(scope, receive, _send_wrapper)

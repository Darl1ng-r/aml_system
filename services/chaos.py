"""
Opt-In Chaos & Fault Injection Seam (Section 7: Reliability)
============================================================
Provides deterministic, scoped fault injection for automated chaos tests and
non-production staging game-days (latency spikes, transport errors, synthetic
HTTP 429/503 responses).

SAFETY INVARIANT:
  Fault injection is **hard-blocked** whenever `settings.is_production` is True,
  even if `CHAOS_TESTING_ENABLED=true` is mistakenly set in the environment.
"""

from __future__ import annotations

import asyncio
import logging
import os
import random
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger("aml.chaos")


@dataclass
class FaultRule:
    """Declarative chaos fault rule attached to a logical target name."""

    target: str
    fault_type: str = "error"  # "latency" | "error" | "http_status"
    probability: float = 1.0
    latency_ms: float = 0.0
    status_code: int = 503
    retry_after: str | None = None
    error_cls: type[Exception] = httpx.ConnectTimeout
    error_message: str = "Injected chaos fault"
    max_triggers: int | None = None
    triggered_count: int = field(default=0, init=False)

    def should_fire(self) -> bool:
        if self.max_triggers is not None and self.triggered_count >= self.max_triggers:
            return False
        prob = max(0.0, min(1.0, float(self.probability)))
        if prob <= 0.0:
            return False
        if prob < 1.0 and random.random() > prob:
            return False
        self.triggered_count += 1
        return True


_fault_rules: dict[str, FaultRule] = {}


def is_chaos_enabled() -> bool:
    """
    Returns True ONLY in non-production environments when explicitly opted in via
    `settings.chaos_testing_enabled` or `CHAOS_TESTING_ENABLED=true`.
    Always returns False in production (`production` / `prod`).
    """
    from config import settings

    if settings.is_production:
        return False
    env_override = os.getenv("CHAOS_TESTING_ENABLED")
    if env_override is not None:
        return env_override.strip().lower() in {"1", "true", "yes", "on"}
    return bool(getattr(settings, "chaos_testing_enabled", False))


def register_fault(rule: FaultRule) -> None:
    """Registers a fault rule for a logical target (raises RuntimeError in production)."""
    from config import settings

    if settings.is_production:
        raise RuntimeError("Chaos fault injection is strictly forbidden in production environments.")
    key = (rule.target or "*").strip().lower()[:128]
    _fault_rules[key] = rule
    logger.warning(
        "Chaos fault rule registered: target=%s type=%s prob=%.2f latency_ms=%.1f status=%d max_triggers=%s",
        key,
        rule.fault_type,
        rule.probability,
        rule.latency_ms,
        rule.status_code,
        rule.max_triggers,
    )


def clear_fault(target: str) -> None:
    """Removes a fault rule for a logical target."""
    _fault_rules.pop((target or "*").strip().lower()[:128], None)


def clear_all_faults() -> None:
    """Clears all registered chaos fault rules."""
    _fault_rules.clear()


def list_active_faults() -> dict[str, dict[str, Any]]:
    """Returns read-only snapshot of active fault rules (empty in production)."""
    if not is_chaos_enabled():
        return {}
    return {
        k: {
            "target": r.target,
            "fault_type": r.fault_type,
            "probability": r.probability,
            "latency_ms": r.latency_ms,
            "status_code": r.status_code,
            "max_triggers": r.max_triggers,
            "triggered_count": r.triggered_count,
        }
        for k, r in _fault_rules.items()
    }


def _match_rule(target: str) -> FaultRule | None:
    key = (target or "unknown").strip().lower()[:128]
    return _fault_rules.get(key) or _fault_rules.get("*")


async def maybe_inject_fault(target: str) -> None:
    """Non-HTTP fault injection hook (latency or exception)."""
    if not _fault_rules or not is_chaos_enabled():
        return
    rule = _match_rule(target)
    if rule is None or not rule.should_fire():
        return
    if rule.fault_type == "latency" and rule.latency_ms > 0:
        await asyncio.sleep(rule.latency_ms / 1000.0)
        return
    if rule.fault_type == "error":
        raise rule.error_cls(f"[chaos:{target}] {rule.error_message}")


async def maybe_inject_http_fault(target: str, method: str, url: str) -> httpx.Response | None:
    """
    Zero-overhead HTTP fault injection hook executed inside `request_with_resilience`.
    Returns a synthetic `httpx.Response` for `http_status` faults, sleeps for `latency`
    faults, raises `error_cls` for `error` faults, or returns `None` when no fault fires.
    """
    if not _fault_rules or not is_chaos_enabled():
        return None
    rule = _match_rule(target)
    if rule is None or not rule.should_fire():
        return None
    if rule.fault_type == "latency" and rule.latency_ms > 0:
        await asyncio.sleep(rule.latency_ms / 1000.0)
        return None
    if rule.fault_type == "http_status":
        headers: dict[str, str] = {"X-Chaos-Injected": "true"}
        if rule.retry_after is not None:
            headers["Retry-After"] = str(rule.retry_after)
        req = httpx.Request(method.upper(), url)
        return httpx.Response(
            status_code=int(rule.status_code),
            headers=headers,
            content=b'{"detail":"injected chaos fault"}',
            request=req,
        )
    if rule.fault_type == "error":
        raise rule.error_cls(f"[chaos:{target}] {rule.error_message}")
    return None


@asynccontextmanager
async def chaos_fault(
    target: str,
    *,
    fault_type: str = "error",
    probability: float = 1.0,
    latency_ms: float = 0.0,
    status_code: int = 503,
    retry_after: str | None = None,
    error_cls: type[Exception] = httpx.ConnectTimeout,
    error_message: str = "Injected chaos fault",
    max_triggers: int | None = None,
) -> AsyncIterator[FaultRule]:
    """Scoped async context manager registering a fault rule and auto-clearing on exit."""
    rule = FaultRule(
        target=target,
        fault_type=fault_type,
        probability=probability,
        latency_ms=latency_ms,
        status_code=status_code,
        retry_after=retry_after,
        error_cls=error_cls,
        error_message=error_message,
        max_triggers=max_triggers,
    )
    prev_env = os.environ.get("CHAOS_TESTING_ENABLED")
    register_fault(rule)
    os.environ["CHAOS_TESTING_ENABLED"] = "true"
    try:
        yield rule
    finally:
        clear_fault(target)
        if prev_env is None:
            os.environ.pop("CHAOS_TESTING_ENABLED", None)
        else:
            os.environ["CHAOS_TESTING_ENABLED"] = prev_env

"""
Enterprise Feature Flags Engine (Section 15)
============================================
Provides deterministic SHA-256 percentage rollouts (`0..100%`), explicit
user/role/attribute targeting overrides, short-TTL in-memory caching with
immediate write invalidation, and Prometheus evaluation telemetry.
"""

from __future__ import annotations

import hashlib
import time
import unicodedata
from collections.abc import Mapping
from typing import Any

from observability.prometheus import record_feature_flag_evaluation


def _normalize_subject_id(value: Any) -> str:
    """Strips surrounding whitespace and invisible Unicode format/control chars (ZWSP, RLO, BOM)."""
    raw = str(value or "")
    cleaned = "".join(ch for ch in raw if unicodedata.category(ch) not in ("Cf", "Cc"))
    return cleaned.strip()


def _attr_value_matches(actual: Any, expected: Any) -> bool:
    """Strict attribute equality preventing Python's `True == 1` / `False == 0` type confusion."""
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    return actual == expected

_CACHE_TTL_SECONDS = 30.0
_FLAG_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any] | None]] = {}


def deterministic_bucket(seed: str) -> int:
    """Maps any seed string deterministically and uniformly into an integer bucket `0..99`."""
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=False) % 100


def get_cached_flag(tenant_id: str, flag_key: str) -> tuple[bool, dict[str, Any] | None]:
    """Returns `(hit, value)` from short-TTL cache."""
    key = (str(tenant_id), flag_key.strip().lower())
    entry = _FLAG_CACHE.get(key)
    if entry is None:
        return False, None
    expires_at, payload = entry
    if time.monotonic() > expires_at:
        _FLAG_CACHE.pop(key, None)
        return False, None
    return True, payload


def set_cached_flag(tenant_id: str, flag_key: str, flag_record: dict[str, Any] | None) -> None:
    if len(_FLAG_CACHE) > 2000:
        _FLAG_CACHE.clear()
    key = (str(tenant_id), flag_key.strip().lower())
    _FLAG_CACHE[key] = (time.monotonic() + _CACHE_TTL_SECONDS, flag_record)


def invalidate_tenant_flag_cache(tenant_id: str, flag_key: str | None = None) -> None:
    tid = str(tenant_id)
    if flag_key:
        _FLAG_CACHE.pop((tid, flag_key.strip().lower()), None)
        return
    for k in [key for key in _FLAG_CACHE if key[0] == tid]:
        _FLAG_CACHE.pop(k, None)


def evaluate_flag(
    flag: Mapping[str, Any] | None,
    *,
    subject_id: str,
    role: str | None = None,
    attributes: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Evaluates a feature flag for a specific subject (`user_id`, `account_id`, etc.)
    with strict precedence:
      1. Master switch disabled -> False (`flag_disabled`)
      2. Explicit `blocked_users` denylist -> False (`user_blocked`)
      3. Explicit `allowed_users` allowlist -> True (`user_override`)
      4. Explicit `allowed_roles` role override -> True (`role_override`)
      5. Exact `attributes` rule match -> True (`attribute_match`)
      6. Deterministic SHA-256 rollout percentage (`0..100`)
    """
    if not flag:
        return {
            "flag_key": "",
            "enabled": False,
            "reason": "flag_not_found",
            "bucket": None,
            "rollout_percentage": 0,
        }

    flag_key = str(flag.get("flag_key") or "")
    tenant_id = str(flag.get("tenant_id") or "")
    rollout = max(0, min(100, int(flag.get("rollout_percentage") or 0)))
    rules = flag.get("targeting_rules") or {}
    if not isinstance(rules, Mapping):
        rules = {}

    def _finish(enabled_val: bool, reason: str, bucket: int | None = None) -> dict[str, Any]:
        record_feature_flag_evaluation(flag_key or "unknown", "enabled" if enabled_val else "disabled")
        return {
            "flag_key": flag_key,
            "enabled": enabled_val,
            "reason": reason,
            "bucket": bucket,
            "rollout_percentage": rollout,
        }

    if not bool(flag.get("enabled", False)):
        return _finish(False, "flag_disabled")

    subj = _normalize_subject_id(subject_id)
    blocked_users = {_normalize_subject_id(u) for u in (rules.get("blocked_users") or []) if _normalize_subject_id(u)}
    if subj and subj in blocked_users:
        return _finish(False, "user_blocked")

    allowed_users = {_normalize_subject_id(u) for u in (rules.get("allowed_users") or []) if _normalize_subject_id(u)}
    if subj and subj in allowed_users:
        return _finish(True, "user_override")

    allowed_roles = {str(r).strip().upper() for r in (rules.get("allowed_roles") or []) if str(r).strip()}
    if role and str(role).strip().upper() in allowed_roles:
        return _finish(True, "role_override")

    attr_rules = rules.get("attributes")
    if (
        isinstance(attr_rules, Mapping)
        and attr_rules
        and isinstance(attributes, Mapping)
        and all(k in attributes and _attr_value_matches(attributes[k], v) for k, v in attr_rules.items())
    ):
        return _finish(True, "attribute_match")

    bucket = deterministic_bucket(f"{tenant_id}:{flag_key}:{subj}")
    if rollout >= 100:
        return _finish(True, "full_rollout", bucket)
    if rollout <= 0:
        return _finish(False, "zero_rollout", bucket)
    if bucket < rollout:
        return _finish(True, "percentage_rollout", bucket)
    return _finish(False, "outside_rollout", bucket)

"""
Runtime Ransomware Anomaly Detection & Containment Guard (Section 9)
====================================================================
Monitors destructive or exfiltration-style evidence operations (e.g. rapid mass
deletions by a compromised account or credential) using Redis atomic sliding
windows with a bounded thread-safe in-memory fallback.

When an actor exceeds `RANSOMWARE_DELETE_THRESHOLD_5M` (default: 10 evidence
deletions within 5 minutes):
  - Increments `aml_ransomware_anomaly_total{signal="mass_evidence_deletion"}`
  - Emits a `CRITICAL` `RANSOMWARE_ANOMALY_DETECTED` immutable audit log
  - Raises `RansomwareContainmentError` (mapped to HTTP 429/403 containment)
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque

logger = logging.getLogger("aml.ransomware_guard")

_WINDOW_SECONDS = 300
_local_delete_windows: dict[str, deque[float]] = {}
_local_lock = threading.Lock()


class RansomwareContainmentError(RuntimeError):
    """Raised when an actor triggers automated ransomware velocity containment."""

    def __init__(self, signal: str, count: int, threshold: int) -> None:
        self.signal = signal
        self.count = count
        self.threshold = threshold
        super().__init__(
            f"Ransomware containment triggered ({signal}: {count} ops in 5m > limit {threshold})."
        )


def reset_ransomware_guard_state() -> None:
    """Clears local sliding windows (used by unit tests)."""
    with _local_lock:
        _local_delete_windows.clear()


def _record_local_window(key: str, *, now: float | None = None, window_seconds: int = _WINDOW_SECONDS) -> int:
    ts = time.monotonic() if now is None else float(now)
    cutoff = ts - window_seconds
    with _local_lock:
        if len(_local_delete_windows) > 1024:
            stale_keys = [k for k, q in _local_delete_windows.items() if not q or q[-1] < cutoff]
            for k in stale_keys:
                del _local_delete_windows[k]
        dq = _local_delete_windows.setdefault(key, deque())
        while dq and dq[0] <= cutoff:
            dq.popleft()
        dq.append(ts)
        return len(dq)


async def check_and_record_evidence_deletion(
    *,
    tenant_id: str,
    actor_id: str,
    actor_role: str = "UNKNOWN",
    resource_id: str = "",
    threshold_override: int | None = None,
) -> int:
    """
    Records an evidence deletion attempt for `(tenant_id, actor_id)` and enforces
    velocity containment when the 5-minute threshold is exceeded.
    """
    from config import settings

    threshold = max(
        1,
        int(
            threshold_override
            if threshold_override is not None
            else getattr(settings, "ransomware_delete_threshold_5m", 10)
        ),
    )
    bucket_key = f"{tenant_id}:{actor_id}"
    count: int | None = None

    try:
        from database.redis_db import get_async_redis_client

        redis_client = await get_async_redis_client()
        if redis_client is not None:
            rkey = f"aml:sec:rw:del:{bucket_key}"
            val = await redis_client.incr(rkey)
            if isinstance(val, int) and not isinstance(val, bool):
                if val == 1:
                    await redis_client.expire(rkey, _WINDOW_SECONDS)
                count = val
    except Exception as exc:  # noqa: BLE001
        logger.debug("Ransomware guard falling back to local memory window: %s", exc)

    if count is None:
        count = _record_local_window(bucket_key)

    if count > threshold:
        try:
            from observability.prometheus import record_ransomware_anomaly

            record_ransomware_anomaly("mass_evidence_deletion")
        except Exception as exc:  # noqa: BLE001
            logger.debug("Ransomware anomaly metric skipped: %s", exc)
        logger.critical(
            "SECURITY ALERT: Mass evidence deletion tripwire triggered (tenant=%s actor=%s count=%d threshold=%d)",
            tenant_id,
            actor_id,
            count,
            threshold,
        )
        try:
            from observability.logging import log_audit_event

            log_audit_event(
                event_type="SECURITY_ALERT",
                actor_id=str(actor_id),
                actor_role=str(actor_role),
                action="RANSOMWARE_ANOMALY_DETECTED",
                resource_type="EVIDENCE",
                resource_id=str(resource_id or "bulk"),
                tenant_id=str(tenant_id),
                details={
                    "signal": "mass_evidence_deletion",
                    "count_5m": count,
                    "threshold_5m": threshold,
                },
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Ransomware anomaly audit log skipped: %s", exc)
        raise RansomwareContainmentError("mass_evidence_deletion", count, threshold)

    return count

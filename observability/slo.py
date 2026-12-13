"""
Rolling SLI / SLO & Error-Budget Evaluator
==========================================
Fixed-memory, thread-safe 1-minute ring-bucket tracker computing live platform
availability & latency SLIs, multi-window Google SRE error-budget burn rates
(5m / 30m / 1h / 6h / 24h), projected 30-day error-budget consumption, and an
actionable release-gate policy:

  - ``RELEASE_ALLOWED``   — error budget remaining > 25% and burn rates healthy
  - ``CAUTION``           — budget 5–25% remaining OR 1h burn >= 2x OR 6h burn >= 1x
  - ``DEPLOYMENT_FREEZE`` — budget <= 5% remaining OR fast/medium burn-rate breach
                            (1h >= 14.4x & 5m >= 14.4x, or 6h >= 6x & 30m >= 6x)
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any

from observability.prometheus import set_slo_budget_metrics

_MAX_RETENTION_MINUTES = 24 * 60  # 1,440 fixed 1-minute buckets
_EXCLUDED_ENDPOINTS = frozenset({"/metrics", "/health/live", "/health/liveness"})
_SCORING_ENDPOINT = "/api/v1/transactions/score"
_WINDOWS_MINUTES: tuple[tuple[str, int], ...] = (
    ("5m", 5),
    ("30m", 30),
    ("1h", 60),
    ("6h", 360),
    ("24h", 1440),
)


@dataclass
class _MinuteBucket:
    total: int = 0
    errors_5xx: int = 0
    latency_good: int = 0
    latency_sum: float = 0.0
    latency_max: float = 0.0


class SLOTracker:
    """Thread-safe bounded ring-bucket SLI/SLO & error-budget tracker."""

    def __init__(self, latency_target_seconds: float | None = None) -> None:
        self._lock = threading.Lock()
        self._api_buckets: dict[int, _MinuteBucket] = {}
        self._scoring_buckets: dict[int, _MinuteBucket] = {}
        self._override_latency_target = latency_target_seconds

    def _latency_target(self) -> float:
        if self._override_latency_target is not None:
            return max(0.01, float(self._override_latency_target))
        from config import settings

        return max(0.01, float(getattr(settings, "slo_latency_p99_target_seconds", 0.5)))

    @staticmethod
    def _prune_locked(buckets: dict[int, _MinuteBucket], current_min: int) -> None:
        cutoff = current_min - _MAX_RETENTION_MINUTES
        if len(buckets) > _MAX_RETENTION_MINUTES:
            stale = [m for m in buckets if m <= cutoff]
            for m in stale:
                del buckets[m]

    @staticmethod
    def _add_sample_locked(
        buckets: dict[int, _MinuteBucket],
        minute_key: int,
        is_error: bool,
        duration_seconds: float,
        latency_target: float,
    ) -> None:
        b = buckets.get(minute_key)
        if b is None:
            b = _MinuteBucket()
            buckets[minute_key] = b
        b.total += 1
        if is_error:
            b.errors_5xx += 1
        dur = max(0.0, float(duration_seconds))
        if dur <= latency_target:
            b.latency_good += 1
        b.latency_sum += dur
        b.latency_max = max(b.latency_max, dur)

    def record_request(
        self,
        endpoint: str,
        status_code: int,
        duration_seconds: float,
        *,
        now: float | None = None,
    ) -> None:
        """Records one completed HTTP request into the bounded 1-minute ring."""
        if endpoint in _EXCLUDED_ENDPOINTS:
            return
        ts = time.time() if now is None else float(now)
        minute_key = int(ts // 60)
        is_error = int(status_code) >= 500
        lat_target = self._latency_target()

        with self._lock:
            self._add_sample_locked(self._api_buckets, minute_key, is_error, duration_seconds, lat_target)
            self._prune_locked(self._api_buckets, minute_key)
            if endpoint == _SCORING_ENDPOINT:
                self._add_sample_locked(
                    self._scoring_buckets, minute_key, is_error, duration_seconds, lat_target
                )
                self._prune_locked(self._scoring_buckets, minute_key)

    def reset(self) -> None:
        """Clears all in-memory SLI buckets (used by tests)."""
        with self._lock:
            self._api_buckets.clear()
            self._scoring_buckets.clear()

    @staticmethod
    def _summarize_slice(
        buckets: dict[int, _MinuteBucket],
        current_min: int,
        availability_target: float,
        window_days: int,
    ) -> dict[str, Any]:
        error_budget_fraction = max(1e-6, 1.0 - availability_target)
        windows_out: dict[str, dict[str, Any]] = {}
        burn_rates: dict[str, float] = {}

        for label, span in _WINDOWS_MINUTES:
            start_min = current_min - span + 1
            total = 0
            errors = 0
            lat_good = 0
            lat_sum = 0.0
            lat_max = 0.0
            for m, b in buckets.items():
                if start_min <= m <= current_min:
                    total += b.total
                    errors += b.errors_5xx
                    lat_good += b.latency_good
                    lat_sum += b.latency_sum
                    lat_max = max(lat_max, b.latency_max)

            error_rate = (errors / total) if total > 0 else 0.0
            availability = (1.0 - error_rate) if total > 0 else 1.0
            latency_compliance = (lat_good / total) if total > 0 else 1.0
            burn_rate = (error_rate / error_budget_fraction) if total > 0 else 0.0
            burn_rates[label] = round(burn_rate, 3)
            windows_out[label] = {
                "requests": total,
                "errors_5xx": errors,
                "availability_ratio": round(availability, 6),
                "error_rate_ratio": round(error_rate, 6),
                "burn_rate": round(burn_rate, 3),
                "latency_within_target_ratio": round(latency_compliance, 6),
                "latency_mean_ms": round((lat_sum / total) * 1000.0, 2) if total > 0 else 0.0,
                "latency_max_ms": round(lat_max * 1000.0, 2),
            }

        error_rate_24h = windows_out["24h"]["error_rate_ratio"]
        window_days_safe = max(1, int(window_days))
        remaining_ratio = max(0.0, min(1.0, 1.0 - ((error_rate_24h / error_budget_fraction) / window_days_safe)))
        total_budget_minutes = round(window_days * 24 * 60 * error_budget_fraction, 2)
        remaining_budget_minutes = round(total_budget_minutes * remaining_ratio, 2)

        b_5m = burn_rates["5m"]
        b_30m = burn_rates["30m"]
        b_1h = burn_rates["1h"]
        b_6h = burn_rates["6h"]

        if (
            remaining_ratio <= 0.05
            or (b_1h >= 14.4 and b_5m >= 14.4)
            or (b_6h >= 6.0 and b_30m >= 6.0)
        ):
            release_policy = "DEPLOYMENT_FREEZE"
        elif remaining_ratio <= 0.25 or b_1h >= 2.0 or b_6h >= 1.0:
            release_policy = "CAUTION"
        else:
            release_policy = "RELEASE_ALLOWED"

        return {
            "availability_target": availability_target,
            "window_days": window_days,
            "error_budget": {
                "allowed_error_rate_ratio": round(error_budget_fraction, 6),
                "remaining_ratio": round(remaining_ratio, 4),
                "remaining_percent": round(remaining_ratio * 100.0, 2),
                "budget_minutes_total": total_budget_minutes,
                "budget_minutes_remaining": remaining_budget_minutes,
                "burn_rates": burn_rates,
            },
            "release_policy": release_policy,
            "windows": windows_out,
        }

    def evaluate(
        self,
        *,
        availability_target: float | None = None,
        latency_p99_target_seconds: float | None = None,
        window_days: int | None = None,
        now: float | None = None,
        publish_metrics: bool = True,
    ) -> dict[str, Any]:
        """Evaluates platform and scoring SLOs + error budgets and publishes gauges."""
        from config import settings

        avail_target = (
            float(availability_target)
            if availability_target is not None
            else float(getattr(settings, "slo_availability_target", 0.9995))
        )
        avail_target = max(0.5, min(0.999999, avail_target))
        lat_target = (
            float(latency_p99_target_seconds)
            if latency_p99_target_seconds is not None
            else self._latency_target()
        )
        win_days = max(
            1,
            int(
                window_days
                if window_days is not None
                else getattr(settings, "slo_error_budget_window_days", 30)
            ),
        )
        ts = time.time() if now is None else float(now)
        current_min = int(ts // 60)

        with self._lock:
            api_snap = dict(self._api_buckets)
            scoring_snap = dict(self._scoring_buckets)

        api_summary = self._summarize_slice(api_snap, current_min, avail_target, win_days)
        scoring_summary = self._summarize_slice(scoring_snap, current_min, avail_target, win_days)

        if publish_metrics:
            set_slo_budget_metrics(
                "api_availability",
                api_summary["error_budget"]["remaining_ratio"],
                api_summary["error_budget"]["burn_rates"],
            )
            set_slo_budget_metrics(
                "transaction_scoring",
                scoring_summary["error_budget"]["remaining_ratio"],
                scoring_summary["error_budget"]["burn_rates"],
            )

        return {
            "service": str(getattr(settings, "otel_service_name", "aml-platform")),
            "environment": str(getattr(settings, "environment", "development")),
            "cell_id": str(getattr(settings, "deployment_cell_id", "cell-us-east-1")),
            "region": str(getattr(settings, "deployment_region", "us-east-1")),
            "latency_p99_target_ms": round(lat_target * 1000.0, 2),
            "release_policy": api_summary["release_policy"],
            "slos": {
                "api_availability": api_summary,
                "transaction_scoring": scoring_summary,
            },
        }


slo_tracker = SLOTracker()

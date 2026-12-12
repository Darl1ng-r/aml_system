"""
Enterprise A/B Testing & Statistical Experimentation Service (Section 15)
=========================================================================
Provides:
  - Variant allocation validation (weights must sum to exactly 100%)
  - Privacy-preserving SHA-256 subject hashing (zero PII persisted)
  - Sticky deterministic multi-variant assignment
  - Pure-Python two-proportion z-test uplift and two-tailed p-value computation
    via `math.erfc` (zero heavy SciPy dependency required)
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from typing import Any


def validate_experiment_variants(variants: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Validates >= 2 unique variants whose positive integer weights sum to exactly 100."""
    if not isinstance(variants, list) or len(variants) < 2:
        raise ValueError("An A/B experiment requires at least 2 variants (e.g. control and treatment).")
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    total_weight = 0
    for item in variants:
        key = str(item.get("key") or "").strip().lower()
        if not key or len(key) > 50:
            raise ValueError("Each variant must have a non-empty key (max 50 chars).")
        if key in seen:
            raise ValueError(f"Duplicate variant key '{key}'.")
        raw_weight = item.get("weight")
        if isinstance(raw_weight, bool) or not isinstance(raw_weight, int):
            raise ValueError(f"Variant '{key}' weight must be an integer between 1 and 100.")  # noqa: TRY004
        weight = raw_weight
        if weight <= 0 or weight > 100:
            raise ValueError(f"Variant '{key}' weight must be between 1 and 100.")
        seen.add(key)
        total_weight += weight
        normalized.append({"key": key, "weight": weight})
    if total_weight != 100:
        raise ValueError(f"Variant weights must sum to exactly 100 (got {total_weight}).")
    return normalized


def hash_subject(tenant_id: str, experiment_key: str, subject_id: str) -> str:
    """Computes a non-reversible SHA-256 subject identifier for PII-free event attribution."""
    raw = f"{tenant_id}:{experiment_key.strip().lower()}:{subject_id.strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def assign_variant(experiment: Mapping[str, Any], *, subject_id: str) -> dict[str, Any]:
    """Deterministically assigns `subject_id` to a sticky variant based on configured weights."""
    tenant_id = str(experiment.get("tenant_id") or "")
    exp_key = str(experiment.get("experiment_key") or "")
    variants = experiment.get("variants") or []
    if not variants:
        raise ValueError("Experiment has no variants configured.")

    subj_hash = hash_subject(tenant_id, exp_key, subject_id)
    bucket = int(subj_hash[:16], 16) % 100

    cumulative = 0
    chosen_key = str(variants[-1]["key"])
    for v in variants:
        cumulative += int(v["weight"])
        if bucket < cumulative:
            chosen_key = str(v["key"])
            break

    return {
        "experiment_key": exp_key,
        "status": str(experiment.get("status") or "DRAFT"),
        "variant_key": chosen_key,
        "subject_hash": subj_hash,
        "bucket": bucket,
    }


def _two_proportion_z_test(
    control_conv: int,
    control_n: int,
    treat_conv: int,
    treat_n: int,
) -> tuple[float, float]:
    """
    Computes pooled two-proportion z-score and exact two-tailed p-value using
    `math.erfc(|z| / sqrt(2))`.
    """
    if control_n <= 0 or treat_n <= 0:
        return 0.0, 1.0
    p1 = min(1.0, max(0.0, control_conv / control_n))
    p2 = min(1.0, max(0.0, treat_conv / treat_n))
    pooled = min(1.0, max(0.0, (control_conv + treat_conv) / (control_n + treat_n)))
    variance = pooled * (1.0 - pooled) * ((1.0 / control_n) + (1.0 / treat_n))
    if variance <= 0.0:
        return 0.0, 1.0
    z_score = (p2 - p1) / math.sqrt(variance)
    p_value = math.erfc(abs(z_score) / math.sqrt(2.0))
    return round(z_score, 4), round(min(1.0, max(0.0, p_value)), 6)


def compute_experiment_results(
    experiment: Mapping[str, Any],
    aggregate_rows: list[Mapping[str, Any]],
    *,
    min_sample_per_variant: int = 30,
) -> dict[str, Any]:
    """
    Aggregates exposure and conversion metrics per variant and computes relative
    uplift, two-proportion z-score, p-value, and statistical significance against
    the baseline control variant.
    """
    variants = experiment.get("variants") or []
    ordered_keys = [str(v["key"]) for v in variants]
    stats_map: dict[str, dict[str, Any]] = {
        k: {"exposures": 0, "conversions": 0, "metric_sum": 0.0} for k in ordered_keys
    }

    for row in aggregate_rows:
        v_key = str(row.get("variant_key") or "")
        ev_type = str(row.get("event_type") or "").upper()
        if v_key not in stats_map:
            stats_map[v_key] = {"exposures": 0, "conversions": 0, "metric_sum": 0.0}
            ordered_keys.append(v_key)
        count_val = int(row.get("unique_subjects") or row.get("event_count") or 0)
        if ev_type == "EXPOSURE":
            stats_map[v_key]["exposures"] = count_val
        elif ev_type == "CONVERSION":
            stats_map[v_key]["conversions"] = count_val
            stats_map[v_key]["metric_sum"] = float(row.get("metric_sum") or 0.0)

    if "control" in stats_map:
        control_key = "control"
    elif ordered_keys:
        control_key = ordered_keys[0]
    else:
        control_key = "control"
    ctrl_exp = max(0, int(stats_map.get(control_key, {}).get("exposures", 0)))
    ctrl_conv = min(ctrl_exp, max(0, int(stats_map.get(control_key, {}).get("conversions", 0))))
    ctrl_rate = (ctrl_conv / ctrl_exp) if ctrl_exp > 0 else 0.0

    variant_results: list[dict[str, Any]] = []
    winning_variant: str | None = None
    best_uplift = 0.0

    for v_key in ordered_keys:
        st = stats_map[v_key]
        exp_n = max(0, int(st["exposures"]))
        conv_n = min(exp_n, max(0, int(st["conversions"])))
        rate = (conv_n / exp_n) if exp_n > 0 else 0.0
        is_control = v_key == control_key

        if is_control:
            z_score, p_value, uplift_pct, is_sig = 0.0, 1.0, 0.0, False
        else:
            z_score, p_value = _two_proportion_z_test(ctrl_conv, ctrl_exp, conv_n, exp_n)
            if ctrl_rate > 0:
                uplift_pct = (rate - ctrl_rate) / ctrl_rate * 100.0
            elif rate > 0:
                uplift_pct = rate * 100.0
            else:
                uplift_pct = 0.0
            is_sig = (
                p_value < 0.05
                and exp_n >= min_sample_per_variant
                and ctrl_exp >= min_sample_per_variant
            )
            if is_sig and uplift_pct > best_uplift:
                best_uplift = uplift_pct
                winning_variant = v_key

        variant_results.append(
            {
                "variant_key": v_key,
                "is_control": is_control,
                "exposures": exp_n,
                "conversions": conv_n,
                "conversion_rate": round(rate, 6),
                "uplift_pct": round(uplift_pct, 2),
                "z_score": z_score,
                "p_value": p_value,
                "is_significant": is_sig,
            }
        )

    return {
        "experiment_key": str(experiment.get("experiment_key") or ""),
        "status": str(experiment.get("status") or "DRAFT"),
        "primary_metric": str(experiment.get("primary_metric") or "alert_precision"),
        "control_variant": control_key,
        "winning_variant": winning_variant,
        "total_exposures": sum(v["exposures"] for v in variant_results),
        "total_conversions": sum(v["conversions"] for v in variant_results),
        "variants": variant_results,
    }

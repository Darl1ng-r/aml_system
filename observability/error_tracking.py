"""
Centralized Error Tracking (Sentry + Prometheus Exception Counter)
==================================================================
Shared error-tracking bootstrap for Core API, IAM microservice, and all
standalone background workers (`outbox_relay`, `scoring_worker`, `job_worker`,
`sync_worker`):
  - Mandatory PII/secret scrubbing on BOTH `before_send` and `before_breadcrumb`
  - Deterministic exception fingerprinting for resilience errors (`CircuitOpenError`,
    `BulkheadRejectedError`, `BulkheadFullError`)
  - Static deployment tags (`service`, `environment`, `cell_id`, `region`, `release`)
  - Safe `capture_exception_safe()` helper incrementing `aml_unhandled_exceptions_total`
"""

from __future__ import annotations

import logging
from typing import Any

from observability.logging import (
    mask_dict_data,
    mask_sensitive_text,
    sentry_before_send_scrubber,
)
from observability.prometheus import record_unhandled_exception

logger = logging.getLogger(__name__)

_error_tracking_initialized = False


def sentry_before_breadcrumb_scrubber(crumb: Any, hint: Any = None) -> Any:
    """Strips credentials, JWTs, query secrets, headers, and PII from Sentry breadcrumbs."""
    if not isinstance(crumb, dict):
        return crumb
    cleaned = dict(crumb)
    if isinstance(cleaned.get("message"), str):
        cleaned["message"] = mask_sensitive_text(cleaned["message"])
    if "data" in cleaned:
        cleaned["data"] = mask_dict_data(cleaned["data"])
    return cleaned


def _before_send_with_fingerprint(event: Any, hint: Any = None) -> Any:
    """Applies mandatory PII scrubbing and deterministic fingerprinting for resilience errors."""
    scrubbed = sentry_before_send_scrubber(event, hint)
    if not isinstance(scrubbed, dict):
        return scrubbed

    if isinstance(hint, dict) and "exc_info" in hint and hint["exc_info"]:
        exc = hint["exc_info"][1]
        exc_cls = type(exc).__name__ if exc is not None else ""
        if exc_cls == "CircuitOpenError":
            target = getattr(exc, "target", "unknown")
            scrubbed["fingerprint"] = ["resilience", "circuit-open", str(target)]
        elif exc_cls in ("BulkheadRejectedError", "BulkheadFullError"):
            pool = getattr(exc, "target", None) or getattr(exc, "pool", "unknown")
            scrubbed["fingerprint"] = ["resilience", "bulkhead-rejected", str(pool)]
    return scrubbed


def init_error_tracking(
    service_name: str,
    *,
    dsn: str | None = None,
    environment: str | None = None,
    release: str | None = None,
) -> bool:
    """Initializes Sentry SDK when a DSN is configured (graceful no-op otherwise)."""
    global _error_tracking_initialized
    from config import settings

    resolved_dsn = dsn if dsn is not None else getattr(settings, "sentry_dsn", None)
    if not resolved_dsn:
        return False

    resolved_env = environment or str(getattr(settings, "environment", "development"))
    version = str(getattr(settings, "service_version", "1.0.0"))
    resolved_release = release or f"{service_name}@{version}"
    sample_rate = max(0.0, min(1.0, float(getattr(settings, "sentry_traces_sample_rate", 0.1))))

    try:
        import sentry_sdk

        sentry_sdk.init(
            dsn=resolved_dsn,
            environment=resolved_env,
            release=resolved_release,
            traces_sample_rate=sample_rate,
            send_default_pii=False,
            before_send=_before_send_with_fingerprint,
            before_send_transaction=sentry_before_send_scrubber,
            before_breadcrumb=sentry_before_breadcrumb_scrubber,
        )
        sentry_sdk.set_tag("service", service_name)
        sentry_sdk.set_tag("environment", resolved_env)
        sentry_sdk.set_tag("cell_id", str(getattr(settings, "deployment_cell_id", "cell-us-east-1")))
        sentry_sdk.set_tag("region", str(getattr(settings, "deployment_region", "us-east-1")))
        _error_tracking_initialized = True
        logger.info(
            "Sentry error tracking initialized for '%s' (release=%s, env=%s, pii_scrubbing=enabled).",
            service_name,
            resolved_release,
            resolved_env,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Sentry init skipped for '%s' (non-fatal): %s", service_name, exc)
        return False


def flush_error_tracking(timeout: float = 2.0) -> None:
    """Flushes buffered Sentry events on graceful shutdown."""
    if not _error_tracking_initialized:
        return
    try:
        import sentry_sdk

        sentry_sdk.flush(timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Sentry flush skipped: %s", exc)


def bind_request_error_context(
    *,
    correlation_id: str = "",
    trace_id: str = "",
    tenant_id: str = "",
    route: str = "",
) -> None:
    """Attaches non-PII tracing/correlation tags onto the active Sentry isolation scope."""
    if not _error_tracking_initialized:
        return
    try:
        import sentry_sdk

        scope = sentry_sdk.get_isolation_scope()
        if correlation_id:
            scope.set_tag("correlation_id", correlation_id)
        if trace_id:
            scope.set_tag("trace_id", trace_id)
        if tenant_id:
            scope.set_tag("tenant_id", tenant_id)
        if route:
            scope.set_tag("route", route)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Sentry scope tag binding skipped: %s", exc)


def capture_exception_safe(
    exc: BaseException,
    *,
    service: str = "aml-api-engine",
    context: dict[str, Any] | None = None,
) -> None:
    """
    Records an unhandled exception in Prometheus (`aml_unhandled_exceptions_total`)
    and forwards it to Sentry (when configured) with scrubbed non-PII context.
    Never raises.
    """
    exc_type = type(exc).__name__
    try:
        record_unhandled_exception(service=service, exception_type=exc_type)
    except Exception as metric_exc:  # noqa: BLE001
        logger.debug("Unhandled exception counter skipped: %s", metric_exc)

    if not _error_tracking_initialized:
        return
    try:
        import sentry_sdk

        with sentry_sdk.new_scope() as scope:
            scope.set_tag("service", service)
            if context:
                scope.set_context("aml_context", mask_dict_data(dict(context)))
            sentry_sdk.capture_exception(exc)
    except Exception as sentry_exc:  # noqa: BLE001
        logger.debug("Sentry capture_exception skipped: %s", sentry_exc)

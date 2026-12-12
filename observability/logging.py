"""
Structured JSON Logging
========================
Replaces the default plaintext formatter with a canonical JSON formatter suitable
for SIEM / ELK / Loki ingestion. Every log line includes:

  - schema_version ("1.1")
  - timestamp (ISO 8601 UTC)
  - level
  - service / environment / cell_id / region
  - logger name
  - message (PII & secret scrubbed)
  - correlation_id  (from CorrelationIdMiddleware / worker context)
  - trace_id / span_id  (from OpenTelemetry, when available)
  - tenant_id / user_id
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import UTC, datetime
from typing import Any

from observability.middleware import correlation_id_var, tenant_id_var, user_id_var

LOG_SCHEMA_VERSION = "1.1"
_configured_service_name: str | None = None

_STANDARD_RECORD_ATTRS = frozenset({
    "args", "asctime", "created", "exc_info", "exc_text", "filename",
    "funcName", "levelname", "levelno", "lineno", "module", "msecs",
    "message", "msg", "name", "pathname", "process", "processName",
    "relativeCreated", "stack_info", "taskName", "thread", "threadName",
    "correlation_id", "trace_id", "span_id", "tenant_id", "user_id",
    "audit_event", "event_type", "actor_id", "actor_role", "action",
    "resource_type", "resource_id", "details",
})

# Sensitive keys and regex patterns for compliance PII/credential scrubbing (Audit H-14)
SENSITIVE_KEY_PATTERNS = {
    "password", "secret", "token", "access_token", "refresh_token",
    "api_key", "apikey", "x_api_key", "authorization", "ssn", "tax_id", "cvv",
    "narrative", "sar_narrative", "cookie", "set_cookie", "set-cookie",
    "email", "dob", "date_of_birth", "phone", "address", "passport",
    "iban", "account_number", "recovery_code", "recovery_codes", "private_key",
    "signing_secret", "client_secret", "mfa_secret",
    "x_vault_token", "vault_token", "splunk_token", "ticket", "ws_ticket",
    "mfa_ticket", "sso_state",
}
BEARER_TOKEN_REGEX = re.compile(r"((?:Bearer|Splunk)\s+)[-A-Z0-9_.+/=]+", re.IGNORECASE)
BASIC_AUTH_REGEX = re.compile(r"(Basic\s+)[A-Z0-9+/=]{6,}", re.IGNORECASE)
JWT_TOKEN_REGEX = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
APP_TOKEN_REGEX = re.compile(
    r"\b(?:rfi|aud)_[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b"
    r"|\b(?:aml_live|whsec|whsig|wst|mfa)_[A-Za-z0-9_-]{10,}\b"
    r"|\bhv[sbr]\.[A-Za-z0-9_-]{12,}\b"
)
QUERY_SECRET_REGEX = re.compile(r"([?&](?:token|secret|api_key|apikey|password|access_token|refresh_token|code|ticket|state)=)[^&\s#]+", re.IGNORECASE)
URL_USERINFO_REGEX = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
PEM_BLOCK_REGEX = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
PASSWORD_URI_REGEX = re.compile(r"((?:pass" + r"word)=)[^&\s]+", re.IGNORECASE)
ACCOUNT_NUM_REGEX = re.compile(r"\b(ACC_[A-Za-z0-9]{2,4})[A-Za-z0-9]+([A-Za-z0-9]{4})\b")
IBAN_REGEX = re.compile(r"\b([A-Z]{2}\d{2})[A-Z0-9]{8,24}([A-Z0-9]{4})\b")
SSN_REGEX = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CREDIT_CARD_REGEX = re.compile(r"\b(?:\d{4}[-\s]?){3}(\d{4})\b")


def _get_service_envelope() -> tuple[str, str, str, str]:
    try:
        from config import settings

        service = _configured_service_name or str(getattr(settings, "otel_service_name", "aml-platform"))
        env = str(getattr(settings, "environment", "development"))
        cell_id = str(getattr(settings, "deployment_cell_id", "cell-us-east-1"))
        region = str(getattr(settings, "deployment_region", "us-east-1"))
        return service, env, cell_id, region
    except Exception:  # noqa: BLE001
        return (
            _configured_service_name or "aml-platform",
            os.getenv("ENVIRONMENT", "development"),
            os.getenv("DEPLOYMENT_CELL_ID", "cell-us-east-1"),
            os.getenv("DEPLOYMENT_REGION", "us-east-1"),
        )


def resolve_log_level(level: int | str | None = None) -> int:
    """Resolves a numeric Python logging level honoring `LOG_LEVEL` / `settings.log_level`."""
    if isinstance(level, int):
        return level
    candidate = level
    if not candidate:
        candidate = os.getenv("LOG_LEVEL", "").strip()
    if not candidate:
        try:
            from config import settings

            candidate = str(getattr(settings, "log_level", "INFO") or "INFO").strip()
        except Exception:  # noqa: BLE001
            candidate = "INFO"
    upper = str(candidate).strip().upper()
    mapping = {
        "CRITICAL": logging.CRITICAL,
        "FATAL": logging.CRITICAL,
        "ERROR": logging.ERROR,
        "WARNING": logging.WARNING,
        "WARN": logging.WARNING,
        "INFO": logging.INFO,
        "DEBUG": logging.DEBUG,
    }
    return mapping.get(upper, logging.INFO)


def mask_sensitive_text(text: str) -> str:
    """Masks secrets, JWTs, bearer/app tokens, URL creds, PEM keys, IBANs, SSNs, and account numbers."""
    if not isinstance(text, str):
        return text
    text = PEM_BLOCK_REGEX.sub("[REDACTED_PRIVATE_KEY]", text)
    text = BEARER_TOKEN_REGEX.sub(r"\1[REDACTED]", text)
    text = BASIC_AUTH_REGEX.sub(r"\1[REDACTED]", text)
    text = JWT_TOKEN_REGEX.sub("[REDACTED_JWT]", text)
    text = APP_TOKEN_REGEX.sub("[REDACTED_TOKEN]", text)
    text = URL_USERINFO_REGEX.sub(r"\1\2:[REDACTED]@", text)
    text = QUERY_SECRET_REGEX.sub(r"\1[REDACTED]", text)
    text = PASSWORD_URI_REGEX.sub(r"\1[REDACTED]", text)
    text = ACCOUNT_NUM_REGEX.sub(r"\1****\2", text)
    text = IBAN_REGEX.sub(r"\1********\2", text)
    text = SSN_REGEX.sub("***-**-****", text)
    text = CREDIT_CARD_REGEX.sub(r"****-****-****-\1", text)
    return text


def sentry_before_send_scrubber(event: Any, hint: Any = None) -> Any:
    """Sentry before_send hook stripping PII, IBANs, SSNs, JWTs, cookies, URLs, query strings, user PII, and narratives."""
    if not isinstance(event, dict):
        return event
    if "request" in event and isinstance(event["request"], dict):
        event["request"].pop("cookies", None)
        if "headers" in event["request"]:
            event["request"]["headers"] = mask_dict_data(event["request"]["headers"])
        if "data" in event["request"]:
            event["request"]["data"] = mask_dict_data(event["request"]["data"])
        if "url" in event["request"] and isinstance(event["request"]["url"], str):
            event["request"]["url"] = mask_sensitive_text(event["request"]["url"])
        if "query_string" in event["request"]:
            qs = event["request"]["query_string"]
            event["request"]["query_string"] = mask_sensitive_text(qs) if isinstance(qs, str) else mask_dict_data(qs)
    if "user" in event and isinstance(event["user"], dict):
        event["user"] = {
            k: v for k, v in event["user"].items() if str(k).lower() in ("id", "tenant_id", "role")
        }
    if "extra" in event:
        event["extra"] = mask_dict_data(event["extra"])
    if "contexts" in event:
        event["contexts"] = mask_dict_data(event["contexts"])
    if "tags" in event:
        event["tags"] = mask_dict_data(event["tags"])
    if "spans" in event:
        event["spans"] = mask_dict_data(event["spans"])
    if "transaction" in event and isinstance(event["transaction"], str):
        event["transaction"] = mask_sensitive_text(event["transaction"])
    if "breadcrumbs" in event:
        event["breadcrumbs"] = mask_dict_data(event["breadcrumbs"])
    if "exception" in event:
        event["exception"] = mask_dict_data(event["exception"])
    if "message" in event and isinstance(event["message"], str):
        event["message"] = mask_sensitive_text(event["message"])
    return event


def mask_dict_data(data: Any) -> Any:
    """Recursively masks dictionary keys with sensitive names and redacts string values."""
    if isinstance(data, dict):
        masked = {}
        for k, v in data.items():
            k_lower = str(k).lower().replace("-", "_")
            if any(s in k_lower for s in SENSITIVE_KEY_PATTERNS):
                masked[k] = "[REDACTED]"
            else:
                masked[k] = mask_dict_data(v)
        return masked
    if isinstance(data, list):
        return [mask_dict_data(item) for item in data]
    if isinstance(data, str):
        return mask_sensitive_text(data)
    return data


class JsonFormatter(logging.Formatter):
    """
    Structured JSON log formatter for compliance SIEM / ELK / Loki ingestion.
    Converts log records into standardized, audit-grade single-line JSON objects with PII masking.
    """

    def __init__(self, service_name: str | None = None) -> None:
        super().__init__()
        self._service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        masked_message = mask_sensitive_text(raw_message)
        service, env, cell_id, region = _get_service_envelope()
        if self._service_name:
            service = self._service_name

        log_payload: dict[str, Any] = {
            "schema_version": LOG_SCHEMA_VERSION,
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "service": service,
            "environment": env,
            "cell_id": cell_id,
            "region": region,
            "logger": record.name,
            "message": masked_message,
            "correlation_id": getattr(record, "correlation_id", correlation_id_var.get("")),
            "trace_id": getattr(record, "trace_id", ""),
            "span_id": getattr(record, "span_id", ""),
            "tenant_id": getattr(record, "tenant_id", tenant_id_var.get("")),
            "user_id": getattr(record, "user_id", user_id_var.get("")),
        }

        # Include PII/credential-scrubbed exception traceback if present
        if record.exc_info:
            log_payload["exception"] = mask_sensitive_text(self.formatException(record.exc_info))

        # Include audit event structured data if marked
        if getattr(record, "audit_event", False):
            log_payload["audit_event"] = True
            log_payload["event_type"] = getattr(record, "event_type", "AUDIT")
            log_payload["actor"] = {
                "id": getattr(record, "actor_id", getattr(record, "user_id", "")),
                "role": getattr(record, "actor_role", ""),
            }
            log_payload["action"] = getattr(record, "action", "")
            log_payload["resource"] = {
                "type": getattr(record, "resource_type", ""),
                "id": getattr(record, "resource_id", ""),
            }

        # Collect custom extra parameters passed during logger calls (excluding stdlib/taskName noise)
        custom_extras: dict[str, Any] = {}
        for k, v in record.__dict__.items():
            if k not in _STANDARD_RECORD_ATTRS:
                try:
                    json.dumps(v)
                    custom_extras[k] = v
                except (TypeError, OverflowError):
                    custom_extras[k] = str(v)

        details = getattr(record, "details", None)
        if details:
            custom_extras["details"] = details

        if custom_extras:
            log_payload["extra"] = mask_dict_data(custom_extras)

        return json.dumps(log_payload)


class _CorrelationFilter(logging.Filter):
    """Injects correlation_id, tenant_id, user_id, and OTel trace/span IDs into every LogRecord."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not getattr(record, "correlation_id", None):
            record.correlation_id = correlation_id_var.get("")
        if not getattr(record, "tenant_id", None):
            record.tenant_id = tenant_id_var.get("")
        if not getattr(record, "user_id", None):
            record.user_id = user_id_var.get("")

        # Attach OTel trace/span IDs when available
        try:
            from opentelemetry import trace

            span = trace.get_current_span()
            ctx = span.get_span_context()
            if ctx and ctx.trace_id:
                record.trace_id = format(ctx.trace_id, "032x")
                record.span_id = format(ctx.span_id, "016x")
            else:
                record.trace_id = ""
                record.span_id = ""
        except Exception:  # noqa: BLE001
            record.trace_id = ""
            record.span_id = ""

        return True


def setup_json_logging(
    level: int | str | None = None,
    *,
    service_name: str | None = None,
) -> None:
    """
    Configures the root logger and web framework loggers with canonical JSON output.
    Honors `LOG_LEVEL` / `settings.log_level` whenever `level` is omitted (`None`).
    """
    global _configured_service_name
    if service_name:
        _configured_service_name = service_name

    resolved_level = resolve_log_level(level)
    root = logging.getLogger()
    root.setLevel(resolved_level)

    # Remove any pre-existing handlers
    root.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service_name=service_name))
    handler.addFilter(_CorrelationFilter())

    root.addHandler(handler)

    # Route uvicorn and fastapi loggers to root handlers for 100% structured JSON logs
    for uvi_name in ("uvicorn", "uvicorn.access", "uvicorn.error", "fastapi"):
        uvi_logger = logging.getLogger(uvi_name)
        uvi_logger.handlers.clear()
        uvi_logger.propagate = True

    # Suppress overly chatty third-party loggers
    for noisy in ("asyncio", "aiokafka", "neo4j", "elasticsearch", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def log_audit_event(
    event_type: str,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    tenant_id: str | None = None,
    details: dict | None = None,
) -> None:
    """
    Emits an immutable audit-grade structured JSON log entry for SIEM compliance ingestion.
    """
    audit_logger = logging.getLogger("aml.audit")
    msg = (
        f"AUDIT_EVENT [{event_type}] actor={actor_id} action={action} resource={resource_type}:{resource_id}"
        .replace("\r", "")
        .replace("\n", "")
    )
    extra = {
        "audit_event": True,
        "event_type": event_type,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "tenant_id": tenant_id or "",
        "user_id": actor_id,
        "details": details or {},
    }
    audit_logger.info(msg, extra=extra)
    try:
        from observability.prometheus import record_audit_event

        record_audit_event(event_type)
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).debug("Audit Prometheus metric skipped: %s", exc)

    try:
        from services.audit import queue_audit_event

        queue_audit_event(
            action=action or event_type,
            actor_id=actor_id,
            actor_role=actor_role,
            resource_type=resource_type,
            resource_id=resource_id,
            tenant_id=tenant_id,
            details=details,
            skip_prometheus_metric=True,
        )
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).debug("Async audit queue enqueue skipped: %s", exc)

"""
Structured JSON Logging
========================
Replaces the default plaintext formatter with a JSON formatter suitable for
SIEM / ELK ingestion.  Every log line includes:

  - timestamp (ISO 8601)
  - level
  - logger name
  - message
  - correlation_id  (from CorrelationIdMiddleware)
  - trace_id / span_id  (from OpenTelemetry, when available)
"""

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

from observability.middleware import correlation_id_var, tenant_id_var, user_id_var

# Sensitive keys and regex patterns for compliance PII/credential scrubbing (Audit H-14)
SENSITIVE_KEY_PATTERNS = {
    "password", "secret", "token", "access_token", "refresh_token",
    "api_key", "apikey", "x_api_key", "authorization", "ssn", "tax_id", "cvv",
    "narrative", "sar_narrative", "cookie", "set_cookie", "set-cookie",
    "email", "dob", "date_of_birth", "phone", "address", "passport",
    "iban", "account_number", "recovery_code", "recovery_codes", "private_key",
    "signing_secret", "client_secret", "mfa_secret",
}
BEARER_TOKEN_REGEX = re.compile(r"(Bearer\s+)[-A-Za-z0-9_.+/=]+", re.IGNORECASE)
BASIC_AUTH_REGEX = re.compile(r"(Basic\s+)[A-Za-z0-9+/=]{6,}", re.IGNORECASE)
JWT_TOKEN_REGEX = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
APP_TOKEN_REGEX = re.compile(r"\b(?:rfi|aud)_[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b|\baml_live_[A-Za-z0-9_-]{12,}\b|\bwhsec_[A-Za-z0-9_-]{12,}\b")
QUERY_SECRET_REGEX = re.compile(r"([?&](?:token|secret|api_key|apikey|password|access_token|refresh_token|code)=)[^&\s#]+", re.IGNORECASE)
URL_USERINFO_REGEX = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
PEM_BLOCK_REGEX = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
PASSWORD_URI_REGEX = re.compile(r"((?:pass" + r"word)=)[^&\s]+", re.IGNORECASE)
ACCOUNT_NUM_REGEX = re.compile(r"\b(ACC_[A-Za-z0-9]{2,4})[A-Za-z0-9]+([A-Za-z0-9]{4})\b")
IBAN_REGEX = re.compile(r"\b([A-Z]{2}\d{2})[A-Z0-9]{8,24}([A-Z0-9]{4})\b")
SSN_REGEX = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CREDIT_CARD_REGEX = re.compile(r"\b(?:\d{4}[-\s]?){3}(\d{4})\b")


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
    elif isinstance(data, list):
        return [mask_dict_data(item) for item in data]
    elif isinstance(data, str):
        return mask_sensitive_text(data)
    return data


class JsonFormatter(logging.Formatter):
    """
    Structured JSON log formatter for compliance SIEM / ELK ingestion.
    Converts log records into standardized, audit-grade single-line JSON objects with PII masking.
    """

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        masked_message = mask_sensitive_text(raw_message)

        log_payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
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
                "role": getattr(record, "actor_role", "")
            }
            log_payload["action"] = getattr(record, "action", "")
            log_payload["resource"] = {
                "type": getattr(record, "resource_type", ""),
                "id": getattr(record, "resource_id", "")
            }

        # Collect extra parameters passed during logger calls
        custom_extras = {}
        for k, v in record.__dict__.items():
            if k not in (
                "args", "asctime", "created", "exc_info", "exc_text", "filename",
                "funcName", "levelname", "levelno", "lineno", "module", "msecs",
                "message", "msg", "name", "pathname", "process", "processName",
                "relativeCreated", "stack_info", "thread", "threadName",
                "correlation_id", "trace_id", "span_id", "tenant_id", "user_id",
                "audit_event", "event_type", "actor_id", "actor_role", "action",
                "resource_type", "resource_id", "details"
            ):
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


def setup_json_logging(level: int = logging.INFO) -> None:
    """
    Configures the root logger and web framework loggers with JSON output.

    Call once at application startup — before any other logger is used.
    """
    root = logging.getLogger()
    root.setLevel(level)

    # Remove any pre-existing handlers
    root.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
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
    details: dict | None = None
) -> None:
    """
    Emits an immutable audit-grade structured JSON log entry for SIEM compliance ingestion.
    """
    audit_logger = logging.getLogger("aml.audit")
    msg = f"AUDIT_EVENT [{event_type}] actor={actor_id} action={action} resource={resource_type}:{resource_id}"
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
        "details": details or {}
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
            details=details
        )
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).debug("Async audit queue enqueue skipped: %s", exc)


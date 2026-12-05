"""
Role-Based PII Data Masking Service & Pure-ASGI Middleware (GAP-23 / Section 4)
===============================================================================
Masks Personally Identifiable Information (PII) across all `/api/v1/*` JSON responses
for `AUDITOR` and `GLOBAL_AUDITOR` roles who hold `"pii:masked"` privileges, while
preserving non-PII operational/compliance keys (`rule_name`, `actor_username`, `status`,
UUID `*_id` references) so audit trails remain verifiable.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from observability.middleware import user_role_var

logger = logging.getLogger("aml.masking")

MASKED_ROLES: frozenset[str] = frozenset({"AUDITOR", "GLOBAL_AUDITOR"})
MAX_MASKABLE_JSON_BYTES = 4 * 1024 * 1024  # 4 MiB safety ceiling

# Operational / technical fields containing substrings like "name" or "account" that are NOT PII
_NON_PII_EXACT_KEYS: frozenset[str] = frozenset({
    "id",
    "alert_id",
    "case_id",
    "case_number",
    "account_id",
    "subject_account_id",
    "sender_account_id",
    "receiver_account_id",
    "transaction_id",
    "tenant_id",
    "user_id",
    "actor_id",
    "actor_username",
    "actor_role",
    "author_username",
    "assigned_username",
    "drafted_by_username",
    "reviewed_by_username",
    "uploaded_by_name",
    "escalated_by_name",
    "escalated_to_name",
    "rule_name",
    "filename",
    "artifact_filename",
    "device_name",
    "status",
    "event_type",
    "resource_type",
    "resource_id",
    "correlation_id",
    "trace_id",
    "key_prefix",
    "account_created_at",
})


def mask_string(val: str, mask_char: str = "*", show_start: int = 1, show_end: int = 1) -> str:
    if not val:
        return val
    s = str(val).strip()
    start = max(0, int(show_start))
    end = max(0, int(show_end))
    if len(s) <= (start + end):
        return mask_char * len(s)
    prefix = s[:start] if start > 0 else ""
    suffix = s[-end:] if end > 0 else ""
    return prefix + (mask_char * (len(s) - start - end)) + suffix


def mask_name(name: str) -> str:
    if not name:
        return name
    words = str(name).strip().split()
    masked_words = []
    for w in words:
        if len(w) <= 2:
            masked_words.append(w[0] + "*")
        else:
            masked_words.append(w[0] + ("*" * (len(w) - 2)) + w[-1])
    return " ".join(masked_words)


def mask_account_number(acc: str) -> str:
    if not acc:
        return acc
    s = str(acc).strip()
    if len(s) <= 4:
        return "****"
    return ("*" * (len(s) - 4)) + s[-4:]


def mask_email(email: str) -> str:
    if not email or "@" not in email:
        return mask_string(email, show_start=1, show_end=1)
    local, domain = email.split("@", 1)
    masked_local = (local[0] + "***") if local else "***"
    return f"{masked_local}@{domain}"


def mask_phone(phone: str) -> str:
    s = str(phone or "").strip()
    if len(s) <= 4:
        return "****"
    return ("*" * (len(s) - 4)) + s[-4:]


def mask_dob(dob: str) -> str:
    s = str(dob or "").strip()
    if len(s) >= 4 and s[:4].isdigit():
        return f"{s[:4]}-**-**"
    return "****-**-**"


def mask_ip(ip_addr: str) -> str:
    s = str(ip_addr or "").strip()
    if "." in s:
        parts = s.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.***.***"
    if ":" in s:
        parts = s.split(":")
        return ":".join(parts[:2]) + ":****:****"
    return "***.***"


_PII_SENSITIVE_ID_TOKENS: tuple[str, ...] = (
    "tax_id",
    "ssn",
    "national_id",
    "government_id",
    "citizen_id",
    "passport_id",
    "personal_id",
)


def _is_non_pii_key(key_lower: str) -> bool:
    if key_lower in _NON_PII_EXACT_KEYS:
        return True
    if any(tok in key_lower for tok in _PII_SENSITIVE_ID_TOKENS):
        return False
    return key_lower.endswith("_id")


def _is_pii_key(key_lower: str) -> bool:
    if _is_non_pii_key(key_lower):
        return False
    return any(
        x in key_lower
        for x in (
            "name",
            "owner",
            "account",
            "acc_num",
            "tax_id",
            "ssn",
            "national_id",
            "government_id",
            "citizen_id",
            "passport_id",
            "personal_id",
            "iban",
            "tin",
            "ein",
            "routing",
            "card_number",
            "credit_card",
            "drivers_license",
            "registration",
            "bic",
            "email",
            "phone",
            "dob",
            "date_of_birth",
            "address",
            "passport",
            "ip_address",
            "actor_ip",
        )
    )


def _mask_scalar_field(key_lower: str, val: str) -> str:
    if _is_non_pii_key(key_lower):
        return val
    if "email" in key_lower:
        return mask_email(val)
    if "phone" in key_lower:
        return mask_phone(val)
    if "date_of_birth" in key_lower or key_lower == "dob" or key_lower.endswith("_dob"):
        return mask_dob(val)
    if "ip_address" in key_lower or key_lower == "actor_ip":
        return mask_ip(val)
    if any(
        x in key_lower
        for x in (
            "address",
            "passport",
            "tax_id",
            "ssn",
            "national_id",
            "government_id",
            "citizen_id",
            "personal_id",
            "drivers_license",
            "registration",
            "tin",
            "ein",
        )
    ):
        return mask_string(val, show_start=2, show_end=2)
    if any(x in key_lower for x in ("iban", "card_number", "credit_card", "routing")):
        return mask_account_number(val)
    if "bic" in key_lower:
        return mask_string(val, show_start=4, show_end=0)
    if any(x in key_lower for x in ("account", "acc_num")):
        return mask_account_number(val)
    if any(x in key_lower for x in ("name", "owner")):
        return mask_name(val)
    return val


def mask_pii_data(data: dict[str, Any] | list[Any] | Any, role: str = "AUDITOR") -> Any:
    """Recursively scans and masks PII fields if user role is AUDITOR or GLOBAL_AUDITOR."""
    if role not in MASKED_ROLES:
        return data

    if isinstance(data, list):
        return [mask_pii_data(item, role=role) for item in data]

    if isinstance(data, dict):
        masked_dict: dict[str, Any] = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if isinstance(v, (dict, list)):
                masked_dict[k] = mask_pii_data(v, role=role)
            elif isinstance(v, str):
                masked_dict[k] = _mask_scalar_field(key_lower, v)
            elif isinstance(v, (int, float)) and not isinstance(v, bool) and _is_pii_key(key_lower):
                masked_dict[k] = _mask_scalar_field(key_lower, str(v))
            else:
                masked_dict[k] = v
        return masked_dict

    return data


class PIIMaskingMiddleware:
    """
    Pure-ASGI response masking middleware (registered innermost, inside GZipMiddleware).
    Automatically masks PII on `/api/v1/*` JSON responses whenever the verified caller
    role (`user_role_var`) is `AUDITOR` or `GLOBAL_AUDITOR`, stamping `X-PII-Masked: true`.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = str(scope.get("path", ""))
        if scope.get("type") != "http" or not path.startswith("/api/v1/"):
            await self.app(scope, receive, send)
            return

        start_message: Message | None = None
        body_chunks: list[bytes] = []
        total_bytes = 0
        buffering = False
        passthrough = False

        async def intercept_send(message: Message) -> None:
            nonlocal start_message, total_bytes, buffering, passthrough

            if message["type"] == "http.response.start":
                role = user_role_var.get("")
                headers = MutableHeaders(scope=message)
                ctype = (headers.get("content-type") or "").lower()
                is_json = "application/json" in ctype or "+json" in ctype
                status_code = int(message.get("status", 200))
                if role in MASKED_ROLES and is_json and 200 <= status_code < 300:
                    buffering = True
                    start_message = message
                    return
                passthrough = True
                await send(message)
                return

            if message["type"] == "http.response.body":
                if passthrough or not buffering:
                    await send(message)
                    return

                chunk = message.get("body") or b""
                more_body = bool(message.get("more_body", False))
                total_bytes += len(chunk)

                if total_bytes > MAX_MASKABLE_JSON_BYTES:
                    # Fail CLOSED for masked roles: never flush unmasked PII over 4 MiB (Audit H-01 / F-04)
                    passthrough = True
                    buffering = False
                    body_chunks.clear()
                    err_body = json.dumps(
                        {
                            "detail": (
                                "Response exceeds maximum PII-masking buffer (4 MiB). "
                                "Apply narrower filters, pagination limits, or streaming export."
                            ),
                            "error_code": "PII_MASKING_PAYLOAD_TOO_LARGE",
                        },
                        separators=(",", ":"),
                    ).encode("utf-8")
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 413,
                            "headers": [
                                (b"content-type", b"application/json"),
                                (b"content-length", str(len(err_body)).encode("ascii")),
                                (b"cache-control", b"no-store"),
                                (b"x-pii-masked", b"true"),
                            ],
                        }
                    )
                    await send({"type": "http.response.body", "body": err_body, "more_body": False})
                    return

                if chunk:
                    body_chunks.append(chunk)

                if not more_body:
                    raw_body = b"".join(body_chunks)
                    body_chunks.clear()
                    role = user_role_var.get("")
                    assert start_message is not None
                    headers = MutableHeaders(scope=start_message)
                    final_body = raw_body
                    if raw_body.strip():
                        try:
                            parsed = json.loads(raw_body)
                            masked = mask_pii_data(parsed, role=role)
                            final_body = json.dumps(masked, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                            headers["X-PII-Masked"] = "true"
                            headers["Content-Length"] = str(len(final_body))
                        except Exception as mask_err:  # noqa: BLE001
                            logger.error("JSON PII masking failed on 2xx response (fail-closed): %s", mask_err)
                            err_body = json.dumps(
                                {"detail": "Unable to apply mandatory PII masking to response."},
                                separators=(",", ":"),
                            ).encode("utf-8")
                            await send(
                                {
                                    "type": "http.response.start",
                                    "status": 500,
                                    "headers": [
                                        (b"content-type", b"application/json"),
                                        (b"content-length", str(len(err_body)).encode("ascii")),
                                        (b"cache-control", b"no-store"),
                                        (b"x-pii-masked", b"true"),
                                    ],
                                }
                            )
                            await send({"type": "http.response.body", "body": err_body, "more_body": False})
                            return
                    await send(start_message)
                    await send({"type": "http.response.body", "body": final_body, "more_body": False})
                return

            await send(message)

        await self.app(scope, receive, intercept_send)

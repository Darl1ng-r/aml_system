"""
Pluggable Transactional Security Email Delivery Service
=======================================================
Provides an abstract `EmailTransport` interface for password resets, email
verification links, and new-device / security-change notifications.

Security Guarantees:
  1. Fail-fast outside dev/test: `LogEmailTransport` is permitted ONLY in
     `development`/`test`. In hardened environments (`staging`/`production`),
     missing or `log` transport raises `RuntimeError` immediately.
  2. Log redaction: Raw tokens/links are logged ONLY in local dev/test.
     Outside local dev, only safe metadata (recipient domain, template name,
     correlation ID) is ever emitted to structured logs.
  3. Extensible: Ships `SMTPEmailTransport` (TLS-verified) and
     `HTTPAPIEmailTransport` (HTTPS JSON API for SES/Postmark/Resend), plus
     `register_email_transport()` for custom enterprise mailers.
"""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage as StdEmailMessage
from typing import Any

import httpx

from config import settings
from observability.middleware import correlation_id_var

logger = logging.getLogger("aml.email")


@dataclass(frozen=True)
class SecurityEmail:
    to_email: str
    subject: str
    text_body: str
    template_name: str
    tenant_id: str | None = None
    user_id: str | None = None
    correlation_id: str = field(default_factory=lambda: correlation_id_var.get("") or "")
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def recipient_domain(self) -> str:
        if "@" in self.to_email:
            return self.to_email.rsplit("@", 1)[-1].strip().lower()
        return "unknown"


class EmailTransport(ABC):
    """Abstract transport interface for outbound transactional security emails."""

    @abstractmethod
    async def send(self, message: SecurityEmail) -> None:
        """Delivers a transactional security email or raises on delivery failure."""


class LogEmailTransport(EmailTransport):
    """Development/test-only transport that records deliveries without network I/O."""

    async def send(self, message: SecurityEmail) -> None:
        is_hardened = bool(getattr(settings, "is_hardened", settings.is_production))
        if is_hardened:
            raise RuntimeError(
                "CRITICAL: LogEmailTransport is strictly forbidden in hardened environments. "
                "Configure EMAIL_TRANSPORT='smtp' or 'http'."
            )
        env = str(getattr(settings, "environment", "development")).strip().lower()
        if env in {"development", "test"}:
            logger.info(
                "[DEV-EMAIL] template=%s recipient_domain=%s correlation_id=%s subject=%s",
                message.template_name,
                message.recipient_domain,
                message.correlation_id,
                message.subject,
            )
            logger.debug("[DEV-EMAIL-BODY] template=%s body=%s", message.template_name, message.text_body)
        else:
            logger.info(
                "[EMAIL-METADATA] template=%s recipient_domain=%s correlation_id=%s",
                message.template_name,
                message.recipient_domain,
                message.correlation_id,
            )


class SMTPEmailTransport(EmailTransport):
    """TLS-verified SMTP delivery transport offloaded off the asyncio event loop."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        from_address: str,
        use_tls: bool = True,
        timeout_seconds: float = 5.0,
    ) -> None:
        if not host.strip():
            raise RuntimeError("SMTP_HOST must be configured when EMAIL_TRANSPORT='smtp'.")
        self.host = host.strip()
        self.port = int(port)
        self.username = username
        self.password = password
        self.from_address = from_address
        self.use_tls = use_tls
        self.timeout_seconds = timeout_seconds

    def _send_sync(self, message: SecurityEmail) -> None:
        mime = StdEmailMessage()
        mime["From"] = self.from_address
        mime["To"] = message.to_email
        mime["Subject"] = message.subject
        if message.correlation_id:
            mime["X-Correlation-ID"] = message.correlation_id
        mime.set_content(message.text_body)

        tls_context = ssl.create_default_context()
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.port == 465:
            with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout_seconds, context=tls_context) as smtp:
                if self.username and self.password:
                    smtp.login(self.username, self.password)
                smtp.send_message(mime)
        else:
            if not self.use_tls and getattr(settings, "is_hardened", settings.is_production):
                raise RuntimeError("Plaintext SMTP (SMTP_USE_TLS=false) is forbidden in hardened environments.")
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout_seconds) as smtp:
                if self.use_tls:
                    smtp.starttls(context=tls_context)
                if self.username and self.password:
                    smtp.login(self.username, self.password)
                smtp.send_message(mime)

    async def send(self, message: SecurityEmail) -> None:
        await asyncio.to_thread(self._send_sync, message)
        logger.info(
            "Security email delivered via SMTP: template=%s recipient_domain=%s correlation_id=%s",
            message.template_name,
            message.recipient_domain,
            message.correlation_id,
        )


class HTTPAPIEmailTransport(EmailTransport):
    """HTTPS API email transport (compatible with SES/Postmark/Resend/custom gateway)."""

    def __init__(self, *, api_url: str, api_key: str, from_address: str) -> None:
        clean_url = api_url.strip()
        if not clean_url.lower().startswith("https://"):
            raise RuntimeError("EMAIL_HTTP_API_URL must be an explicit HTTPS endpoint.")
        self.api_url = clean_url
        self.api_key = api_key
        self.from_address = from_address

    async def send(self, message: SecurityEmail) -> None:
        from services.http_client import request_with_resilience

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if message.correlation_id:
            headers["X-Correlation-ID"] = message.correlation_id

        payload = {
            "from": self.from_address,
            "to": message.to_email,
            "subject": message.subject,
            "text": message.text_body,
            "template": message.template_name,
        }
        resp = await request_with_resilience(
            "POST",
            self.api_url,
            target="security_email_http",
            timeout=httpx.Timeout(connect=2.0, read=5.0, write=3.0, pool=2.0),
            follow_redirects=False,
            retries=1,
            headers=headers,
            json=payload,
        )
        if resp.status_code < 200 or resp.status_code >= 300:
            raise RuntimeError(f"HTTP email provider rejected message (HTTP {resp.status_code}).")
        logger.info(
            "Security email delivered via HTTP API: template=%s recipient_domain=%s correlation_id=%s",
            message.template_name,
            message.recipient_domain,
            message.correlation_id,
        )


_CUSTOM_TRANSPORTS: dict[str, Callable[[], EmailTransport]] = {}


def register_email_transport(name: str, factory: Callable[[], EmailTransport]) -> None:
    """Registers a custom EmailTransport factory (e.g. 'ses', 'postmark', 'resend')."""
    _CUSTOM_TRANSPORTS[name.strip().lower()] = factory


def get_email_transport() -> EmailTransport:
    """
    Resolves the configured `EmailTransport`, failing fast in hardened environments
    if transport is missing or set to `'log'`.
    """
    is_hardened = bool(getattr(settings, "is_hardened", settings.is_production))
    mode = getattr(settings, "effective_email_transport", "") or ""
    if not mode:
        if is_hardened:
            raise RuntimeError(
                "CRITICAL: EMAIL_TRANSPORT is not configured in hardened environment. "
                "Set EMAIL_TRANSPORT='smtp' or 'http' (or register a custom transport); 'log' is forbidden."
            )
        mode = "log"

    if mode == "log":
        if is_hardened:
            raise RuntimeError(
                "CRITICAL: EMAIL_TRANSPORT='log' is forbidden in hardened environments."
            )
        return LogEmailTransport()

    if mode == "smtp":
        return SMTPEmailTransport(
            host=getattr(settings, "smtp_host", ""),
            port=int(getattr(settings, "smtp_port", 587)),
            username=getattr(settings, "smtp_username", ""),
            password=getattr(settings, "smtp_password", ""),
            from_address=getattr(settings, "smtp_from", "no-reply@aml-sentinel.local"),
            use_tls=bool(getattr(settings, "smtp_use_tls", True)),
        )

    if mode == "http":
        return HTTPAPIEmailTransport(
            api_url=getattr(settings, "email_http_api_url", ""),
            api_key=getattr(settings, "email_http_api_key", ""),
            from_address=getattr(settings, "smtp_from", "no-reply@aml-sentinel.local"),
        )

    if mode in _CUSTOM_TRANSPORTS:
        return _CUSTOM_TRANSPORTS[mode]()

    raise RuntimeError(f"Unsupported EMAIL_TRANSPORT '{mode}'. Expected 'smtp', 'http', or registered provider.")


async def send_security_email(
    *,
    to_email: str,
    subject: str,
    text_body: str,
    template_name: str,
    tenant_id: str | None = None,
    user_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Delivers a transactional security email through the active EmailTransport."""
    transport = get_email_transport()
    msg = SecurityEmail(
        to_email=to_email,
        subject=subject,
        text_body=text_body,
        template_name=template_name,
        tenant_id=tenant_id,
        user_id=user_id,
        metadata=metadata or {},
    )
    await transport.send(msg)

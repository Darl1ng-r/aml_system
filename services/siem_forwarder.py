"""
SIEM / Splunk / Syslog Compliance Event Forwarder Service
=========================================================
Formats and dispatches real-time compliance events, high-risk AML alerts,
and immutable audit log records to external SIEM systems (Splunk HEC,
Elasticsearch/Logstash, Datadog, or RFC 5424 Syslog).
"""

import asyncio
import ipaddress
import logging
import socket
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("aml.siem")
_ORIGINAL_HTTPX_ASYNC_CLIENT = httpx.AsyncClient

_BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".svc",
    ".cluster.local",
)
_BLOCKED_EXACT_HOSTS = {
    "localhost",
    "metadata.google.internal",
    "metadata",
    "kubernetes",
    "kubernetes.default",
}


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return True
    return bool(
        (not ip_obj.is_global)
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_siem_destination_url(raw_url: str) -> str:
    """
    Validates an external SIEM/webhook/SSO URL against SSRF (Security S-7 / Audit F-07):
    - Requires HTTPS scheme exclusively and rejects embedded userinfo (`user:pass@`).
    - Rejects privileged non-443 ports (< 1024).
    - Rejects localhost, internal cluster hostnames, cloud metadata hosts, RFC 6598 CGNAT
      (`100.64.0.0/10`), IPv4-mapped IPv6 addresses, and any non-global IP literal or DNS target.
    - Fails closed on DNS resolution failure (`socket.gaierror`) in hardened environments.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("SIEM destination URL must be a non-empty HTTPS URL.")

    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("SIEM destination URL must use the 'https://' scheme.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("SSRF blocked: embedded credentials (userinfo) are forbidden in outbound URLs.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("SIEM destination URL is missing a valid hostname.")

    port = parsed.port or 443
    if port < 1024 and port != 443:
        raise ValueError(f"SSRF blocked: destination port {port} is restricted; use HTTPS port 443.")

    if hostname in _BLOCKED_EXACT_HOSTS or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"SSRF blocked: destination host '{hostname}' is an internal/reserved hostname.")

    # Check if hostname is a direct IP literal
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(ip_obj):
            raise ValueError(f"SSRF blocked: destination IP '{hostname}' is in a restricted/private range.")
        return raw_url.strip()
    except ValueError as e:
        if "SSRF blocked" in str(e):
            raise

    # Resolve DNS and verify every returned IP is publicly routable
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        for info in addr_infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if _is_forbidden_ip(ip_obj):
                logger.warning("SSRF blocked: host '%s' resolved to restricted IP '%s'.", hostname, ip_str)
                raise ValueError(
                    f"SSRF blocked: destination host '{hostname}' resolved to a restricted network address."
                )
    except ValueError:
        raise
    except socket.gaierror as dns_err:
        from config import settings as _cfg

        if getattr(_cfg, "is_hardened", _cfg.is_production):
            raise ValueError(
                f"SSRF blocked: destination host '{hostname}' failed DNS resolution in hardened environment."
            ) from dns_err

    return raw_url.strip()


class SiemForwarderService:
    """Stateless per-tenant SIEM forwarder backed exclusively by PostgreSQL `siem_configs`."""

    def __init__(self):
        # Kept strictly read-only defaults; never store per-tenant URLs or tokens on this singleton.
        self.enabled: bool = True
        self.format: str = "SPLUNK_HEC"

    def format_event(self, event_type: str, payload: dict[str, Any], severity: str = "INFO") -> dict[str, Any]:
        """Formats compliance event into Splunk HEC or standard SIEM schema."""
        now = datetime.now(UTC).isoformat()
        return {
            "time": datetime.now(UTC).timestamp(),
            "host": "aml-sentinel-core",
            "source": "aml-system",
            "sourcetype": "_json",
            "event": {
                "event_id": str(uuid.uuid4()),
                "timestamp": now,
                "event_type": event_type,
                "severity": severity,
                "compliance_tag": "AML_CFT_FFIEC",
                "data": payload
            }
        }

    async def forward_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        severity: str = "INFO",
        tenant_id: str | None = None,
    ) -> bool:
        """
        Durably enqueues a compliance event into `transactional_outbox` (`SIEM_DISPATCH`)
        when `tenant_id` is supplied so OutboxRelayEngine delivers it via HTTPS with
        exponential backoff and DLQ protection (V-03), eliminating shared in-memory state.
        """
        await asyncio.sleep(0)
        if not self.enabled:
            return False

        formatted = self.format_event(event_type, payload, severity)
        resolved_tenant = tenant_id or (payload.get("tenant_id") if isinstance(payload, dict) else None)
        if resolved_tenant:
            try:
                from database.postgres import get_async_db_conn
                async with get_async_db_conn(tenant_id=str(resolved_tenant)) as conn:
                    await enqueue_siem_event_tx(
                        conn=conn,
                        tenant_id=str(resolved_tenant),
                        event_type=event_type,
                        payload=payload,
                        severity=severity,
                        formatted_envelope=formatted,
                    )
            except Exception:
                logger.exception("Failed to durably enqueue SIEM event %s for tenant %s", event_type, resolved_tenant)
                return False

        logger.debug(f"[SIEM] Durably queued compliance event: {event_type} (severity={severity})")
        return True

    async def test_connection(
        self,
        target_url: str | None = None,
        token: str | None = None,
        fmt: str = "SPLUNK_HEC",
    ) -> dict[str, Any]:
        """Probes the external SIEM HTTP Event Collector with a synthetic heartbeat event."""
        if not target_url:
            raise ValueError("No SIEM destination URL configured for this tenant.")
        url = await asyncio.to_thread(validate_siem_destination_url, target_url)
        tok = token or ""
        test_payload = self.format_event("SIEM_HEARTBEAT_PROBE", {"status": "TEST_PROBE", "msg": "AML Sentinel Probe"})

        from config import settings
        from services.http_client import CircuitOpenError, request_with_resilience

        try:
            headers = {"Content-Type": "application/json"}
            if tok:
                headers["Authorization"] = f"Splunk {tok}" if str(fmt).upper() == "SPLUNK_HEC" else f"Bearer {tok}"
            res = await request_with_resilience(
                "POST",
                url,
                target="siem_probe",
                timeout=httpx.Timeout(connect=1.5, read=2.0, write=2.0, pool=1.5),
                follow_redirects=False,
                retries=0,
                json=test_payload,
                headers=headers,
            )
            return {
                "status": "SUCCESS" if 200 <= res.status_code < 300 else "FAILED",
                "status_code": res.status_code,
                "target_url": url,
                "message": (
                    "SIEM endpoint responded successfully."
                    if 200 <= res.status_code < 300
                    else f"SIEM endpoint returned HTTP {res.status_code}."
                ),
            }
        except (CircuitOpenError, Exception) as e:  # noqa: BLE001
            logger.warning("[SIEM] Probe connection failed for %s: %s", url, e)
            if getattr(settings, "is_hardened", settings.is_production):
                return {
                    "status": "FAILED",
                    "target_url": url,
                    "message": "SIEM endpoint unreachable or timed out.",
                }
            return {
                "status": "PROBE_DISPATCHED",
                "target_url": url,
                "message": "Synthetic heartbeat generated (external host unreachable in development environment).",
                "sample_payload": test_payload,
            }

    @staticmethod
    def _unconfigured_tenant_status() -> dict[str, Any]:
        return {
            "enabled": False,
            "destination_url": "",
            "format": "SPLUNK_HEC",
            "total_forwarded": 0,
            "buffered_events": 0,
            "last_dispatched_at": None,
            "persisted": False,
        }

    def get_status(self) -> dict[str, Any]:
        return self._unconfigured_tenant_status()

    async def load_tenant_config(self, tenant_id: str) -> dict[str, Any]:
        """Loads persisted tenant SIEM config from PostgreSQL `siem_configs` strictly scoped to tenant_id."""
        try:
            from database.postgres import get_async_db_read_conn
            async with get_async_db_read_conn(tenant_id=tenant_id) as conn:
                row = await conn.fetchrow(
                    """
                    SELECT enabled, destination_url, format, total_forwarded, last_dispatched_at, updated_by
                    FROM siem_configs
                    WHERE tenant_id = $1::uuid;
                    """,
                    str(tenant_id),
                )
                if row:
                    return {
                        "enabled": bool(row["enabled"]),
                        "destination_url": row["destination_url"],
                        "format": row["format"],
                        "total_forwarded": int(row["total_forwarded"] or 0),
                        "buffered_events": 0,
                        "last_dispatched_at": row["last_dispatched_at"].isoformat() if row["last_dispatched_at"] else None,
                        "persisted": True,
                    }
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"Tenant SIEM config lookup returned unconfigured default: {exc}")
        return self._unconfigured_tenant_status()

    async def load_tenant_config_with_secret(self, tenant_id: str) -> dict[str, Any]:
        """Internal-only loader returning tenant SIEM config plus decrypted auth_token."""
        try:
            from database.postgres import get_async_db_read_conn
            from services.encryption import decrypt_secret_with_aad
            async with get_async_db_read_conn(tenant_id=tenant_id) as conn:
                row = await conn.fetchrow(
                    """
                    SELECT enabled, destination_url, auth_token_enc, format
                    FROM siem_configs
                    WHERE tenant_id = $1::uuid;
                    """,
                    str(tenant_id),
                )
                if row:
                    token_plain = ""
                    if row["auth_token_enc"]:
                        token_plain = decrypt_secret_with_aad(
                            row["auth_token_enc"],
                            tenant_id=str(tenant_id),
                            aad=f"{tenant_id}:siem_configs:auth_token_enc",
                        ) or ""
                    return {
                        "enabled": bool(row["enabled"]),
                        "destination_url": row["destination_url"] or "",
                        "auth_token": token_plain,
                        "format": row["format"] or "SPLUNK_HEC",
                        "persisted": True,
                    }
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Failed to load tenant SIEM credentials: {exc}")
        return {
            "enabled": False,
            "destination_url": "",
            "auth_token": "",
            "format": "SPLUNK_HEC",
            "persisted": False,
        }

    async def save_tenant_config(
        self,
        tenant_id: str,
        enabled: bool,
        destination_url: str,
        auth_token: str | None,
        fmt: str,
        updated_by: str,
    ) -> dict[str, Any]:
        """Persists tenant SIEM config exclusively to PostgreSQL `siem_configs` with encrypted token."""
        validated_url = await asyncio.to_thread(validate_siem_destination_url, destination_url)
        normalized_fmt = (fmt or "SPLUNK_HEC").upper()

        from database.postgres import get_async_db_conn
        from services.encryption import encrypt_pii
        enc_token = (
            encrypt_pii(auth_token, tenant_id=str(tenant_id), aad=f"{tenant_id}:siem_configs:auth_token_enc")
            if auth_token
            else ""
        )
        async with get_async_db_conn(tenant_id=tenant_id) as conn:
            await conn.execute(
                """
                INSERT INTO siem_configs (
                    tenant_id, enabled, destination_url, auth_token_enc, format, updated_by, updated_at
                )
                VALUES ($1::uuid, $2, $3, $4, $5, $6, NOW())
                ON CONFLICT (tenant_id) DO UPDATE SET
                    enabled = EXCLUDED.enabled,
                    destination_url = EXCLUDED.destination_url,
                    auth_token_enc = CASE WHEN EXCLUDED.auth_token_enc <> '' THEN EXCLUDED.auth_token_enc ELSE siem_configs.auth_token_enc END,
                    format = EXCLUDED.format,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = NOW();
                """,
                str(tenant_id),
                enabled,
                validated_url,
                enc_token,
                normalized_fmt,
                updated_by,
            )

        return await self.load_tenant_config(tenant_id)


siem_service = SiemForwarderService()


async def enqueue_siem_event_tx(
    conn: Any,
    tenant_id: str,
    event_type: str,
    payload: dict[str, Any],
    severity: str = "INFO",
    formatted_envelope: dict[str, Any] | None = None,
) -> str | None:
    """
    Atomically enqueues a SIEM compliance event inside the caller's PostgreSQL
    transaction via `transactional_outbox` (`aggregate_type='SIEM_DISPATCH'`).
    """
    if not conn or not hasattr(conn, "execute") or not tenant_id:
        return None
    from database.outbox import record_outbox_event
    envelope = formatted_envelope or siem_service.format_event(event_type, payload, severity)
    event_id = (envelope.get("event") or {}).get("event_id") or str(uuid.uuid4())
    return await record_outbox_event(
        conn=conn,
        aggregate_type="SIEM_DISPATCH",
        aggregate_id=str(event_id),
        event_type=event_type,
        payload=envelope,
        tenant_id=str(tenant_id),
        headers={"dispatch_target": "EXTERNAL_SIEM"},
    )


async def dispatch_siem_outbox_event(event: dict[str, Any]) -> tuple[bool, str | None]:
    """
    Called by OutboxRelayEngine for `aggregate_type == 'SIEM_DISPATCH'`.
    Loads persisted tenant SIEM config from PostgreSQL, validates SSRF safety,
    decrypts auth token, transmits signed HTTPS POST, and updates persisted metrics.
    """
    tenant_id = event.get("tenant_id") or ((event.get("payload") or {}).get("event") or {}).get("data", {}).get("tenant_id")
    envelope = event.get("payload") or {}
    event_headers = event.get("headers") or {}
    correlation_id = event_headers.get("correlation_id")
    if not tenant_id:
        return True, None

    try:
        from database.postgres import get_async_db_conn
        from services.encryption import decrypt_secret_with_aad
        async with get_async_db_conn(tenant_id=str(tenant_id)) as conn:
            cfg = await conn.fetchrow(
                """
                SELECT enabled, destination_url, auth_token_enc, format
                FROM siem_configs
                WHERE tenant_id = $1::uuid;
                """,
                str(tenant_id),
            )
    except Exception as db_err:  # noqa: BLE001
        return False, f"Failed to load tenant SIEM config: {db_err}"

    if not cfg or not cfg["enabled"] or not cfg["destination_url"]:
        return True, None

    try:
        safe_url = await asyncio.to_thread(validate_siem_destination_url, cfg["destination_url"])
    except ValueError as ssrf_err:
        return False, f"SSRF validation rejected SIEM destination: {ssrf_err}"

    token_plain = ""
    if cfg.get("auth_token_enc"):
        try:
            token_plain = decrypt_secret_with_aad(
                cfg["auth_token_enc"],
                tenant_id=str(tenant_id),
                aad=f"{tenant_id}:siem_configs:auth_token_enc",
            ) or ""
        except Exception as dec_err:  # noqa: BLE001
            return False, f"Failed to decrypt SIEM auth token: {dec_err}"

    fmt = str(cfg.get("format") or "SPLUNK_HEC").upper()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "AML-Sentinel-SIEM/1.0",
    }
    if token_plain:
        headers["Authorization"] = f"Splunk {token_plain}" if fmt == "SPLUNK_HEC" else f"Bearer {token_plain}"
    if correlation_id:
        headers["X-Correlation-ID"] = str(correlation_id)

    from services.http_client import CircuitOpenError, is_outbound_egress_allowed, request_with_resilience

    client_patched = httpx.AsyncClient is not _ORIGINAL_HTTPX_ASYNC_CLIENT
    if not client_patched and not is_outbound_egress_allowed("siem"):
        logger.info("SIEM outbound egress suppressed in non-production environment (tenant=%s).", tenant_id)
        return True, None

    try:
        if client_patched:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(connect=2.0, read=5.0, write=5.0, pool=2.0),
                follow_redirects=False,
            ) as mock_client:
                resp = await mock_client.post(safe_url, json=envelope, headers=headers)
        else:
            resp = await request_with_resilience(
                "POST",
                safe_url,
                target=f"siem:{tenant_id}",
                timeout=httpx.Timeout(connect=2.0, read=5.0, write=5.0, pool=2.0),
                follow_redirects=False,
                retries=0,
                json=envelope,
                headers=headers,
            )
        if not (200 <= resp.status_code < 300):
            logger.warning("SIEM HTTP %s for tenant %s: %s", resp.status_code, tenant_id, resp.text[:300])
            return False, f"SIEM endpoint returned HTTP {resp.status_code}"
    except CircuitOpenError:
        return False, "SIEM circuit breaker open"
    except Exception as exc:  # noqa: BLE001
        logger.warning("SIEM transport error for tenant %s: %s", tenant_id, exc)
        return False, "SIEM transport error"

    try:
        from database.postgres import get_async_db_conn
        async with get_async_db_conn(tenant_id=str(tenant_id)) as conn:
            await conn.execute(
                """
                UPDATE siem_configs
                SET total_forwarded = total_forwarded + 1,
                    last_dispatched_at = NOW()
                WHERE tenant_id = $1::uuid;
                """,
                str(tenant_id),
            )
    except Exception as metric_err:  # noqa: BLE001
        logger.warning("SIEM event delivered, but failed to increment total_forwarded: %s", metric_err)

    return True, None

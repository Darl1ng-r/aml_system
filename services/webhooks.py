"""
Outbound Signed Core-Banking Webhook Dispatcher (P0-2)
=======================================================
Delivers tamper-evident, HMAC-SHA256 signed compliance action webhooks
(ACCOUNT_FROZEN, ACCOUNT_UNFROZEN, TRANSACTION_HELD, SAR_FILED) to core
banking / payment rails via the durable transactional outbox.

Signature Format (Stripe / Standard Webhook compatible):
  Header: X-Sentinel-Timestamp: <unix_epoch_seconds>
  Header: X-Sentinel-Signature-256: sha256=<hex(HMAC_SHA256(secret, f"{ts}.{raw_body}"))>
"""

import hashlib
import hmac
import json
import logging
import secrets
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from database.outbox import record_outbox_event
from database.postgres import get_async_db_conn
from services.encryption import decrypt_secret_with_aad
from services.siem_forwarder import validate_siem_destination_url

logger = logging.getLogger("aml.webhooks")

SUPPORTED_WEBHOOK_EVENTS = {
    "ACCOUNT_FROZEN",
    "ACCOUNT_UNFROZEN",
    "TRANSACTION_HELD",
    "SAR_FILED",
    "CTR_FILED",
    "KYC_RISK_UPGRADED",
    "SLA_ESCALATION",
    # Section 15: Enterprise Control-Plane Lifecycle Events
    "TENANT_SUSPENDED",
    "SUBSCRIPTION_UPDATED",
    "QUOTA_THRESHOLD_REACHED",
    "INVOICE_ISSUED",
    "FEATURE_FLAG_UPDATED",
}


def generate_webhook_secret() -> str:
    return f"whsec_{secrets.token_hex(24)}"


def sign_webhook_payload(secret: str, timestamp: str, raw_body: bytes) -> str:
    """Computes HMAC-SHA256 signature over '<timestamp>.<raw_body>'."""
    signed_content = f"{timestamp}.".encode() + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def build_webhook_signature_header(
    primary_secret: str,
    timestamp: str,
    raw_body: bytes,
    *,
    previous_secret: str | None = None,
) -> str:
    """Builds single or dual-secret comma-separated `X-Sentinel-Signature-256` header during rotation grace."""
    sigs = [sign_webhook_payload(primary_secret, timestamp, raw_body)]
    if previous_secret:
        sigs.append(sign_webhook_payload(previous_secret, timestamp, raw_body))
    return ",".join(sigs)


def verify_webhook_signature(
    secret: str | list[str] | tuple[str, ...],
    timestamp: str,
    raw_body: bytes,
    signature_header: str,
    *,
    tolerance_seconds: int | None = 300,
    now_epoch: int | None = None,
) -> bool:
    """
    Verifies HMAC-SHA256 webhook signature(s) with strict timestamp replay-window protection
    and multi-secret rotation support.
    - Rejects non-numeric, expired, or future-skewed timestamps outside `±tolerance_seconds`.
    - Supports both single `sha256=<hex>` and dual comma-separated `sha256=<cur>,sha256=<prev>`.
    """
    if not secret or not signature_header or not timestamp:
        return False

    try:
        ts_val = int(str(timestamp).strip())
    except ValueError:
        return False

    if tolerance_seconds is not None and tolerance_seconds >= 0:
        current = int(now_epoch) if now_epoch is not None else int(time.time())
        if abs(current - ts_val) > int(tolerance_seconds):
            return False

    candidate_secrets = [secret] if isinstance(secret, str) else [s for s in secret if s]
    candidate_sigs = [s.strip() for s in str(signature_header).split(",") if s.strip()]
    if not candidate_secrets or not candidate_sigs:
        return False

    for sec in candidate_secrets:
        expected = sign_webhook_payload(sec, str(timestamp).strip(), raw_body)
        for provided in candidate_sigs:
            if hmac.compare_digest(expected, provided):
                return True
    return False


_LOCAL_WEBHOOK_DELIVERY_CACHE: dict[str, float] = {}


async def verify_inbound_webhook_request(
    *,
    raw_body: bytes,
    timestamp_header: str | None,
    signature_header: str | None,
    delivery_id_header: str | None,
    secrets_to_check: str | list[str],
    tenant_id: str = "global",
    tolerance_seconds: int | None = None,
) -> None:
    """
    Reusable inbound webhook authenticator enforcing:
      1. Strict HMAC-SHA256 verification over raw bytes + timestamp (supports dual-secret grace)
      2. Timestamp freshness window (±300s default)
      3. Atomic Redis `SET NX` replay deduplication on `X-Sentinel-Delivery-ID`
    Raises HTTPException(401/409) on verification failure or replay detection.
    """
    from fastapi import HTTPException, status

    from config import settings

    eff_tol = (
        tolerance_seconds
        if tolerance_seconds is not None
        else max(30, int(getattr(settings, "webhook_signature_tolerance_seconds", 300)))
    )
    if not timestamp_header or not signature_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Sentinel-Timestamp or X-Sentinel-Signature-256 webhook headers.",
        )
    if not verify_webhook_signature(
        secrets_to_check,
        timestamp_header,
        raw_body,
        signature_header,
        tolerance_seconds=eff_tol,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired webhook HMAC-SHA256 signature.",
        )

    delivery_id = (delivery_id_header or "").strip()
    if delivery_id:
        replay_key = f"webhook:replay:{tenant_id}:{delivery_id}"
        ttl_s = max(eff_tol * 2, 600)
        claimed = False
        used_redis = False
        try:
            from database.redis_db import get_async_redis_client

            redis = await get_async_redis_client()
            if redis is not None:
                used_redis = True
                claimed = bool(await redis.set(replay_key, "1", nx=True, ex=ttl_s))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis webhook replay store unavailable: %s", exc)
            if getattr(settings, "is_hardened", settings.is_production):
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Webhook replay protection unavailable (fail-closed).",
                )

        if not used_redis:
            now_ts = time.time()
            if len(_LOCAL_WEBHOOK_DELIVERY_CACHE) > 5000:
                _LOCAL_WEBHOOK_DELIVERY_CACHE.clear()
            exp = _LOCAL_WEBHOOK_DELIVERY_CACHE.get(replay_key)
            if exp is not None and exp > now_ts:
                claimed = False
            else:
                _LOCAL_WEBHOOK_DELIVERY_CACHE[replay_key] = now_ts + ttl_s
                claimed = True

        if not claimed:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Duplicate X-Sentinel-Delivery-ID detected; replayed webhook rejected.",
            )


async def enqueue_webhook_event_tx(
    conn: Any,
    tenant_id: str,
    event_type: str,
    payload: dict[str, Any],
    aggregate_id: str | None = None,
) -> str | None:
    """
    Atomically enqueues an outbound core-banking webhook event inside the caller's
    PostgreSQL transaction via `transactional_outbox`.
    """
    if not conn or not hasattr(conn, "execute") or not tenant_id:
        return None
    try:
        envelope = {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "tenant_id": str(tenant_id),
            "occurred_at": datetime.now(UTC).isoformat(),
            "data": payload,
        }
        return await record_outbox_event(
            conn=conn,
            aggregate_type="WEBHOOK_DISPATCH",
            aggregate_id=str(aggregate_id or envelope["event_id"]),
            event_type=event_type,
            payload=envelope,
            tenant_id=str(tenant_id),
            headers={"dispatch_target": "CORE_BANKING_WEBHOOK"},
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Failed to enqueue webhook outbox event ({event_type}): {exc}")
        return None


async def deliver_single_webhook(
    webhook_id: str,
    tenant_id: str,
    url: str,
    secret_plain: str,
    event_type: str,
    envelope: dict[str, Any],
    correlation_id: str | None = None,
    previous_secret_plain: str | None = None,
) -> tuple[bool, int | None, str | None]:
    """Validates SSRF safety & envelope JSON Schema, signs payload (dual-secret if rotating), and delivers HTTP POST."""
    from services.json_schema import WEBHOOK_ENVELOPE_SCHEMA, JSONSchemaValidationError, validate_against_schema

    try:
        validate_against_schema(envelope, WEBHOOK_ENVELOPE_SCHEMA)
    except JSONSchemaValidationError as schema_err:
        err_msg = f"Webhook envelope JSON schema validation failed: {schema_err}"
        logger.warning(err_msg)
        await _record_delivery(tenant_id, webhook_id, event_type, envelope, "FAILED_SCHEMA", None, err_msg)
        return False, None, err_msg

    try:
        safe_url = validate_siem_destination_url(url)
    except ValueError as ssrf_err:
        err_msg = f"SSRF validation rejected webhook URL: {ssrf_err}"
        logger.warning(err_msg)
        await _record_delivery(tenant_id, webhook_id, event_type, envelope, "BLOCKED_SSRF", None, err_msg)
        return False, None, err_msg

    ts = str(int(time.time()))
    delivery_id = str(envelope.get("event_id") or uuid.uuid4())
    raw_body = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = build_webhook_signature_header(
        secret_plain,
        ts,
        raw_body,
        previous_secret=previous_secret_plain,
    )

    headers = {
        "Content-Type": "application/json",
        "User-Agent": "AML-Sentinel-Webhooks/1.0",
        "X-Sentinel-Event": event_type,
        "X-Sentinel-Delivery-ID": delivery_id,
        "X-Sentinel-Signature-Version": "v1",
        "X-Sentinel-Timestamp": ts,
        "X-Sentinel-Signature-256": signature,
    }
    if correlation_id:
        headers["X-Correlation-ID"] = str(correlation_id)

    from services.http_client import CircuitOpenError, is_outbound_egress_allowed, request_with_resilience

    if not is_outbound_egress_allowed("webhooks"):
        logger.info("Webhook outbound egress suppressed in non-production mode (webhook=%s).", webhook_id)
        await _record_delivery(tenant_id, webhook_id, event_type, envelope, "SUPPRESSED_NON_PROD", None, None)
        return True, None, None

    http_status = None
    last_error = None
    ok = False
    try:
        resp = await request_with_resilience(
            "POST",
            safe_url,
            target=f"webhook:{webhook_id}",
            timeout=httpx.Timeout(connect=2.0, read=5.0, write=5.0, pool=2.0),
            follow_redirects=False,
            retries=0,
            content=raw_body,
            headers=headers,
        )
        http_status = resp.status_code
        ok = 200 <= resp.status_code < 300
        if not ok:
            logger.warning("Webhook %s returned HTTP %s: %s", webhook_id, resp.status_code, resp.text[:300])
            last_error = f"Upstream webhook returned HTTP {resp.status_code}"
    except CircuitOpenError:
        last_error = "Webhook endpoint circuit breaker open"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Webhook %s delivery transport error: %s", webhook_id, exc)
        last_error = "Webhook delivery transport error"

    status_label = "DELIVERED" if ok else "FAILED"
    await _record_delivery(tenant_id, webhook_id, event_type, envelope, status_label, http_status, last_error)
    return ok, http_status, last_error


async def _record_delivery(
    tenant_id: str,
    webhook_id: str,
    event_type: str,
    envelope: dict[str, Any],
    status_label: str,
    http_status: int | None,
    last_error: str | None,
) -> None:
    try:
        async with get_async_db_conn(tenant_id=tenant_id) as conn:
            await conn.execute(
                """
                INSERT INTO webhook_deliveries (
                    tenant_id, webhook_id, event_type, payload, status, http_status, last_error, delivered_at
                )
                VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5, $6, $7, CASE WHEN $5 = 'DELIVERED' THEN NOW() ELSE NULL END);
                """,
                str(tenant_id),
                str(webhook_id),
                event_type,
                json.dumps(envelope),
                status_label,
                http_status,
                last_error,
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"Could not persist webhook delivery audit row: {exc}")


async def dispatch_webhook_outbox_event(event: dict[str, Any]) -> tuple[bool, str | None]:
    """
    Called by OutboxRelayEngine for `aggregate_type == 'WEBHOOK_DISPATCH'`.
    Fans out signed HTTP POSTs to every enabled tenant webhook subscribed to `event_type`.
    Uses crash-safe `webhook_deliveries` deduplication (T-04) so partial-failure retries
    never re-deliver to subscribers that already returned HTTP 2xx.
    """
    tenant_id = event.get("tenant_id") or (event.get("payload") or {}).get("tenant_id")
    event_type = event.get("event_type", "")
    envelope = event.get("payload") or {}
    event_headers = event.get("headers") or {}
    correlation_id = event_headers.get("correlation_id")
    envelope_event_id = str(envelope.get("event_id") or "")
    if not tenant_id:
        return True, None

    already_delivered_ids: set[str] = set()
    try:
        async with get_async_db_conn(tenant_id=str(tenant_id)) as conn:
            hooks = await conn.fetch(
                """
                SELECT id, url, signing_secret_enc, previous_secret_enc, previous_secret_expires_at
                FROM tenant_webhooks
                WHERE enabled = TRUE
                  AND ($1 = ANY(subscribed_events) OR '*' = ANY(subscribed_events));
                """,
                event_type,
            )
            if hooks and envelope_event_id:
                delivered_rows = await conn.fetch(
                    """
                    SELECT DISTINCT webhook_id
                    FROM webhook_deliveries
                    WHERE tenant_id = $1::uuid
                      AND status = 'DELIVERED'
                      AND payload->>'event_id' = $2;
                    """,
                    str(tenant_id),
                    envelope_event_id,
                )
                already_delivered_ids = {str(r["webhook_id"]) for r in (delivered_rows or [])}
    except Exception as db_err:  # noqa: BLE001
        return False, f"Failed to load tenant webhooks: {db_err}"

    if not hooks:
        return True, None

    errors: list[str] = []
    for hook in hooks:
        hook_id_str = str(hook["id"])
        if hook_id_str in already_delivered_ids:
            logger.debug(
                "Skipping already-DELIVERED webhook %s for event_id=%s (idempotent retry guard)",
                hook_id_str,
                envelope_event_id,
            )
            continue
        raw_enc = hook.get("signing_secret_enc") or ""
        if raw_enc:
            try:
                secret_plain = decrypt_secret_with_aad(
                    raw_enc,
                    tenant_id=str(tenant_id),
                    aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
                ) or ""
            except Exception as dec_err:  # noqa: BLE001
                logger.error(
                    "Webhook signing secret decryption failed (fail-closed) for hook %s: %s",
                    hook_id_str,
                    dec_err,
                )
                secret_plain = ""
            if not secret_plain:
                errors.append(f"{hook_id_str}: Signing secret decryption failed")
                continue
        else:
            from config import settings as _wh_settings

            if getattr(_wh_settings, "is_hardened", _wh_settings.is_production):
                errors.append(f"{hook_id_str}: Missing webhook signing secret in hardened environment")
                continue
            secret_plain = ""
        previous_secret_plain: str | None = None
        prev_exp = hook.get("previous_secret_expires_at") if hasattr(hook, "get") else None
        prev_enc = hook.get("previous_secret_enc") if hasattr(hook, "get") else None
        if prev_enc and prev_exp and prev_exp > datetime.now(UTC):
            try:
                previous_secret_plain = decrypt_secret_with_aad(
                    prev_enc,
                    tenant_id=str(tenant_id),
                    aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
                ) or None
            except Exception as prev_err:  # noqa: BLE001
                logger.debug("Previous webhook secret decryption skipped for %s: %s", hook_id_str, prev_err)

        ok, _, err = await deliver_single_webhook(
            webhook_id=hook_id_str,
            tenant_id=str(tenant_id),
            url=hook["url"],
            secret_plain=secret_plain,
            event_type=event_type,
            envelope=envelope,
            correlation_id=correlation_id,
            previous_secret_plain=previous_secret_plain,
        )
        if not ok and err:
            errors.append(f"{hook['id']}: {err}")

    if errors:
        return False, "; ".join(errors)
    return True, None

"""
Canonical Versioned Event Envelope & Idempotent Consumer Guard (Section 6)
==========================================================================
Standardizes CloudEvents-inspired domain event contracts across the
Transactional Outbox, Redpanda/Kafka topics, and horizontally scaled KEDA
worker replicas:
  - `build_event_envelope()`: Stamps deterministic `event_id`, `event_type`,
    `schema_version`, `tenant_id`, `aggregate_type`, `aggregate_id`,
    `partition_key`, `cell_id`, `region`, `correlation_id`, `occurred_at`, and `payload`.
  - `validate_event_envelope()`: Rejects malformed or unversioned envelopes.
  - `claim_event_once()`: Atomic Redis `SET NX EX` deduplication helper so
    at-least-once Redpanda redeliveries across worker restarts are idempotent.
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from services.sharding import compute_kafka_partition_key, get_local_cell_identity

logger = logging.getLogger("aml.events")

DEFAULT_SCHEMA_VERSION = "1.0"
_SCHEMA_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_REQUIRED_ENVELOPE_FIELDS: frozenset[str] = frozenset(
    {
        "event_id",
        "event_type",
        "schema_version",
        "aggregate_type",
        "aggregate_id",
        "partition_key",
        "cell_id",
        "region",
        "occurred_at",
        "payload",
    }
)


def build_event_envelope(
    *,
    event_type: str,
    aggregate_type: str,
    aggregate_id: str,
    payload: dict[str, Any],
    tenant_id: str | None = None,
    event_id: str | None = None,
    schema_version: str = DEFAULT_SCHEMA_VERSION,
    correlation_id: str | None = None,
    occurred_at: datetime | None = None,
) -> dict[str, Any]:
    """Constructs a canonical versioned domain event envelope with cell & partition metadata."""
    cell_id, region = get_local_cell_identity()
    cid = correlation_id
    if not cid:
        try:
            from observability.middleware import correlation_id_var

            cid = correlation_id_var.get("") or None
        except (ImportError, LookupError):
            cid = None

    ts = (occurred_at or datetime.now(UTC)).astimezone(UTC).isoformat()
    partition_key = compute_kafka_partition_key(tenant_id, aggregate_id).decode("utf-8")
    return {
        "event_id": str(event_id or uuid.uuid4()),
        "event_type": str(event_type).strip(),
        "schema_version": str(schema_version or DEFAULT_SCHEMA_VERSION).strip(),
        "tenant_id": str(tenant_id).strip() if tenant_id else None,
        "aggregate_type": str(aggregate_type).strip(),
        "aggregate_id": str(aggregate_id).strip(),
        "partition_key": partition_key,
        "cell_id": cell_id,
        "region": region,
        "correlation_id": cid,
        "occurred_at": ts,
        "payload": dict(payload or {}),
    }


def validate_event_envelope(envelope: Any) -> tuple[bool, str | None]:
    """Validates required structural fields and semver `schema_version` on an event envelope."""
    if not isinstance(envelope, dict):
        return False, "Event envelope must be a JSON object."
    missing = sorted(f for f in _REQUIRED_ENVELOPE_FIELDS if not envelope.get(f) and f != "payload")
    if "payload" not in envelope or not isinstance(envelope["payload"], dict):
        missing.append("payload")
    if missing:
        return False, f"Event envelope missing required fields: {', '.join(missing)}"
    ver = str(envelope.get("schema_version") or "").strip()
    if not _SCHEMA_VERSION_RE.match(ver):
        return False, f"Invalid schema_version format: {ver!r}"
    return True, None


async def claim_event_once(
    consumer_group: str,
    event_id: str,
    *,
    ttl_seconds: int = 86400,
    redis_client: Any = None,
) -> bool:
    """
    Claims a domain event once per consumer group via atomic Redis `SET NX EX`.
    Returns `True` if the caller should process the event, `False` if already processed
    (duplicate redelivery). Fails open (`True`) if Redis is unreachable so workers rely
    on PostgreSQL downstream `ON CONFLICT` / idempotency tables rather than stalling.
    """
    group = str(consumer_group or "").strip()
    eid = str(event_id or "").strip()
    if not group or not eid:
        return True
    key = f"evt:dedup:{group}:{eid}"
    try:
        client = redis_client
        if client is None:
            from database.redis_db import get_async_redis_client

            client = await get_async_redis_client()
        if client is None:
            return True
        claimed = await client.set(key, "1", nx=True, ex=max(60, int(ttl_seconds)))
        return bool(claimed)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Event dedup Redis lookup failed open for %s: %s", key, exc)
        return True

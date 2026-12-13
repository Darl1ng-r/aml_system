"""
Dedicated Async Export, Analytics & Notification Worker (Scale Stage 2)
=======================================================================
Consumes partitioned Redpanda queues (`aml.jobs.exports`, `aml.jobs.notifications`),
executes jobs idempotently via `services.async_jobs.execute_async_job`, retries with
full-jitter backoff, routes poison messages to companion `.dlq` topics, and refuses to
commit offsets when both execution and DLQ publishing fail (zero-loss guarantee).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
import tempfile
import time
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import KAFKA_BOOTSTRAP_SERVERS, settings
from database.postgres import close_db_pool, init_db_pool
from observability.logging import setup_json_logging
from repositories.jobs_repo import fail_async_job_repo
from services.async_jobs import (
    JOBS_EXPORTS_TOPIC,
    JOBS_NOTIFICATIONS_TOPIC,
    execute_async_job,
    resolve_dlq_topic_for_source_topic,
)

logger = logging.getLogger("aml.job_worker")

CONSUMER_GROUP_ID = "aml-job-worker-group"
MAX_RETRY_ATTEMPTS = 3


async def send_job_to_dlq(producer, source_topic: str, payload: dict, error: str) -> bool:
    """Publishes an unrecoverable async job message to its companion `.dlq` topic."""
    dlq_topic = resolve_dlq_topic_for_source_topic(source_topic)
    dlq_payload = {
        "original_payload": payload,
        "error": str(error),
        "failed_at": datetime.now(UTC).isoformat(),
        "source_topic": source_topic,
    }
    try:
        await producer.send_and_wait(
            topic=dlq_topic,
            key=str(payload.get("job_id", "unknown")),
            value=dlq_payload,
        )
        logger.warning(
            "[JOB-DLQ] Sent job %s to %s. Error: %s",
            payload.get("job_id"),
            dlq_topic,
            error,
        )
        return True
    except Exception:
        logger.exception("[JOB-DLQ] Failed to write job %s to DLQ %s", payload.get("job_id"), dlq_topic)
        return False


class MessageOutcome(StrEnum):
    COMMITTED = "COMMITTED"
    DLQ_COMMITTED = "DLQ_COMMITTED"
    BLOCKED = "BLOCKED"


def _decode_job_payload(raw_value: Any) -> tuple[dict | None, str | None]:
    if isinstance(raw_value, dict):
        return raw_value, None
    try:
        text = raw_value.decode("utf-8") if isinstance(raw_value, (bytes, bytearray)) else str(raw_value)
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            return None, f"Expected JSON object payload, got {type(parsed).__name__}"
        return parsed, None
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError) as exc:
        return None, f"Malformed JSON poison-pill payload: {type(exc).__name__}: {exc}"


async def process_job_message_with_outcome(msg, tp, dlq_producer, consumer) -> MessageOutcome:
    """
    Executes one Kafka job message with safe per-message JSON decode, bounded retries,
    DLQ fallback, distributed trace + correlation-ID parenting, and manual offset commit.
    Returns 3-state `MessageOutcome` so the partition loop seeks and breaks on `BLOCKED`
    (true zero-loss guarantee).
    """
    from observability.error_tracking import capture_exception_safe
    from observability.prometheus import (
        record_worker_batch_duration,
        record_worker_dlq_message,
        record_worker_message,
    )
    from observability.tracing import bind_message_trace_context

    t0 = time.monotonic()
    msg_headers = getattr(msg, "headers", None)
    source_topic = getattr(tp, "topic", JOBS_EXPORTS_TOPIC)
    payload, decode_err = _decode_job_payload(msg.value)
    if decode_err or payload is None:
        raw_repr = (
            msg.value.decode("utf-8", errors="replace")[:1000]
            if isinstance(msg.value, (bytes, bytearray))
            else str(msg.value)[:1000]
        )
        logger.error("[JOB POISON PILL] offset=%s on %s: %s; routing to DLQ.", msg.offset, tp, decode_err)
        dlq_ok = await send_job_to_dlq(
            dlq_producer, source_topic, {"job_id": "poison_pill", "raw_payload": raw_repr}, decode_err or "Malformed payload"
        )
        record_worker_batch_duration("job_worker", time.monotonic() - t0)
        if not dlq_ok:
            record_worker_message("job_worker", "blocked")
            return MessageOutcome.BLOCKED
        record_worker_dlq_message("job_worker", "poison_pill")
        record_worker_message("job_worker", "dlq")
        try:
            await consumer.commit({tp: msg.offset + 1})
        except Exception as commit_exc:  # noqa: BLE001
            logger.warning("Kafka commit failed (rebalance or transient error) for offset %s: %s", msg.offset, commit_exc)
        return MessageOutcome.DLQ_COMMITTED

    job_id = payload.get("job_id", "unknown")
    tenant_id = payload.get("tenant_id")
    last_error = "Unknown async job error"
    last_exc: Exception | None = None

    with bind_message_trace_context(
        msg_headers,
        payload=payload,
        span_name="job_worker.process_message",
        attributes={
            "job.id": str(job_id),
            "job.type": str(payload.get("job_type") or ""),
            "kafka.topic": str(source_topic),
        },
        tenant_id=str(tenant_id) if tenant_id else None,
        tracer_name="aml.job_worker",
    ):
        for attempt in range(1, MAX_RETRY_ATTEMPTS + 1):
            try:
                await execute_async_job(payload)
                try:
                    await consumer.commit({tp: msg.offset + 1})
                except Exception as commit_exc:  # noqa: BLE001
                    logger.warning("Kafka commit failed (rebalance or transient error) for offset %s: %s", msg.offset, commit_exc)
                record_worker_batch_duration("job_worker", time.monotonic() - t0)
                record_worker_message("job_worker", "committed")
                return MessageOutcome.COMMITTED
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                last_error = f"{type(exc).__name__}: {exc}"
                logger.warning(
                    "[JOB RETRY %d/%d] job=%s failed: %s",
                    attempt,
                    MAX_RETRY_ATTEMPTS,
                    job_id,
                    last_error,
                )
                if attempt < MAX_RETRY_ATTEMPTS:
                    from services.http_client import full_jitter_backoff

                    await asyncio.sleep(full_jitter_backoff(0.5, attempt - 1, cap=10.0))

        logger.error("[JOB PERMANENT FAILURE] job=%s after %d attempts; routing to DLQ.", job_id, MAX_RETRY_ATTEMPTS)
        if last_exc is not None:
            capture_exception_safe(
                last_exc,
                service="aml-job-worker",
                context={"job_id": str(job_id), "topic": str(source_topic)},
            )
        dlq_ok = await send_job_to_dlq(dlq_producer, source_topic, payload, last_error)
        record_worker_batch_duration("job_worker", time.monotonic() - t0)
        if not dlq_ok:
            logger.critical(
                "[ZERO-LOSS GUARD] Refusing to commit offset %s on %s for job=%s: both execution and DLQ failed.",
                msg.offset,
                tp,
                job_id,
            )
            record_worker_message("job_worker", "blocked")
            return MessageOutcome.BLOCKED

        record_worker_dlq_message("job_worker", "max_retries_exceeded")
        record_worker_message("job_worker", "dlq")
        if tenant_id and job_id != "unknown":
            try:
                await fail_async_job_repo(
                    tenant_id=str(tenant_id),
                    job_id=uuid.UUID(str(job_id)),
                    error_message=last_error,
                    dead_lettered=True,
                    increment_retry=False,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("Could not update DEAD_LETTERED status for job=%s: %s", job_id, exc)

        try:
            await consumer.commit({tp: msg.offset + 1})
        except Exception as commit_exc:  # noqa: BLE001
            logger.warning("Kafka commit failed (rebalance or transient error) for offset %s: %s", msg.offset, commit_exc)
        return MessageOutcome.DLQ_COMMITTED


async def process_job_message(msg, tp, dlq_producer, consumer) -> bool:
    """Backward-compatible boolean wrapper returning True iff job executed & committed."""
    outcome = await process_job_message_with_outcome(msg, tp, dlq_producer, consumer)
    return outcome == MessageOutcome.COMMITTED


async def process_job_partition_batch(batch: dict, dlq_producer, consumer) -> dict[str, int]:
    counts = {"committed": 0, "dlq": 0, "blocked": 0}
    for tp, messages in (batch or {}).items():
        for msg in messages:
            outcome = await process_job_message_with_outcome(msg, tp, dlq_producer, consumer)
            if outcome == MessageOutcome.COMMITTED:
                counts["committed"] += 1
            elif outcome == MessageOutcome.DLQ_COMMITTED:
                counts["dlq"] += 1
            else:
                counts["blocked"] += 1
                if hasattr(consumer, "seek"):
                    consumer.seek(tp, msg.offset)
                break
    return counts


async def main() -> None:

    setup_json_logging(service_name="aml-job-worker")
    logger.info("Starting AML Async Export & Notification Job Worker...")
    from observability.error_tracking import flush_error_tracking, init_error_tracking
    from observability.tracing import init_tracer, shutdown_tracer
    from services.compute_executor import shutdown_compute_executors
    from services.http_client import close_http_client
    from services.redpanda import build_kafka_security_kwargs
    from services.vault_loader import VaultSecretsLoader

    if "pytest" not in sys.modules and not os.getenv("PYTEST_CURRENT_TEST"):
        with contextlib.suppress(Exception):
            init_tracer(service_name="aml-job-worker")
    init_error_tracking("aml-job-worker")

    await VaultSecretsLoader.bootstrap()
    await init_db_pool()

    from services.worker_health import (
        clear_worker_ready,
        install_shutdown_signal_handlers,
        mark_worker_ready,
        start_worker_metrics_server,
        touch_heartbeat,
    )

    metrics_srv = start_worker_metrics_server("job_worker")

    heartbeat_path = os.getenv(
        "WORKER_HEARTBEAT_FILE",
        os.path.join(tempfile.gettempdir(), "job_worker.hb"),
    )
    ready_path = os.getenv(
        "WORKER_READY_FILE",
        os.path.join(tempfile.gettempdir(), "job_worker.ready"),
    )
    shutdown_event = asyncio.Event()
    install_shutdown_signal_handlers(
        shutdown_event,
        ready_path=ready_path,
        worker_logger=logger,
        worker_name="job_worker",
    )

    consumer = None
    dlq_producer = None
    kafka_sec = build_kafka_security_kwargs()
    try:
        from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

        consumer = AIOKafkaConsumer(
            JOBS_EXPORTS_TOPIC,
            JOBS_NOTIFICATIONS_TOPIC,
            bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
            group_id=CONSUMER_GROUP_ID,
            auto_offset_reset="earliest",
            enable_auto_commit=False,
            value_deserializer=None,
            max_poll_interval_ms=300_000,
            request_timeout_ms=10_000,
            **kafka_sec,
        )
        dlq_producer = AIOKafkaProducer(
            bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
            acks="all",
            request_timeout_ms=10_000,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            key_serializer=lambda k: k.encode("utf-8") if isinstance(k, str) else k,
            **kafka_sec,
        )
        await asyncio.wait_for(consumer.start(), timeout=15.0)
        await asyncio.wait_for(dlq_producer.start(), timeout=15.0)
        await asyncio.to_thread(touch_heartbeat, heartbeat_path)
        await asyncio.to_thread(mark_worker_ready, ready_path)
        logger.info(
            "Connected job worker to topics [%s, %s] at %s",
            JOBS_EXPORTS_TOPIC,
            JOBS_NOTIFICATIONS_TOPIC,
            KAFKA_BOOTSTRAP_SERVERS,
        )

        while not shutdown_event.is_set():
            await asyncio.to_thread(touch_heartbeat, heartbeat_path)
            try:
                batch = await asyncio.wait_for(
                    consumer.getmany(timeout_ms=500, max_records=20),
                    timeout=2.0,
                )
            except TimeoutError:
                continue
            await process_job_partition_batch(batch or {}, dlq_producer, consumer)
    except Exception as e:
        if getattr(settings, "is_hardened", settings.is_production):
            logger.critical("CRITICAL: Async job worker failed in hardened environment: %s", e)
            raise
        logger.warning("Async job worker Kafka init failed (offline dev mode): %s", e)
    finally:
        clear_worker_ready(ready_path)
        if consumer is not None:
            try:
                await consumer.stop()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Job worker consumer stop warning: %s", exc)
        if dlq_producer is not None:
            try:
                await dlq_producer.stop()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Job worker DLQ producer stop warning: %s", exc)
        shutdown_compute_executors(wait=False)
        if metrics_srv is not None:
            metrics_srv.stop()
        for closer in (close_http_client, close_db_pool, VaultSecretsLoader.shutdown):
            try:
                await closer()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Shutdown hook warning: %s", exc)
        shutdown_tracer()
        flush_error_tracking()
        logger.info("AML Async Job Worker stopped cleanly.")


if __name__ == "__main__":
    asyncio.run(main())

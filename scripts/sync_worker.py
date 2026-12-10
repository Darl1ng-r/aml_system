"""
AML Graph Sync Worker — Redpanda (Kafka) Consumer
===================================================
Consumes scored transaction events from the aml.transactions.scored topic
and writes Account nodes + TRANSFERS_TO edges into Neo4j in real-time.

Architecture:
  FastAPI (producer) ──► Redpanda topic ──► This worker (consumer) ──► Neo4j

Reliability guarantees:
  - Consumer group: aml-graph-sync-group (auto-rebalances on replica scale-out)
  - Manual offset commit AFTER Neo4j write succeeds (at-least-once delivery)
  - Failed messages retried up to MAX_RETRY_ATTEMPTS with exponential backoff
  - After MAX_RETRY_ATTEMPTS, payload written to a Dead Letter Queue (DLQ)
    topic: aml.transactions.dlq — for manual inspection and replay
  - Graceful shutdown via asyncio.Event

Fallback:
  If Redpanda is unreachable at startup, automatically falls back to the
  PostgreSQL polling fallback (run_postgres_poll_fallback) until Kafka
  becomes available on the next worker restart.
"""

import asyncio
import contextlib
import json
import logging
import os
import sys
import time
from datetime import UTC, datetime

# Add parent directory to sys.path so we can import project modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import KAFKA_BOOTSTRAP_SERVERS, TRANSACTIONS_TOPIC
from database.neo4j_db import get_async_neo4j_driver

# Use structured JSON logging if available; fall back to basic
try:
    from observability.logging import setup_json_logging
    setup_json_logging()
except ImportError:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("sync_worker")


# ── OpenTelemetry helpers ──────────────────────────────────────────────────────
def _extract_trace_context(headers):
    """Extract W3C trace context from Kafka message headers."""
    try:
        from opentelemetry.propagate import extract
        carrier = {}
        if headers:
            for key, value in headers:
                carrier[key] = value.decode("utf-8") if isinstance(value, bytes) else value
        return extract(carrier)
    except (ImportError, UnicodeDecodeError, ValueError, TypeError, KeyError, AttributeError):
        return None


def _get_tracer():
    try:
        from observability.tracing import get_tracer
        return get_tracer("sync_worker")
    except ImportError:
        return None

# ── Constants ──────────────────────────────────────────────────────────────────
CONSUMER_GROUP_ID = "aml-graph-sync-group"
DLQ_TOPIC = "aml.transactions.dlq"
MAX_RETRY_ATTEMPTS = 3
POLL_INTERVAL_MS = 100          # consumer poll timeout
POSTGRES_POLL_INTERVAL_S = 5    # fallback PostgreSQL polling interval
POSTGRES_POLL_LIMIT = 200       # max rows per poll cycle


# ── Neo4j graph write ──────────────────────────────────────────────────────────
async def sync_transaction_to_neo4j(tx_payload: dict, neo4j_driver) -> bool:
    """
    Upserts Account nodes and a TRANSFERS_TO relationship edge into Neo4j.

    Uses MERGE so the operation is idempotent — re-processing the same
    transaction_id (e.g. on consumer restart) is safe and produces no duplicates.
    """
    tx_id = tx_payload.get("transaction_id")
    sender_id = tx_payload.get("sender_id")
    sender_acc = tx_payload.get("sender_account")
    receiver_id = tx_payload.get("receiver_id")
    receiver_acc = tx_payload.get("receiver_account")
    amount = float(tx_payload.get("amount", 0.0))
    amount_base_usd = float(tx_payload.get("amount_base_usd", amount))
    status = tx_payload.get("status", "UNKNOWN")
    currency = tx_payload.get("currency", "USD")
    timestamp_str = tx_payload.get("timestamp", "")
    tenant_id = tx_payload.get("tenant_id")

    # Parse timestamp strictly in UTC -> epoch int for Neo4j (prevents local container TZ drift, V-08)
    try:
        ts = str(timestamp_str).strip()
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
        epoch = int(dt.timestamp())
    except (ValueError, TypeError, OverflowError):
        epoch = int(datetime.now(UTC).timestamp())

    # MERGE on transaction_id guarantees idempotency with tenant isolation (B4)
    query = """
    MERGE (s:Account {id: $sender_id})
      ON CREATE SET s.account_number = $sender_acc,
                    s.tenant_id      = $tenant_id,
                    s.created_at     = timestamp()
      ON MATCH  SET s.account_number = $sender_acc,
                    s.tenant_id      = coalesce(s.tenant_id, $tenant_id)

    MERGE (r:Account {id: $receiver_id})
      ON CREATE SET r.account_number = $receiver_acc,
                    r.tenant_id      = $tenant_id,
                    r.created_at     = timestamp()
      ON MATCH  SET r.account_number = $receiver_acc,
                    r.tenant_id      = coalesce(r.tenant_id, $tenant_id)

    MERGE (s)-[t:TRANSFERS_TO {transaction_id: $tx_id}]->(r)
      ON CREATE SET t.amount          = $amount,
                    t.amount_base_usd = $amount_base_usd,
                    t.currency        = $currency,
                    t.status          = $status,
                    t.tenant_id       = $tenant_id,
                    t.timestamp       = $epoch
      ON MATCH  SET t.status          = $status,
                    t.amount_base_usd = coalesce(t.amount_base_usd, $amount_base_usd),
                    t.tenant_id       = coalesce(t.tenant_id, $tenant_id)
    """

    try:
        async with neo4j_driver.session() as session:
            await session.run(
                query,
                sender_id=sender_id,
                sender_acc=sender_acc,
                receiver_id=receiver_id,
                receiver_acc=receiver_acc,
                tx_id=tx_id,
                amount=amount,
                amount_base_usd=amount_base_usd,
                currency=currency,
                status=status,
                tenant_id=str(tenant_id) if tenant_id else None,
                epoch=epoch,
            )
        logger.info(
            f"[Neo4j] Wrote edge: {sender_acc} --[${amount:.2f}]--> {receiver_acc} "
            f"(tx={tx_id}, status={status}, tenant={tenant_id})"
        )
        # Broadcast real-time graph update event with tenant isolation (B3 & B4)
        try:
            from routers.metrics import ws_manager
            t_id = str(tenant_id) if tenant_id else None
            await ws_manager.broadcast({
                "event": "GRAPH_SYNCED",
                "tenant_id": t_id,
                "transaction_id": tx_id,
                "sender_account": sender_acc,
                "receiver_account": receiver_acc,
                "amount": amount
            }, target_tenant_id=t_id)
        except Exception as ws_err:  # noqa: BLE001
            logger.debug("WebSocket GRAPH_SYNCED broadcast skipped: %s", ws_err)
        return True
    except Exception:
        logger.exception(f"[Neo4j] Write failed for tx {tx_id}")
        return False


# ── Dead Letter Queue ──────────────────────────────────────────────────────────
async def send_to_dlq(producer, payload: dict, error: str) -> bool:
    """Publishes a failed message to the DLQ topic for manual replay. Returns True only when broker confirmed."""
    dlq_payload = {
        "original_payload": payload,
        "error": str(error),
        "failed_at": datetime.now(UTC).isoformat(),
        "source_topic": TRANSACTIONS_TOPIC,
    }
    try:
        await producer.send_and_wait(
            topic=DLQ_TOPIC,
            key=payload.get("transaction_id", "unknown"),
            value=dlq_payload,
        )
        logger.warning(
            f"[DLQ] Sent tx {payload.get('transaction_id')} to {DLQ_TOPIC}. Error: {error}"
        )
        return True
    except Exception:
        logger.exception(f"[DLQ] Failed to write to DLQ. Original error: {error}")
        return False


async def _execute_sync_attempt(tx_payload: dict, neo4j_driver, tracer, trace_ctx, tx_id: str, attempt: int) -> bool:
    if tracer and trace_ctx:
        with tracer.start_as_current_span(
            "sync_to_neo4j",
            context=trace_ctx,
            attributes={"tx.id": tx_id, "retry.attempt": attempt},
        ):
            return await sync_transaction_to_neo4j(tx_payload, neo4j_driver)
    return await sync_transaction_to_neo4j(tx_payload, neo4j_driver)


async def _sync_with_retries(tx_payload: dict, neo4j_driver, tracer, trace_ctx) -> tuple[bool, str | None]:
    tx_id = tx_payload.get("transaction_id", "unknown")
    last_error = None
    for attempt in range(1, MAX_RETRY_ATTEMPTS + 1):
        success = await _execute_sync_attempt(tx_payload, neo4j_driver, tracer, trace_ctx, tx_id, attempt)
        if success:
            return True, None
        last_error = f"Neo4j write failed on attempt {attempt}"
        if attempt < MAX_RETRY_ATTEMPTS:
            from services.http_client import full_jitter_backoff
            backoff = full_jitter_backoff(0.5, attempt - 1, cap=10.0)
            logger.warning(
                "[Retry %d/%d] tx=%s — retrying in %.2fs",
                attempt,
                MAX_RETRY_ATTEMPTS,
                tx_id,
                backoff,
            )
            await asyncio.sleep(backoff)
    return False, last_error


from enum import StrEnum


class MessageOutcome(StrEnum):
    COMMITTED = "COMMITTED"
    DLQ_COMMITTED = "DLQ_COMMITTED"
    BLOCKED = "BLOCKED"


def _decode_sync_payload(raw_value) -> tuple[dict | None, str | None]:
    if isinstance(raw_value, dict):
        return raw_value, None
    try:
        text = raw_value.decode("utf-8") if isinstance(raw_value, (bytes, bytearray)) else str(raw_value)
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            return None, f"Expected JSON object payload, got {type(parsed).__name__}"
        return parsed, None
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        return None, f"Malformed JSON poison-pill payload: {type(exc).__name__}: {exc}"


async def _process_single_message_with_outcome(msg, tp, neo4j_driver, dlq_producer, consumer) -> MessageOutcome:
    from observability.prometheus import (
        record_worker_batch_duration,
        record_worker_dlq_message,
        record_worker_message,
    )
    from observability.tracing import bind_message_trace_context

    t0 = time.monotonic()
    tx_payload, decode_err = _decode_sync_payload(msg.value)
    if decode_err or tx_payload is None:
        raw_repr = (
            msg.value.decode("utf-8", errors="replace")[:1000]
            if isinstance(msg.value, (bytes, bytearray))
            else str(msg.value)[:1000]
        )
        logger.error("[SYNC POISON PILL] offset=%s on %s: %s; routing to DLQ.", msg.offset, tp, decode_err)
        dlq_ok = await send_to_dlq(
            dlq_producer, {"transaction_id": "poison_pill", "raw_payload": raw_repr}, decode_err or "Malformed payload"
        )
        record_worker_batch_duration("sync_worker", time.monotonic() - t0)
        if not dlq_ok:
            record_worker_message("sync_worker", "blocked")
            return MessageOutcome.BLOCKED
        record_worker_dlq_message("sync_worker", "poison_pill")
        record_worker_message("sync_worker", "dlq")
        await consumer.commit({tp: msg.offset + 1})
        return MessageOutcome.DLQ_COMMITTED

    tx_id = tx_payload.get("transaction_id", "unknown")
    msg_headers = getattr(msg, "headers", None)
    trace_ctx = _extract_trace_context(msg_headers)
    tracer = _get_tracer()

    with bind_message_trace_context(
        msg_headers,
        payload=tx_payload,
        span_name="sync_worker.process_message",
        attributes={"tx.id": str(tx_id)},
        tenant_id=tx_payload.get("tenant_id"),
        tracer_name="aml.sync_worker",
    ):
        success, last_error = await _sync_with_retries(tx_payload, neo4j_driver, tracer, trace_ctx)
        record_worker_batch_duration("sync_worker", time.monotonic() - t0)
        if not success:
            logger.error(
                f"[PERMANENT FAILURE] tx={tx_id} after "
                f"{MAX_RETRY_ATTEMPTS} attempts. Routing to DLQ."
            )
            dlq_ok = await send_to_dlq(dlq_producer, tx_payload, last_error or "Unknown failure")
            if not dlq_ok:
                # T-02: Never commit offset if BOTH Neo4j and DLQ failed — guarantee zero silent message loss!
                logger.critical(
                    f"[ZERO-LOSS GUARD] Refusing to commit offset {msg.offset} on {tp} for tx={tx_id}: "
                    f"both Neo4j write and DLQ delivery failed."
                )
                record_worker_message("sync_worker", "blocked")
                return MessageOutcome.BLOCKED
            record_worker_dlq_message("sync_worker", "max_retries_exceeded")
            record_worker_message("sync_worker", "dlq")
            await consumer.commit({tp: msg.offset + 1})
            return MessageOutcome.DLQ_COMMITTED

        record_worker_message("sync_worker", "committed")
        await consumer.commit({tp: msg.offset + 1})
        return MessageOutcome.COMMITTED


async def _process_single_message(msg, tp, neo4j_driver, dlq_producer, consumer) -> bool:
    outcome = await _process_single_message_with_outcome(msg, tp, neo4j_driver, dlq_producer, consumer)
    return outcome == MessageOutcome.COMMITTED


async def _poll_next_batch(consumer) -> dict | None:
    try:
        return await asyncio.wait_for(
            consumer.getmany(timeout_ms=POLL_INTERVAL_MS, max_records=50),
            timeout=2.0,
        )
    except TimeoutError:
        return None
    except Exception:
        logger.exception("Consumer poll error. Sleeping 2s...")
        await asyncio.sleep(2)
        return None


async def _process_batch(batch: dict, neo4j_driver, dlq_producer, consumer) -> tuple[int, int]:
    processed = 0
    failed = 0
    for tp, messages in batch.items():
        for msg in messages:
            outcome = await _process_single_message_with_outcome(msg, tp, neo4j_driver, dlq_producer, consumer)
            if outcome == MessageOutcome.COMMITTED:
                processed += 1
            elif outcome == MessageOutcome.DLQ_COMMITTED:
                failed += 1
            else:
                failed += 1
                if hasattr(consumer, "seek"):
                    consumer.seek(tp, msg.offset)
                break
    return processed, failed


# ── Main Redpanda consumer loop ────────────────────────────────────────────────
async def run_kafka_consumer(neo4j_driver, shutdown_event: asyncio.Event):
    """
    Runs the AIOKafkaConsumer event loop.

    - Subscribes to TRANSACTIONS_TOPIC
    - Manually commits offsets AFTER confirmed Neo4j write
    - Retries up to MAX_RETRY_ATTEMPTS on Neo4j failure
    - Routes unrecoverable messages to the DLQ
    - Exits cleanly when shutdown_event is set
    """
    from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

    from services.redpanda import build_kafka_security_kwargs

    logger.info(
        "Starting Redpanda consumer | topic=%s | group=%s | brokers=%s",
        TRANSACTIONS_TOPIC,
        CONSUMER_GROUP_ID,
        KAFKA_BOOTSTRAP_SERVERS,
    )

    kafka_sec = build_kafka_security_kwargs()
    consumer = AIOKafkaConsumer(
        TRANSACTIONS_TOPIC,
        bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
        group_id=CONSUMER_GROUP_ID,
        auto_offset_reset="earliest",
        enable_auto_commit=False,       # manual commit for at-least-once delivery
        value_deserializer=None,        # decoded per-message so poison pills route to DLQ instead of CrashLooping
        key_deserializer=lambda b: b.decode("utf-8") if b else None,
        session_timeout_ms=30_000,
        heartbeat_interval_ms=10_000,
        max_poll_interval_ms=300_000,   # allow slow Neo4j writes without rebalance
        fetch_max_bytes=10 * 1024 * 1024,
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

    try:
        await asyncio.wait_for(consumer.start(), timeout=15.0)
        await asyncio.wait_for(dlq_producer.start(), timeout=15.0)
        logger.info("Redpanda consumer started successfully.")

        processed = 0
        failed = 0

        while not shutdown_event.is_set():
            batch = await _poll_next_batch(consumer)
            if not batch:
                continue

            p, f = await _process_batch(batch, neo4j_driver, dlq_producer, consumer)
            processed += p
            failed += f

            if processed % 100 == 0 and processed > 0:
                logger.info(
                    f"[Stats] Processed: {processed} | DLQ'd: {failed}"
                )

    except asyncio.CancelledError:
        logger.info("Consumer task cancelled — shutting down.")
        raise
    except Exception:
        logger.exception("Consumer loop fatal error")
        raise
    finally:
        logger.info("Stopping consumer and DLQ producer...")
        try:
            await consumer.stop()
        except Exception as stop_err:  # noqa: BLE001
            logger.debug("Kafka consumer stop warning: %s", stop_err)
        try:
            await dlq_producer.stop()
        except Exception as stop_err:  # noqa: BLE001
            logger.debug("DLQ producer stop warning: %s", stop_err)
        logger.info("Redpanda consumer stopped cleanly.")


# ── PostgreSQL polling fallback ────────────────────────────────────────────────
async def run_postgres_poll_fallback(neo4j_driver, shutdown_event: asyncio.Event):
    """
    Fallback: polls PostgreSQL for recently completed transactions that have
    not yet been synced to Neo4j.

    Uses a `neo4j_synced` boolean column on the transactions table (added by
    the migration below) to track sync state without an in-memory set.
    This survives worker restarts — any unsynced transactions are picked up
    automatically on next start.
    """
    logger.info("Starting PostgreSQL polling fallback worker (Redpanda unavailable).")

    from database.postgres import get_db_pool

    pool = await get_db_pool()
    if pool is None:
        raise RuntimeError("PostgreSQL connection pool is not initialised.")
    # Add neo4j_synced column if it doesn't exist
    try:
        async with pool.acquire(timeout=5.0) as conn:
            await conn.execute(
                "ALTER TABLE transactions ADD COLUMN IF NOT EXISTS neo4j_synced BOOLEAN DEFAULT FALSE;"
            )
        logger.info("PostgreSQL migration: neo4j_synced column ready.")
    except Exception as e:  # noqa: BLE001
        logger.warning("Could not apply neo4j_synced migration: %s", e)

    while not shutdown_event.is_set():
        try:
            async with pool.acquire(timeout=5.0) as conn:
                rows = await conn.fetch(
                    """
                    SELECT t.id, t.tenant_id, t.sender_account_id, s.account_number AS sender_acc,
                           t.receiver_account_id, r.account_number AS receiver_acc,
                           t.amount, t.currency, t.status, t.timestamp
                    FROM transactions t
                    JOIN accounts s ON t.sender_account_id = s.id
                    JOIN accounts r ON t.receiver_account_id = r.id
                    WHERE t.neo4j_synced = FALSE
                    ORDER BY t.timestamp ASC
                    LIMIT $1;
                    """,
                    POSTGRES_POLL_LIMIT,
                )

                synced_ids = []
                for row in rows:
                    tx_id = str(row["id"])
                    payload = {
                        "transaction_id": tx_id,
                        "tenant_id": str(row["tenant_id"]) if row.get("tenant_id") else None,
                        "sender_id": str(row["sender_account_id"]),
                        "sender_account": row["sender_acc"],
                        "receiver_id": str(row["receiver_account_id"]),
                        "receiver_account": row["receiver_acc"],
                        "amount": float(row["amount"]),
                        "currency": row["currency"] or "USD",
                        "status": row["status"],
                        "timestamp": row["timestamp"].isoformat(),
                    }
                    success = await sync_transaction_to_neo4j(payload, neo4j_driver)
                    if success:
                        synced_ids.append(tx_id)

                # Bulk-mark as synced in one UPDATE
                if synced_ids:
                    await conn.execute(
                        "UPDATE transactions SET neo4j_synced = TRUE WHERE id = ANY($1::uuid[]);",
                        synced_ids,
                    )
                    logger.info(f"[Postgres Fallback] Synced {len(synced_ids)} transactions to Neo4j.")

        except Exception:
            logger.exception("PostgreSQL polling error")

        await asyncio.sleep(POSTGRES_POLL_INTERVAL_S)


# ── Entry point ────────────────────────────────────────────────────────────────
async def main(shutdown_event: asyncio.Event | None = None):
    """
    Main entry point for the sync worker.

    1. Registers SIGTERM/SIGINT graceful shutdown handlers when standalone.
    2. Waits for Neo4j to be ready and writes `/tmp/sync_worker.{hb,ready}` probe markers.
    3. Attempts to connect to Redpanda and run the Kafka consumer.
    4. If Redpanda is unavailable, falls back to PostgreSQL polling.
    """
    import tempfile

    from services.worker_health import (
        clear_worker_ready,
        install_shutdown_signal_handlers,
        mark_worker_ready,
        start_worker_metrics_server,
        touch_heartbeat,
    )

    standalone = shutdown_event is None
    if shutdown_event is None:
        shutdown_event = asyncio.Event()

    metrics_srv = None
    if standalone:
        with contextlib.suppress(Exception):
            from observability.logging import setup_json_logging as _setup_log

            _setup_log(service_name="aml-sync-worker")
        if "pytest" not in sys.modules and not os.getenv("PYTEST_CURRENT_TEST"):
            with contextlib.suppress(Exception):
                from observability.tracing import init_tracer

                init_tracer(service_name="aml-sync-worker")
        with contextlib.suppress(Exception):
            from observability.error_tracking import init_error_tracking

            init_error_tracking("aml-sync-worker")
        metrics_srv = start_worker_metrics_server("sync_worker")

    heartbeat_path = os.getenv(
        "WORKER_HEARTBEAT_FILE",
        os.path.join(tempfile.gettempdir(), "sync_worker.hb"),
    )
    ready_path = os.getenv(
        "WORKER_READY_FILE",
        os.path.join(tempfile.gettempdir(), "sync_worker.ready"),
    )
    if standalone:
        install_shutdown_signal_handlers(
            shutdown_event,
            ready_path=ready_path,
            worker_logger=logger,
            worker_name="sync_worker",
        )

    logger.info("Initializing AML Graph Sync Worker...")
    await asyncio.sleep(3)  # give databases time to be ready on startup

    # Connect to Neo4j
    from services.http_client import full_jitter_backoff
    from services.redpanda import build_kafka_security_kwargs
    from services.vault_loader import VaultSecretsLoader

    if os.getenv("VAULT_ADDR", "").strip() and not os.getenv("PYTEST_CURRENT_TEST"):
        await VaultSecretsLoader.bootstrap()

    try:
        neo4j_driver = await get_async_neo4j_driver()
        logger.info("Neo4j connection established.")
    except Exception:
        logger.exception("Cannot connect to Neo4j — worker cannot start")
        clear_worker_ready(ready_path)
        return

    async def _hb_loop() -> None:
        while not shutdown_event.is_set():
            await asyncio.to_thread(touch_heartbeat, heartbeat_path)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(shutdown_event.wait(), timeout=15.0)

    # Probe Redpanda availability before committing to the consumer
    use_kafka = False
    try:
        from aiokafka import AIOKafkaConsumer
        probe = AIOKafkaConsumer(
            bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
            group_id="aml-probe",
            request_timeout_ms=5_000,
            **build_kafka_security_kwargs(),
        )
        await asyncio.wait_for(probe.start(), timeout=5.0)
        await probe.stop()
        use_kafka = True
        logger.info("Redpanda is reachable — using Kafka consumer.")
    except Exception as e:  # noqa: BLE001
        logger.warning("Redpanda unreachable (%s). Falling back to PostgreSQL polling sync.", e)

    await asyncio.to_thread(touch_heartbeat, heartbeat_path)
    await asyncio.to_thread(mark_worker_ready, ready_path)
    hb_task = asyncio.create_task(_hb_loop())
    attempt = 0
    try:
        if use_kafka:
            while not shutdown_event.is_set():
                try:
                    await run_kafka_consumer(neo4j_driver, shutdown_event)
                    break
                except Exception:
                    delay = full_jitter_backoff(2.0, attempt, cap=30.0)
                    attempt += 1
                    logger.exception("Redpanda consumer crashed. Reconnecting in %.1fs...", delay)
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(shutdown_event.wait(), timeout=delay)
        else:
            while not shutdown_event.is_set():
                try:
                    await run_postgres_poll_fallback(neo4j_driver, shutdown_event)
                    break
                except Exception:
                    delay = full_jitter_backoff(2.0, attempt, cap=30.0)
                    attempt += 1
                    logger.exception("PostgreSQL polling worker crashed. Reconnecting in %.1fs...", delay)
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(shutdown_event.wait(), timeout=delay)
    finally:
        clear_worker_ready(ready_path)
        shutdown_event.set()
        hb_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await hb_task
        if standalone:
            if metrics_srv is not None:
                metrics_srv.stop()
            with contextlib.suppress(Exception):
                await VaultSecretsLoader.shutdown()
            with contextlib.suppress(Exception):
                from observability.tracing import shutdown_tracer

                shutdown_tracer()
            with contextlib.suppress(Exception):
                from observability.error_tracking import flush_error_tracking

                flush_error_tracking()
            logger.info("AML Graph Sync Worker exited cleanly.")


if __name__ == "__main__":
    asyncio.run(main())

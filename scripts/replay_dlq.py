#!/usr/bin/env python3
"""
Bounded, Allowlisted Dead-Letter Queue (DLQ) Replay CLI (Section 6: Scalability)
================================================================================
Safely replays poisoned/transiently failed Redpanda DLQ messages back to their
canonical source topic with strict allowlist validation, bounded `--max-messages`,
optional `--tenant-id` filter, and default `--dry-run` safety preview.

Usage:
    ./.venv/bin/python scripts/replay_dlq.py --dlq-topic aml.jobs.exports.dlq --dry-run
    ./.venv/bin/python scripts/replay_dlq.py --dlq-topic aml.transactions.raw.dlq --max-messages 50 --execute
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from typing import Any

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

logger = logging.getLogger("aml.dlq_replay")

ALLOWED_DLQ_REPLAY_MAP: dict[str, str] = {
    "aml.transactions.raw.dlq": "aml.transactions.raw",
    "aml.transactions.dlq": "aml.transactions.scored",
    "aml.jobs.exports.dlq": "aml.jobs.exports",
    "aml.jobs.notifications.dlq": "aml.jobs.notifications",
}


def validate_replay_pair(dlq_topic: str, target_topic: str | None = None) -> tuple[str, str]:
    """Validates that `dlq_topic` is an allowlisted DLQ and resolves/checks its canonical target topic."""
    clean_dlq = str(dlq_topic or "").strip()
    if clean_dlq not in ALLOWED_DLQ_REPLAY_MAP:
        raise ValueError(
            f"Unsupported DLQ topic {clean_dlq!r}. Allowed: {sorted(ALLOWED_DLQ_REPLAY_MAP.keys())}"
        )
    expected_target = ALLOWED_DLQ_REPLAY_MAP[clean_dlq]
    clean_target = str(target_topic or expected_target).strip()
    if clean_target != expected_target:
        raise ValueError(
            f"Refusing cross-topic replay from {clean_dlq!r} to {clean_target!r} (expected {expected_target!r})."
        )
    return clean_dlq, clean_target


def extract_message_tenant(raw_value: bytes | str | None) -> str | None:
    if not raw_value:
        return None
    try:
        text = raw_value.decode("utf-8") if isinstance(raw_value, (bytes, bytearray)) else str(raw_value)
        data = json.loads(text)
        if isinstance(data, dict):
            tid = data.get("tenant_id") or (data.get("payload") or {}).get("tenant_id")
            return str(tid) if tid else None
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, AttributeError):
        return None
    return None


async def replay_dlq_messages(
    *,
    dlq_topic: str,
    target_topic: str | None = None,
    max_messages: int = 100,
    tenant_id: str | None = None,
    dry_run: bool = True,
    timeout_ms: int = 3000,
) -> dict[str, Any]:
    """Consumes up to `max_messages` from `dlq_topic` and replays matching records to `target_topic`."""
    from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

    from config import KAFKA_BOOTSTRAP_SERVERS
    from services.redpanda import build_kafka_security_kwargs

    src, dst = validate_replay_pair(dlq_topic, target_topic)
    limit = max(1, min(10_000, int(max_messages)))
    sec_kwargs = build_kafka_security_kwargs()

    consumer = AIOKafkaConsumer(
        src,
        bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
        group_id=f"aml-dlq-replay-{src.replace('.', '-')}",
        enable_auto_commit=False,
        auto_offset_reset="earliest",
        **sec_kwargs,
    )
    producer = AIOKafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
        enable_idempotence=True,
        acks="all",
        **sec_kwargs,
    ) if not dry_run else None

    inspected = 0
    replayed = 0
    skipped_tenant = 0

    await consumer.start()
    if producer is not None:
        await producer.start()
    try:
        batches = await consumer.getmany(timeout_ms=timeout_ms, max_records=limit)
        for records in batches.values():
            for msg in records:
                if inspected >= limit:
                    break
                inspected += 1
                msg_tenant = extract_message_tenant(msg.value)
                if tenant_id and msg_tenant != str(tenant_id):
                    skipped_tenant += 1
                    continue
                if producer is not None:
                    headers = list(msg.headers or []) + [("x-dlq-replayed-from", src.encode("utf-8"))]
                    await producer.send_and_wait(dst, value=msg.value, key=msg.key, headers=headers)
                    replayed += 1
        if producer is not None and replayed > 0:
            await consumer.commit()
    finally:
        if producer is not None:
            await producer.stop()
        await consumer.stop()

    return {
        "dlq_topic": src,
        "target_topic": dst,
        "dry_run": dry_run,
        "inspected": inspected,
        "replayed": replayed,
        "skipped_tenant": skipped_tenant,
        "tenant_filter": tenant_id,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Allowlisted Redpanda DLQ Replay Utility")
    parser.add_argument("--dlq-topic", required=True, choices=sorted(ALLOWED_DLQ_REPLAY_MAP.keys()))
    parser.add_argument("--target-topic", default=None)
    parser.add_argument("--max-messages", type=int, default=100)
    parser.add_argument("--tenant-id", default=None)
    parser.add_argument("--execute", action="store_true", help="Actually publish messages (default is dry-run)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO)
    summary = asyncio.run(
        replay_dlq_messages(
            dlq_topic=args.dlq_topic,
            target_topic=args.target_topic,
            max_messages=args.max_messages,
            tenant_id=args.tenant_id,
            dry_run=not args.execute,
        )
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

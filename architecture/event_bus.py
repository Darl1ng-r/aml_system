"""
Event-Driven Architecture: Typed Domain Event Bus & Outbox Adapter (Section 16)
===============================================================================
Bridges pure `DomainEvent` objects to:
  1. In-process fault-isolated async projection/policy subscribers (`DomainEventBus`)
  2. CloudEvents-compatible canonical envelopes (`services/event_envelope.py`)
  3. Transactional Outbox Pattern (`database/outbox.py`) via `OutboxEventPublisherAdapter`
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from domain.events import DomainEvent
from services.event_envelope import build_event_envelope, validate_event_envelope

logger = logging.getLogger("aml.architecture.event_bus")

EventSubscriber = Callable[[DomainEvent, dict[str, Any]], Awaitable[None]]


class DomainEventBus:
    """
    In-process typed Domain Event Bus with wildcard (`*`) & event-type routing,
    canonical CloudEvents envelope validation, and fault-isolated fan-out so a
    failing read-model projection never blocks primary transaction commits.
    """

    def __init__(self) -> None:
        self._subscribers: dict[str, list[EventSubscriber]] = {}

    def subscribe(self, event_type: str, handler: EventSubscriber) -> None:
        key = (event_type or "*").strip().upper()
        self._subscribers.setdefault(key, []).append(handler)

    def unsubscribe(self, event_type: str, handler: EventSubscriber) -> None:
        key = (event_type or "*").strip().upper()
        handlers = self._subscribers.get(key)
        if handlers and handler in handlers:
            handlers.remove(handler)

    async def publish(self, event: DomainEvent) -> dict[str, Any]:
        envelope = build_event_envelope(
            event_type=event.event_type,
            aggregate_type=event.aggregate_type,
            aggregate_id=event.aggregate_id,
            payload=event.payload,
            tenant_id=event.tenant_id,
            event_id=event.event_id,
            schema_version=event.schema_version,
            occurred_at=event.occurred_at,
        )
        valid, err = validate_event_envelope(envelope)
        if not valid:
            raise ValueError(f"Invalid domain event envelope: {err}")

        targets = list(self._subscribers.get(event.event_type.upper(), ())) + list(
            self._subscribers.get("*", ())
        )
        notified = 0
        failed = 0
        for subscriber in targets:
            try:
                await subscriber(event, envelope)
                notified += 1
            except Exception as exc:  # noqa: BLE001
                failed += 1
                logger.warning(
                    "Event subscriber '%s' failed for %s (isolated): %s",
                    getattr(subscriber, "__name__", repr(subscriber)),
                    event.event_type,
                    exc,
                )

        return {
            "published": True,
            "event_id": event.event_id,
            "envelope": envelope,
            "subscribers_notified": notified,
            "subscribers_failed": failed,
        }


class OutboxEventPublisherAdapter:
    """
    Hexagonal secondary adapter binding `EventPublisherPort` to BOTH the
    in-process `DomainEventBus` and PostgreSQL's durable `transactional_outbox`.
    """

    def __init__(
        self,
        *,
        event_bus: DomainEventBus | None = None,
        conn_factory: Any = None,
    ) -> None:
        self._event_bus = event_bus or DomainEventBus()
        self._conn_factory = conn_factory

    @property
    def bus(self) -> DomainEventBus:
        return self._event_bus

    async def publish(self, event: DomainEvent, *, conn: Any = None) -> dict[str, Any]:
        dispatch_res = await self._event_bus.publish(event)
        outbox_id: str | None = None
        if conn is not None:
            from database.outbox import record_outbox_event

            outbox_id = await record_outbox_event(
                conn=conn,
                aggregate_type=event.aggregate_type,
                aggregate_id=event.aggregate_id,
                event_type=event.event_type,
                payload=dispatch_res["envelope"],
                tenant_id=event.tenant_id,
                headers={"schema_version": event.schema_version, "event_id": event.event_id},
            )
        return {**dispatch_res, "outbox_event_id": outbox_id}

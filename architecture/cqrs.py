"""
CQRS (Command Query Responsibility Segregation) Buses & Handlers (Section 16)
=============================================================================
Explicitly segregates state-mutating write Commands (bound to primary
`EventStorePort` + `EventPublisherPort` + optimistic concurrency) from
side-effect-free read Queries (bound to read-replica / snapshot projections).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol, TypeVar

from architecture.ports import ClockPort, EventPublisherPort, EventStorePort, SagaStorePort
from domain.aggregates import ComplianceCaseAggregate

TCommand_contra = TypeVar("TCommand_contra", bound="Command", contravariant=True)
TQuery_contra = TypeVar("TQuery_contra", bound="Query", contravariant=True)
TResult_co = TypeVar("TResult_co", covariant=True)


@dataclass(frozen=True)
class Command:
    """Base immutable write-side intent."""

    tenant_id: str
    actor_id: str


@dataclass(frozen=True)
class Query:
    """Base immutable side-effect-free read-side intent."""

    tenant_id: str


class CommandHandler(Protocol[TCommand_contra, TResult_co]):
    async def handle(self, command: TCommand_contra) -> TResult_co: ...


class QueryHandler(Protocol[TQuery_contra, TResult_co]):
    async def handle(self, query: TQuery_contra) -> TResult_co: ...


class CommandBus:
    """Write-side mediator dispatching typed Commands to their single responsible handler."""

    def __init__(self) -> None:
        self._handlers: dict[type[Command], Any] = {}

    def register(self, command_type: type[Command], handler: Any) -> None:
        self._handlers[command_type] = handler

    async def dispatch(self, command: Command) -> Any:
        handler = self._handlers.get(type(command))
        if handler is None:
            raise LookupError(f"No CQRS CommandHandler registered for {type(command).__name__}.")
        return await handler.handle(command)


class QueryBus:
    """Read-side mediator dispatching side-effect-free Queries to projection handlers."""

    def __init__(self) -> None:
        self._handlers: dict[type[Query], Any] = {}

    def register(self, query_type: type[Query], handler: Any) -> None:
        self._handlers[query_type] = handler

    async def dispatch(self, query: Query) -> Any:
        handler = self._handlers.get(type(query))
        if handler is None:
            raise LookupError(f"No CQRS QueryHandler registered for {type(query).__name__}.")
        return await handler.handle(query)


# ── Concrete Compliance Case Event-Sourced CQRS Commands & Queries ────────────


@dataclass(frozen=True)
class RecordCaseEventCommand(Command):
    case_id: str
    event_type: str
    payload: dict[str, Any] = field(default_factory=dict)
    expected_version: int | None = None
    actor_role: str = "ANALYST"


@dataclass(frozen=True)
class ReplayCaseStateQuery(Query):
    case_id: str
    as_of: datetime | None = None
    include_events: bool = True


@dataclass(frozen=True)
class ListSagasQuery(Query):
    limit: int = 50


class RecordCaseEventHandler:
    """
    Write-side CQRS Command Handler:
      1. Loads latest snapshot + delta events to rehydrate `ComplianceCaseAggregate`
      2. Executes invariant-checked domain command on the Aggregate Root
      3. Persists uncommitted DomainEvent(s) with optimistic concurrency + Outbox
      4. Compacts an `EventSnapshot` every `snapshot_interval` versions
      5. Notifies `EventPublisherPort` subscribers
    """

    def __init__(
        self,
        *,
        event_store: EventStorePort,
        event_publisher: EventPublisherPort,
        clock: ClockPort,
        snapshot_interval: int = 5,
    ) -> None:
        self._event_store = event_store
        self._event_publisher = event_publisher
        self._clock = clock
        self._snapshot_interval = max(1, int(snapshot_interval))

    async def handle(self, command: RecordCaseEventCommand) -> dict[str, Any]:
        snapshot = await self._event_store.load_latest_snapshot(
            tenant_id=command.tenant_id,
            aggregate_type=ComplianceCaseAggregate.aggregate_type,
            aggregate_id=command.case_id,
        )
        after_ver = snapshot.version if snapshot is not None else 0
        delta_events = await self._event_store.load_events(
            tenant_id=command.tenant_id,
            aggregate_type=ComplianceCaseAggregate.aggregate_type,
            aggregate_id=command.case_id,
            after_version=after_ver,
        )
        agg = ComplianceCaseAggregate.rehydrate(
            aggregate_id=command.case_id,
            tenant_id=command.tenant_id,
            events=delta_events,
            snapshot=snapshot,
        )
        expected_ver = agg.version if command.expected_version is None else int(command.expected_version)

        emitted = agg.dispatch_event_command(
            event_type=command.event_type,
            actor_id=command.actor_id,
            payload=command.payload,
            occurred_at=self._clock.now_utc(),
        )
        # Stamp actor_role into metadata cleanly via immutable replacement
        from dataclasses import replace

        enriched = replace(emitted, metadata={**emitted.metadata, "actor_role": command.actor_role})

        persisted = await self._event_store.append_events(
            tenant_id=command.tenant_id,
            aggregate_type=ComplianceCaseAggregate.aggregate_type,
            aggregate_id=command.case_id,
            events=[enriched],
            expected_version=expected_ver,
            publish_to_outbox=True,
        )
        agg.collect_uncommitted_events()

        snapshot_saved = False
        if agg.version % self._snapshot_interval == 0:
            await self._event_store.save_snapshot(agg.to_snapshot())
            snapshot_saved = True

        for ev in persisted:
            await self._event_publisher.publish(ev)

        return {
            "event": persisted[0].to_dict(),
            "projected_state": agg.to_dict(),
            "snapshot_saved": snapshot_saved,
        }


class ReplayCaseStateHandler:
    """
    Read-side CQRS Query Handler:
      - Current state: O(1) latest `EventSnapshot` + delta events replay
      - Historical `as_of` time-travel: deterministic full stream replay up to `as_of`
    """

    def __init__(self, *, event_store: EventStorePort) -> None:
        self._event_store = event_store

    async def handle(self, query: ReplayCaseStateQuery) -> dict[str, Any]:
        used_snapshot_version: int | None = None
        if query.as_of is not None:
            events = await self._event_store.load_events(
                tenant_id=query.tenant_id,
                aggregate_type=ComplianceCaseAggregate.aggregate_type,
                aggregate_id=query.case_id,
                after_version=0,
                as_of=query.as_of,
            )
            agg = ComplianceCaseAggregate.rehydrate_at(
                aggregate_id=query.case_id,
                tenant_id=query.tenant_id,
                events=events,
                as_of=query.as_of,
            )
            all_events_out = events
        else:
            snapshot = await self._event_store.load_latest_snapshot(
                tenant_id=query.tenant_id,
                aggregate_type=ComplianceCaseAggregate.aggregate_type,
                aggregate_id=query.case_id,
            )
            if snapshot is not None:
                used_snapshot_version = snapshot.version
            delta = await self._event_store.load_events(
                tenant_id=query.tenant_id,
                aggregate_type=ComplianceCaseAggregate.aggregate_type,
                aggregate_id=query.case_id,
                after_version=snapshot.version if snapshot is not None else 0,
            )
            agg = ComplianceCaseAggregate.rehydrate(
                aggregate_id=query.case_id,
                tenant_id=query.tenant_id,
                events=delta,
                snapshot=snapshot,
            )
            all_events_out = (
                await self._event_store.load_events(
                    tenant_id=query.tenant_id,
                    aggregate_type=ComplianceCaseAggregate.aggregate_type,
                    aggregate_id=query.case_id,
                    after_version=0,
                )
                if query.include_events
                else delta
            )

        return {
            "case_id": query.case_id,
            "tenant_id": query.tenant_id,
            "as_of": query.as_of.isoformat() if query.as_of else None,
            "used_snapshot_version": used_snapshot_version,
            "projected_state": agg.to_dict(),
            "events": [e.to_dict() for e in all_events_out] if query.include_events else [],
        }


class ListSagasHandler:
    """Read-side CQRS Query Handler listing persisted Saga execution journals."""

    def __init__(self, *, saga_store: SagaStorePort) -> None:
        self._saga_store = saga_store

    async def handle(self, query: ListSagasQuery) -> list[dict[str, Any]]:
        return await self._saga_store.list_sagas(tenant_id=query.tenant_id, limit=query.limit)

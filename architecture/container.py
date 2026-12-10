"""
Dependency Injection Composition Root (`ApplicationContainer`) (Section 16)
===========================================================================
Centralizes wiring of Hexagonal Ports to Production Adapters (PostgreSQL
Event Store, Durable Saga Journal, Outbox Event Bus, System Clock, CQRS Buses)
and provides an isolated `override(...)` context manager so tests can swap any
port to zero-I/O in-memory adapters without global monkeypatching.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from architecture.cqrs import (
    CommandBus,
    ListSagasHandler,
    ListSagasQuery,
    QueryBus,
    RecordCaseEventCommand,
    RecordCaseEventHandler,
    ReplayCaseStateHandler,
    ReplayCaseStateQuery,
)
from architecture.event_bus import DomainEventBus, OutboxEventPublisherAdapter
from architecture.ports import (
    ClockPort,
    EventPublisherPort,
    EventStorePort,
    InMemoryEventPublisher,
    InMemoryEventStore,
    InMemorySagaStore,
    SagaStorePort,
    SystemClock,
)
from architecture.saga import SagaOrchestrator


class ApplicationContainer:
    """Explicit DI Composition Root wiring Hexagonal Ports -> Concrete Adapters."""

    def __init__(
        self,
        *,
        event_store: EventStorePort | None = None,
        saga_store: SagaStorePort | None = None,
        event_publisher: EventPublisherPort | None = None,
        clock: ClockPort | None = None,
        snapshot_interval: int = 5,
    ) -> None:
        self._event_store: EventStorePort | None = event_store
        self._saga_store: SagaStorePort | None = saga_store
        self._event_bus = DomainEventBus()
        self._event_publisher: EventPublisherPort = event_publisher or OutboxEventPublisherAdapter(
            event_bus=self._event_bus
        )
        self._clock: ClockPort = clock or SystemClock()
        self._snapshot_interval = max(1, int(snapshot_interval))
        self._overrides: dict[str, Any] = {}

    @classmethod
    def for_in_memory_testing(cls, *, snapshot_interval: int = 5) -> ApplicationContainer:
        """Factory returning a 100% zero-I/O Hexagonal container for fast unit tests."""
        return cls(
            event_store=InMemoryEventStore(),
            saga_store=InMemorySagaStore(),
            event_publisher=InMemoryEventPublisher(),
            clock=SystemClock(),
            snapshot_interval=snapshot_interval,
        )

    @property
    def clock(self) -> ClockPort:
        return self._overrides.get("clock", self._clock)

    @property
    def event_bus(self) -> DomainEventBus:
        return self._event_bus

    @property
    def event_store(self) -> EventStorePort:
        if "event_store" in self._overrides:
            return self._overrides["event_store"]
        if self._event_store is None:
            from repositories.architecture_repo import PostgresEventStoreRepository

            self._event_store = PostgresEventStoreRepository()
        return self._event_store

    @property
    def saga_store(self) -> SagaStorePort:
        if "saga_store" in self._overrides:
            return self._overrides["saga_store"]
        if self._saga_store is None:
            from repositories.architecture_repo import PostgresSagaRepository

            self._saga_store = PostgresSagaRepository()
        return self._saga_store

    @property
    def event_publisher(self) -> EventPublisherPort:
        return self._overrides.get("event_publisher", self._event_publisher)

    @property
    def saga_orchestrator(self) -> SagaOrchestrator:
        return SagaOrchestrator(saga_store=self.saga_store)

    @property
    def command_bus(self) -> CommandBus:
        bus = CommandBus()
        bus.register(
            RecordCaseEventCommand,
            RecordCaseEventHandler(
                event_store=self.event_store,
                event_publisher=self.event_publisher,
                clock=self.clock,
                snapshot_interval=self._snapshot_interval,
            ),
        )
        return bus

    @property
    def query_bus(self) -> QueryBus:
        bus = QueryBus()
        bus.register(ReplayCaseStateQuery, ReplayCaseStateHandler(event_store=self.event_store))
        bus.register(ListSagasQuery, ListSagasHandler(saga_store=self.saga_store))
        return bus

    @contextmanager
    def override(self, **ports: Any) -> Iterator[ApplicationContainer]:
        """Temporarily replaces one or more driven ports (e.g. `event_store=...`) inside a `with` block."""
        previous = dict(self._overrides)
        self._overrides.update(ports)
        try:
            yield self
        finally:
            self._overrides = previous

    def describe_bindings(self) -> dict[str, str]:
        return {
            "EventStorePort": type(self.event_store).__name__,
            "SagaStorePort": type(self.saga_store).__name__,
            "EventPublisherPort": type(self.event_publisher).__name__,
            "ClockPort": type(self.clock).__name__,
            "CommandBus": "CommandBus",
            "QueryBus": "QueryBus",
            "SagaOrchestrator": "SagaOrchestrator",
        }


_DEFAULT_CONTAINER = ApplicationContainer()


def get_container() -> ApplicationContainer:
    """FastAPI `Depends(get_container)` provider returning the active Composition Root."""
    return _DEFAULT_CONTAINER

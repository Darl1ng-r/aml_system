"""
AML Sentinel Enterprise Architecture Core (Section 16)
======================================================
Unifies SOLID Ports, Clean Architecture Fitness Functions, CQRS, Event Sourcing,
Durable Sagas, Outbox-backed Event-Driven Dispatch, and Dependency Injection.
"""

from architecture.container import ApplicationContainer, get_container
from architecture.cqrs import (
    Command,
    CommandBus,
    ListSagasQuery,
    Query,
    QueryBus,
    RecordCaseEventCommand,
    ReplayCaseStateQuery,
)
from architecture.event_bus import DomainEventBus, OutboxEventPublisherAdapter
from architecture.fitness import run_all_architecture_fitness_checks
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
from architecture.saga import (
    SagaContext,
    SagaOrchestrator,
    SagaStep,
    build_high_risk_account_freeze_saga_steps,
)

__all__ = [
    "ApplicationContainer",
    "ClockPort",
    "Command",
    "CommandBus",
    "DomainEventBus",
    "EventPublisherPort",
    "EventStorePort",
    "InMemoryEventPublisher",
    "InMemoryEventStore",
    "InMemorySagaStore",
    "ListSagasQuery",
    "OutboxEventPublisherAdapter",
    "Query",
    "QueryBus",
    "RecordCaseEventCommand",
    "ReplayCaseStateQuery",
    "SagaContext",
    "SagaOrchestrator",
    "SagaStep",
    "SagaStorePort",
    "SystemClock",
    "build_high_risk_account_freeze_saga_steps",
    "get_container",
    "run_all_architecture_fitness_checks",
]

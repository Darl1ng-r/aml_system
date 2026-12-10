"""
Hexagonal Architecture Ports & Zero-I/O Test Adapters (Section 16)
==================================================================
Applies SOLID (Interface Segregation & Dependency Inversion) by defining narrow,
single-purpose Driven (Secondary) `Protocol` ports decoupled from PostgreSQL,
Redis, or Redpanda drivers, alongside deterministic in-memory adapters for fast
zero-I/O unit tests.
"""

from __future__ import annotations

import copy
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from domain.aggregates import EventSnapshot
from domain.events import DomainEvent, OptimisticConcurrencyError


class SagaAlreadyExistsError(Exception):
    """Raised when a Saga execution already exists for `(tenant_id, idempotency_key)`."""

    def __init__(self, existing_saga: dict[str, Any]) -> None:
        self.existing_saga = existing_saga
        super().__init__(
            f"Saga execution already exists for idempotency_key={existing_saga.get('idempotency_key')!r}"
        )


@runtime_checkable
class ClockPort(Protocol):
    """Driven port abstracting wall-clock time for deterministic testing."""

    def now_utc(self) -> datetime: ...


@runtime_checkable
class EventStorePort(Protocol):
    """Driven port for append-only WORM Event Sourcing persistence & snapshots."""

    async def append_events(
        self,
        *,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
        events: Sequence[DomainEvent],
        expected_version: int,
        publish_to_outbox: bool = True,
    ) -> list[DomainEvent]: ...

    async def load_events(
        self,
        *,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
        after_version: int = 0,
        as_of: datetime | None = None,
        limit: int = 5000,
    ) -> list[DomainEvent]: ...

    async def save_snapshot(self, snapshot: EventSnapshot) -> None: ...

    async def load_latest_snapshot(
        self,
        *,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
    ) -> EventSnapshot | None: ...


@runtime_checkable
class EventPublisherPort(Protocol):
    """Driven port bridging domain events to an async broker / outbox / subscribers."""

    async def publish(self, event: DomainEvent) -> dict[str, Any]: ...


@runtime_checkable
class SagaStorePort(Protocol):
    """Driven port persisting Saga Orchestrator execution and compensation journals."""

    async def get_saga_by_idempotency_key(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None: ...

    async def create_saga(
        self,
        *,
        tenant_id: str,
        saga_name: str,
        payload: dict[str, Any],
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]: ...

    async def update_saga_state(
        self,
        *,
        tenant_id: str,
        saga_id: str,
        status: str,
        current_step: str | None = None,
        completed_steps: list[str] | None = None,
        compensated_steps: list[str] | None = None,
        result: dict[str, Any] | None = None,
        error_message: str | None = None,
        is_terminal: bool = False,
    ) -> dict[str, Any]: ...

    async def list_sagas(self, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]: ...


# ── Zero-I/O Reference & Test Adapters ────────────────────────────────────────


class SystemClock:
    """Default production ClockPort adapter."""

    def now_utc(self) -> datetime:
        return datetime.now(UTC)


class InMemoryEventStore:
    """Zero-I/O Hexagonal adapter implementing `EventStorePort` with strict optimistic concurrency."""

    def __init__(self) -> None:
        self._streams: dict[tuple[str, str, str], list[DomainEvent]] = {}
        self._snapshots: dict[tuple[str, str, str], list[EventSnapshot]] = {}

    async def append_events(
        self,
        *,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
        events: Sequence[DomainEvent],
        expected_version: int,
        publish_to_outbox: bool = True,
    ) -> list[DomainEvent]:
        _ = publish_to_outbox
        key = (str(tenant_id), aggregate_type, aggregate_id)
        stream = self._streams.setdefault(key, [])
        current_ver = stream[-1].version if stream else 0
        if current_ver != int(expected_version):
            raise OptimisticConcurrencyError(
                aggregate_type=aggregate_type,
                aggregate_id=aggregate_id,
                expected_version=int(expected_version),
                actual_version=current_ver,
            )
        persisted = list(events)
        stream.extend(persisted)
        return persisted

    async def load_events(
        self,
        *,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
        after_version: int = 0,
        as_of: datetime | None = None,
        limit: int = 5000,
    ) -> list[DomainEvent]:
        safe_limit = max(1, min(int(limit), 10_000))
        key = (str(tenant_id), aggregate_type, aggregate_id)
        stream = self._streams.get(key, [])
        cutoff = None
        if as_of is not None:
            cutoff = as_of.astimezone(UTC) if as_of.tzinfo else as_of.replace(tzinfo=UTC)
        out: list[DomainEvent] = []
        for ev in stream:
            if ev.version <= int(after_version):
                continue
            ev_ts = ev.occurred_at.astimezone(UTC) if ev.occurred_at.tzinfo else ev.occurred_at.replace(tzinfo=UTC)
            if cutoff is not None and ev_ts > cutoff:
                continue
            out.append(ev)
            if len(out) >= safe_limit:
                break
        return out

    async def save_snapshot(self, snapshot: EventSnapshot) -> None:
        key = (str(snapshot.tenant_id), snapshot.aggregate_type, snapshot.aggregate_id)
        snaps = self._snapshots.setdefault(key, [])
        snaps.append(copy.deepcopy(snapshot))
        snaps.sort(key=lambda s: s.version)

    async def load_latest_snapshot(
        self,
        *,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
    ) -> EventSnapshot | None:
        key = (str(tenant_id), aggregate_type, aggregate_id)
        snaps = self._snapshots.get(key, [])
        return copy.deepcopy(snaps[-1]) if snaps else None


class InMemoryEventPublisher:
    """Zero-I/O Hexagonal adapter capturing published events for deterministic assertions."""

    def __init__(self) -> None:
        self.published: list[dict[str, Any]] = []

    async def publish(self, event: DomainEvent) -> dict[str, Any]:
        record = event.to_dict()
        self.published.append(record)
        return {"published": True, "event_id": event.event_id, "subscribers_notified": 0}


class InMemorySagaStore:
    """Zero-I/O Hexagonal adapter implementing `SagaStorePort` with idempotency deduplication."""

    def __init__(self) -> None:
        self._sagas: dict[tuple[str, str], dict[str, Any]] = {}
        self._by_idempotency: dict[tuple[str, str], str] = {}

    async def get_saga_by_idempotency_key(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        norm = idempotency_key.strip()[:255] if isinstance(idempotency_key, str) else ""
        if not norm:
            return None
        saga_id = self._by_idempotency.get((str(tenant_id), norm))
        if not saga_id:
            return None
        rec = self._sagas.get((str(tenant_id), saga_id))
        return copy.deepcopy(rec) if rec is not None else None

    async def create_saga(
        self,
        *,
        tenant_id: str,
        saga_name: str,
        payload: dict[str, Any],
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        norm_idem = idempotency_key.strip()[:255] if isinstance(idempotency_key, str) and idempotency_key.strip() else None
        if norm_idem is not None:
            existing = await self.get_saga_by_idempotency_key(tenant_id=tenant_id, idempotency_key=norm_idem)
            if existing is not None:
                raise SagaAlreadyExistsError(existing)
        saga_id = str(uuid.uuid4())
        now_iso = datetime.now(UTC).isoformat()
        rec = {
            "saga_id": saga_id,
            "tenant_id": str(tenant_id),
            "saga_name": saga_name,
            "correlation_id": correlation_id,
            "idempotency_key": norm_idem,
            "status": "RUNNING",
            "current_step": None,
            "completed_steps": [],
            "compensated_steps": [],
            "payload": copy.deepcopy(payload),
            "result": {},
            "error_message": None,
            "started_at": now_iso,
            "completed_at": None,
            "updated_at": now_iso,
        }
        self._sagas[(str(tenant_id), saga_id)] = rec
        if norm_idem is not None:
            self._by_idempotency[(str(tenant_id), norm_idem)] = saga_id
        return copy.deepcopy(rec)

    async def update_saga_state(
        self,
        *,
        tenant_id: str,
        saga_id: str,
        status: str,
        current_step: str | None = None,
        completed_steps: list[str] | None = None,
        compensated_steps: list[str] | None = None,
        result: dict[str, Any] | None = None,
        error_message: str | None = None,
        is_terminal: bool = False,
    ) -> dict[str, Any]:
        rec = self._sagas[(str(tenant_id), str(saga_id))]
        rec["status"] = status.strip().upper()
        if current_step is not None:
            rec["current_step"] = current_step
        if completed_steps is not None:
            rec["completed_steps"] = list(completed_steps)
        if compensated_steps is not None:
            rec["compensated_steps"] = list(compensated_steps)
        if result is not None:
            rec["result"] = copy.deepcopy(result)
        if error_message is not None:
            rec["error_message"] = error_message
        now_iso = datetime.now(UTC).isoformat()
        rec["updated_at"] = now_iso
        if is_terminal:
            rec["completed_at"] = now_iso
        return copy.deepcopy(rec)

    async def list_sagas(self, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        rows = [copy.deepcopy(v) for (tid, _), v in self._sagas.items() if tid == str(tenant_id)]
        rows.sort(key=lambda r: r["started_at"], reverse=True)
        return rows[: max(1, int(limit))]

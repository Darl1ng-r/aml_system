"""
Pure Functional Domain Events & DDD Exceptions (Section 16)
===========================================================
Zero-I/O, immutable value-object event definitions for AML Sentinel's
Event Sourcing, CQRS, Saga, and Event-Driven Architecture layers.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from domain.money import DomainError


class DomainInvariantError(DomainError):
    """Raised when an Aggregate Root rejects a command violating a business invariant."""


class OptimisticConcurrencyError(DomainError):
    """Raised when an event stream's persisted version does not match `expected_version`."""

    def __init__(
        self,
        aggregate_type: str,
        aggregate_id: str,
        expected_version: int,
        actual_version: int | None = None,
    ) -> None:
        self.aggregate_type = aggregate_type
        self.aggregate_id = aggregate_id
        self.expected_version = expected_version
        self.actual_version = actual_version
        actual_part = f" (actual={actual_version})" if actual_version is not None else ""
        super().__init__(
            f"Optimistic concurrency conflict on {aggregate_type}:{aggregate_id}: "
            f"expected version {expected_version}{actual_part}."
        )


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_event_id() -> str:
    return str(uuid.uuid4())


@dataclass(frozen=True)
class DomainEvent:
    """Canonical immutable domain event persisted in the WORM Event Store & Outbox."""

    event_type: str
    aggregate_type: str
    aggregate_id: str
    tenant_id: str
    version: int
    actor_id: str
    payload: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=_new_event_id)
    occurred_at: datetime = field(default_factory=_utc_now)
    schema_version: str = "1.0"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        occ = self.occurred_at
        ts = (occ.replace(tzinfo=UTC) if occ.tzinfo is None else occ.astimezone(UTC)).isoformat()
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "aggregate_type": self.aggregate_type,
            "aggregate_id": self.aggregate_id,
            "tenant_id": self.tenant_id,
            "version": int(self.version),
            "actor_id": self.actor_id,
            "payload": dict(self.payload),
            "occurred_at": ts,
            "schema_version": self.schema_version,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> DomainEvent:
        occ = raw.get("occurred_at")
        if isinstance(occ, str):
            parsed_occ = datetime.fromisoformat(occ)
            if parsed_occ.tzinfo is None:
                parsed_occ = parsed_occ.replace(tzinfo=UTC)
        elif isinstance(occ, datetime):
            parsed_occ = occ.astimezone(UTC) if occ.tzinfo else occ.replace(tzinfo=UTC)
        else:
            parsed_occ = _utc_now()

        return cls(
            event_id=str(raw.get("event_id") or _new_event_id()),
            event_type=str(raw["event_type"]),
            aggregate_type=str(raw["aggregate_type"]),
            aggregate_id=str(raw["aggregate_id"]),
            tenant_id=str(raw["tenant_id"]),
            version=int(raw["version"]),
            actor_id=str(raw.get("actor_id") or "system"),
            payload=dict(raw.get("payload") or {}),
            occurred_at=parsed_occ,
            schema_version=str(raw.get("schema_version") or "1.0"),
            metadata=dict(raw.get("metadata") or {}),
        )


# ── Typed Compliance Domain Event Builders ────────────────────────────────────

CASE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "CASE_OPENED",
        "CASE_ASSIGNED",
        "CASE_EVIDENCE_ATTACHED",
        "CASE_ESCALATED",
        "CASE_SAR_LINKED",
        "CASE_CLOSED",
    }
)

ACCOUNT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "ACCOUNT_FROZEN",
        "ACCOUNT_UNFROZEN",
    }
)


def make_case_opened_event(
    *,
    case_id: str,
    tenant_id: str,
    version: int,
    actor_id: str,
    title: str,
    priority: str = "MEDIUM",
    linked_alert_ids: list[str] | None = None,
    occurred_at: datetime | None = None,
) -> DomainEvent:
    return DomainEvent(
        event_type="CASE_OPENED",
        aggregate_type="COMPLIANCE_CASE",
        aggregate_id=case_id,
        tenant_id=tenant_id,
        version=version,
        actor_id=actor_id,
        occurred_at=occurred_at or _utc_now(),
        payload={
            "title": title,
            "priority": priority.upper(),
            "linked_alert_ids": list(linked_alert_ids or []),
        },
    )


def make_account_frozen_event(
    *,
    account_id: str,
    tenant_id: str,
    version: int,
    actor_id: str,
    reason: str,
    previous_status: str = "ACTIVE",
    occurred_at: datetime | None = None,
) -> DomainEvent:
    return DomainEvent(
        event_type="ACCOUNT_FROZEN",
        aggregate_type="ACCOUNT",
        aggregate_id=account_id,
        tenant_id=tenant_id,
        version=version,
        actor_id=actor_id,
        occurred_at=occurred_at or _utc_now(),
        payload={
            "reason": reason,
            "previous_status": previous_status,
        },
    )


def make_account_unfrozen_event(
    *,
    account_id: str,
    tenant_id: str,
    version: int,
    actor_id: str,
    reason: str,
    restored_status: str = "ACTIVE",
    occurred_at: datetime | None = None,
) -> DomainEvent:
    return DomainEvent(
        event_type="ACCOUNT_UNFROZEN",
        aggregate_type="ACCOUNT",
        aggregate_id=account_id,
        tenant_id=tenant_id,
        version=version,
        actor_id=actor_id,
        occurred_at=occurred_at or _utc_now(),
        payload={
            "reason": reason,
            "restored_status": restored_status,
        },
    )

"""
Pure Functional DDD Aggregate Roots & Event Sourcing Projections (Section 16)
=============================================================================
Zero-I/O, deterministic Aggregate Root base class and `ComplianceCaseAggregate`
supporting:
  - Strict domain invariant enforcement via `domain/state_machine.py`
  - Uncommitted domain event collection for atomic Event Store + Outbox writes
  - Deterministic state rehydration (`rehydrate`) from an ordered event stream
  - Point-in-time temporal replay (`rehydrate_at(events, as_of)`) for regulatory
    examiner audits (FFIEC / BSA / FinCEN)
  - Snapshot compaction (`EventSnapshot` + delta replay)
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Self

from domain.events import CASE_EVENT_TYPES, DomainEvent, DomainInvariantError
from domain.state_machine import CaseStatus, validate_case_transition_pure


@dataclass(frozen=True)
class EventSnapshot:
    """Point-in-time compacted Aggregate Root state snapshot."""

    aggregate_type: str
    aggregate_id: str
    tenant_id: str
    version: int
    state: dict[str, Any]
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class AggregateRoot:
    """Base DDD Aggregate Root accumulating uncommitted immutable DomainEvents."""

    aggregate_type: str = "AGGREGATE"

    def __init__(self, aggregate_id: str, tenant_id: str) -> None:
        self.aggregate_id = str(aggregate_id)
        self.tenant_id = str(tenant_id)
        self.version: int = 0
        self._uncommitted_events: list[DomainEvent] = []

    @property
    def uncommitted_events(self) -> tuple[DomainEvent, ...]:
        return tuple(self._uncommitted_events)

    def collect_uncommitted_events(self) -> list[DomainEvent]:
        events = list(self._uncommitted_events)
        self._uncommitted_events.clear()
        return events

    def _raise_event(
        self,
        *,
        event_type: str,
        actor_id: str,
        payload: dict[str, Any],
        occurred_at: datetime | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> DomainEvent:
        next_version = self.version + 1
        event = DomainEvent(
            event_type=event_type,
            aggregate_type=self.aggregate_type,
            aggregate_id=self.aggregate_id,
            tenant_id=self.tenant_id,
            version=next_version,
            actor_id=str(actor_id),
            payload=dict(payload),
            occurred_at=occurred_at or datetime.now(UTC),
            metadata=dict(metadata or {}),
        )
        self._apply(event)
        self.version = next_version
        self._uncommitted_events.append(event)
        return event

    def _apply(self, event: DomainEvent) -> None:  # pragma: no cover - overridden by concrete aggregates
        raise NotImplementedError

    def replay_event(self, event: DomainEvent) -> None:
        """Applies an already-persisted event during stream rehydration."""
        if event.version <= self.version:
            return
        self._apply(event)
        self.version = event.version


class ComplianceCaseAggregate(AggregateRoot):
    """
    Event-sourced DDD Aggregate Root for AML Compliance Investigation Cases.
    Enforces `domain/state_machine.py` case lifecycle transitions and maintains
    a deterministic, replayable regulatory projection.
    """

    aggregate_type: str = "COMPLIANCE_CASE"

    def __init__(self, aggregate_id: str, tenant_id: str) -> None:
        super().__init__(aggregate_id=aggregate_id, tenant_id=tenant_id)
        self.status: str | None = None
        self.title: str = ""
        self.priority: str = "MEDIUM"
        self.assigned_to: str | None = None
        self.linked_alert_ids: list[str] = []
        self.evidence_ids: list[str] = []
        self.sar_draft_ids: list[str] = []
        self.escalation_reason: str | None = None
        self.closure_disposition: str | None = None
        self.opened_at: str | None = None
        self.closed_at: str | None = None
        self.last_updated_at: str | None = None
        self.event_count: int = 0

    # ── Command Methods (Enforce Invariants Before Emitting Events) ───────────

    def open_case(
        self,
        *,
        actor_id: str,
        title: str,
        priority: str = "MEDIUM",
        linked_alert_ids: list[str] | None = None,
        occurred_at: datetime | None = None,
    ) -> DomainEvent:
        if self.status is not None:
            raise DomainInvariantError(
                f"ComplianceCase '{self.aggregate_id}' is already opened (status={self.status})."
            )
        clean_title = (title or "").strip()
        if not clean_title:
            raise DomainInvariantError("ComplianceCase title must not be empty.")
        clean_prio = (priority or "MEDIUM").strip().upper()
        if clean_prio not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise DomainInvariantError(f"Unsupported case priority '{clean_prio}'.")
        return self._raise_event(
            event_type="CASE_OPENED",
            actor_id=actor_id,
            payload={
                "title": clean_title,
                "priority": clean_prio,
                "linked_alert_ids": list(linked_alert_ids or []),
            },
            occurred_at=occurred_at,
        )

    def assign_investigator(
        self,
        *,
        actor_id: str,
        assignee_id: str,
        occurred_at: datetime | None = None,
    ) -> DomainEvent:
        self._require_open_mutable()
        clean_assignee = (assignee_id or "").strip()
        if not clean_assignee:
            raise DomainInvariantError("assignee_id must not be empty.")
        if self.status == CaseStatus.OPEN.value:
            validate_case_transition_pure(self.status, CaseStatus.INVESTIGATING.value)
        return self._raise_event(
            event_type="CASE_ASSIGNED",
            actor_id=actor_id,
            payload={"assignee_id": clean_assignee},
            occurred_at=occurred_at,
        )

    def attach_evidence(
        self,
        *,
        actor_id: str,
        evidence_id: str,
        sha256: str = "",
        description: str = "",
        occurred_at: datetime | None = None,
    ) -> DomainEvent:
        self._require_open_mutable()
        clean_ev = (evidence_id or "").strip()
        if not clean_ev:
            raise DomainInvariantError("evidence_id must not be empty.")
        return self._raise_event(
            event_type="CASE_EVIDENCE_ATTACHED",
            actor_id=actor_id,
            payload={
                "evidence_id": clean_ev,
                "sha256": (sha256 or "").strip(),
                "description": (description or "").strip(),
            },
            occurred_at=occurred_at,
        )

    def escalate_to_mlro(
        self,
        *,
        actor_id: str,
        reason: str,
        occurred_at: datetime | None = None,
    ) -> DomainEvent:
        self._require_open_mutable()
        clean_reason = (reason or "").strip()
        if not clean_reason:
            raise DomainInvariantError("Escalation reason must not be empty.")
        target = CaseStatus.PENDING_EDD.value if self.status == CaseStatus.OPEN.value else CaseStatus.PENDING_SAR.value
        validate_case_transition_pure(str(self.status), target)
        return self._raise_event(
            event_type="CASE_ESCALATED",
            actor_id=actor_id,
            payload={"reason": clean_reason, "target_status": target},
            occurred_at=occurred_at,
        )

    def link_sar_draft(
        self,
        *,
        actor_id: str,
        sar_draft_id: str,
        occurred_at: datetime | None = None,
    ) -> DomainEvent:
        self._require_open_mutable()
        clean_sar = (sar_draft_id or "").strip()
        if not clean_sar:
            raise DomainInvariantError("sar_draft_id must not be empty.")
        return self._raise_event(
            event_type="CASE_SAR_LINKED",
            actor_id=actor_id,
            payload={"sar_draft_id": clean_sar},
            occurred_at=occurred_at,
        )

    def close_case(
        self,
        *,
        actor_id: str,
        disposition: str,
        rationale: str = "",
        occurred_at: datetime | None = None,
    ) -> DomainEvent:
        self._require_open_mutable()
        norm_disp = (disposition or "").strip().upper() or "FALSE_POSITIVE"
        target_status = CaseStatus.CLOSED.value
        validate_case_transition_pure(str(self.status), target_status)
        if norm_disp == "SAR_FILED" and not self.sar_draft_ids:
            raise DomainInvariantError(
                "Cannot close case as SAR_FILED without at least one linked SAR draft."
            )
        return self._raise_event(
            event_type="CASE_CLOSED",
            actor_id=actor_id,
            payload={
                "disposition": norm_disp,
                "target_status": target_status,
                "rationale": (rationale or "").strip(),
            },
            occurred_at=occurred_at,
        )

    def dispatch_event_command(
        self,
        *,
        event_type: str,
        actor_id: str,
        payload: Mapping[str, Any],
        occurred_at: datetime | None = None,
    ) -> DomainEvent:
        """Routes a typed case command string to the corresponding invariant-checked aggregate method."""
        norm = (event_type or "").strip().upper()
        if norm not in CASE_EVENT_TYPES:
            raise DomainInvariantError(
                f"Unsupported ComplianceCase event_type '{norm}'. Allowed: {sorted(CASE_EVENT_TYPES)}"
            )
        if norm == "CASE_OPENED":
            return self.open_case(
                actor_id=actor_id,
                title=str(payload.get("title") or "AML Investigation Case"),
                priority=str(payload.get("priority") or "MEDIUM"),
                linked_alert_ids=list(payload.get("linked_alert_ids") or []),
                occurred_at=occurred_at,
            )
        if norm == "CASE_ASSIGNED":
            return self.assign_investigator(
                actor_id=actor_id,
                assignee_id=str(payload.get("assignee_id") or ""),
                occurred_at=occurred_at,
            )
        if norm == "CASE_EVIDENCE_ATTACHED":
            return self.attach_evidence(
                actor_id=actor_id,
                evidence_id=str(payload.get("evidence_id") or ""),
                sha256=str(payload.get("sha256") or ""),
                description=str(payload.get("description") or ""),
                occurred_at=occurred_at,
            )
        if norm == "CASE_ESCALATED":
            return self.escalate_to_mlro(
                actor_id=actor_id,
                reason=str(payload.get("reason") or ""),
                occurred_at=occurred_at,
            )
        if norm == "CASE_SAR_LINKED":
            return self.link_sar_draft(
                actor_id=actor_id,
                sar_draft_id=str(payload.get("sar_draft_id") or ""),
                occurred_at=occurred_at,
            )
        return self.close_case(
            actor_id=actor_id,
            disposition=str(payload.get("disposition") or "FALSE_POSITIVE"),
            rationale=str(payload.get("rationale") or ""),
            occurred_at=occurred_at,
        )

    def _require_open_mutable(self) -> None:
        if self.status is None:
            raise DomainInvariantError(
                f"ComplianceCase '{self.aggregate_id}' has not been opened yet (must emit CASE_OPENED first)."
            )
        if self.status == CaseStatus.CLOSED.value:
            raise DomainInvariantError(
                f"ComplianceCase '{self.aggregate_id}' is in terminal state '{self.status}' and cannot be mutated."
            )

    # ── Pure Event Reducer (`_apply`) ─────────────────────────────────────────

    def _apply(self, event: DomainEvent) -> None:
        et = event.event_type
        p = event.payload
        occ = event.occurred_at
        ts_iso = (occ.replace(tzinfo=UTC) if occ.tzinfo is None else occ.astimezone(UTC)).isoformat()

        if et == "CASE_OPENED":
            self.status = CaseStatus.OPEN.value
            self.title = str(p.get("title") or "")
            self.priority = str(p.get("priority") or "MEDIUM")
            self.linked_alert_ids = list(p.get("linked_alert_ids") or [])
            self.opened_at = ts_iso
        elif et == "CASE_ASSIGNED":
            self.assigned_to = str(p.get("assignee_id") or "")
            if self.status == CaseStatus.OPEN.value:
                self.status = CaseStatus.INVESTIGATING.value
        elif et == "CASE_EVIDENCE_ATTACHED":
            ev_id = str(p.get("evidence_id") or "")
            if ev_id and ev_id not in self.evidence_ids:
                self.evidence_ids.append(ev_id)
        elif et == "CASE_ESCALATED":
            self.status = str(p.get("target_status") or CaseStatus.PENDING_SAR.value)
            self.escalation_reason = str(p.get("reason") or "")
        elif et == "CASE_SAR_LINKED":
            sar_id = str(p.get("sar_draft_id") or "")
            if sar_id and sar_id not in self.sar_draft_ids:
                self.sar_draft_ids.append(sar_id)
        elif et == "CASE_CLOSED":
            self.status = str(p.get("target_status") or CaseStatus.CLOSED.value)
            self.closure_disposition = str(p.get("disposition") or "FALSE_POSITIVE")
            self.closed_at = ts_iso

        self.last_updated_at = ts_iso
        self.event_count += 1

    # ── Snapshots & Deterministic Rehydration ─────────────────────────────────

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.aggregate_id,
            "tenant_id": self.tenant_id,
            "version": self.version,
            "status": self.status,
            "title": self.title,
            "priority": self.priority,
            "assigned_to": self.assigned_to,
            "linked_alert_ids": list(self.linked_alert_ids),
            "evidence_ids": list(self.evidence_ids),
            "sar_draft_ids": list(self.sar_draft_ids),
            "escalation_reason": self.escalation_reason,
            "closure_disposition": self.closure_disposition,
            "opened_at": self.opened_at,
            "closed_at": self.closed_at,
            "last_updated_at": self.last_updated_at,
            "event_count": self.event_count,
        }

    def to_snapshot(self) -> EventSnapshot:
        return EventSnapshot(
            aggregate_type=self.aggregate_type,
            aggregate_id=self.aggregate_id,
            tenant_id=self.tenant_id,
            version=self.version,
            state=self.to_dict(),
        )

    @classmethod
    def from_snapshot(cls, snapshot: EventSnapshot) -> Self:
        agg = cls(aggregate_id=snapshot.aggregate_id, tenant_id=snapshot.tenant_id)
        st = snapshot.state
        agg.version = int(snapshot.version)
        agg.status = st.get("status")
        agg.title = str(st.get("title") or "")
        agg.priority = str(st.get("priority") or "MEDIUM")
        agg.assigned_to = st.get("assigned_to")
        agg.linked_alert_ids = list(st.get("linked_alert_ids") or [])
        agg.evidence_ids = list(st.get("evidence_ids") or [])
        agg.sar_draft_ids = list(st.get("sar_draft_ids") or [])
        agg.escalation_reason = st.get("escalation_reason")
        agg.closure_disposition = st.get("closure_disposition")
        agg.opened_at = st.get("opened_at")
        agg.closed_at = st.get("closed_at")
        agg.last_updated_at = st.get("last_updated_at")
        agg.event_count = int(st.get("event_count") or agg.version)
        return agg

    @classmethod
    def rehydrate(
        cls,
        *,
        aggregate_id: str,
        tenant_id: str,
        events: Iterable[DomainEvent],
        snapshot: EventSnapshot | None = None,
    ) -> Self:
        """Reconstructs aggregate state deterministically from optional snapshot + ordered delta events."""
        agg = cls.from_snapshot(snapshot) if snapshot is not None else cls(aggregate_id, tenant_id)
        for ev in sorted(events, key=lambda e: e.version):
            agg.replay_event(ev)
        return agg

    @classmethod
    def rehydrate_at(
        cls,
        *,
        aggregate_id: str,
        tenant_id: str,
        events: Iterable[DomainEvent],
        as_of: datetime,
    ) -> Self:
        """Reconstructs exact historical aggregate state at timestamp `as_of` (regulatory time-travel)."""
        cutoff = as_of.astimezone(UTC) if as_of.tzinfo else as_of.replace(tzinfo=UTC)
        filtered = [
            ev
            for ev in sorted(events, key=lambda e: e.version)
            if (ev.occurred_at.astimezone(UTC) if ev.occurred_at.tzinfo else ev.occurred_at.replace(tzinfo=UTC))
            <= cutoff
        ]
        return cls.rehydrate(aggregate_id=aggregate_id, tenant_id=tenant_id, events=filtered)

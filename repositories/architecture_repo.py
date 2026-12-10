"""
PostgreSQL Hexagonal Adapters for Event Sourcing & Durable Sagas (Section 16)
=============================================================================
Implements `EventStorePort` and `SagaStorePort` against PostgreSQL 16 with:
  - Fail-closed tenant RLS scoping
  - Optimistic concurrency enforcement (`UNIQUE (tenant_id, aggregate_type, aggregate_id, version)`)
  - Atomic Transactional Outbox publishing (`record_outbox_event`) inside the
    same ACID commit as event append
  - Transactional WORM `audit_log` linkage
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

import asyncpg

import database.postgres as _pg
from architecture.ports import SagaAlreadyExistsError
from database.outbox import record_outbox_event
from domain.aggregates import EventSnapshot
from domain.events import DomainEvent, OptimisticConcurrencyError
from observability.prometheus import record_domain_event_appended
from services.audit import record_audit_event_tx

logger = logging.getLogger("aml.architecture.repo")


def _parse_json(val: Any, default: Any) -> Any:
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError, ValueError):
            return default
    return default


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.astimezone(UTC).isoformat() if val.tzinfo else val.replace(tzinfo=UTC).isoformat()
    return str(val)


class PostgresEventStoreRepository:
    """
    PostgreSQL secondary adapter implementing `EventStorePort` with optimistic
    concurrency, WORM event persistence, snapshots, and atomic Transactional Outbox.
    """

    def __init__(
        self,
        *,
        write_conn_factory: Any = None,
        read_conn_factory: Any = None,
    ) -> None:
        self._write_factory = write_conn_factory or _pg.get_async_db_conn
        self._read_factory = read_conn_factory or _pg.get_async_db_read_conn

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
        if not events:
            return []

        async with self._write_factory(tenant_id=tenant_id) as conn, conn.transaction():
            current_ver = int(
                await conn.fetchval(
                    """
                    SELECT COALESCE(MAX(version), 0)
                    FROM domain_events
                    WHERE tenant_id = $1::uuid
                      AND aggregate_type = $2
                      AND aggregate_id = $3;
                    """,
                    str(tenant_id),
                    aggregate_type,
                    aggregate_id,
                )
                or 0
            )
            if current_ver != int(expected_version):
                raise OptimisticConcurrencyError(
                    aggregate_type=aggregate_type,
                    aggregate_id=aggregate_id,
                    expected_version=int(expected_version),
                    actual_version=current_ver,
                )

            persisted: list[DomainEvent] = []
            for ev in events:
                try:
                    await conn.execute(
                        """
                        INSERT INTO domain_events (
                            id, tenant_id, aggregate_type, aggregate_id, version,
                            event_type, schema_version, actor_id, payload, metadata, occurred_at
                        )
                        VALUES (
                            $1::uuid, $2::uuid, $3, $4, $5,
                            $6, $7, $8, $9::jsonb, $10::jsonb, $11
                        );
                        """,
                        ev.event_id,
                        str(tenant_id),
                        ev.aggregate_type,
                        ev.aggregate_id,
                        int(ev.version),
                        ev.event_type,
                        ev.schema_version,
                        ev.actor_id,
                        json.dumps(ev.payload),
                        json.dumps(ev.metadata),
                        ev.occurred_at,
                    )
                except asyncpg.exceptions.UniqueViolationError as exc:
                    raise OptimisticConcurrencyError(
                        aggregate_type=aggregate_type,
                        aggregate_id=aggregate_id,
                        expected_version=int(expected_version),
                    ) from exc

                if publish_to_outbox:
                    await record_outbox_event(
                        conn=conn,
                        aggregate_type=ev.aggregate_type,
                        aggregate_id=ev.aggregate_id,
                        event_type=ev.event_type,
                        payload=ev.to_dict(),
                        tenant_id=str(tenant_id),
                        headers={"schema_version": ev.schema_version, "event_id": ev.event_id},
                    )

                await record_audit_event_tx(
                    conn=conn,
                    action=f"DOMAIN_EVENT_{ev.event_type}",
                    actor_id=ev.actor_id,
                    actor_role=str(ev.metadata.get("actor_role") or "SYSTEM"),
                    resource_type=ev.aggregate_type,
                    resource_id=ev.aggregate_id,
                    tenant_id=str(tenant_id),
                    after_state={"version": ev.version, "event_type": ev.event_type, "payload": ev.payload},
                    details={"event_id": ev.event_id},
                )
                persisted.append(ev)

        for ev in persisted:
            record_domain_event_appended(ev.aggregate_type, ev.event_type)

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
        async with self._read_factory(tenant_id=tenant_id) as conn:
            if as_of is not None:
                rows = await conn.fetch(
                    """
                    SELECT id, tenant_id, aggregate_type, aggregate_id, version,
                           event_type, schema_version, actor_id, payload, metadata, occurred_at
                    FROM domain_events
                    WHERE tenant_id = $1::uuid
                      AND aggregate_type = $2
                      AND aggregate_id = $3
                      AND version > $4
                      AND occurred_at <= $5
                    ORDER BY version ASC
                    LIMIT $6;
                    """,
                    str(tenant_id),
                    aggregate_type,
                    aggregate_id,
                    int(after_version),
                    as_of,
                    safe_limit,
                )
            else:
                rows = await conn.fetch(
                    """
                    SELECT id, tenant_id, aggregate_type, aggregate_id, version,
                           event_type, schema_version, actor_id, payload, metadata, occurred_at
                    FROM domain_events
                    WHERE tenant_id = $1::uuid
                      AND aggregate_type = $2
                      AND aggregate_id = $3
                      AND version > $4
                    ORDER BY version ASC
                    LIMIT $5;
                    """,
                    str(tenant_id),
                    aggregate_type,
                    aggregate_id,
                    int(after_version),
                    safe_limit,
                )

        return [
            DomainEvent(
                event_id=str(r["id"]),
                event_type=r["event_type"],
                aggregate_type=r["aggregate_type"],
                aggregate_id=r["aggregate_id"],
                tenant_id=str(r["tenant_id"]),
                version=int(r["version"]),
                actor_id=r["actor_id"],
                payload=_parse_json(r["payload"], {}),
                metadata=_parse_json(r["metadata"], {}),
                occurred_at=r["occurred_at"],
                schema_version=r["schema_version"],
            )
            for r in (rows or [])
        ]

    async def save_snapshot(self, snapshot: EventSnapshot) -> None:
        async with self._write_factory(tenant_id=snapshot.tenant_id) as conn:
            await conn.execute(
                """
                INSERT INTO domain_snapshots (tenant_id, aggregate_type, aggregate_id, version, state_json)
                VALUES ($1::uuid, $2, $3, $4, $5::jsonb)
                ON CONFLICT (tenant_id, aggregate_type, aggregate_id, version) DO UPDATE SET
                    state_json = EXCLUDED.state_json;
                """,
                str(snapshot.tenant_id),
                snapshot.aggregate_type,
                snapshot.aggregate_id,
                int(snapshot.version),
                json.dumps(snapshot.state),
            )

    async def load_latest_snapshot(
        self,
        *,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
    ) -> EventSnapshot | None:
        async with self._read_factory(tenant_id=tenant_id) as conn:
            row = await conn.fetchrow(
                """
                SELECT tenant_id, aggregate_type, aggregate_id, version, state_json, created_at
                FROM domain_snapshots
                WHERE tenant_id = $1::uuid
                  AND aggregate_type = $2
                  AND aggregate_id = $3
                ORDER BY version DESC
                LIMIT 1;
                """,
                str(tenant_id),
                aggregate_type,
                aggregate_id,
            )
        if not row:
            return None
        return EventSnapshot(
            aggregate_type=row["aggregate_type"],
            aggregate_id=row["aggregate_id"],
            tenant_id=str(row["tenant_id"]),
            version=int(row["version"]),
            state=_parse_json(row["state_json"], {}),
            created_at=row["created_at"],
        )


class PostgresSagaRepository:
    """PostgreSQL secondary adapter implementing `SagaStorePort` for durable Saga tracking."""

    def __init__(
        self,
        *,
        write_conn_factory: Any = None,
        read_conn_factory: Any = None,
    ) -> None:
        self._write_factory = write_conn_factory or _pg.get_async_db_conn
        self._read_factory = read_conn_factory or _pg.get_async_db_read_conn

    @staticmethod
    def _format_saga(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "saga_id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "saga_name": row["saga_name"],
            "correlation_id": row["correlation_id"],
            "idempotency_key": row["idempotency_key"],
            "status": row["status"],
            "current_step": row["current_step"],
            "completed_steps": _parse_json(row["completed_steps"], []),
            "compensated_steps": _parse_json(row["compensated_steps"], []),
            "payload": _parse_json(row["payload"], {}),
            "result": _parse_json(row["result_json"], {}),
            "error_message": row["error_message"],
            "started_at": _iso(row["started_at"]),
            "completed_at": _iso(row["completed_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    async def get_saga_by_idempotency_key(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        norm = idempotency_key.strip()[:255] if isinstance(idempotency_key, str) else ""
        if not norm:
            return None
        async with self._read_factory(tenant_id=tenant_id) as conn:
            row = await conn.fetchrow(
                """
                SELECT id, tenant_id, saga_name, correlation_id, idempotency_key,
                       status, current_step, completed_steps, compensated_steps,
                       payload, result_json, error_message, started_at, completed_at, updated_at
                FROM saga_executions
                WHERE tenant_id = $1::uuid AND idempotency_key = $2
                LIMIT 1;
                """,
                str(tenant_id),
                norm,
            )
        return self._format_saga(row) if row else None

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
        saga_id = str(uuid.uuid4())
        async with self._write_factory(tenant_id=tenant_id) as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO saga_executions (
                    id, tenant_id, saga_name, correlation_id, idempotency_key,
                    status, payload
                )
                VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'RUNNING', $6::jsonb)
                ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL
                DO NOTHING
                RETURNING id, tenant_id, saga_name, correlation_id, idempotency_key,
                          status, current_step, completed_steps, compensated_steps,
                          payload, result_json, error_message, started_at, completed_at, updated_at;
                """,
                saga_id,
                str(tenant_id),
                saga_name,
                correlation_id,
                norm_idem,
                json.dumps(payload or {}),
            )
            if row is None and norm_idem is not None:
                existing = await conn.fetchrow(
                    """
                    SELECT id, tenant_id, saga_name, correlation_id, idempotency_key,
                           status, current_step, completed_steps, compensated_steps,
                           payload, result_json, error_message, started_at, completed_at, updated_at
                    FROM saga_executions
                    WHERE tenant_id = $1::uuid AND idempotency_key = $2
                    LIMIT 1;
                    """,
                    str(tenant_id),
                    norm_idem,
                )
                if existing is not None:
                    raise SagaAlreadyExistsError(self._format_saga(existing))
            if row is None:
                raise RuntimeError("Saga creation returned no row after idempotency conflict resolution.")
        return self._format_saga(row)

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
        async with self._write_factory(tenant_id=tenant_id) as conn:
            row = await conn.fetchrow(
                """
                UPDATE saga_executions
                SET status = $3::varchar,
                    current_step = COALESCE($4, current_step),
                    completed_steps = COALESCE($5::jsonb, completed_steps),
                    compensated_steps = COALESCE($6::jsonb, compensated_steps),
                    result_json = COALESCE($7::jsonb, result_json),
                    error_message = COALESCE($8, error_message),
                    completed_at = CASE WHEN $9::boolean THEN NOW() ELSE completed_at END,
                    updated_at = NOW()
                WHERE id = $1::uuid AND tenant_id = $2::uuid
                RETURNING id, tenant_id, saga_name, correlation_id, idempotency_key,
                          status, current_step, completed_steps, compensated_steps,
                          payload, result_json, error_message, started_at, completed_at, updated_at;
                """,
                str(saga_id),
                str(tenant_id),
                status.strip().upper(),
                current_step,
                json.dumps(completed_steps) if completed_steps is not None else None,
                json.dumps(compensated_steps) if compensated_steps is not None else None,
                json.dumps(result) if result is not None else None,
                error_message,
                bool(is_terminal),
            )
        return self._format_saga(row)

    async def list_sagas(self, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        async with self._read_factory(tenant_id=tenant_id) as conn:
            rows = await conn.fetch(
                """
                SELECT id, tenant_id, saga_name, correlation_id, idempotency_key,
                       status, current_step, completed_steps, compensated_steps,
                       payload, result_json, error_message, started_at, completed_at, updated_at
                FROM saga_executions
                WHERE tenant_id = $1::uuid
                ORDER BY started_at DESC
                LIMIT $2;
                """,
                str(tenant_id),
                max(1, min(int(limit), 200)),
            )
        return [self._format_saga(r) for r in (rows or [])]

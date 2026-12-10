"""
Consistent-Hash Tenant Sharding & Multi-Region Cell Routing (Section 6: Scalability)
====================================================================================
Provides:
  1. `ConsistentHashRing`: Deterministic BLAKE2b 64-bit consistent-hash ring with
     virtual nodes (vnodes=128) for minimal key movement (~K/N) on shard expansion.
  2. `resolve_tenant_cell()`: Evaluates `TENANT_CELL_ROUTING_JSON` (GDPR / regional
     cell pinning) and assigns a deterministic logical shard (`0..tenant_shard_count-1`).
  3. `resolve_tenant_shard_dsn()`: Maps a tenant to a dedicated PostgreSQL shard DSN
     when `TENANT_SHARD_DSNS_JSON` is configured, falling back to default DSN.
  4. `compute_kafka_partition_key()`: Deterministic tenant-preserving broker key for
     ordered delivery across 12 Redpanda topic partitions.
  5. `TenantCellRoutingMiddleware`: Pure-ASGI middleware (zero BaseHTTPMiddleware)
     that stamps `X-Deployment-Cell` and `X-Deployment-Region` on every response and
     returns HTTP `421 Misdirected Request` (`X-Target-Cell`, `X-Target-Region`,
     `X-Target-Endpoint`) whenever an explicitly pinned tenant hits the wrong cell.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import logging
import os
from dataclasses import dataclass
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from config import settings

logger = logging.getLogger("aml.sharding")

_CELL_MAP_CACHE: dict[str, Any] = {"raw": None, "parsed": {}}
_SHARD_DSN_CACHE: dict[str, Any] = {"raw": None, "parsed": {}}
_RING_CACHE: dict[int, ConsistentHashRing] = {}


def _hash64(value: str) -> int:
    digest = hashlib.blake2b(value.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False)


class ConsistentHashRing:
    """Deterministic consistent-hash ring with virtual nodes for balanced shard placement."""

    def __init__(self, shards: list[str], *, vnodes: int = 128) -> None:
        if not shards:
            raise ValueError("ConsistentHashRing requires at least one shard.")
        self._vnodes = max(1, int(vnodes))
        self._shards = list(dict.fromkeys(str(s) for s in shards))
        points: list[tuple[int, str]] = []
        for shard in self._shards:
            for vn in range(self._vnodes):
                points.append((_hash64(f"{shard}#{vn}"), shard))
        points.sort(key=lambda item: item[0])
        self._hashes = [p[0] for p in points]
        self._nodes = [p[1] for p in points]

    @property
    def shards(self) -> tuple[str, ...]:
        return tuple(self._shards)

    def get_shard(self, key: str) -> str:
        h = _hash64(str(key))
        idx = bisect.bisect_left(self._hashes, h)
        if idx >= len(self._hashes):
            idx = 0
        return self._nodes[idx]

    def get_replica_shards(self, key: str, count: int = 2) -> list[str]:
        target = max(1, min(int(count), len(self._shards)))
        h = _hash64(str(key))
        idx = bisect.bisect_left(self._hashes, h)
        chosen: list[str] = []
        seen: set[str] = set()
        total = len(self._nodes)
        for offset in range(total):
            node = self._nodes[(idx + offset) % total]
            if node not in seen:
                seen.add(node)
                chosen.append(node)
                if len(chosen) >= target:
                    break
        return chosen


def get_tenant_shard_ring(shard_count: int | None = None) -> ConsistentHashRing:
    count = max(1, int(shard_count if shard_count is not None else getattr(settings, "tenant_shard_count", 16)))
    ring = _RING_CACHE.get(count)
    if ring is None:
        ring = ConsistentHashRing([f"shard-{i:02d}" for i in range(count)], vnodes=128)
        _RING_CACHE[count] = ring
    return ring


def _load_json_dict(raw: str, cache: dict[str, Any], label: str) -> dict[str, Any]:
    cleaned = (raw or "").strip()
    if cache["raw"] == cleaned:
        return cache["parsed"]
    if not cleaned:
        cache["raw"] = ""
        cache["parsed"] = {}
        return {}
    try:
        data = json.loads(cleaned)
        parsed = data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        logger.warning("Invalid %s JSON configuration ignored: %s", label, exc)
        parsed = {}
    cache["raw"] = cleaned
    cache["parsed"] = parsed
    return parsed


def _get_cell_routing_map() -> dict[str, Any]:
    raw = os.getenv("TENANT_CELL_ROUTING_JSON")
    if raw is None:
        raw = str(getattr(settings, "tenant_cell_routing_json", "") or "")
    return _load_json_dict(raw, _CELL_MAP_CACHE, "TENANT_CELL_ROUTING_JSON")


def _get_shard_dsn_map() -> dict[str, Any]:
    raw = os.getenv("TENANT_SHARD_DSNS_JSON")
    if raw is None:
        raw = str(getattr(settings, "tenant_shard_dsns_json", "") or "")
    return _load_json_dict(raw, _SHARD_DSN_CACHE, "TENANT_SHARD_DSNS_JSON")


def get_local_cell_identity() -> tuple[str, str]:
    cell_id = (os.getenv("DEPLOYMENT_CELL_ID") or getattr(settings, "deployment_cell_id", "cell-us-east-1")).strip()
    region = (os.getenv("DEPLOYMENT_REGION") or getattr(settings, "deployment_region", "us-east-1")).strip()
    return cell_id or "cell-us-east-1", region or "us-east-1"


@dataclass(frozen=True, slots=True)
class TenantCellRoute:
    tenant_id: str
    cell_id: str
    region: str
    endpoint: str
    shard_id: str
    pinned: bool


def resolve_tenant_cell(tenant_id: str | None) -> TenantCellRoute:
    """Resolves a tenant's authoritative deployment cell, region, and logical shard."""
    local_cell, local_region = get_local_cell_identity()
    tid = str(tenant_id or "").strip()
    shard_id = get_tenant_shard_ring().get_shard(tid or "global")
    if not tid:
        return TenantCellRoute(
            tenant_id="",
            cell_id=local_cell,
            region=local_region,
            endpoint="",
            shard_id=shard_id,
            pinned=False,
        )

    routing_map = _get_cell_routing_map()
    entry = routing_map.get(tid) or routing_map.get(tid.lower())
    if isinstance(entry, str) and entry.strip():
        return TenantCellRoute(
            tenant_id=tid,
            cell_id=entry.strip(),
            region=local_region,
            endpoint="",
            shard_id=shard_id,
            pinned=True,
        )
    if isinstance(entry, dict) and entry.get("cell_id"):
        return TenantCellRoute(
            tenant_id=tid,
            cell_id=str(entry["cell_id"]).strip(),
            region=str(entry.get("region") or local_region).strip(),
            endpoint=str(entry.get("endpoint") or "").strip(),
            shard_id=str(entry.get("shard_id") or shard_id).strip(),
            pinned=True,
        )
    return TenantCellRoute(
        tenant_id=tid,
        cell_id=local_cell,
        region=local_region,
        endpoint="",
        shard_id=shard_id,
        pinned=False,
    )


def resolve_tenant_shard_dsn(tenant_id: str | None, *, default_dsn: str = "") -> tuple[str, str]:
    """Returns `(shard_id, dsn)` for a tenant using explicit `TENANT_SHARD_DSNS_JSON` or fallback DSN."""
    route = resolve_tenant_cell(tenant_id)
    dsn_map = _get_shard_dsn_map()
    shard_dsn = str(dsn_map.get(route.shard_id) or dsn_map.get(route.tenant_id) or "").strip()
    return route.shard_id, (shard_dsn or default_dsn)


def compute_kafka_partition_key(tenant_id: str | None, entity_id: str | None = None) -> bytes:
    """Produces a deterministic UTF-8 broker key preserving per-tenant (or per-tenant:entity) ordering."""
    tid = str(tenant_id or "global").strip() or "global"
    if entity_id:
        return f"{tid}:{str(entity_id).strip()}".encode()
    return tid.encode()


def check_tenant_cell_residency(tenant_id: str | None) -> None:
    """
    Raises HTTP 421 Misdirected Request if `tenant_id` is explicitly pinned to a different
    deployment cell in `TENANT_CELL_ROUTING_JSON` (authoritative post-auth check so omitting
    or stripping `X-Tenant-ID` behind Envoy cannot bypass cross-region data residency).
    """
    tid = str(tenant_id or "").strip()
    if not tid:
        return
    routing_map = _get_cell_routing_map()
    if not routing_map:
        return
    local_cell, local_region = get_local_cell_identity()
    route = resolve_tenant_cell(tid)
    if route.pinned and route.cell_id != local_cell:
        from fastapi import HTTPException

        headers = {
            "X-Deployment-Cell": local_cell,
            "X-Deployment-Region": local_region,
            "X-Target-Cell": route.cell_id,
            "X-Target-Region": route.region,
        }
        if route.endpoint:
            headers["X-Target-Endpoint"] = route.endpoint
        raise HTTPException(
            status_code=421,
            detail={
                "detail": (
                    f"Tenant '{route.tenant_id}' is pinned to cell '{route.cell_id}' "
                    f"(region '{route.region}'); retry request against target cell endpoint."
                ),
                "error_code": "TENANT_CELL_MISMATCH",
                "current_cell": local_cell,
                "target_cell": route.cell_id,
                "target_region": route.region,
                "target_endpoint": route.endpoint or None,
            },
            headers=headers,
        )


class TenantCellRoutingMiddleware:
    """
    Pure-ASGI cell telemetry & cross-region data-residency guard (zero BaseHTTPMiddleware).
    Always stamps `X-Deployment-Cell` and `X-Deployment-Region`. If `TENANT_CELL_ROUTING_JSON`
    explicitly pins the request's tenant to a different cell, fails closed with HTTP `421
    Misdirected Request` carrying `X-Target-Cell`, `X-Target-Region`, and `X-Target-Endpoint`
    (suppressing `target_endpoint` on unauthenticated probes to avoid topology disclosure).
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        local_cell, local_region = get_local_cell_identity()
        path = str(scope.get("path", ""))

        # Fast-path pre-check on explicit X-Tenant-ID hint for pinned cross-cell M2M / edge callers
        routing_map = _get_cell_routing_map()
        if routing_map and path.startswith("/api/"):
            req_headers = Headers(scope=scope)
            hinted_tenant = (req_headers.get("x-tenant-id") or "").strip()
            if hinted_tenant:
                route = resolve_tenant_cell(hinted_tenant)
                if route.pinned and route.cell_id != local_cell:
                    has_auth = bool(
                        req_headers.get("authorization")
                        or req_headers.get("x-api-key")
                        or "access_token=" in (req_headers.get("cookie") or "")
                    )
                    await self._send_misdirected(
                        send, local_cell, local_region, route, include_endpoint=has_auth
                    )
                    return

        async def _send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Deployment-Cell"] = local_cell
                headers["X-Deployment-Region"] = local_region
            await send(message)

        await self.app(scope, receive, _send_wrapper)

    @staticmethod
    async def _send_misdirected(
        send: Send,
        local_cell: str,
        local_region: str,
        route: TenantCellRoute,
        *,
        include_endpoint: bool = True,
    ) -> None:
        exposed_endpoint = route.endpoint if (include_endpoint and route.endpoint) else ""
        payload = json.dumps(
            {
                "detail": (
                    f"Tenant '{route.tenant_id}' is pinned to cell '{route.cell_id}' "
                    f"(region '{route.region}'); retry request against target cell endpoint."
                ),
                "error_code": "TENANT_CELL_MISMATCH",
                "current_cell": local_cell,
                "target_cell": route.cell_id,
                "target_region": route.region,
                "target_endpoint": exposed_endpoint or None,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        resp_headers: list[tuple[bytes, bytes]] = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
            (b"cache-control", b"no-store"),
            (b"x-deployment-cell", local_cell.encode("latin-1")),
            (b"x-deployment-region", local_region.encode("latin-1")),
            (b"x-target-cell", route.cell_id.encode("latin-1")),
            (b"x-target-region", route.region.encode("latin-1")),
        ]
        if exposed_endpoint:
            resp_headers.append((b"x-target-endpoint", exposed_endpoint.encode("latin-1")))
        await send({"type": "http.response.start", "status": 421, "headers": resp_headers})
        await send({"type": "http.response.body", "body": payload, "more_body": False})

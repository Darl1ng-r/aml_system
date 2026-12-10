"""
Section 6 Scalability Hardening Verification Suite (All 13 Controls)
====================================================================
Verifies:
  - Consistent-hash tenant sharding (`ConsistentHashRing`, `resolve_tenant_shard_dsn`, Kafka partition key)
  - Multi-region cell routing & GDPR residency (`TenantCellRoutingMiddleware` HTTP 421 guard + headers)
  - `GET /health/region` global LB discovery probe (200 healthy / 503 draining)
  - Redis Sentinel HA + Redis Cluster parsing/topology & headless multi-pod cache `DEL` fan-out
  - Distributed atomic Redis WebSocket connection caps (`_acquire_distributed_ws_slot` / release)
  - Canonical versioned event envelope, consumer deduplication (`claim_event_once`), outbox header enrichment
  - Queue backpressure evaluation & allowlisted DLQ replay CLI validation
  - Kubernetes mTLS SANs (`aml-redis-cache-service`), `sessionAffinity: None`, `topology-mode: Auto`,
    Peak EWMA + dedicated `/ws` sticky Ingress, Envoy `LEAST_REQUEST` P2C + `/ws` upgrade,
    VPA (`updateMode: Off`), replica/cache HPAs, Karpenter NodePool, Redpanda 3-node seeds + `auto_create=false`,
    Redis Sentinel HA manifest, US/EU Kustomize cell overlays, and Cloudflare Global LB `multi_region.tf`.
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import uuid
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import yaml
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from database.outbox import record_outbox_event
from database.redis_db import get_redis_topology_modes, parse_host_port_nodes
from main import app as main_app
from routers import health as health_router
from routers.metrics import _acquire_distributed_ws_slot, _release_distributed_ws_slot
from scripts.replay_dlq import ALLOWED_DLQ_REPLAY_MAP, extract_message_tenant, validate_replay_pair
from services.async_jobs import evaluate_queue_backpressure
from services.cache_aside import CacheAsideClient
from services.event_envelope import build_event_envelope, claim_event_once, validate_event_envelope
from services.sharding import (
    ConsistentHashRing,
    TenantCellRoutingMiddleware,
    compute_kafka_partition_key,
    resolve_tenant_cell,
    resolve_tenant_shard_dsn,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent


# ═══════════════════════════════════════════════════════════════════════════
# 1. Consistent-Hash Sharding & Tenant Cell Routing Middleware (HTTP 421)
# ═══════════════════════════════════════════════════════════════════════════


def test_consistent_hash_ring_balance_and_minimal_remapping():
    ring_4 = ConsistentHashRing([f"shard-{i:02d}" for i in range(4)], vnodes=128)
    ring_5 = ConsistentHashRing([f"shard-{i:02d}" for i in range(5)], vnodes=128)

    keys = [f"tenant-{i}" for i in range(1000)]
    counts: dict[str, int] = {}
    moved = 0
    for k in keys:
        s4 = ring_4.get_shard(k)
        s5 = ring_5.get_shard(k)
        counts[s4] = counts.get(s4, 0) + 1
        if s4 != s5:
            moved += 1

    # Reasonable virtual-node balance across 4 shards (each gets >150 of 1000 keys)
    assert len(counts) == 4
    assert all(c > 150 for c in counts.values()), f"Unbalanced ring: {counts}"
    # Adding 5th shard remaps ~20% of keys (well under naive modulo's ~80%)
    assert moved < 320, f"Too many keys moved on shard expansion: {moved}/1000"

    replicas = ring_4.get_replica_shards("tenant-42", count=3)
    assert len(replicas) == 3 and len(set(replicas)) == 3


def test_tenant_shard_dsn_and_kafka_partition_key(monkeypatch):
    tid = str(uuid.uuid4())
    route = resolve_tenant_cell(tid)
    monkeypatch.setenv("TENANT_SHARD_DSNS_JSON", json.dumps({route.shard_id: "postgresql://shard-host/aml_db"}))
    shard_id, dsn = resolve_tenant_shard_dsn(tid, default_dsn="postgresql://default/aml_db")
    assert shard_id == route.shard_id
    assert dsn == "postgresql://shard-host/aml_db"
    assert compute_kafka_partition_key(tid, "acc-9") == f"{tid}:acc-9".encode()


@pytest.mark.asyncio
async def test_tenant_cell_routing_middleware_headers_and_421_guard(monkeypatch):
    eu_tenant = "11111111-1111-1111-1111-111111111111"
    us_tenant = "22222222-2222-2222-2222-222222222222"
    monkeypatch.setenv("DEPLOYMENT_CELL_ID", "cell-us-east-1")
    monkeypatch.setenv("DEPLOYMENT_REGION", "us-east-1")
    monkeypatch.setenv(
        "TENANT_CELL_ROUTING_JSON",
        json.dumps(
            {
                eu_tenant: {
                    "cell_id": "cell-eu-west-1",
                    "region": "eu-west-1",
                    "endpoint": "https://eu.aml.example.com",
                },
                us_tenant: {"cell_id": "cell-us-east-1", "region": "us-east-1"},
            }
        ),
    )

    mini = FastAPI()
    mini.add_middleware(TenantCellRoutingMiddleware)

    @mini.get("/api/v1/ping")
    async def _ping():
        return JSONResponse({"ok": True})

    transport = httpx.ASGITransport(app=mini)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_ok = await client.get("/api/v1/ping", headers={"X-Tenant-ID": us_tenant})
        assert r_ok.status_code == 200
        assert r_ok.headers["X-Deployment-Cell"] == "cell-us-east-1"
        assert r_ok.headers["X-Deployment-Region"] == "us-east-1"

        r_wrong_unauth = await client.get("/api/v1/ping", headers={"X-Tenant-ID": eu_tenant})
        assert r_wrong_unauth.status_code == 421
        assert "X-Target-Endpoint" not in r_wrong_unauth.headers
        assert r_wrong_unauth.json()["error_code"] == "TENANT_CELL_MISMATCH"

        r_wrong = await client.get(
            "/api/v1/ping",
            headers={"X-Tenant-ID": eu_tenant, "Authorization": "Bearer dummy-probe-token"},
        )
        assert r_wrong.status_code == 421
        assert r_wrong.headers["X-Target-Cell"] == "cell-eu-west-1"
        assert r_wrong.headers["X-Target-Region"] == "eu-west-1"
        assert r_wrong.headers["X-Target-Endpoint"] == "https://eu.aml.example.com"
        assert r_wrong.json()["error_code"] == "TENANT_CELL_MISMATCH"


@pytest.mark.asyncio
async def test_health_region_probe_healthy_and_draining(monkeypatch):
    monkeypatch.setenv("DEPLOYMENT_CELL_ID", "cell-eu-west-1")
    monkeypatch.setenv("DEPLOYMENT_REGION", "eu-west-1")
    monkeypatch.setattr(health_router, "_server_draining", False)

    transport = httpx.ASGITransport(app=main_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_up = await client.get("/health/region")
        assert r_up.status_code == 200
        body = r_up.json()
        assert body["status"] == "HEALTHY"
        assert body["cell_id"] == "cell-eu-west-1"
        assert body["region"] == "eu-west-1"
        assert body["shard_count"] >= 1
        assert r_up.headers["X-Deployment-Cell"] == "cell-eu-west-1"

        monkeypatch.setattr(health_router, "_server_draining", True)
        r_drain = await client.get("/health/region")
        assert r_drain.status_code == 503
        assert r_drain.json()["status"] == "DRAINING"


# ═══════════════════════════════════════════════════════════════════════════
# 2. Redis Sentinel HA, Cluster Modes & Multi-Pod Headless Cache Fan-Out
# ═══════════════════════════════════════════════════════════════════════════


def test_redis_node_parsing_and_topology_modes(monkeypatch):
    nodes = parse_host_port_nodes("s0:26379, s1:26380, s2", default_port=26379)
    assert nodes == [("s0", 26379), ("s1", 26380), ("s2", 26379)]

    monkeypatch.setenv("REDIS_SENTINEL_NODES", "s0:26379,s1:26379,s2:26379")
    monkeypatch.setenv("REDIS_CACHE_CLUSTER_NODES", "c0:6379,c1:6379,c2:6379")
    topo = get_redis_topology_modes()
    assert topo == {"state_redis_mode": "sentinel", "cache_redis_mode": "cluster"}

    monkeypatch.delenv("REDIS_CACHE_CLUSTER_NODES")
    monkeypatch.setenv("REDIS_CACHE_PEER_HEADLESS_HOST", "aml-redis-cache-headless")
    assert get_redis_topology_modes()["cache_redis_mode"] == "headless-fanout"


@pytest.mark.asyncio
async def test_cache_aside_headless_peer_fanout_deletes_all_cache_pods(monkeypatch):
    import redis.asyncio as async_redis

    monkeypatch.delenv("REDIS_CACHE_CLUSTER_NODES", raising=False)
    monkeypatch.setenv("REDIS_CACHE_PEER_HEADLESS_HOST", "aml-redis-cache-headless")

    deleted_hosts: list[str] = []

    class _FakePeerRedis:
        def __init__(self, *, host, **kwargs):
            self._host = host

        async def delete(self, *keys):
            deleted_hosts.append(self._host)
            return len(keys)

        async def aclose(self):
            return None

    async def _fake_getaddrinfo(host, port, **kwargs):
        return [
            (2, 1, 6, "", ("10.0.1.11", port)),
            (2, 1, 6, "", ("10.0.1.12", port)),
        ]

    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(async_redis, "Redis", _FakePeerRedis)

    primary_mock = AsyncMock()
    primary_mock.delete = AsyncMock(return_value=1)
    client = CacheAsideClient()
    monkeypatch.setattr(client, "_get_client", AsyncMock(return_value=primary_mock))

    total = await client.invalidate_keys(["v1:rules_list:t1:all"], namespace="rules_list")
    assert sorted(deleted_hosts) == ["10.0.1.11", "10.0.1.12"]
    assert total == 3  # 2 peers + 1 primary service delete


# ═══════════════════════════════════════════════════════════════════════════
# 3. Distributed WebSocket Admission Caps (Cross-Pod Statelessness)
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_distributed_websocket_slot_acquire_and_release():
    fake_redis = MagicMock()
    fake_redis.eval = AsyncMock(side_effect=[1, 0, 1])

    allowed1, used1 = await _acquire_distributed_ws_slot("u-1", "10.1.2.3", max_per_user=1, redis_client=fake_redis)
    assert allowed1 is True and used1 is True

    allowed2, used2 = await _acquire_distributed_ws_slot("u-1", "10.1.2.3", max_per_user=1, redis_client=fake_redis)
    assert allowed2 is False and used2 is True

    await _release_distributed_ws_slot("u-1", "10.1.2.3", redis_client=fake_redis)
    assert fake_redis.eval.call_count == 3


# ═══════════════════════════════════════════════════════════════════════════
# 4. Event Envelope, Consumer Idempotency, Outbox Headers & DLQ Replay
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_event_envelope_outbox_enrichment_and_dlq_replay(monkeypatch):
    monkeypatch.setenv("DEPLOYMENT_CELL_ID", "cell-us-east-1")
    monkeypatch.setenv("DEPLOYMENT_REGION", "us-east-1")

    env = build_event_envelope(
        event_type="aml.core.transaction.scored.v1",
        aggregate_type="TRANSACTION",
        aggregate_id="tx-123",
        tenant_id="tenant-abc",
        payload={"amount": "9500.00"},
    )
    ok, err = validate_event_envelope(env)
    assert ok is True and err is None
    assert env["partition_key"] == "tenant-abc:tx-123"
    assert env["cell_id"] == "cell-us-east-1"

    bad_ok, _ = validate_event_envelope({"event_id": "1", "schema_version": "bad"})
    assert bad_ok is False

    # Idempotent consumer deduplication via Redis SET NX EX
    fake_redis = MagicMock()
    fake_redis.set = AsyncMock(side_effect=[True, False])
    assert await claim_event_once("scoring-group", env["event_id"], redis_client=fake_redis) is True
    assert await claim_event_once("scoring-group", env["event_id"], redis_client=fake_redis) is False

    # Outbox header auto-enrichment
    mock_conn = AsyncMock()
    captured_args: dict[str, object] = {}

    async def _cap_exec(sql, *args):
        captured_args["headers"] = json.loads(args[6])

    mock_conn.execute = AsyncMock(side_effect=_cap_exec)
    await record_outbox_event(
        mock_conn,
        aggregate_type="ALERT",
        aggregate_id="alert-7",
        event_type="aml.alert.created.v1",
        payload={"severity": "HIGH"},
        tenant_id=str(uuid.uuid4()),
    )
    hdrs = captured_args["headers"]
    assert hdrs["schema_version"] == "1.0"
    assert hdrs["cell_id"] == "cell-us-east-1"
    assert "partition_key" in hdrs

    # Queue backpressure evaluation
    bp_ok = evaluate_queue_backpressure(100, max_depth=1000)
    assert bp_ok["overloaded"] is False and bp_ok["utilization_pct"] == 10.0
    bp_high = evaluate_queue_backpressure(1200, max_depth=1000)
    assert bp_high["overloaded"] is True and bp_high["recommended_retry_after_seconds"] >= 5

    # Allowlisted DLQ replay validation
    for dlq, target in ALLOWED_DLQ_REPLAY_MAP.items():
        assert validate_replay_pair(dlq) == (dlq, target)
    with pytest.raises(ValueError, match="Unsupported DLQ"):
        validate_replay_pair("arbitrary.topic")
    with pytest.raises(ValueError, match="cross-topic"):
        validate_replay_pair("aml.jobs.exports.dlq", "aml.transactions.raw")
    assert extract_message_tenant(b'{"tenant_id":"t-99"}') == "t-99"


# ═══════════════════════════════════════════════════════════════════════════
# 5. Kubernetes, mTLS SANs, Envoy, Redpanda, VPA & Multi-Region IaC Invariants
# ═══════════════════════════════════════════════════════════════════════════


def test_scalability_infrastructure_manifests_and_multi_region_iac():
    # 1. mTLS certificate includes aml-redis-cache-service, sentinel, IAM, and replica-headless SANs
    mtls_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/mtls-mesh.yaml").read_text()) if d]
    leaf_cert = next(d for d in mtls_docs if d.get("metadata", {}).get("name") == "aml-internal-services-tls")
    sans = set(leaf_cert["spec"]["dnsNames"])
    for expected_san in (
        "aml-redis-cache-service",
        "aml-redis-cache-service.aml-system.svc.cluster.local",
        "aml-redis-cache-headless",
        "aml-redis-sentinel-service",
        "aml-iam-service",
        "*.aml-postgres-replica-headless.aml-system.svc.cluster.local",
    ):
        assert expected_san in sans, f"Missing TLS SAN {expected_san!r} in mtls-mesh.yaml"

    # 2. Stateless REST sessionAffinity: None + same-AZ topology-mode: Auto
    for rel, svc_name in (
        ("deployments/kubernetes/fastapi-app.yaml", "aml-fastapi-service"),
        ("deployments/kubernetes/pgbouncer.yaml", "aml-pgbouncer-service"),
        ("deployments/kubernetes/postgres.yaml", "aml-postgres-replica"),
        ("deployments/kubernetes/redis.yaml", "aml-redis-cache-service"),
    ):
        docs = [d for d in yaml.safe_load_all((ROOT / rel).read_text()) if d]
        svc = next(d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == svc_name)
        assert svc["spec"].get("sessionAffinity") == "None", f"{svc_name} must enforce sessionAffinity: None"
        assert svc["metadata"]["annotations"]["service.kubernetes.io/topology-mode"] == "Auto"

    # 3. Redis headless service + KMS PVC + Sentinel HA quorum (3 replicas, PDB minAvailable=2)
    redis_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/redis.yaml").read_text()) if d]
    assert any(d["kind"] == "Service" and d["metadata"]["name"] == "aml-redis-cache-headless" for d in redis_docs)
    sent_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/redis-sentinel-ha.yaml").read_text()) if d]
    sent_sts = next(d for d in sent_docs if d["kind"] == "StatefulSet")
    sent_pdb = next(d for d in sent_docs if d["kind"] == "PodDisruptionBudget")
    assert sent_sts["spec"]["replicas"] == 3 and sent_pdb["spec"]["minAvailable"] == 2

    # 4. Ingress EWMA load balancing + dedicated /ws sticky Ingress
    ing_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/ingress-tls.yaml").read_text()) if d]
    rest_ing = next(d for d in ing_docs if d["kind"] == "Ingress" and d["metadata"]["name"] == "aml-ingress")
    ws_ing = next(d for d in ing_docs if d["kind"] == "Ingress" and d["metadata"]["name"] == "aml-ingress-ws")
    assert rest_ing["metadata"]["annotations"]["nginx.ingress.kubernetes.io/load-balance"] == "ewma"
    assert ws_ing["metadata"]["annotations"]["nginx.ingress.kubernetes.io/affinity"] == "cookie"
    assert ws_ing["metadata"]["annotations"]["nginx.ingress.kubernetes.io/proxy-buffering"] == "off"

    # 5. Envoy LEAST_REQUEST P2C + /ws WebSocket upgrade route
    envoy_doc = yaml.safe_load((ROOT / "deployments/docker/envoy/envoy.yaml").read_text())
    for cluster in envoy_doc["static_resources"]["clusters"]:
        assert cluster["lb_policy"] == "LEAST_REQUEST"
    routes = envoy_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0]["routes"]
    assert any(r["match"].get("prefix") == "/ws" and r["route"].get("upgrade_configs") for r in routes)

    # 6. Redpanda 3-node seed_servers + auto_create_topics_enabled=false + KMS PVC
    rp_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/redpanda.yaml").read_text()) if d]
    rp_sts = next(d for d in rp_docs if d["kind"] == "StatefulSet")
    rp_cmd = " ".join(rp_sts["spec"]["template"]["spec"]["containers"][0]["command"])
    assert "auto_create_topics_enabled=false" in rp_cmd
    for node_idx in ("aml-redpanda-0", "aml-redpanda-1", "aml-redpanda-2"):
        assert node_idx in rp_cmd
    assert rp_sts["spec"]["volumeClaimTemplates"][0]["spec"]["storageClassName"] == "aml-kms-encrypted-gp3"

    # 7. VPA (updateMode=Off so zero HPA conflicts) + Replica/Cache HPAs + Karpenter NodePool
    vpa_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/autoscaling-vpa-and-nodes.yaml").read_text()) if d]
    vpas = [d for d in vpa_docs if d["kind"] == "VerticalPodAutoscaler"]
    hpas = [d for d in vpa_docs if d["kind"] == "HorizontalPodAutoscaler"]
    assert len(vpas) == 5
    assert all(v["spec"]["updatePolicy"]["updateMode"] == "Off" for v in vpas)
    assert {h["metadata"]["name"] for h in hpas} == {"aml-postgres-replica-hpa", "aml-redis-cache-hpa"}
    assert any(d["kind"] == "NodePool" for d in vpa_docs)

    # 8. US & EU multi-region Kustomize overlays + Cloudflare Global LB multi_region.tf
    for cell, region in (("cell-us-east-1", "us-east-1"), ("cell-eu-west-1", "eu-west-1")):
        ov_path = ROOT / f"deployments/kubernetes/overlays/{cell}/kustomization.yaml"
        assert ov_path.exists()
        raw = ov_path.read_text()
        assert cell in raw and region in raw and "aml-redis-cache-headless" in raw
        parsed = yaml.safe_load(raw)
        assert "../prod" in parsed["resources"]

    mr_tf = (ROOT / "deployments/edge/terraform/multi_region.tf").read_text()
    for token in (
        'path            = "/health/region"',
        'steering_policy  = "geo"',
        'session_affinity = "none"',
        "cell_us_east_1",
        "cell_eu_west_1",
    ):
        assert token in mr_tf

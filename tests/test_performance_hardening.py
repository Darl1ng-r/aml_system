"""
Section 5 Performance Hardening Verification Suite
==================================================
Verifies all 18 Performance controls:
  - Pure-ASGI CompressionMiddleware (Brotli `br` preference, GZip fallback, SSE bypass, Vary header)
  - Build-time precompressed `.br`/`.gz` static bundles + browser caching (`/static/dist/*`, `/static/images/*`, `/robots.txt`, `/sitemap.xml`)
  - Redis `cache_aside` query caching + post-commit invalidation (`/metrics/dashboard`, `/rules`, `/risk-appetite`, `/watchlist/status`)
  - Cursor pagination + read-replica routing (`/fincen/sar/drafts`, `/notifications`, `/qa/queue`)
  - Batch APIs (`POST /api/v1/transactions/batch`, `POST /api/v1/screening/batch` + max-bound 422 enforcement)
  - Streaming (`GET /api/v1/transactions/export/ndjson`, chunked `GET /api/v1/audit/logs/export`, SSE `GET /api/v1/jobs/{job_id}/events` + `POST /api/v1/jobs/{job_id}/cancel`)
  - Outbound HTTP/2 & keep-alive pooling (`get_http_client`, `is_http2_enabled`)
  - Ingress Keep-Alive (< Uvicorn 75s) + HTTP/2 + Brotli, Envoy compressor + keep-alive, Cloudflare CDN Terraform (`cdn.tf`)
  - AVIF + responsive 640w WebP/AVIF image optimization & `<picture>` lazy loading
"""

from __future__ import annotations

import gzip
import json
import pathlib
import uuid
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import brotli
import httpx
import pytest
import yaml
from fastapi import FastAPI
from fastapi.responses import JSONResponse, StreamingResponse

from main import app as main_app
from services.compression import CompressionMiddleware, _select_encoding
from services.http_client import DEFAULT_HTTP_LIMITS, get_http_client, is_http2_enabled

ROOT = pathlib.Path(__file__).resolve().parent.parent


# ═══════════════════════════════════════════════════════════════════════════
# 1. Pure-ASGI CompressionMiddleware (Brotli + GZip + SSE Bypass)
# ═══════════════════════════════════════════════════════════════════════════


def test_select_encoding_prefers_brotli_and_honors_q_values():
    assert _select_encoding("gzip, deflate, br") == "br"
    assert _select_encoding("gzip;q=1.0, br;q=0.5") == "gzip"
    assert _select_encoding("gzip") == "gzip"
    assert _select_encoding("br;q=0, gzip;q=0") is None
    assert _select_encoding("") is None


@pytest.mark.asyncio
async def test_compression_middleware_brotli_gzip_small_skip_and_sse_bypass():
    mini = FastAPI()
    mini.add_middleware(CompressionMiddleware, minimum_size=500)

    large_payload = {"records": [{"id": i, "description": "AML transaction telemetry payload"} for i in range(40)]}

    @mini.get("/large")
    async def _large():
        return JSONResponse(large_payload)

    @mini.get("/small")
    async def _small():
        return JSONResponse({"ok": True})

    @mini.get("/events")
    async def _events():
        async def _gen():
            yield "event: status\ndata: " + ("x" * 1200) + "\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream")

    transport = httpx.ASGITransport(app=mini)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Brotli preferred over GZip
        r_br = await client.get("/large", headers={"Accept-Encoding": "gzip, br"})
        assert r_br.status_code == 200
        assert r_br.headers.get("content-encoding") == "br"
        assert "Accept-Encoding" in r_br.headers.get("vary", "")
        assert r_br.json()["records"][0]["id"] == 0

        # 2. GZip fallback when client only accepts gzip
        r_gz = await client.get("/large", headers={"Accept-Encoding": "gzip"})
        assert r_gz.status_code == 200
        assert r_gz.headers.get("content-encoding") == "gzip"
        assert "Accept-Encoding" in r_gz.headers.get("vary", "")
        assert r_gz.json()["records"][0]["id"] == 0

        # 3. Small response skipped
        r_small = await client.get("/small", headers={"Accept-Encoding": "br, gzip"})
        assert r_small.status_code == 200
        assert "content-encoding" not in r_small.headers

        # 4. SSE text/event-stream never buffered/compressed
        r_sse = await client.get("/events", headers={"Accept-Encoding": "br, gzip"})
        assert r_sse.status_code == 200
        assert "content-encoding" not in r_sse.headers
        assert "event: status" in r_sse.text


# ═══════════════════════════════════════════════════════════════════════════
# 2. Precompressed Static Assets & Browser Caching Headers
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_static_precompressed_sidecars_and_browser_caching():
    manifest = json.loads((ROOT / "static/dist/asset-manifest.json").read_text(encoding="utf-8"))
    first_asset = next(iter(manifest["assets"].values()))
    dist_url = first_asset["url"]
    dist_file = ROOT / "static" / first_asset["dist"]
    assert dist_file.with_suffix(dist_file.suffix + ".br").exists()
    assert dist_file.with_suffix(dist_file.suffix + ".gz").exists()
    assert first_asset["brotli_bytes"] < first_asset["min_bytes"]
    assert first_asset["gzip_bytes"] < first_asset["min_bytes"]

    transport = httpx.ASGITransport(app=main_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_br = await client.get(dist_url, headers={"Accept-Encoding": "br, gzip"})
        assert r_br.status_code == 200
        assert r_br.headers.get("content-encoding") == "br"
        assert "immutable" in r_br.headers.get("cache-control", "")
        assert "Accept-Encoding" in r_br.headers.get("vary", "")
        assert len(r_br.content) > 0

        r_img = await client.get("/static/images/aml_hero_editorial.avif", headers={"Accept-Encoding": "identity"})
        assert r_img.status_code == 200
        assert "max-age=604800" in r_img.headers.get("cache-control", "")
        assert "stale-while-revalidate=86400" in r_img.headers.get("cache-control", "")

        r_robots = await client.get("/robots.txt")
        assert r_robots.status_code == 200
        assert "max-age=3600" in r_robots.headers.get("cache-control", "")
        assert "max-age=86400" in r_robots.headers.get("cdn-cache-control", "")

        r_sitemap = await client.get("/sitemap.xml")
        assert r_sitemap.status_code == 200
        assert "max-age=3600" in r_sitemap.headers.get("cache-control", "")
        assert "max-age=86400" in r_sitemap.headers.get("cdn-cache-control", "")


# ═══════════════════════════════════════════════════════════════════════════
# 3. Redis Query Caching & Post-Commit Invalidation
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_dashboard_rules_risk_appetite_and_watchlist_use_cache_aside(monkeypatch):
    from routers import metrics as metrics_router
    from routers import risk_appetite as ra_router
    from routers import rules as rules_router
    from routers import watchlist as wl_router
    from services import cache_aside as ca_mod

    seen_namespaces: list[str] = []

    async def _fake_get_or_load(*, namespace, tenant_id, key, loader, **kwargs):
        seen_namespaces.append(namespace)
        return await loader()

    monkeypatch.setattr(ca_mod.cache_aside, "get_or_load", _fake_get_or_load)

    tenant = str(uuid.uuid4())
    user = {"id": str(uuid.uuid4()), "username": "admin1", "role": "ADMIN", "tenant_id": tenant}

    monkeypatch.setattr(metrics_router, "fetch_dashboard_metrics_repo", AsyncMock(return_value={"open_alerts": 3}))
    await metrics_router.get_dashboard_metrics(request=None, current_user=user)

    monkeypatch.setattr(rules_router, "list_rule_configs_repo", AsyncMock(return_value=[]))
    await rules_router.list_rules(request=None, current_user=user)

    monkeypatch.setattr(ra_router, "fetch_risk_appetite_repo", AsyncMock(return_value=None))
    await ra_router.get_risk_appetite_settings(request=None, current_user=user)

    monkeypatch.setattr(wl_router, "fetch_pep_watchlist_status_repo", AsyncMock(return_value=(12, datetime.now(UTC))))
    await wl_router.get_watchlist_status(current_user=user)

    assert seen_namespaces == ["metrics_dashboard", "rules_list", "risk_appetite", "watchlist_status"]


# ═══════════════════════════════════════════════════════════════════════════
# 4. Cursor Pagination & Read-Replica Routing
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_fincen_sar_drafts_notifications_and_qa_support_cursor_pagination(monkeypatch):
    from fastapi import Response as FastAPIResponse

    from database.pagination import decode_keyset_cursor
    from routers import fincen as fincen_router
    from routers import notifications as notif_router
    from routers import qa as qa_router

    tenant = str(uuid.uuid4())
    user = {"id": str(uuid.uuid4()), "username": "mlro1", "role": "MLRO", "tenant_id": tenant}
    now = datetime.now(UTC)

    # 1. SAR drafts cursor + headers + read-replica default
    drafts_rows = [
        {
            "id": uuid.uuid4(),
            "alert_id": None,
            "case_id": None,
            "status": "DRAFT",
            "drafted_by_username": "analyst1",
            "narrative": "Structuring pattern",
            "reviewed_by_username": None,
            "rejection_reason": None,
            "created_at": now,
        }
        for _ in range(3)
    ]
    captured_sar_kwargs: dict[str, object] = {}

    async def _fake_list_sar_drafts(**kwargs):
        captured_sar_kwargs.update(kwargs)
        return drafts_rows

    monkeypatch.setattr(fincen_router, "list_sar_drafts_repo", _fake_list_sar_drafts)
    sar_resp = FastAPIResponse()
    sar_list = await fincen_router.list_sar_drafts(response=sar_resp, current_user=user, limit=2, cursor=None)
    assert isinstance(sar_list, list) and len(sar_list) == 2
    assert sar_resp.headers["X-Has-More"] == "true"
    assert sar_resp.headers.get("X-Next-Cursor")
    assert captured_sar_kwargs["read_conn_factory"] is fincen_router.get_async_db_read_conn
    _ts_decoded, id_decoded = decode_keyset_cursor(sar_resp.headers["X-Next-Cursor"])
    assert str(id_decoded) == sar_list[-1]["draft_id"]

    # 2. Notifications cursor
    notif_rows = [
        {
            "id": uuid.uuid4(),
            "category": "ALERT",
            "severity": "HIGH",
            "title": "New Alert",
            "body": "Review required",
            "link_url": "/triage",
            "resource_type": "ALERT",
            "resource_id": "1",
            "is_read": False,
            "created_at": now,
        }
        for _ in range(3)
    ]
    monkeypatch.setattr(notif_router, "list_notifications_repo", AsyncMock(return_value=(notif_rows, 3)))
    notif_payload = await notif_router.list_notifications(request=None, unread_only=False, limit=2, cursor=None, current_user=user)
    assert notif_payload["has_more"] is True
    assert notif_payload["next_cursor"] is not None
    assert len(notif_payload["items"]) == 2

    # 3. QA Queue cursor
    qa_rows = [
        {
            "id": uuid.uuid4(),
            "alert_id": uuid.uuid4(),
            "case_id": None,
            "rule_name": "STRUCTURING",
            "threat_level": "HIGH",
            "original_disposition": "CLOSED_FALSE_POSITIVE",
            "original_analyst_username": "a1",
            "qa_reviewer_username": None,
            "status": "PENDING",
            "qa_notes": None,
            "sampled_at": now,
            "reviewed_at": None,
        }
        for _ in range(3)
    ]
    monkeypatch.setattr(
        qa_router,
        "fetch_qa_queue_repo",
        AsyncMock(return_value=(qa_rows, {"pending_count": 3, "passed_count": 1, "failed_count": 0})),
    )
    qa_resp = FastAPIResponse()
    qa_payload = await qa_router.get_qa_queue(response=qa_resp, status_filter=None, limit=2, cursor=None, current_user=user)
    assert qa_payload["has_more"] is True
    assert qa_payload["next_cursor"] is not None
    assert qa_resp.headers["X-Has-More"] == "true"
    assert len(qa_payload["items"]) == 2


# ═══════════════════════════════════════════════════════════════════════════
# 5. Batch APIs & Streaming (NDJSON, Chunked Audit CSV, SSE Job Events)
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_batch_transaction_ingest_and_bounds(monkeypatch):
    from pydantic import ValidationError

    from repositories import transaction_repo as tx_repo
    from routers import transactions as tx_router

    base_tx = {
        "sender_account": "ACC-1001",
        "receiver_account": "ACC-2002",
        "amount": "250.50",
        "currency": "USD",
        "timestamp": datetime.now(UTC).isoformat(),
        "country": "US",
        "channel": "WIRE",
    }

    # Exceeding max_length=100 fails Pydantic validation
    with pytest.raises(ValidationError):
        tx_router.TransactionBatchIngestRequest(transactions=[base_tx] * 101)

    req = tx_router.TransactionBatchIngestRequest(transactions=[base_tx, {**base_tx, "amount": "500.00"}])
    captured: dict[str, object] = {}

    async def _fake_batch_outbox(*, tenant_id, items, **kwargs):
        captured["count"] = len(items)
        return len(items)

    monkeypatch.setattr(tx_repo, "buffer_async_transaction_batch_outbox_repo", _fake_batch_outbox)
    user = {"id": str(uuid.uuid4()), "username": "api_bot", "role": "ADMIN", "tenant_id": str(uuid.uuid4())}

    res = await tx_router.ingest_transactions_batch(payload=req, current_user=user)
    assert res["status"] == "ACCEPTED"
    assert res["accepted_count"] == 2
    assert res["rejected_count"] == 0
    assert captured["count"] == 2
    assert len(res["results"]) == 2


@pytest.mark.asyncio
async def test_batch_screening_and_bounds(monkeypatch):
    from pydantic import ValidationError

    from routers import screening as scr_router
    from services import cache_aside as ca_mod

    with pytest.raises(ValidationError):
        scr_router.BatchScreeningRequest(entities=[{"name": "Entity"}] * 51)

    monkeypatch.setattr(
        scr_router,
        "perform_sanctions_search",
        AsyncMock(side_effect=lambda name, *a, **kw: {"match_found": "Sanctioned" in name, "score": 0.95 if "Sanctioned" in name else 0.0, "source_list": "OFAC" if "Sanctioned" in name else None}),
    )
    monkeypatch.setattr(
        scr_router,
        "perform_pep_search",
        AsyncMock(return_value={"match_found": False, "score": 0.0, "source_list": None}),
    )
    async def _pass_through(**kw):
        return await kw["loader"]()

    monkeypatch.setattr(ca_mod.cache_aside, "get_or_load", _pass_through)

    req = scr_router.BatchScreeningRequest(
        entities=[
            scr_router.ScreeningRequest(name="Clean Corp"),
            scr_router.ScreeningRequest(name="Sanctioned Syndicate"),
        ]
    )
    user = {"id": str(uuid.uuid4()), "username": "analyst1", "role": "ANALYST", "tenant_id": str(uuid.uuid4())}
    res = await scr_router.batch_screen_sanctions_and_pep(payload=req, es=None, current_user=user)
    assert res["total"] == 2
    assert res["matched_count"] == 1
    assert res["results"][0]["query_name"] == "Clean Corp"
    assert res["results"][1]["match_found"] is True


@pytest.mark.asyncio
async def test_streaming_ndjson_audit_csv_and_job_sse_plus_cancel(monkeypatch):
    from repositories import transaction_repo as tx_repo
    from routers import audit as audit_router
    from routers import jobs as jobs_router
    from routers import transactions as tx_router

    tenant = str(uuid.uuid4())
    user = {"id": str(uuid.uuid4()), "username": "mlro1", "role": "MLRO", "tenant_id": tenant}
    now = datetime.now(UTC)

    # 1. NDJSON transactions streaming
    async def _fake_tx_chunks(**kwargs):
        yield [
            {
                "id": uuid.uuid4(),
                "amount": "1250.00",
                "currency": "USD",
                "amount_base_usd": "1250.00",
                "fx_rate_applied": "1.0",
                "status": "COMPLETED",
                "timestamp": now,
                "country": "US",
                "channel": "WIRE",
                "sender_account": "ACC-1",
                "sender_name": "Alice",
                "receiver_account": "ACC-2",
                "receiver_name": "Bob",
            }
        ]

    monkeypatch.setattr(tx_repo, "iter_transactions_ndjson_chunks_repo", _fake_tx_chunks)
    ndjson_resp = await tx_router.export_transactions_ndjson(max_rows=100, chunk_size=50, current_user=user)
    assert isinstance(ndjson_resp, StreamingResponse)
    assert ndjson_resp.media_type == "application/x-ndjson"
    assert ndjson_resp.headers["X-Accel-Buffering"] == "no"
    chunks = [c async for c in ndjson_resp.body_iterator]
    parsed_line = json.loads("".join(chunks).strip())
    assert parsed_line["sender_account"] == "ACC-1"

    # 2. Chunked Audit CSV & NDJSON streaming
    async def _fake_audit_chunks(**kwargs):
        yield [
            {
                "id": 101,
                "created_at": now,
                "actor_id": "u1",
                "actor_username": "mlro1",
                "actor_role": "MLRO",
                "actor_ip": "10.0.0.1",
                "action": "ALERT_RESOLVED",
                "resource_type": "ALERT",
                "resource_id": "a1",
                "details": {"ok": True},
            }
        ]

    monkeypatch.setattr(audit_router, "iter_audit_export_chunks_repo", _fake_audit_chunks)
    csv_resp = await audit_router.export_audit_logs(format="csv", current_user=user)
    assert isinstance(csv_resp, StreamingResponse)
    assert csv_resp.headers["X-Accel-Buffering"] == "no"
    csv_body = "".join([c async for c in csv_resp.body_iterator])
    assert "ID,Timestamp,Actor" in csv_body and "ALERT_RESOLVED" in csv_body

    # 3. SSE Job Progress Streaming & Cancel
    job_id = str(uuid.uuid4())
    completed_job = {
        "job_id": job_id,
        "tenant_id": tenant,
        "job_type": "EXPORT_ALERTS_CSV",
        "status": "COMPLETED",
        "requested_by": "mlro1",
        "retry_count": 0,
        "updated_at": now.isoformat(),
    }
    monkeypatch.setattr(jobs_router, "get_async_job_repo", AsyncMock(return_value=completed_job))

    class _FakeReq:
        async def is_disconnected(self) -> bool:
            return False

    sse_resp = await jobs_router.stream_async_job_events(
        job_id=job_id,
        request=_FakeReq(),  # type: ignore[arg-type]
        poll_interval_seconds=0.2,
        max_seconds=5,
        current_user=user,
    )
    assert isinstance(sse_resp, StreamingResponse)
    assert sse_resp.media_type == "text/event-stream"
    assert sse_resp.headers["X-Accel-Buffering"] == "no"
    sse_text = "".join([c async for c in sse_resp.body_iterator])
    assert "event: status" in sse_text and "event: done" in sse_text

    monkeypatch.setattr(
        jobs_router,
        "cancel_async_job_atomic",
        AsyncMock(return_value=({**completed_job, "status": "CANCELLED"}, "CANCELLED")),
    )
    cancel_res = await jobs_router.cancel_async_job(job_id=job_id, current_user=user)
    assert cancel_res["status"] == "CANCELLED"


# ═══════════════════════════════════════════════════════════════════════════
# 6. Pooling, HTTP/2, HTTP/3, Keep-Alive, CDN IaC & AVIF Image Optimization
# ═══════════════════════════════════════════════════════════════════════════


def test_http_client_pooling_and_infra_performance_manifests():
    # Outbound shared client pooling & keep-alive limits
    assert DEFAULT_HTTP_LIMITS.max_connections == 100
    assert DEFAULT_HTTP_LIMITS.max_keepalive_connections == 20
    assert DEFAULT_HTTP_LIMITS.keepalive_expiry == 30.0
    client = get_http_client()
    assert client is get_http_client()
    assert isinstance(is_http2_enabled(), bool)

    # NGINX Ingress keep-alive (< Uvicorn 75s), HTTP/2, TLS 1.3, Brotli
    ing_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/ingress-tls.yaml").read_text()) if d]
    ann = ing_docs[0]["metadata"]["annotations"]
    assert int(ann["nginx.ingress.kubernetes.io/upstream-keepalive-timeout"]) < 75
    assert int(ann["nginx.ingress.kubernetes.io/upstream-keepalive-connections"]) >= 64
    assert int(ann["nginx.ingress.kubernetes.io/upstream-keepalive-requests"]) >= 1000
    assert ann["nginx.ingress.kubernetes.io/use-http2"] == "true"
    assert ann["nginx.ingress.kubernetes.io/enable-brotli"] == "true"

    # Envoy HTTP/2, Brotli+GZip compressor, upstream keep-alive & idle_timeout < 75s
    envoy_raw = (ROOT / "deployments/docker/envoy/envoy.yaml").read_text()
    envoy_doc = yaml.safe_load(envoy_raw)
    assert "envoy.filters.http.compressor" in envoy_raw
    assert "compression.brotli.compressor.v3.Brotli" in envoy_raw
    assert "compression.gzip.compressor.v3.Gzip" in envoy_raw
    assert "http2_protocol_options" in envoy_raw
    assert "tcp_keepalive" in envoy_raw
    assert len(envoy_doc["static_resources"]["clusters"]) == 2

    # Cloudflare CDN Terraform IaC (HTTP/3, 0-RTT, Brotli, Early Hints, Tiered Cache, PII Bypass)
    cdn_tf = (ROOT / "deployments/edge/terraform/cdn.tf").read_text()
    for token in (
        'http3            = "on"',
        'zero_rtt         = "on"',
        'brotli           = "on"',
        'early_hints      = "on"',
        "cloudflare_tiered_cache",
        "http_request_cache_settings",
        "cache = false",
    ):
        assert token in cdn_tf, f"Missing {token!r} in cdn.tf"

    # AVIF + responsive 640w WebP/AVIF images exist and beat JPG/WebP sizes
    images_dir = ROOT / "static/images"
    for stem in (
        "aml_hero_editorial",
        "aml_arch_headquarters",
        "aml_bento_investigator",
        "aml_bento_terminal",
        "aml_feature_briefing",
    ):
        jpg = (images_dir / f"{stem}.jpg").stat().st_size
        webp = (images_dir / f"{stem}.webp").stat().st_size
        avif = (images_dir / f"{stem}.avif").stat().st_size
        avif_640 = (images_dir / f"{stem}-640w.avif").stat().st_size
        webp_640 = (images_dir / f"{stem}-640w.webp").stat().st_size
        assert avif < webp < jpg, f"Expected AVIF < WebP < JPG for {stem}"
        assert avif_640 < avif and webp_640 < webp

    # Landing & login HTML reference AVIF + responsive srcset + decoding="async"
    landing_html = (ROOT / "static/landing.html").read_text()
    assert 'type="image/avif"' in landing_html
    assert "-640w.avif 640w" in landing_html
    assert 'fetchpriority="high"' in landing_html
    assert "imagesrcset=" in landing_html
    assert landing_html.count('decoding="async"') >= 9

    login_html = (ROOT / "static/login.html").read_text()
    assert 'type="image/avif"' in login_html and 'decoding="async"' in login_html

    # Brotli/GZip sanity check (ensures imports used)
    assert brotli.decompress(brotli.compress(b"sentinel")) == b"sentinel"
    assert gzip.decompress(gzip.compress(b"sentinel")) == b"sentinel"

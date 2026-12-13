import asyncio
import json
import logging
import os
import re
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from config import settings
from database.neo4j_db import close_neo4j_driver
from observability.event_loop_monitor import event_loop_monitor
from observability.logging import setup_json_logging
from observability.middleware import (
    CorrelationIdMiddleware,
    ReadAfterWriteStickinessMiddleware,
    RequestTimeoutMiddleware,
)
from routers import (
    accounts,
    alerts,
    api_keys,
    architecture,
    audit,
    auth,
    cases,
    compliance_reporting,
    ctr,
    customers,
    enterprise,
    evidence,
    fincen,
    health,
    jobs,
    jwks,
    locks,
    metrics,
    ml_feedback,
    network,
    notifications,
    onboarding,
    privacy,
    qa,
    rfi,
    risk_appetite,
    rules,
    screening,
    search,
    siem,
    sso,
    str_batch,
    transactions,
    watchlist,
    webhooks,
    workflow_ops,
)
from services.csrf import CSRFProtectionMiddleware
from services.trusted_proxy import TrustedProxyMiddleware

# ── Structured JSON logging (called early; re-applied after Alembic in startup) ──
setup_json_logging(service_name="aml-api-engine")
logger = logging.getLogger(__name__)

MIME_TEXT_HTML = "text/html"
LOGIN_ROUTE = "/login"

# Shutdown event shared between the FastAPI app and the sync worker
_worker_shutdown_event = asyncio.Event()

# Task reference retention to prevent premature garbage collection
_background_tasks: set[asyncio.Task] = set()


def create_background_task(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return task


_observability_initialized = False


def _init_observability(app_instance: FastAPI) -> None:
    import sys
    global _observability_initialized
    if _observability_initialized:
        return
    _observability_initialized = True

    # 0c. Initialise OpenTelemetry tracing (skip live OTLP gRPC socket exporter during pytest)
    if "pytest" not in sys.modules and not os.getenv("PYTEST_CURRENT_TEST"):
        try:
            from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

            from observability.tracing import init_tracer
            init_tracer(
                service_name=settings.otel_service_name,
                endpoint=settings.otel_exporter_endpoint,
            )
            FastAPIInstrumentor.instrument_app(app_instance)
            logger.info("OpenTelemetry FastAPI instrumentation enabled.")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"OpenTelemetry init skipped (non-fatal): {e}")

    # 0d. Initialise Sentry error tracking with mandatory PII/SAR before_send & before_breadcrumb scrubbers
    try:
        from observability.error_tracking import init_error_tracking

        init_error_tracking("aml-api-engine")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Sentry init skipped (non-fatal): {e}")


async def _init_postgres_and_migrations(allow_offline: bool) -> bool:
    from database.postgres import init_db_pool
    pg_connected = False
    try:
        await init_db_pool()
        pg_connected = True
    except Exception as e:
        logger.critical(f"CRITICAL: Could not initialize PostgreSQL: {e}")
        if not allow_offline:
            raise RuntimeError("PostgreSQL database initialization failed") from e
        logger.warning("ALLOW_OFFLINE_DEV active: Continuing without PostgreSQL connection.")

    run_migrations = getattr(settings, "run_migrations_on_startup", False) or os.getenv("RUN_MIGRATIONS_ON_STARTUP", "false").lower() == "true"
    if pg_connected and run_migrations:
        try:
            from alembic import command as alembic_command
            from alembic.config import Config as AlembicConfig
            alembic_cfg = AlembicConfig("alembic.ini")
            await asyncio.to_thread(alembic_command.upgrade, alembic_cfg, "head")
            setup_json_logging(service_name="aml-api-engine")
            logger.info("Alembic database migrations applied successfully.")
        except Exception as e:
            logger.critical(f"CRITICAL: Alembic migration failed: {e}")
            if not allow_offline:
                raise RuntimeError("Database migration failed") from e
            logger.warning("ALLOW_OFFLINE_DEV active: Continuing without running Alembic migrations.")
    elif pg_connected:
        logger.info("Startup Alembic migrations skipped (managed via dedicated Kubernetes Job).")
    return pg_connected


async def _init_redis(allow_offline: bool) -> None:
    from database.redis_db import (
        get_async_cache_redis_client,
        get_async_redis_client,
        get_redis_client,
    )
    try:
        get_redis_client()
        await get_async_redis_client()
    except Exception as e:
        logger.critical(f"CRITICAL: Could not connect to Redis: {e}")
        if not allow_offline:
            raise RuntimeError("Redis state store is required for startup") from e
        logger.warning("ALLOW_OFFLINE_DEV active: Continuing without Redis connection.")

    # Fail-open warmup of dedicated Cache Redis (allkeys-lfu, <= 200ms timeout)
    try:
        await get_async_cache_redis_client()
    except Exception as e:  # noqa: BLE001
        logger.warning("Dedicated Cache Redis warmup skipped (failing open to DB): %s", e)


async def startup_db_clients(app_instance: FastAPI):
    logger.info("Starting up database connections...")
    from services.tls_manager import validate_mtls_configuration
    from services.vault_loader import VaultSecretsLoader

    # 0. Bootstrap Vault secrets (must be FIRST — all subsequent steps depend on it)
    try:
        await VaultSecretsLoader.bootstrap()
        logger.info("Vault secrets loaded successfully.")
    except RuntimeError as e:
        logger.critical(f"CRITICAL: Vault secrets bootstrap failed: {e}")
        raise

    # 0b. TLS/mTLS validation
    validate_mtls_configuration(strict=settings.strict_mtls or settings.enable_tls)

    # 0b2. Fail fast in hardened environments if EMAIL_TRANSPORT is unconfigured or 'log'
    if getattr(settings, "is_hardened", settings.is_production) and not os.getenv("PYTEST_CURRENT_TEST"):
        from services.email_delivery import get_email_transport

        get_email_transport()

    # 0c & 0d. Observability
    _init_observability(app_instance)

    # P0-08: Single source of truth — never let raw os.getenv("ALLOW_OFFLINE_DEV") override settings.allow_offline_dev
    allow_offline = bool(getattr(settings, "allow_offline_dev", False)) and not getattr(
        settings, "is_hardened", settings.is_production
    )

    # 1. PostgreSQL & Migrations
    await _init_postgres_and_migrations(allow_offline)

    # 2. Redis
    await _init_redis(allow_offline)

    # Tier 2 (Soft Dependencies & Warmup): Async Non-Blocking
    create_background_task(warm_soft_dependencies(allow_offline))


async def warm_soft_dependencies(allow_offline: bool):
    """Asynchronously initializes and pre-warms soft dependencies without blocking startup (Finding #1)."""
    from database.elasticsearch_db import get_async_elasticsearch_client, get_elasticsearch_client
    from database.neo4j_db import get_async_neo4j_driver, get_neo4j_driver
    from scripts.sync_worker import main as run_sync_worker

    # 3. Initialize Neo4j only when explicitly enabled (P2-22)
    if getattr(settings, "enable_neo4j", False):
        try:
            get_neo4j_driver()
            await get_async_neo4j_driver()
            logger.info("Neo4j database connection established.")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Neo4j async warmup warning: {e}")

    # 4. Initialize Elasticsearch only when explicitly enabled (P2-22)
    if getattr(settings, "enable_elasticsearch", False):
        try:
            get_elasticsearch_client()
            es_async = await get_async_elasticsearch_client()
            from services.watchlist_sync import watchlist_sync_engine
            await watchlist_sync_engine.ensure_indices_and_seed(es_async)
            logger.info("Elasticsearch sanctions and PEP indices verified and seeded.")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Elasticsearch async warmup warning: {e}")

    # 5. Pre-warm Isolation Forest model
    try:
        from services.isolation_forest import retrain_system_iforest
        await retrain_system_iforest()
        logger.info("Isolation Forest model pre-warmed successfully.")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Isolation Forest pre-warm warning: {e}")

    # 6. Start Neo4j Graph Sync Worker only when embedded worker & Neo4j are enabled (P2-21)
    if bool(getattr(settings, "run_embedded_worker", False)) and getattr(settings, "enable_neo4j", False):
        logger.info("Starting embedded background Neo4j graph synchronization worker...")
        create_background_task(run_sync_worker(shutdown_event=_worker_shutdown_event))

    # 7. Start Periodic Background Watchlist Sync Task
    if not allow_offline and getattr(settings, "enable_elasticsearch", False):
        from services.watchlist_sync import schedule_periodic_watchlist_sync
        logger.info("Starting background periodic watchlist sync task...")
        create_background_task(schedule_periodic_watchlist_sync(interval_seconds=86400, shutdown_event=_worker_shutdown_event))

    # 8. Start Distributed Redis WebSocket PubSub Listener
    if not allow_offline:
        from routers.metrics import start_redis_ws_listener, ws_manager
        logger.info("Starting distributed Redis WebSocket pubsub listener task...")
        create_background_task(start_redis_ws_listener(ws_manager, shutdown_event=_worker_shutdown_event))

    # 9. Start Distributed Redis Rules Invalidation Listener
    if not allow_offline:
        from services.rules import start_redis_rules_listener
        logger.info("Starting distributed Redis rules cache invalidation listener task...")
        create_background_task(start_redis_rules_listener(shutdown_event=_worker_shutdown_event))

    # 10. Start Distributed Redis Whitelist Invalidation Listener
    if not allow_offline:
        from services.whitelisting import start_redis_whitelist_listener
        logger.info("Starting distributed Redis whitelist cache invalidation listener task...")
        create_background_task(start_redis_whitelist_listener(shutdown_event=_worker_shutdown_event))



async def shutdown_db_clients():
    # Signal the sync worker to stop cleanly before closing connections
    _worker_shutdown_event.set()
    await asyncio.sleep(1)  # give the consumer loop one cycle to exit

    # Flush and close the Kafka producer
    try:
        from services.redpanda import close_producer
        await close_producer()
        logger.info("Kafka producer flushed and closed.")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to close Kafka producer: {e}")

    logger.info("Closing database connections...")
    from database.elasticsearch_db import close_elasticsearch_clients
    from database.neo4j_db import close_async_neo4j_driver
    from database.postgres import close_db_pool
    from database.redis_db import close_redis_client
    from services.http_client import close_http_client

    try:
        await close_http_client()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to close shared HTTP client: {e}")

    try:
        await close_db_pool()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to close asyncpg pool: {e}")

    try:
        close_neo4j_driver()
        await close_async_neo4j_driver()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to close Neo4j drivers: {e}")

    try:
        await close_elasticsearch_clients()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to close Elasticsearch clients: {e}")

    try:
        await close_redis_client()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to close Redis clients: {e}")

    # Cancel background Vault lease renewal task if running
    try:
        from services.vault_loader import VaultSecretsLoader
        await VaultSecretsLoader.shutdown()
    except Exception as e:  # noqa: BLE001
        logger.debug("Vault lease renewal shutdown warning: %s", e)

    # Shutdown OpenTelemetry tracer & flush Sentry error tracking
    try:
        from observability.tracing import shutdown_tracer

        shutdown_tracer()
    except Exception as e:  # noqa: BLE001
        logger.debug("OpenTelemetry tracer shutdown warning: %s", e)
    try:
        from observability.error_tracking import flush_error_tracking

        flush_error_tracking()
    except Exception as e:  # noqa: BLE001
        logger.debug("Sentry flush warning: %s", e)


_outbox_shutdown_event = asyncio.Event()
_outbox_relay_task: asyncio.Task | None = None


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    global _outbox_relay_task
    health.reset_server_draining()
    health.reset_server_started()
    await startup_db_clients(app_instance)
    health.mark_server_started()

    # P2-21: Consistent single source of truth via settings.run_embedded_worker
    run_embedded = bool(getattr(settings, "run_embedded_worker", False))
    if run_embedded:
        from database.outbox import OutboxRelayEngine
        _outbox_shutdown_event.clear()
        relay_engine = OutboxRelayEngine(poll_interval_seconds=1.0, batch_size=50)
        _outbox_relay_task = asyncio.create_task(
            relay_engine.run(shutdown_event=_outbox_shutdown_event),
            name="outbox-relay-engine"
        )
        logger.info("Transactional Outbox Relay Engine started in embedded worker mode.")
    else:
        logger.info("RUN_EMBEDDED_WORKER=false; skipping embedded Outbox Relay (handled by dedicated worker).")

    # Start AsyncIO Event-Loop Lag Watchdog & Storage Telemetry Sampler (skip under pytest)
    import sys as _sys
    _storage_monitor_task = None
    if "pytest" not in _sys.modules and not os.getenv("PYTEST_CURRENT_TEST"):
        event_loop_monitor.start()
        logger.info("AsyncIO event-loop lag monitor started (100ms sampling interval).")
        from observability.storage_monitor import start_storage_monitor

        _storage_monitor_task = asyncio.create_task(
            start_storage_monitor(interval_seconds=15.0, shutdown_event=_worker_shutdown_event),
            name="storage-observability-monitor",
        )

    try:
        yield
    finally:
        # 1. Immediately flip /health/ready & /health/region -> 503 {"status": "draining"} while keeping
        # /health/live -> 200 so ingress/Service endpoints deregister this pod cleanly before resources close.
        health.mark_server_draining()
        logger.info("Server entering graceful drain mode (/health/ready -> 503).")

        # 2. Gracefully close active WebSocket streams (1001 Going Away) so clients reconnect to healthy pods.
        try:
            from routers.metrics import ws_manager

            closed_ws = await ws_manager.close_all_connections(code=1001, reason="Server shutting down")
            if closed_ws:
                logger.info("Closed %d active WebSocket connection(s) with code 1001.", closed_ws)
        except Exception as e:  # noqa: BLE001
            logger.debug("WebSocket graceful close warning: %s", e)

        # 3. Wait for active in-flight HTTP requests to complete before tearing down compute & DB pools.
        try:
            from observability.load_shedding import wait_for_in_flight_drain

            drain_timeout = (
                0.25
                if os.getenv("PYTEST_CURRENT_TEST")
                else float(getattr(settings, "shutdown_drain_timeout_seconds", 10.0))
            )
            remaining_reqs = await wait_for_in_flight_drain(timeout=drain_timeout)
            if remaining_reqs > 0:
                logger.warning(
                    "HTTP in-flight drain timed out after %.1fs with %d request(s) still active.",
                    drain_timeout,
                    remaining_reqs,
                )
        except Exception as e:  # noqa: BLE001
            logger.debug("HTTP in-flight drain warning: %s", e)

        # 4. Stop Event-Loop Lag Watchdog, Storage Monitor & compute bulkhead executors cleanly
        if _storage_monitor_task is not None and not _storage_monitor_task.done():
            _storage_monitor_task.cancel()
            try:
                await _storage_monitor_task
            except asyncio.CancelledError:
                cur_task = asyncio.current_task()
                if cur_task is not None and cur_task.cancelling():
                    raise
            except Exception as e:  # noqa: BLE001
                logger.debug("Storage monitor stop warning: %s", e)
        try:
            await event_loop_monitor.stop()
        except Exception as e:  # noqa: BLE001
            logger.debug("Event-loop monitor stop warning: %s", e)
        try:
            from services.compute_executor import shutdown_compute_executors
            shutdown_compute_executors(wait=False)
        except Exception as e:  # noqa: BLE001
            logger.debug("Compute executor shutdown warning: %s", e)

        # Shutdown Outbox Relay Engine gracefully
        if _outbox_relay_task:
            logger.info("Signaling Outbox Relay Engine shutdown...")
            _outbox_shutdown_event.set()
            try:
                await asyncio.wait_for(_outbox_relay_task, timeout=5.0)
                logger.info("Outbox Relay Engine stopped gracefully.")
            except (TimeoutError, asyncio.CancelledError):
                logger.warning("Outbox Relay shutdown timed out (5s); cancelling task.")
                _outbox_relay_task.cancel()
                try:
                    await _outbox_relay_task
                except asyncio.CancelledError:
                    cur_task = asyncio.current_task()
                    if cur_task is not None and cur_task.cancelling():
                        raise
                except Exception as e:  # noqa: BLE001
                    logger.debug("Outbox Relay cancel warning: %s", e)
            _outbox_relay_task = None

        # Cancel Vault background secret renewal loop cleanly to prevent leaked tasks
        try:
            from services.vault_loader import VaultSecretsLoader
            renewal_task = getattr(VaultSecretsLoader, "_renewal_task", None)
            if renewal_task and not renewal_task.done():
                renewal_task.cancel()
                try:
                    await renewal_task
                except asyncio.CancelledError:
                    cur_task = asyncio.current_task()
                    if cur_task is not None and cur_task.cancelling():
                        raise
                except Exception as e:  # noqa: BLE001
                    logger.debug("Vault renewal task cancel warning: %s", e)
                VaultSecretsLoader._renewal_task = None
        except Exception as e:  # noqa: BLE001
            logger.debug("Vault renewal cleanup warning: %s", e)

        # 5. Drain detached `queue_audit_event()` tasks BEFORE closing DB pools (Audit H10 — zero lost WORM logs)
        try:
            from services.audit import drain_pending_audit_events

            audit_timeout = float(getattr(settings, "audit_shutdown_drain_timeout_seconds", 5.0))
            audit_stats = await drain_pending_audit_events(timeout=audit_timeout)
            if audit_stats["drained"] or audit_stats["timed_out"] or audit_stats["errors"]:
                logger.info("Detached audit shutdown drain summary: %s", audit_stats)
        except Exception as e:  # noqa: BLE001
            logger.debug("Detached audit drain warning: %s", e)

        await shutdown_db_clients()


is_hardened_env = getattr(settings, "is_hardened", settings.is_production)

app = FastAPI(
    title="AML Compliance & Transaction Monitoring API",
    description="Synchronous transaction scoring and asynchronous graph auditing platform.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None if is_hardened_env else "/docs",
    redoc_url=None if is_hardened_env else "/redoc",
    openapi_url=None if is_hardened_env else "/openapi.json"
)

# ── Middleware (Starlette LIFO: registered bottom-up, outermost runs FIRST) ─
# 9. Absolute Innermost: Role-based PII masking for AUDITOR/GLOBAL_AUDITOR (runs before GZip!)
from services.masking import PIIMaskingMiddleware

app.add_middleware(PIIMaskingMiddleware)

# 8. Pure-ASGI Brotli + GZip response compression for API JSON and static assets
from services.compression import CompressionMiddleware

app.add_middleware(CompressionMiddleware, minimum_size=1000)

# 7. Anti-CSRF protection middleware (includes Login-CSRF Origin check)
app.add_middleware(CSRFProtectionMiddleware)

# 6. Pure-ASGI global request body size limit + pre-spool RFI token validation (P1-02, P1-03)
from services.body_limit import RequestBodySizeLimitMiddleware

app.add_middleware(RequestBodySizeLimitMiddleware)

# 4d. Pure-ASGI Plan-Tiered Tenant Monthly API Quota Middleware (zero BaseHTTPMiddleware)
from services.quotas import TenantApiQuotaMiddleware

app.add_middleware(TenantApiQuotaMiddleware)

# 4c. Pure-ASGI Multi-Region Tenant Cell Routing & Telemetry Middleware (HTTP 421 guard)
from services.sharding import TenantCellRoutingMiddleware

app.add_middleware(TenantCellRoutingMiddleware)

# 4b. Pure-ASGI API Versioning & RFC 8594 Lifecycle Header Middleware
from services.api_versioning import APIVersioningMiddleware

app.add_middleware(APIVersioningMiddleware)

# 4. Browser security hardening headers (CSP, X-Frame-Options, nosniff, Cache-Control: no-store)
from services.security_headers import SecurityHeadersMiddleware

app.add_middleware(SecurityHeadersMiddleware)

# 3d. Pure-ASGI Priority-Tiered Adaptive Load Shedding (protects P0 auth/writes from overload collapse)
from observability.load_shedding import AdaptiveLoadSheddingMiddleware

app.add_middleware(AdaptiveLoadSheddingMiddleware)

# 3c. Pure-ASGI Read-After-Write Primary stickiness guard (prevents stale replica reads after mutations)
app.add_middleware(ReadAfterWriteStickinessMiddleware)

# 3b. Pure-ASGI bounded request deadline guard (20s default; 60s for exports/packets/network)
app.add_middleware(RequestTimeoutMiddleware, default_timeout_seconds=20.0, extended_timeout_seconds=60.0)

# 3a. CORS for frontend dashboard console (outer to quota/sharding/shedding/timeout so error responses keep CORS headers)
allowed_origins_list = [origin.strip() for origin in settings.allowed_origins.split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-CSRF-Protection",
        "X-Requested-With",
        "Idempotency-Key",
        "X-Idempotency-Key",
        "If-Match",
        "If-None-Match",
        "X-Read-Consistency",
        "X-Client-Mode",
        "X-API-Key",
        "X-Sentinel-Timestamp",
        "X-Sentinel-Nonce",
        "X-Sentinel-Signature-256",
        "X-Sentinel-Delivery-ID",
        "Accept",
    ],
    expose_headers=[
        "ETag",
        "Idempotency-Replayed",
        "X-Correlation-ID",
        "X-Trace-ID",
        "X-API-Version",
        "X-PII-Masked",
        "Deprecation",
        "Sunset",
        "X-Step-Up-Required",
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Reset",
        "X-API-Quota-Limit",
        "X-API-Quota-Remaining",
        "X-API-Quota-Reset",
        "Retry-After",
        "X-Total-Count",
        "X-Next-Cursor",
        "X-Has-More",
        "X-Read-Consistency-Window",
        "X-Load-Shed-Tier",
        "X-Load-Shed-Reason",
        "X-Deployment-Cell",
        "X-Deployment-Region",
        "X-Target-Cell",
        "X-Target-Region",
        "X-Target-Endpoint",
    ],
    max_age=600,
)

# 3. Correlation-ID & request telemetry middleware (pure ASGI)
app.add_middleware(CorrelationIdMiddleware)

# 2. Trusted Host enforcement in hardened environments when ALLOWED_HOSTS is configured (P2-09)
_allowed_hosts_raw = getattr(settings, "allowed_hosts", "").strip()
if is_hardened_env and _allowed_hosts_raw:
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    _hosts = [h.strip() for h in _allowed_hosts_raw.split(",") if h.strip()]
    if _hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=_hosts)

# 1b. Pure-ASGI Edge Threat Protection (honeypots, IP rep, trusted-proxy geo-block, scanner UA, DDoS cap)
from services.threat_protection import EdgeThreatProtectionMiddleware

app.add_middleware(EdgeThreatProtectionMiddleware)

# 1. Outermost (runs FIRST on every request): Trusted proxy IP resolution
app.add_middleware(TrustedProxyMiddleware)

# Include Routers
app.include_router(health.router)  # /health, /health/live, /health/ready — must be before static mount
from routers import security as security_router

app.include_router(security_router.router)


from fastapi import Depends

from services.rate_limiter import RateLimiter


@app.get("/metrics", tags=["Observability"], summary="Prometheus Metrics Scrape Endpoint")
def prometheus_metrics(
    authorization: str | None = Header(None),
    x_metrics_token: str | None = Header(None),
    _rate_limit=Depends(RateLimiter(limit=120, window=60, ip_only=True)),
):
    """Exposes internal compliance, SLO, and performance metrics in Prometheus exposition format."""
    from observability.prometheus import generate_metrics_text, verify_metrics_scrape_auth

    if not verify_metrics_scrape_auth(authorization, x_metrics_token):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized metrics scrape access.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return Response(
        content=generate_metrics_text(),
        media_type="text/plain; version=0.0.4; charset=utf-8"
    )



app.include_router(jwks.router)    # /.well-known/jwks.json public key publishing
app.include_router(auth.router)
app.include_router(metrics.router)
app.include_router(fincen.router)
app.include_router(str_batch.router)
app.include_router(ml_feedback.router)
app.include_router(watchlist.router)
app.include_router(onboarding.router)
app.include_router(screening.router)
app.include_router(transactions.router)
app.include_router(alerts.router)
app.include_router(rules.router)
app.include_router(network.router)
app.include_router(cases.router)
app.include_router(accounts.router)
app.include_router(accounts.edd_router)
app.include_router(ctr.router)
app.include_router(compliance_reporting.router)
app.include_router(privacy.router)
app.include_router(locks.router)
app.include_router(evidence.router)
app.include_router(audit.router)
app.include_router(customers.router)
app.include_router(siem.router)
app.include_router(webhooks.router)
app.include_router(sso.router)
app.include_router(search.router)
app.include_router(notifications.router)
app.include_router(qa.router)
app.include_router(rfi.router)
app.include_router(risk_appetite.router)
app.include_router(jobs.router)
app.include_router(api_keys.router)
app.include_router(enterprise.router)
app.include_router(architecture.router)
app.include_router(workflow_ops.router)

# Mount static files directory for dashboard styling and frontend client logic
_ASSET_MANIFEST_PATH = "static/dist/asset-manifest.json"
_ASSET_MANIFEST_CACHE: dict = {"mtime": -1.0, "data": {}}
_HTML_STATIC_ASSET_RE = re.compile(
    r"""(?P<attr>\b(?:href|src))=(?P<quote>["'])/static/(?P<path>[^"'?]+)(?:\?[^"']*)?(?P=quote)"""
)


def _load_asset_manifest() -> dict:
    """Loads minified content-hashed asset manifest (`static/dist/asset-manifest.json`), cached by mtime."""
    try:
        mtime = os.path.getmtime(_ASSET_MANIFEST_PATH)
    except OSError:
        return {}
    if _ASSET_MANIFEST_CACHE["mtime"] == mtime:
        return _ASSET_MANIFEST_CACHE["data"]
    try:
        with open(_ASSET_MANIFEST_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        _ASSET_MANIFEST_CACHE["mtime"] = mtime
        _ASSET_MANIFEST_CACHE["data"] = data if isinstance(data, dict) else {}
    except (OSError, TypeError, ValueError) as exc:
        logger.warning(f"Failed to load frontend asset manifest {_ASSET_MANIFEST_PATH}: {exc}")
        return {}
    return _ASSET_MANIFEST_CACHE["data"]


def _rewrite_html_asset_urls(html_content: str, *, exclude_assets: frozenset[str] = frozenset()) -> str:
    """Rewrites `/static/<asset>` references to content-hashed `/static/dist/<name>.<hash>.min.*` URLs."""
    assets = _load_asset_manifest().get("assets") or {}
    if not assets:
        return html_content

    def _replace(match: re.Match) -> str:
        rel_path = match.group("path")
        if rel_path in exclude_assets:
            return match.group(0)
        entry = assets.get(rel_path)
        if not entry or not entry.get("url"):
            return match.group(0)
        dist_fs_path = os.path.join("static", entry["dist"])
        if not os.path.exists(dist_fs_path):
            return match.group(0)
        attr = match.group("attr")
        quote = match.group("quote")
        return f"{attr}={quote}{entry['url']}{quote}"

    return _HTML_STATIC_ASSET_RE.sub(_replace, html_content)


class VersionedStaticFiles(StaticFiles):
    """
    Serves content-hashed (`/static/dist/*`), WOFF2 font (`/static/fonts/*.woff2`),
    optimized image (`/static/images/*`), and versioned (`?v=...`) static assets with
    long-lived immutable/SWR browser & CDN caching, and transparently serves
    precompressed `.br` / `.gz` sidecars from `static/dist/` when negotiated.
    """

    async def get_response(self, path: str, scope):
        import mimetypes

        from services.compression import _select_encoding

        normalized = path.lstrip("/")
        def _resolve_static_fs() -> tuple[str, str | None, str | None]:
            res_path = normalized
            assets = _load_asset_manifest().get("assets") or {}
            entry = assets.get(normalized)
            if entry and entry.get("dist"):
                candidate = entry["dist"]
                if self.directory is not None and os.path.exists(os.path.join(str(self.directory), candidate)):
                    res_path = candidate

            # Negotiate build-time precompressed `.br` / `.gz` sidecar when available (strictly confined to static/dist/)
            pre_enc: str | None = None
            pre_abs: str | None = None
            if (
                self.directory is not None
                and res_path.startswith("dist/")
                and "\x00" not in res_path
                and "\\" not in res_path
                and ".." not in res_path.split("/")
            ):
                raw_accept = ""
                for h_name, h_val in scope.get("headers") or []:
                    if h_name.lower() == b"accept-encoding":
                        raw_accept = h_val.decode("latin-1")
                        break
                chosen = _select_encoding(raw_accept)
                real_dist_base = os.path.realpath(os.path.join(str(self.directory), "dist"))
                for enc, ext in (("br", ".br"), ("gzip", ".gz")):
                    if chosen == enc or (chosen == "br" and enc == "gzip"):
                        candidate_sidecar = os.path.join(str(self.directory), f"{res_path}{ext}")
                        if os.path.islink(candidate_sidecar):
                            continue
                        real_sidecar = os.path.realpath(candidate_sidecar)
                        try:
                            within_dist = (
                                os.path.commonpath([real_dist_base, real_sidecar]) == real_dist_base
                                and real_sidecar != real_dist_base
                            )
                        except ValueError:
                            within_dist = False
                        if within_dist and os.path.isfile(real_sidecar):
                            pre_enc = enc
                            pre_abs = real_sidecar
                            break
            return res_path, pre_enc, pre_abs

        resolved_path, precompressed_encoding, precompressed_abs = await asyncio.to_thread(_resolve_static_fs)

        if precompressed_encoding and precompressed_abs:
            guessed_mime, _ = mimetypes.guess_type(resolved_path)
            response: Response = FileResponse(
                precompressed_abs,
                media_type=guessed_mime or "application/octet-stream",
            )
            response.headers["Content-Encoding"] = precompressed_encoding
            response.headers["Vary"] = "Accept-Encoding"
        else:
            response = await super().get_response(resolved_path, scope)

        if response.status_code == 200:
            qs = (scope.get("query_string") or b"").decode("latin-1")
            is_immutable = (
                normalized.startswith("dist/")
                or (normalized.startswith("fonts/") and normalized.endswith(".woff2"))
                or "v=" in qs
            )
            is_image = normalized.startswith("images/")
            if is_immutable:
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
                response.headers["CDN-Cache-Control"] = "public, max-age=31536000, immutable"
            elif is_image:
                response.headers["Cache-Control"] = "public, max-age=604800, stale-while-revalidate=86400"
                response.headers["CDN-Cache-Control"] = "public, max-age=604800, stale-while-revalidate=86400"
            else:
                response.headers["Cache-Control"] = "public, max-age=300"
                response.headers["CDN-Cache-Control"] = "public, max-age=300, stale-while-revalidate=60"
        return response


app.mount("/static", VersionedStaticFiles(directory="static"), name="static")

# Initialize OpenTelemetry FastAPI instrumentation & Sentry PII-scrubbing at app setup time
_init_observability(app)

# ── Exception Handlers ───────────────────────────────────────────────────
from datetime import UTC

from fastapi import Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from observability.middleware import correlation_id_var, get_current_trace_id


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """P1-04: Strip raw `input` payloads from Pydantic v2 errors to prevent secret echoing."""
    errors = exc.errors()
    messages = []
    sanitized_errors = []
    for err in errors:
        loc_raw = err.get("loc", [])
        loc = ".".join(str(part) for part in loc_raw if part != "body")
        msg = err.get("msg", "Invalid value")
        messages.append(f"{loc}: {msg}" if loc else msg)
        sanitized_errors.append(
            {
                "loc": list(loc_raw) if isinstance(loc_raw, (list, tuple)) else [str(loc_raw)],
                "msg": str(msg),
                "type": str(err.get("type", "value_error")),
            }
        )
    friendly_msg = "; ".join(messages) if messages else "Invalid request data."
    correlation_id = correlation_id_var.get("")
    trace_id = get_current_trace_id()
    resp_headers = {"X-Trace-ID": trace_id} if trace_id else None
    return JSONResponse(
        status_code=422,
        content={
            "detail": friendly_msg,
            "errors": jsonable_encoder(sanitized_errors),
            "correlation_id": correlation_id,
            "trace_id": trace_id,
        },
        headers=resp_headers,
    )

_PUBLIC_HTML_CACHE: dict[tuple[str, float, float], str] = {}


def _serve_public_html_page(
    request: Request,
    static_file_path: str,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> HTMLResponse:
    """
    Serves public/error HTML pages with minified content-hashed asset URLs and
    per-request cryptographic CSP nonces stamped onto every `<script>` element
    (`script-src-elem 'self' 'nonce-...'`), cached by `(file_mtime, manifest_mtime)`.
    """
    from services.security_headers import stamp_csp_nonce

    mtime = os.path.getmtime(static_file_path)
    manifest_mtime = os.path.getmtime(_ASSET_MANIFEST_PATH) if os.path.exists(_ASSET_MANIFEST_PATH) else 0.0
    cache_key = (static_file_path, mtime, manifest_mtime)
    raw_html = _PUBLIC_HTML_CACHE.get(cache_key)
    if raw_html is None:
        with open(static_file_path, "r", encoding="utf-8") as fh:
            raw_html = _rewrite_html_asset_urls(fh.read())
        if len(_PUBLIC_HTML_CACHE) > 32:
            _PUBLIC_HTML_CACHE.clear()
        _PUBLIC_HTML_CACHE[cache_key] = raw_html

    rendered_html = raw_html
    csp_nonce = getattr(request.state, "csp_nonce", None)
    if csp_nonce:
        rendered_html = stamp_csp_nonce(rendered_html, csp_nonce)
        request.state.csp_nonce_applied = True

    return HTMLResponse(content=rendered_html, status_code=status_code, headers=headers)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    accept = request.headers.get("accept", "")
    if exc.status_code == 404 and MIME_TEXT_HTML in accept and await asyncio.to_thread(os.path.exists, "static/404.html"):
        return _serve_public_html_page(request, "static/404.html", status_code=404)
    correlation_id = correlation_id_var.get("")
    trace_id = get_current_trace_id()
    merged_headers = dict(getattr(exc, "headers", None) or {})
    if trace_id:
        merged_headers["X-Trace-ID"] = trace_id
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "detail": exc.detail,
            "correlation_id": correlation_id,
            "trace_id": trace_id,
        },
        headers=merged_headers or None,
    )

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    correlation_id = correlation_id_var.get("")
    trace_id = get_current_trace_id()
    logger.error(
        f"Unhandled application exception: {exc}",
        exc_info=exc,
        extra={"correlation_id": correlation_id, "trace_id": trace_id}
    )
    try:
        from observability.error_tracking import capture_exception_safe

        capture_exception_safe(
            exc,
            service="aml-api-engine",
            context={"correlation_id": correlation_id, "trace_id": trace_id, "path": request.url.path},
        )
    except Exception as cap_exc:  # noqa: BLE001
        logger.debug("Error tracking capture skipped: %s", cap_exc)
    accept = request.headers.get("accept", "")
    if MIME_TEXT_HTML in accept and await asyncio.to_thread(os.path.exists, "static/500.html"):
        err_headers = {"X-Correlation-ID": correlation_id}
        if trace_id:
            err_headers["X-Trace-ID"] = trace_id
        return _serve_public_html_page(
            request,
            "static/500.html",
            status_code=500,
            headers=err_headers,
        )
    resp_headers = {"X-Trace-ID": trace_id} if trace_id else None
    return JSONResponse(
        status_code=500,
        content={
            "detail": "An internal server error occurred.",
            "correlation_id": correlation_id,
            "trace_id": trace_id,
        },
        headers=resp_headers,
    )

@app.get("/robots.txt", response_class=FileResponse)
def read_robots():
    return FileResponse(
        "static/robots.txt",
        media_type="text/plain",
        headers={
            "Cache-Control": "public, max-age=3600",
            "CDN-Cache-Control": "public, max-age=86400",
        },
    )

@app.get("/sitemap.xml", response_class=FileResponse)
def read_sitemap():
    return FileResponse(
        "static/sitemap.xml",
        media_type="application/xml",
        headers={
            "Cache-Control": "public, max-age=3600",
            "CDN-Cache-Control": "public, max-age=86400",
        },
    )


@app.get("/sw.js", response_class=FileResponse, include_in_schema=False)
def read_service_worker():
    """Root-scoped PII-safe Service Worker (caches only static UI bundles & /offline)."""
    return FileResponse(
        "static/sw.js",
        media_type="application/javascript",
        headers={
            "Cache-Control": "no-cache, must-revalidate",
            "CDN-Cache-Control": "no-store",
            "Service-Worker-Allowed": "/",
        },
    )


@app.get("/offline", include_in_schema=False)
def read_offline_page(request: Request):
    """Accessible offline recovery fallback page served by the Service Worker."""
    return _serve_public_html_page(request, "static/offline.html")

@app.get("/.well-known/security.txt")
def read_security_txt(request: Request):
    """RFC 9116 vulnerability disclosure metadata for security researchers."""
    from datetime import datetime, timedelta

    from fastapi.responses import PlainTextResponse

    base_url = (getattr(settings, "public_base_url", "") or str(request.base_url)).rstrip("/")
    contact = (getattr(settings, "security_contact", "") or "mailto:security@aml-sentinel.example.com").strip()
    pgp_url = (getattr(settings, "security_pgp_key_url", "") or "").strip()
    expires_utc = (datetime.now(UTC) + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        f"Contact: {contact}",
        f"Expires: {expires_utc}",
        "Preferred-Languages: en",
        f"Canonical: {base_url}/.well-known/security.txt",
        f"Policy: {base_url}/.well-known/security.txt",
    ]
    if pgp_url:
        lines.append(f"Encryption: {pgp_url}")
    body = "\n".join(lines) + "\n"
    return PlainTextResponse(
        content=body,
        media_type="text/plain; charset=utf-8",
        headers={
            "Cache-Control": "public, max-age=86400",
            "CDN-Cache-Control": "public, max-age=86400",
        },
    )

@app.get("/")
def read_root(request: Request):
    accept = request.headers.get("accept", "")
    if "application/json" in accept and MIME_TEXT_HTML not in accept:
        return {
            "status": "ONLINE",
            "service": "AML Platform Ingestion Gateway",
            "version": "1.0.0"
        }
    return _serve_public_html_page(request, "static/landing.html")

@app.get("/landing")
def read_landing(request: Request):
    return _serve_public_html_page(request, "static/landing.html")

SENTINEL_ASSET_VERSION = _load_asset_manifest().get("build_hash") or "20261129-cp2"
_TOPBAR_PARTIAL_PATH = "static/partials/topbar.html"
_WORKSPACE_HTML_CACHE: dict[tuple, tuple[str, str]] = {}
_HEAD_SNIPPET_ASSETS = frozenset({
    "style.css",
    "sentinel-i18n.js",
    "api-client.js",
    "sentinel-query.js",
    "sentinel-shell.js",
    "sentinel-ux.js",
})


def _build_head_assets_snippet() -> str:
    # Frame-0 zero-FOUC theme & locale bootstrap (CSP-nonce-stamped automatically by stamp_csp_nonce)
    bootstrap_inline = (
        "<script>(function(){try{"
        "var m=localStorage.getItem('sentinel_theme')||'system';"
        "var d=m==='dark'||(m==='system'&&window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches);"
        "document.documentElement.dataset.theme=d?'dark':'light';"
        "document.documentElement.dataset.themeMode=m;"
        "document.documentElement.style.colorScheme=d?'dark':'light';"
        "var l=localStorage.getItem('sentinel_locale');"
        "if(l){document.documentElement.lang=l;document.documentElement.dir=l.toLowerCase().indexOf('ar')===0?'rtl':'ltr';}"
        "}catch(_){}})();</script>"
    )
    return (
        f'{bootstrap_inline}\n'
        f'  <link rel="stylesheet" href="/static/style.css?v={SENTINEL_ASSET_VERSION}">\n'
        f'  <script src="/static/sentinel-i18n.js?v={SENTINEL_ASSET_VERSION}" defer></script>\n'
        f'  <script src="/static/api-client.js?v={SENTINEL_ASSET_VERSION}"></script>\n'
        f'  <script src="/static/sentinel-query.js?v={SENTINEL_ASSET_VERSION}"></script>\n'
        f'  <script src="/static/sentinel-shell.js?v={SENTINEL_ASSET_VERSION}" defer></script>\n'
        f'  <script src="/static/sentinel-ux.js?v={SENTINEL_ASSET_VERSION}" defer></script>'
    )


def _render_workspace_page(
    static_file_path: str,
    active_nav: str | None = None,
    header_class: str = "header-nav",
) -> tuple[str, str]:
    """
    Server-side composition of ONE shared topbar partial (`static/partials/topbar.html`),
    unified head assets, and minified content-hashed bundle URLs into each workspace page,
    cached by `(page_mtime, partial_mtime, manifest_mtime)`.
    Returns `(rendered_html, strong_etag)`.
    """
    import hashlib

    page_mtime = os.path.getmtime(static_file_path)
    partial_mtime = os.path.getmtime(_TOPBAR_PARTIAL_PATH) if os.path.exists(_TOPBAR_PARTIAL_PATH) else 0.0
    manifest_mtime = os.path.getmtime(_ASSET_MANIFEST_PATH) if os.path.exists(_ASSET_MANIFEST_PATH) else 0.0
    cache_key = (
        static_file_path,
        active_nav or "",
        header_class,
        SENTINEL_ASSET_VERSION,
        page_mtime,
        partial_mtime,
        manifest_mtime,
    )

    cached = _WORKSPACE_HTML_CACHE.get(cache_key)
    if cached is not None:
        return cached

    with open(static_file_path, "r", encoding="utf-8") as fh:
        page_html = fh.read()

    if "<!-- @SENTINEL_HEAD_ASSETS -->" in page_html:
        page_html = page_html.replace("<!-- @SENTINEL_HEAD_ASSETS -->", _build_head_assets_snippet(), 1)

    if "<!-- @SENTINEL_TOPBAR -->" in page_html and os.path.exists(_TOPBAR_PARTIAL_PATH):
        with open(_TOPBAR_PARTIAL_PATH, "r", encoding="utf-8") as pfh:
            topbar_html = pfh.read()

        active_key = (active_nav or "").strip().lower()
        replacements = {
            "{{HEADER_CLASS}}": header_class,
            "{{ACTIVE_OVERVIEW}}": " active" if active_key == "overview" else "",
            "{{ARIA_OVERVIEW}}": ' aria-current="page"' if active_key == "overview" else "",
            "{{ACTIVE_TRIAGE}}": " active" if active_key == "triage" else "",
            "{{ARIA_TRIAGE}}": ' aria-current="page"' if active_key == "triage" else "",
            "{{ACTIVE_INVESTIGATIONS}}": " active" if active_key == "investigations" else "",
            "{{ARIA_INVESTIGATIONS}}": ' aria-current="page"' if active_key == "investigations" else "",
            "{{ACTIVE_NETWORK}}": " active" if active_key == "network" else "",
            "{{ARIA_NETWORK}}": ' aria-current="page"' if active_key == "network" else "",
        }
        for token, val in replacements.items():
            topbar_html = topbar_html.replace(token, val)

        page_html = page_html.replace("<!-- @SENTINEL_TOPBAR -->", topbar_html.strip(), 1)

    page_html = _rewrite_html_asset_urls(page_html, exclude_assets=_HEAD_SNIPPET_ASSETS)
    etag = f'"{hashlib.sha256(page_html.encode("utf-8")).hexdigest()[:24]}"'

    # Keep cache bounded if files are edited repeatedly during dev reloads
    if len(_WORKSPACE_HTML_CACHE) > 64:
        _WORKSPACE_HTML_CACHE.clear()
    _WORKSPACE_HTML_CACHE[cache_key] = (page_html, etag)
    return page_html, etag


async def _serve_authenticated_page(
    request: Request,
    static_file_path: str,
    active_nav: str | None = None,
    header_class: str = "header-nav",
    required_roles: list[str] | None = None,
):
    """
    Server-side cryptographic cookie authentication & RBAC guard for all HTML workspace routes (S-9).
    Verifies JWT signature via decode_jwt_with_rotation(), enforces type == 'access', verifies live
    token_version / JTI / session revocation via _verify_token_version(), and checks required_roles
    via canonical ROLE_ALIASES before rendering privileged HTML pages.
    """
    token = request.cookies.get("access_token")
    if not token:
        return RedirectResponse(url=LOGIN_ROUTE, status_code=status.HTTP_303_SEE_OTHER)

    try:
        from services.auth import _verify_token_version, expand_allowed_roles
        from services.secrets_manager import decode_jwt_with_rotation

        payload = decode_jwt_with_rotation(token, algorithm=settings.jwt_algorithm)
        if not payload or payload.get("type") != "access":
            return RedirectResponse(url=LOGIN_ROUTE, status_code=status.HTTP_303_SEE_OTHER)

        user_id = payload.get("id") or payload.get("user_id") or payload.get("sub")
        tenant_id = payload.get("tenant_id")
        role = str(payload.get("role") or "")
        if not user_id or not role or not tenant_id:
            return RedirectResponse(url=LOGIN_ROUTE, status_code=status.HTTP_303_SEE_OTHER)

        await _verify_token_version(
            str(user_id),
            payload.get("token_version"),
            tenant_id=str(tenant_id),
            jti=payload.get("jti"),
            sid=str(payload.get("sid")) if payload.get("sid") else None,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Workspace session cookie rejected: %s", exc)
        return RedirectResponse(url=LOGIN_ROUTE, status_code=status.HTTP_303_SEE_OTHER)

    if required_roles:
        allowed_roles = expand_allowed_roles(required_roles)
        if role != "SUPER_ADMIN" and role not in allowed_roles:
            return HTMLResponse(
                content=(
                    "<!DOCTYPE html><html><head><title>403 Forbidden</title></head>"
                    "<body><h1>403 Forbidden</h1>"
                    "<p>Your role is not authorized to access this administrative workspace.</p>"
                    '<p><a href="/dashboard">Return to Dashboard</a></p></body></html>'
                ),
                status_code=status.HTTP_403_FORBIDDEN,
                headers={"Cache-Control": "no-store"},
            )

    rendered_html, etag = _render_workspace_page(
        static_file_path,
        active_nav=active_nav,
        header_class=header_class,
    )
    headers = {
        "Cache-Control": "private, no-cache, must-revalidate",
        "CDN-Cache-Control": "no-store",
        "Pragma": "no-cache",
        "ETag": etag,
    }
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)

    # Stamp per-request cryptographic CSP nonce onto <script> tags so SecurityHeadersMiddleware
    # enforces `script-src-elem 'self' 'nonce-...'` without breaking cached template composition.
    csp_nonce = getattr(request.state, "csp_nonce", None)
    if csp_nonce:
        from services.security_headers import stamp_csp_nonce
        rendered_html = stamp_csp_nonce(rendered_html, csp_nonce)
        request.state.csp_nonce_applied = True

    return HTMLResponse(content=rendered_html, headers=headers)


@app.get("/dashboard")
async def read_dashboard(request: Request):
    """Server-side cookie authentication guard for compliance dashboard."""
    return await _serve_authenticated_page(request, "static/index.html", active_nav="investigations", header_class="topbar")

@app.get(LOGIN_ROUTE)
def read_login(request: Request):
    return _serve_public_html_page(request, "static/login.html")

@app.get("/rfi/{token}")
def read_external_rfi_portal(request: Request, token: str):
    """Public white-label Customer/RM RFI upload portal (token-gated via /api/v1/rfi/public/{token})."""
    return _serve_public_html_page(request, "static/rfi-portal.html")

@app.get("/alerts/triage")
@app.get("/triage")
async def read_triage(request: Request):
    """Server-side cookie authentication guard for Alert Triage Inbox."""
    return await _serve_authenticated_page(request, "static/triage.html", active_nav="triage", header_class="triage-nav")

@app.get("/admin/rules")
@app.get("/rules-admin")
async def read_rules_admin(request: Request):
    """Server-side cookie authentication & RBAC guard for Rule Builder & Tuner."""
    return await _serve_authenticated_page(
        request, "static/rules-admin.html", active_nav=None, header_class="rules-nav", required_roles=["MLRO", "ADMIN"]
    )

@app.get("/admin/users")
@app.get("/users-admin")
async def read_users_admin(request: Request):
    """Server-side cookie authentication & RBAC guard for User & Permissions Governance."""
    return await _serve_authenticated_page(
        request, "static/users-admin.html", active_nav=None, header_class="users-nav", required_roles=["ADMIN"]
    )

@app.get("/sar/draft/{id}")
@app.get("/sar/drafts/{id}")
@app.get("/sar/editor")
async def read_sar_editor(request: Request, id: str | None = None):
    """Server-side cookie authentication guard for SAR Draft Editor."""
    return await _serve_authenticated_page(request, "static/sar-editor.html", active_nav=None, header_class="header-nav")

@app.get("/sar/queue")
@app.get("/sar/filings")
async def read_sar_queue(request: Request):
    """Server-side cookie authentication & RBAC guard for MLRO SAR Filing Queue."""
    return await _serve_authenticated_page(
        request, "static/sar-queue.html", active_nav=None, header_class="header-nav", required_roles=["MLRO", "ADMIN"]
    )

@app.get("/customers/{id}")
@app.get("/customers")
async def read_customer_360(request: Request, id: str | None = None):
    """Server-side cookie authentication guard for Customer 360 Dossier."""
    return await _serve_authenticated_page(request, "static/customer-360.html", active_nav=None, header_class="header-nav")

@app.get("/network/{account_id}")
@app.get("/network")
async def read_network_graph(request: Request, account_id: str | None = None):
    """Server-side cookie authentication guard for Network Graph Visualizer."""
    return await _serve_authenticated_page(request, "static/network.html", active_nav="network", header_class="header-nav")

@app.get("/dashboard/executive")
@app.get("/executive")
async def read_executive_dashboard(request: Request):
    """Server-side cookie authentication & RBAC guard for Executive Compliance Dashboard."""
    return await _serve_authenticated_page(
        request,
        "static/executive-dashboard.html",
        active_nav="overview",
        header_class="header-nav",
        required_roles=["ANALYST", "AUDITOR", "MLRO", "ADMIN", "GLOBAL_AUDITOR"],
    )

@app.get("/audit/logs")
@app.get("/audit")
async def read_audit_vault(request: Request):
    """Server-side cookie authentication & RBAC guard for Audit Log Vault."""
    return await _serve_authenticated_page(
        request,
        "static/audit-vault.html",
        active_nav=None,
        header_class="header-nav",
        required_roles=["AUDITOR", "GLOBAL_AUDITOR", "MLRO", "ADMIN"],
    )

@app.get("/admin/health")
@app.get("/health-admin")
async def read_system_health(request: Request):
    """Server-side cookie authentication & RBAC guard for Admin System Health."""
    return await _serve_authenticated_page(
        request, "static/system-health.html", active_nav=None, header_class="header-nav", required_roles=["ADMIN"]
    )

@app.get("/ml/governance")
@app.get("/admin/ml-governance")
@app.get("/audit/model-reports")
async def read_ml_governance(request: Request):
    """Server-side cookie authentication & RBAC guard for ML Governance & Model Validation."""
    return await _serve_authenticated_page(
        request,
        "static/ml-governance.html",
        active_nav=None,
        header_class="header-nav",
        required_roles=["AUDITOR", "GLOBAL_AUDITOR", "MLRO", "ADMIN"],
    )

@app.get("/settings/risk-appetite")
@app.get("/risk-appetite")
async def read_risk_appetite(request: Request):
    """Server-side cookie authentication & RBAC guard for Institutional Risk Appetite Settings."""
    return await _serve_authenticated_page(
        request, "static/risk-appetite.html", active_nav=None, header_class="header-nav", required_roles=["MLRO", "ADMIN"]
    )


@app.get("/compliance/ops")
@app.get("/compliance-ops")
@app.get("/ops")
async def read_compliance_ops(request: Request):
    """Server-side cookie authentication guard for Compliance Operations Hub."""
    return await _serve_authenticated_page(request, "static/compliance-ops.html", active_nav=None, header_class="navbar")




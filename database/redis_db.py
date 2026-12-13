"""
Redis Connection Manager (Sync, Async & Dedicated Pub/Sub)
==========================================================
Fixes P0-02: Uses redis-py 5.0.x-compatible TLS arguments (`ssl_ca_certs`,
`ssl_certfile`, `ssl_keyfile`, `ssl_cert_reqs`) instead of `ssl_context`
(which raises `TypeError` on `redis==5.0.1`).
Also enforces bounded `max_connections`, `health_check_interval`, dynamic
Vault password resolution, asyncio.Lock initialization safety, and clean
dual-client shutdown.
"""

import asyncio
import logging
import os

import redis
import redis.asyncio as async_redis

from config import (
    REDIS_CACHE_DB,
    REDIS_CACHE_HOST,
    REDIS_CACHE_PASSWORD,
    REDIS_CACHE_PORT,
    REDIS_HOST,
    REDIS_PORT,
    settings,
)
from services.secrets_manager import get_redis_password
from services.tls_manager import get_ssl_context, get_tls_cert_paths

logger = logging.getLogger(__name__)

_redis_client: redis.Redis | None = None
_async_redis_client: async_redis.Redis | None = None
_async_redis_loop: asyncio.AbstractEventLoop | None = None
_async_redis_lock: asyncio.Lock | None = None
_async_redis_lock_loop: asyncio.AbstractEventLoop | None = None

_async_cache_redis_client: async_redis.Redis | None = None
_async_cache_redis_loop: asyncio.AbstractEventLoop | None = None
_async_cache_redis_lock: asyncio.Lock | None = None
_async_cache_redis_lock_loop: asyncio.AbstractEventLoop | None = None


def parse_host_port_nodes(raw: str, *, default_port: int = 6379) -> list[tuple[str, int]]:
    """Parses comma-separated `host:port` node specs into validated `(host, port)` tuples."""
    nodes: list[tuple[str, int]] = []
    for item in (raw or "").split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        if ":" in cleaned:
            host_part, port_part = cleaned.rsplit(":", 1)
            host = host_part.strip().strip("[]")
            try:
                port = int(port_part.strip())
            except ValueError:
                port = default_port
        else:
            host = cleaned.strip("[]")
            port = default_port
        if host and 1 <= port <= 65535:
            nodes.append((host, port))
    return nodes


def get_redis_topology_modes() -> dict[str, str]:
    """Reports active State & Cache Redis topology modes (`sentinel`, `cluster`, `headless-fanout`, `standalone`)."""
    sentinel_raw = (os.getenv("REDIS_SENTINEL_NODES") or getattr(settings, "redis_sentinel_nodes", "") or "").strip()
    cluster_raw = (os.getenv("REDIS_CACHE_CLUSTER_NODES") or getattr(settings, "redis_cache_cluster_nodes", "") or "").strip()
    peer_raw = (os.getenv("REDIS_CACHE_PEER_HEADLESS_HOST") or getattr(settings, "redis_cache_peer_headless_host", "") or "").strip()

    state_mode = "sentinel" if parse_host_port_nodes(sentinel_raw, default_port=26379) else "standalone"
    if parse_host_port_nodes(cluster_raw, default_port=6379):
        cache_mode = "cluster"
    elif peer_raw:
        cache_mode = "headless-fanout"
    else:
        cache_mode = "standalone"
    return {
        "state_redis_mode": state_mode,
        "cache_redis_mode": cache_mode,
    }


def _get_cache_init_lock(current_loop) -> asyncio.Lock:
    global _async_cache_redis_lock, _async_cache_redis_lock_loop
    if _async_cache_redis_lock is None or _async_cache_redis_lock_loop is not current_loop:
        _async_cache_redis_lock = asyncio.Lock()
        _async_cache_redis_lock_loop = current_loop
    return _async_cache_redis_lock


def _get_init_lock(current_loop) -> asyncio.Lock:
    global _async_redis_lock, _async_redis_lock_loop
    if _async_redis_lock is None or _async_redis_lock_loop is not current_loop:
        _async_redis_lock = asyncio.Lock()
        _async_redis_lock_loop = current_loop
    return _async_redis_lock


def _build_redis_tls_kwargs() -> dict:
    """
    Validates TLS via `get_ssl_context()` (preserving strict mTLS fail-closed semantics)
    and returns redis==5.0.1-compatible SSL keyword arguments (fixes P0-02).
    """
    ssl_ctx = get_ssl_context()
    if ssl_ctx is None:
        return {}

    ca_path, cert_path, key_path = get_tls_cert_paths()
    tls_kwargs: dict = {
        "ssl": True,
        "ssl_cert_reqs": "required",
        "ssl_check_hostname": True,
    }
    if os.path.exists(ca_path):
        tls_kwargs["ssl_ca_certs"] = ca_path
    if os.path.exists(cert_path) and os.path.exists(key_path):
        tls_kwargs["ssl_certfile"] = cert_path
        tls_kwargs["ssl_keyfile"] = key_path
    return tls_kwargs


def get_redis_client():
    global _redis_client
    if _redis_client is None:
        try:
            pwd = get_redis_password()
            kwargs = {
                "host": REDIS_HOST,
                "port": REDIS_PORT,
                "decode_responses": True,
                "socket_connect_timeout": 1.0,
                "socket_timeout": 1.0,
                "max_connections": 50,
                "health_check_interval": 30,
            }
            if pwd:
                kwargs["password"] = pwd
            kwargs.update(_build_redis_tls_kwargs())

            _redis_client = redis.Redis(**kwargs)
            _redis_client.ping()
            logger.info("Redis connection established.")
        except Exception:
            _redis_client = None
            logger.exception("Failed to connect to Redis")
            raise
    return _redis_client


async def get_async_redis_client():
    global _async_redis_client, _async_redis_loop
    current_loop = asyncio.get_running_loop()
    if _async_redis_client is not None and (
        _async_redis_loop is None
        or _async_redis_loop is not current_loop
        or _async_redis_loop.is_closed()
    ):
        _async_redis_client = None
        _async_redis_loop = None

    if _async_redis_client is not None:
        return _async_redis_client

    async with _get_init_lock(current_loop):
        if _async_redis_client is not None and _async_redis_loop is current_loop:
            return _async_redis_client
        try:
            pwd = get_redis_password()
            tls_kwargs = _build_redis_tls_kwargs()
            sentinel_raw = (os.getenv("REDIS_SENTINEL_NODES") or getattr(settings, "redis_sentinel_nodes", "") or "").strip()
            sentinel_nodes = parse_host_port_nodes(sentinel_raw, default_port=26379)
            if sentinel_nodes:
                from redis.asyncio.sentinel import Sentinel

                master_name = (
                    os.getenv("REDIS_SENTINEL_MASTER")
                    or getattr(settings, "redis_sentinel_master", "aml-state-master")
                    or "aml-state-master"
                ).strip()
                sentinel_kwargs: dict = {"socket_timeout": 1.0, "socket_connect_timeout": 1.0, **tls_kwargs}
                if pwd:
                    sentinel_kwargs["password"] = pwd
                sentinel_client = Sentinel(
                    sentinel_nodes,
                    sentinel_kwargs=sentinel_kwargs,
                    decode_responses=True,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                    max_connections=50,
                    health_check_interval=30,
                    **({"password": pwd} if pwd else {}),
                    **tls_kwargs,
                )
                _async_redis_client = sentinel_client.master_for(master_name)
                await _async_redis_client.ping()
                _async_redis_loop = current_loop
                logger.info(
                    "Async State Redis established via Sentinel HA (master=%s nodes=%d).",
                    master_name,
                    len(sentinel_nodes),
                )
            else:
                kwargs = {
                    "host": REDIS_HOST,
                    "port": REDIS_PORT,
                    "decode_responses": True,
                    "socket_connect_timeout": 1.0,
                    "socket_timeout": 1.0,
                    "max_connections": 50,
                    "health_check_interval": 30,
                }
                if pwd:
                    kwargs["password"] = pwd
                kwargs.update(tls_kwargs)

                _async_redis_client = async_redis.Redis(**kwargs)
                await _async_redis_client.ping()
                _async_redis_loop = current_loop
                logger.info("Async Redis connection established.")
        except Exception:
            _async_redis_client = None
            _async_redis_loop = None
            logger.exception("Failed to connect to Async Redis")
            raise
    return _async_redis_client


async def get_async_redis_pubsub_client():
    """
    Dedicated Async Redis client for long-lived Pub/Sub subscriptions WITHOUT socket_timeout=1.0
    so idle Pub/Sub channels never experience periodic timeout disconnects.
    Supports Redis Sentinel HA when configured.
    """
    pwd = get_redis_password()
    tls_kwargs = _build_redis_tls_kwargs()
    sentinel_raw = (os.getenv("REDIS_SENTINEL_NODES") or getattr(settings, "redis_sentinel_nodes", "") or "").strip()
    sentinel_nodes = parse_host_port_nodes(sentinel_raw, default_port=26379)
    if sentinel_nodes:
        from redis.asyncio.sentinel import Sentinel

        master_name = (
            os.getenv("REDIS_SENTINEL_MASTER")
            or getattr(settings, "redis_sentinel_master", "aml-state-master")
            or "aml-state-master"
        ).strip()
        sentinel_kwargs: dict = {"socket_timeout": 1.0, "socket_connect_timeout": 2.0, **tls_kwargs}
        if pwd:
            sentinel_kwargs["password"] = pwd
        sentinel_client = Sentinel(
            sentinel_nodes,
            sentinel_kwargs=sentinel_kwargs,
            decode_responses=True,
            socket_connect_timeout=2.0,
            socket_timeout=None,
            socket_keepalive=True,
            health_check_interval=30,
            **({"password": pwd} if pwd else {}),
            **tls_kwargs,
        )
        client = sentinel_client.master_for(master_name)
        await client.ping()
        return client

    kwargs = {
        "host": REDIS_HOST,
        "port": REDIS_PORT,
        "decode_responses": True,
        "socket_connect_timeout": 2.0,
        "socket_timeout": None,
        "socket_keepalive": True,
        "health_check_interval": 30,
    }
    if pwd:
        kwargs["password"] = pwd
    kwargs.update(tls_kwargs)
    client = async_redis.Redis(**kwargs)
    await client.ping()
    return client


async def get_async_cache_redis_client():
    """
    Dedicated Fail-Open Async Redis client for volatile read caches (`allkeys-lfu`).
    Physically separated from State Redis (`noeviction`) in Docker Compose / K8s via
    `REDIS_CACHE_HOST:REDIS_CACHE_PORT`; falls back cleanly in single-node dev to
    `REDIS_HOST:REDIS_PORT` DB `REDIS_CACHE_DB` (default 1) while strictly enforcing
    aggressive <= 200ms timeouts and `retry_on_timeout=False`.
    Returns `None` on failure so read endpoints fail open to PostgreSQL.
    """
    global _async_cache_redis_client, _async_cache_redis_loop
    current_loop = asyncio.get_running_loop()
    if _async_cache_redis_client is not None and (
        _async_cache_redis_loop is None
        or _async_cache_redis_loop is not current_loop
        or _async_cache_redis_loop.is_closed()
    ):
        _async_cache_redis_client = None
        _async_cache_redis_loop = None

    if _async_cache_redis_client is not None:
        return _async_cache_redis_client

    async with _get_cache_init_lock(current_loop):
        if _async_cache_redis_client is not None and _async_cache_redis_loop is current_loop:
            return _async_cache_redis_client
        try:
            cache_host = (os.getenv("REDIS_CACHE_HOST") or REDIS_CACHE_HOST or "").strip()
            if cache_host:
                host = cache_host
                port = int(os.getenv("REDIS_CACHE_PORT") or REDIS_CACHE_PORT)
                db_idx = 0
                pwd = (os.getenv("REDIS_CACHE_PASSWORD") or REDIS_CACHE_PASSWORD or get_redis_password())
            else:
                # Single-node local dev fallback: logical DB isolation + strict cache timeouts
                host = REDIS_HOST
                port = REDIS_PORT
                db_idx = int(getattr(settings, "redis_cache_db", REDIS_CACHE_DB))
                pwd = get_redis_password()

            connect_timeout = min(
                0.25,
                max(0.05, float(getattr(settings, "redis_cache_connect_timeout_seconds", 0.15))),
            )
            socket_timeout = min(
                0.25,
                max(0.05, float(getattr(settings, "redis_cache_socket_timeout_seconds", 0.20))),
            )
            tls_kwargs = _build_redis_tls_kwargs()
            cluster_raw = (
                os.getenv("REDIS_CACHE_CLUSTER_NODES")
                or getattr(settings, "redis_cache_cluster_nodes", "")
                or ""
            ).strip()
            cluster_nodes = parse_host_port_nodes(cluster_raw, default_port=6379)
            if cluster_nodes:
                from redis.asyncio.cluster import ClusterNode, RedisCluster

                cluster_pwd = os.getenv("REDIS_CACHE_PASSWORD") or REDIS_CACHE_PASSWORD or get_redis_password()
                cluster_kwargs: dict = {
                    "startup_nodes": [ClusterNode(h, p) for h, p in cluster_nodes],
                    "decode_responses": True,
                    "socket_connect_timeout": connect_timeout,
                    "socket_timeout": socket_timeout,
                    "max_connections": 50,
                    "health_check_interval": 30,
                    **tls_kwargs,
                }
                if cluster_pwd:
                    cluster_kwargs["password"] = cluster_pwd
                client = RedisCluster(**cluster_kwargs)
                await asyncio.wait_for(client.ping(), timeout=max(connect_timeout, socket_timeout) + 0.1)
                _async_cache_redis_client = client
                _async_cache_redis_loop = current_loop
                logger.info(
                    "Async Cache Redis Cluster established (nodes=%d timeout=%.0fms).",
                    len(cluster_nodes),
                    socket_timeout * 1000.0,
                )
            else:
                kwargs = {
                    "host": host,
                    "port": port,
                    "db": db_idx,
                    "decode_responses": True,
                    "socket_connect_timeout": connect_timeout,
                    "socket_timeout": socket_timeout,
                    "retry_on_timeout": False,
                    "max_connections": 50,
                    "health_check_interval": 30,
                }
                if pwd:
                    kwargs["password"] = pwd
                kwargs.update(tls_kwargs)

                client = async_redis.Redis(**kwargs)
                await asyncio.wait_for(client.ping(), timeout=max(connect_timeout, socket_timeout) + 0.1)
                _async_cache_redis_client = client
                _async_cache_redis_loop = current_loop
                logger.info(
                    "Async Cache Redis established (%s:%s db=%s timeout=%.0fms).",
                    host,
                    port,
                    db_idx,
                    socket_timeout * 1000.0,
                )
        except Exception as e:  # noqa: BLE001
            _async_cache_redis_client = None
            _async_cache_redis_loop = None
            logger.warning("Async Cache Redis unavailable (failing open to DB): %s", e)
            return None
    return _async_cache_redis_client


async def close_redis_client():
    """Cleanly closes state, cache, and sync Redis connections without reconnecting."""
    global _redis_client, _async_redis_client, _async_redis_loop
    global _async_cache_redis_client, _async_cache_redis_loop
    for client_attr in ("_async_redis_client", "_async_cache_redis_client"):
        cli = globals().get(client_attr)
        if cli is not None:
            try:
                await cli.aclose()
            except Exception:  # noqa: BLE001
                try:
                    await cli.close()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Async Redis client close warning: %s", exc)
    _async_redis_client = None
    _async_redis_loop = None
    _async_cache_redis_client = None
    _async_cache_redis_loop = None
    if _redis_client is not None:
        try:
            _redis_client.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Redis client close warning: %s", exc)
        _redis_client = None

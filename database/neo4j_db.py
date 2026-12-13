import logging
from typing import Any

from neo4j import AsyncGraphDatabase, GraphDatabase

from config import NEO4J_PASSWORD, NEO4J_URI, NEO4J_USER
from services.tls_manager import get_ssl_context

logger = logging.getLogger(__name__)

_driver = None
_async_driver = None


def _resolve_neo4j_config() -> tuple[str, str, str]:
    try:
        from services.vault_loader import SecretStore
        uri = SecretStore.get("neo4j.uri") or NEO4J_URI
        user = SecretStore.get("neo4j.user") or NEO4J_USER
        pw = SecretStore.get("neo4j.password") or NEO4J_PASSWORD
        return uri, user, pw
    except (ImportError, AttributeError, KeyError, TypeError):
        return NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD


def _normalize_neo4j_uri_and_kwargs(uri: str, user: str, password: str) -> tuple[str, dict[str, Any]]:
    from config import settings

    ssl_ctx = get_ssl_context()
    kwargs: dict[str, Any] = {
        "auth": (user, password),
        "connection_timeout": 5.0,
        "connection_acquisition_timeout": 10.0,
        "max_transaction_retry_time": 15.0,
        "max_connection_pool_size": 25,
        "max_connection_lifetime": 3600,
    }
    normalized_uri = str(uri or "").strip()
    if ssl_ctx:
        # neo4j Python driver >=5.x raises ConfigurationError if `encrypted`/`ssl_context`
        # are combined with a `+s://` or `+ssc://` URI scheme. Downgrade scheme prefix while
        # enforcing explicit `encrypted=True` + our verified `ssl_context` (CA + mTLS).
        for secure_scheme, base_scheme in (
            ("bolt+s://", "bolt://"),
            ("bolt+ssc://", "bolt://"),
            ("neo4j+s://", "neo4j://"),
            ("neo4j+ssc://", "neo4j://"),
        ):
            if normalized_uri.lower().startswith(secure_scheme):
                normalized_uri = base_scheme + normalized_uri[len(secure_scheme):]
                break
        kwargs["encrypted"] = True
        kwargs["ssl_context"] = ssl_ctx
    elif settings.is_hardened and not normalized_uri.lower().startswith(("bolt+s://", "neo4j+s://")):
        raise RuntimeError(
            "Refusing unencrypted Neo4j Bolt URI in hardened environment; "
            "enable ENABLE_TLS=true or use bolt+s:// / neo4j+s://."
        )
    return normalized_uri, kwargs


def _build_neo4j_kwargs(user: str, password: str) -> dict[str, Any]:
    _, kwargs = _normalize_neo4j_uri_and_kwargs("bolt://localhost:7687", user, password)
    return kwargs


def get_neo4j_driver():
    global _driver
    from config import settings

    if not getattr(settings, "enable_neo4j", False):
        return None
    if _driver is None:
        try:
            uri, user, pw = _resolve_neo4j_config()
            norm_uri, kwargs = _normalize_neo4j_uri_and_kwargs(uri, user, pw)
            _driver = GraphDatabase.driver(norm_uri, **kwargs)
            logger.info("Neo4j driver initialized successfully.")
        except Exception:
            _driver = None
            logger.exception("Failed to create Neo4j driver")
            raise
    return _driver


def close_neo4j_driver():
    global _driver
    if _driver is not None:
        _driver.close()
        _driver = None
        logger.info("Neo4j driver closed.")


async def get_async_neo4j_driver():
    global _async_driver
    from config import settings

    if not getattr(settings, "enable_neo4j", False):
        return None
    if _async_driver is None:
        try:
            uri, user, pw = _resolve_neo4j_config()
            norm_uri, kwargs = _normalize_neo4j_uri_and_kwargs(uri, user, pw)
            _async_driver = AsyncGraphDatabase.driver(norm_uri, **kwargs)
            logger.info("Async Neo4j driver initialized successfully.")
        except Exception:
            _async_driver = None
            logger.exception("Failed to create Async Neo4j driver")
            raise
    return _async_driver


async def close_async_neo4j_driver():
    global _async_driver
    if _async_driver is not None:
        await _async_driver.close()
        _async_driver = None
        logger.info("Async Neo4j driver closed.")

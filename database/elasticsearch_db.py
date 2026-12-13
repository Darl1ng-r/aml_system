import logging
from typing import Any

from elasticsearch import AsyncElasticsearch, Elasticsearch

from config import ELASTICSEARCH_HOST, settings
from services.tls_manager import get_ssl_context

logger = logging.getLogger(__name__)

_es_client = None
_async_es_client = None


def _resolve_es_credentials() -> tuple[str, str]:
    try:
        from services.vault_loader import SecretStore
        user = SecretStore.get("elasticsearch.user") or settings.elastic_user
        pw = SecretStore.get("elasticsearch.password") or settings.elastic_password
        return user, pw
    except (ImportError, AttributeError, KeyError, TypeError):
        return settings.elastic_user, settings.elastic_password


def _validate_es_host_tls() -> None:
    if (getattr(settings, "enable_tls", False) or getattr(settings, "is_hardened", settings.is_production)) and not str(
        ELASTICSEARCH_HOST
    ).strip().lower().startswith("https://"):
        raise RuntimeError(
            "CRITICAL (HIGH-09): Plaintext HTTP Elasticsearch host is forbidden when TLS or hardened mode is enabled."
        )


def get_elasticsearch_client():
    global _es_client
    if not getattr(settings, "enable_elasticsearch", False):
        return None
    if _es_client is None:
        try:
            _validate_es_host_tls()
            ssl_ctx = get_ssl_context()
            user, pw = _resolve_es_credentials()
            kwargs: dict[str, Any] = {"hosts": [ELASTICSEARCH_HOST], "connections_per_node": 10, "request_timeout": 10.0}
            if pw:
                kwargs["basic_auth"] = (user, pw)
            if ssl_ctx:
                kwargs["ssl_context"] = ssl_ctx

            _es_client = Elasticsearch(**kwargs)
            if _es_client.ping():
                logger.info("Elasticsearch connection established.")
            else:
                logger.warning("Elasticsearch ping failed.")
        except Exception:
            _es_client = None
            logger.exception("Failed to connect to Elasticsearch")
            raise
    return _es_client


async def get_async_elasticsearch_client():
    global _async_es_client
    if not getattr(settings, "enable_elasticsearch", False):
        return None
    if _async_es_client is None:
        try:
            _validate_es_host_tls()
            ssl_ctx = get_ssl_context()
            user, pw = _resolve_es_credentials()
            kwargs: dict[str, Any] = {"hosts": [ELASTICSEARCH_HOST], "connections_per_node": 10, "request_timeout": 10.0}
            if pw:
                kwargs["basic_auth"] = (user, pw)
            if ssl_ctx:
                kwargs["ssl_context"] = ssl_ctx

            _async_es_client = AsyncElasticsearch(**kwargs)
            if await _async_es_client.ping():
                logger.info("Async Elasticsearch connection established.")
            else:
                logger.warning("Async Elasticsearch ping failed.")
        except Exception:
            _async_es_client = None
            logger.exception("Failed to connect to Async Elasticsearch")
            raise
    return _async_es_client


async def close_elasticsearch_clients():
    """Cleanly closes initialized sync and async Elasticsearch clients without reconnecting."""
    global _es_client, _async_es_client
    if _async_es_client is not None:
        try:
            await _async_es_client.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Async Elasticsearch client close warning: %s", exc)
        _async_es_client = None
    if _es_client is not None:
        try:
            _es_client.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Elasticsearch client close warning: %s", exc)
        _es_client = None

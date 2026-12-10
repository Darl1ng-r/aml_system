"""
OpenTelemetry Distributed Tracing & Unified Context Propagation
===============================================================
Initialises a TracerProvider with ParentBased(TraceIdRatioBased) sampling,
canonical semantic Resource attributes (`service.name`, `service.version`,
`deployment.environment`, `cloud.region`, `aml.deployment_cell_id`, `host.name`),
and TLS-aware OTLP gRPC export (fixes P0-03 & §4.4).

Also provides unified W3C Trace Context (`traceparent` / `tracestate` / `baggage`)
and `X-Correlation-ID` propagation helpers shared across HTTP clients, the
transactional outbox, Kafka/Redpanda producers, and all standalone workers.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import socket
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import SERVICE_NAME, Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased

from config import settings

logger = logging.getLogger(__name__)

_initialised = False
_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_TRACE_KEYS = ("traceparent", "tracestate", "baggage")


def build_otel_resource(service_name: str) -> Resource:
    """Builds standard OpenTelemetry semantic Resource attributes for multi-region correlation."""
    attrs: dict[str, str] = {
        SERVICE_NAME: service_name,
        "service.version": str(getattr(settings, "service_version", "1.0.0")),
        "deployment.environment": str(getattr(settings, "environment", "development")),
        "cloud.region": str(getattr(settings, "deployment_region", "us-east-1")),
        "aml.deployment_cell_id": str(getattr(settings, "deployment_cell_id", "cell-us-east-1")),
        "host.name": os.getenv("HOSTNAME") or socket.gethostname(),
    }
    return Resource.create(attrs)


def _build_otlp_exporter(endpoint: str) -> OTLPSpanExporter:
    use_tls = bool(getattr(settings, "enable_tls", False)) or endpoint.lower().startswith("https://")
    if not use_tls:
        return OTLPSpanExporter(endpoint=endpoint, insecure=True, timeout=10)

    credentials = None
    try:
        import grpc

        from services.tls_manager import get_tls_cert_paths

        ca_path, cert_path, key_path = get_tls_cert_paths()
        ca_file, cert_file, key_file = Path(ca_path), Path(cert_path), Path(key_path)
        root_certs = ca_file.read_bytes() if ca_file.exists() else None
        cert_chain = cert_file.read_bytes() if cert_file.exists() else None
        priv_key = key_file.read_bytes() if key_file.exists() else None
        credentials = grpc.ssl_channel_credentials(
            root_certificates=root_certs,
            private_key=priv_key,
            certificate_chain=cert_chain,
        )
    except Exception as exc:
        if getattr(settings, "is_hardened", settings.is_production) or getattr(settings, "strict_mtls", False):
            logger.error("OTLP gRPC mTLS credentials failed in hardened mode (fail-closed): %s", exc)
            raise
        logger.warning("OTLP gRPC mTLS credentials unavailable (%s); falling back to default TLS trust.", exc)

    return OTLPSpanExporter(endpoint=endpoint, insecure=False, credentials=credentials, timeout=10)


def init_tracer(
    service_name: str = "aml-platform",
    endpoint: str | None = None,
) -> None:
    """Bootstrap the global TracerProvider (safe to call multiple times)."""
    global _initialised
    if _initialised:
        return

    resolved_endpoint = endpoint or str(getattr(settings, "otel_exporter_endpoint", "http://localhost:4317"))
    sample_rate = max(0.0, min(1.0, float(getattr(settings, "otel_trace_sample_rate", 0.1))))
    sampler = ParentBased(root=TraceIdRatioBased(sample_rate))
    resource = build_otel_resource(service_name)
    provider = TracerProvider(resource=resource, sampler=sampler)

    exporter = _build_otlp_exporter(resolved_endpoint)
    provider.add_span_processor(BatchSpanProcessor(exporter))

    trace.set_tracer_provider(provider)
    _initialised = True
    logger.info(
        "OpenTelemetry tracer initialised — exporting to %s as '%s' (tls=%s, sample_rate=%.2f, region=%s, cell=%s)",
        resolved_endpoint,
        service_name,
        bool(getattr(settings, "enable_tls", False)) or resolved_endpoint.lower().startswith("https://"),
        sample_rate,
        getattr(settings, "deployment_region", "us-east-1"),
        getattr(settings, "deployment_cell_id", "cell-us-east-1"),
    )


def shutdown_tracer(timeout_millis: int = 5000) -> None:
    """Flushes and shuts down the global TracerProvider cleanly on process exit."""
    global _initialised
    try:
        provider = trace.get_tracer_provider()
        flush_fn = getattr(provider, "force_flush", None)
        if callable(flush_fn):
            with contextlib.suppress(Exception):
                flush_fn(timeout_millis=timeout_millis)
        shutdown_fn = getattr(provider, "shutdown", None)
        if callable(shutdown_fn):
            shutdown_fn()
    except Exception as exc:  # noqa: BLE001
        logger.debug("OpenTelemetry tracer shutdown warning: %s", exc)
    finally:
        _initialised = False


def get_tracer(name: str = __name__) -> trace.Tracer:
    """Returns a named tracer from the global TracerProvider."""
    return trace.get_tracer(name)


@contextlib.contextmanager
def traced_span(
    name: str,
    *,
    attributes: Mapping[str, Any] | None = None,
    context: Any = None,
    tracer_name: str = "aml.observability",
) -> Iterator[Any]:
    """Starts an OpenTelemetry span if available, or yields None cleanly as a safe no-op."""
    try:
        tracer = get_tracer(tracer_name)
        kwargs: dict[str, Any] = {}
        if context is not None:
            kwargs["context"] = context
        if attributes:
            kwargs["attributes"] = {
                str(k): v for k, v in attributes.items() if v is not None
            }
        with tracer.start_as_current_span(name, **kwargs) as span:
            yield span
    except Exception as exc:  # noqa: BLE001
        logger.debug("traced_span(%s) fallback to no-op: %s", name, exc)
        yield None


def _decode_header_value(val: Any) -> str:
    if isinstance(val, (bytes, bytearray)):
        return val.decode("utf-8", errors="replace").strip()
    if val is None:
        return ""
    return str(val).strip()


def _normalize_carrier(
    headers_or_envelope: Mapping[str, Any] | Sequence[tuple[Any, Any]] | None = None,
    payload: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    carrier: dict[str, str] = {}
    if isinstance(headers_or_envelope, Mapping):
        for k, v in headers_or_envelope.items():
            key = str(k).lower().strip()
            decoded = _decode_header_value(v)
            if decoded:
                carrier[key] = decoded
    elif headers_or_envelope:
        for item in headers_or_envelope:
            if isinstance(item, (tuple, list)) and len(item) == 2:
                key = str(item[0]).lower().strip()
                decoded = _decode_header_value(item[1])
                if decoded:
                    carrier[key] = decoded

    if isinstance(payload, Mapping):
        for trace_key in _TRACE_KEYS:
            if trace_key not in carrier:
                raw = payload.get(f"_{trace_key}") or payload.get(trace_key)
                decoded = _decode_header_value(raw)
                if decoded:
                    carrier[trace_key] = decoded
        if "x-correlation-id" not in carrier and "correlation_id" not in carrier:
            raw_cid = (
                payload.get("_correlation_id")
                or payload.get("correlation_id")
                or payload.get("x-correlation-id")
            )
            decoded_cid = _decode_header_value(raw_cid)
            if decoded_cid:
                carrier["x-correlation-id"] = decoded_cid

    return carrier


def inject_trace_and_correlation_headers(
    headers: Mapping[str, str] | None = None,
    *,
    correlation_id: str | None = None,
) -> dict[str, str]:
    """
    Copies `headers` and injects active W3C Trace Context (`traceparent`,
    `tracestate`, `baggage`) plus `X-Correlation-ID` without duplicating
    case-variant headers.
    """
    merged: dict[str, str] = dict(headers or {})
    try:
        from opentelemetry.propagate import inject

        inject(merged)
    except Exception as exc:  # noqa: BLE001
        logger.debug("W3C trace context injection skipped: %s", exc)

    has_cid = any(k.lower() == "x-correlation-id" for k in merged)
    if not has_cid:
        resolved_cid = (correlation_id or "").strip()
        if not resolved_cid:
            with contextlib.suppress(ImportError, LookupError):
                from observability.middleware import correlation_id_var

                resolved_cid = (correlation_id_var.get("") or "").strip()
        if resolved_cid and _CORRELATION_ID_RE.fullmatch(resolved_cid):
            merged["X-Correlation-ID"] = resolved_cid

    return merged


def extract_trace_and_correlation_context(
    headers_or_envelope: Mapping[str, Any] | Sequence[tuple[Any, Any]] | None = None,
    *,
    payload: Mapping[str, Any] | None = None,
) -> tuple[Any, str]:
    """
    Extracts `(otel_context, sanitized_correlation_id)` from HTTP headers,
    Kafka `(key, bytes)` header lists, outbox header dicts, and/or message payload dicts.
    """
    carrier = _normalize_carrier(headers_or_envelope, payload=payload)

    raw_cid = (
        carrier.get("x-correlation-id")
        or carrier.get("correlation_id")
        or carrier.get("correlation-id")
        or carrier.get("x-request-id")
        or ""
    )
    cid = raw_cid if _CORRELATION_ID_RE.fullmatch(raw_cid) else ""

    otel_ctx = None
    if any(k in carrier for k in _TRACE_KEYS):
        try:
            from opentelemetry.propagate import extract

            otel_ctx = extract(carrier)
        except Exception as exc:  # noqa: BLE001
            logger.debug("W3C trace context extraction skipped: %s", exc)

    return otel_ctx, cid


@contextlib.contextmanager
def bind_message_trace_context(
    headers_or_envelope: Mapping[str, Any] | Sequence[tuple[Any, Any]] | None = None,
    *,
    payload: Mapping[str, Any] | None = None,
    span_name: str = "worker.process_message",
    attributes: Mapping[str, Any] | None = None,
    tenant_id: str | None = None,
    tracer_name: str = "aml.worker",
) -> Iterator[Any]:
    """
    Binds inbound `correlation_id` (and optional `tenant_id`) into ContextVars and
    opens a child OpenTelemetry span linked to the upstream producer trace context.
    Always resets ContextVars on exit.
    """
    from observability.middleware import correlation_id_var, sanitize_correlation_id, tenant_id_var

    otel_ctx, extracted_cid = extract_trace_and_correlation_context(
        headers_or_envelope, payload=payload
    )
    effective_cid = extracted_cid or correlation_id_var.get("") or sanitize_correlation_id(None)
    tok_cid = correlation_id_var.set(effective_cid)
    tok_tid = None
    if tenant_id:
        tok_tid = tenant_id_var.set(str(tenant_id))

    span_attrs: dict[str, Any] = {"aml.correlation_id": effective_cid}
    if tenant_id:
        span_attrs["aml.tenant_id"] = str(tenant_id)
    if attributes:
        span_attrs.update({str(k): v for k, v in attributes.items() if v is not None})

    try:
        with traced_span(
            span_name,
            attributes=span_attrs,
            context=otel_ctx,
            tracer_name=tracer_name,
        ) as span:
            yield span
    finally:
        correlation_id_var.reset(tok_cid)
        if tok_tid is not None:
            tenant_id_var.reset(tok_tid)

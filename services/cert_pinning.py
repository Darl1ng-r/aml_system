"""
Outbound TLS SPKI SHA-256 Certificate Pinning Service (Section 9)
=================================================================
Replaces deprecated browser HPKP with server-to-server outbound public-key
pinning (RFC 7469 SubjectPublicKeyInfo SHA-256 base64 pins: `sha256/<b64>`) for
high-trust external egress targets (HashiCorp Vault, FinCEN BSA API, Cloudflare
Turnstile, sanctions feeds, core-banking webhooks).

Design invariants:
  - Supports **primary + backup rotation pinsets** per host (exact or `*.domain`).
  - Uses constant-time `hmac.compare_digest` across candidate pins.
  - Zero overhead when no pins are configured for a target host.
  - Supports `off`, `report_only`, and `enforce` (default) modes via
    `OUTBOUND_CERT_PIN_MODE`.
  - Short-TTL verified-pin cache (60s) keyed by `(hostname, port, pinset_digest)`
    prevents redundant TLS handshakes on pooled connections.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import logging
import os
import ssl
import threading
import time
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization

logger = logging.getLogger("aml.cert_pinning")

_VERIFIED_PIN_CACHE_TTL_SECONDS = 60.0
_verified_cache: dict[tuple[str, int, str], float] = {}
_cache_lock = threading.Lock()


class CertificatePinMismatchError(RuntimeError):
    """Raised in `enforce` mode when a remote TLS peer certificate misses all configured SPKI pins."""

    def __init__(self, hostname: str, observed_pin: str, target: str = "outbound") -> None:
        self.hostname = hostname
        self.observed_pin = observed_pin
        self.target = target
        super().__init__(
            f"TLS SPKI certificate pin mismatch for host '{hostname}' (target={target}, observed={observed_pin})"
        )


def compute_spki_pin_from_cert(cert: x509.Certificate) -> str:
    """Computes `sha256/<base64(SHA-256(SubjectPublicKeyInfo DER))>` for an X.509 certificate."""
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(spki_der).digest()
    return "sha256/" + base64.b64encode(digest).decode("ascii")


def compute_spki_pin_from_der(der_bytes: bytes) -> str:
    """Computes SPKI SHA-256 pin from a DER-encoded X.509 certificate."""
    cert = x509.load_der_x509_certificate(der_bytes)
    return compute_spki_pin_from_cert(cert)


def compute_spki_pin_from_pem(pem_bytes: bytes) -> str:
    """Computes SPKI SHA-256 pin from a PEM-encoded X.509 certificate."""
    cert = x509.load_pem_x509_certificate(pem_bytes)
    return compute_spki_pin_from_cert(cert)


def parse_pin_config(raw_json: str | None) -> dict[str, tuple[str, ...]]:
    """
    Parses `OUTBOUND_CERT_PINS_JSON` mapping hostnames (or `*.example.com`) to a
    list of `sha256/<base64>` pins (primary + backup).
    """
    text = (raw_json or "").strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        logger.warning("Invalid OUTBOUND_CERT_PINS_JSON ignored: %s", exc)
        return {}
    if not isinstance(parsed, dict):
        return {}

    result: dict[str, tuple[str, ...]] = {}
    for host, raw_pins in parsed.items():
        clean_host = str(host or "").strip().lower().rstrip(".")
        if not clean_host:
            continue
        if isinstance(raw_pins, str):
            raw_list = [raw_pins]
        elif isinstance(raw_pins, list):
            raw_list = raw_pins
        else:
            continue
        normalized_pins = tuple(
            str(p).strip() for p in raw_list if isinstance(p, str) and str(p).strip().startswith("sha256/")
        )
        if normalized_pins:
            result[clean_host] = normalized_pins
    return result


def get_effective_pin_mode(mode_override: str | None = None) -> str:
    from config import settings

    raw = (
        mode_override
        or os.getenv("OUTBOUND_CERT_PIN_MODE")
        or getattr(settings, "outbound_cert_pin_mode", "enforce")
        or "enforce"
    ).strip().lower()
    if raw in {"off", "report_only", "enforce"}:
        return raw
    return "enforce"


def get_configured_pin_map() -> dict[str, tuple[str, ...]]:
    from config import settings

    raw = os.getenv("OUTBOUND_CERT_PINS_JSON")
    if raw is None:
        raw = str(getattr(settings, "outbound_cert_pins_json", "") or "")
    return parse_pin_config(raw)


def resolve_pins_for_host(
    hostname: str,
    pin_map: dict[str, tuple[str, ...]] | None = None,
) -> tuple[str, ...]:
    """Resolves exact-match or single-label wildcard (`*.domain`) pins for `hostname`."""
    mapping = pin_map if pin_map is not None else get_configured_pin_map()
    if not mapping:
        return ()
    clean = (hostname or "").strip().lower().rstrip(".")
    if not clean:
        return ()
    if clean in mapping:
        return mapping[clean]
    if "." in clean:
        wildcard = "*." + clean.split(".", 1)[1]
        if wildcard in mapping:
            return mapping[wildcard]
    return ()


def has_configured_pins_for_url(url: str) -> bool:
    if get_effective_pin_mode() == "off":
        return False
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False
    return bool(resolve_pins_for_host(parsed.hostname))


def clear_verified_pin_cache() -> None:
    with _cache_lock:
        _verified_cache.clear()


def verify_spki_pin(
    der_bytes: bytes,
    hostname: str,
    *,
    pins_override: tuple[str, ...] | list[str] | None = None,
    mode: str | None = None,
    target: str = "outbound",
) -> bool:
    """
    Verifies a peer DER certificate against configured SPKI SHA-256 pins.
    Returns True if matched, unpinned, or `mode == "off"`.
    In `report_only` mode logs/records metric and returns False.
    In `enforce` mode logs/records metric and raises `CertificatePinMismatchError`.
    """
    eff_mode = get_effective_pin_mode(mode)
    if eff_mode == "off":
        return True

    expected = (
        tuple(str(p).strip() for p in pins_override if str(p).strip())
        if pins_override is not None
        else resolve_pins_for_host(hostname)
    )
    if not expected:
        return True

    observed = compute_spki_pin_from_der(der_bytes)
    if any(hmac.compare_digest(observed, pin) for pin in expected):
        return True

    try:
        from observability.prometheus import record_cert_pin_failure

        record_cert_pin_failure(target or hostname)
    except Exception as metric_exc:  # noqa: BLE001
        logger.debug("Cert pin failure metric skipped: %s", metric_exc)

    logger.critical(
        "SECURITY ALERT: TLS SPKI certificate pin mismatch for host=%s target=%s mode=%s observed=%s",
        hostname,
        target,
        eff_mode,
        observed,
    )
    try:
        from observability.logging import log_audit_event

        log_audit_event(
            event_type="SECURITY_ALERT",
            actor_id="system:http_client",
            actor_role="SYSTEM",
            action="CERT_PIN_MISMATCH",
            resource_type="OUTBOUND_TLS",
            resource_id=hostname,
            details={"target": target, "mode": eff_mode, "observed_pin": observed},
        )
    except Exception as audit_exc:  # noqa: BLE001
        logger.debug("Cert pin audit event skipped: %s", audit_exc)

    if eff_mode == "enforce":
        raise CertificatePinMismatchError(hostname=hostname, observed_pin=observed, target=target)
    return False


async def verify_tls_peer_pin_for_url(
    url: str,
    *,
    target: str = "outbound",
    ssl_context: ssl.SSLContext | None = None,
    timeout: float = 3.0,
) -> bool:
    """
    Verifies the remote HTTPS server's leaf certificate SPKI pin when configured.
    Fast-path no-op (zero network I/O) when no pin is configured for the URL host.
    """
    eff_mode = get_effective_pin_mode()
    if eff_mode == "off":
        return True
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return True
    hostname = parsed.hostname.lower()
    pins = resolve_pins_for_host(hostname)
    if not pins:
        return True
    port = int(parsed.port or 443)
    pin_digest = hashlib.sha256("|".join(sorted(pins)).encode("utf-8")).hexdigest()[:16]
    cache_key = (hostname, port, pin_digest)

    now = time.monotonic()
    with _cache_lock:
        exp = _verified_cache.get(cache_key)
        if exp is not None and exp > now:
            return True

    ctx = ssl_context or ssl.create_default_context()
    _reader, writer = await asyncio.wait_for(
        asyncio.open_connection(hostname, port, ssl=ctx, server_hostname=hostname),
        timeout=timeout,
    )
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    if not der_cert:
        if eff_mode == "enforce":
            raise CertificatePinMismatchError(hostname=hostname, observed_pin="missing_peer_cert", target=target)
        return False

    matched = verify_spki_pin(der_cert, hostname, pins_override=pins, mode=eff_mode, target=target)
    if matched:
        with _cache_lock:
            if len(_verified_cache) > 512:
                _verified_cache.clear()
            _verified_cache[cache_key] = time.monotonic() + _VERIFIED_PIN_CACHE_TTL_SECONDS
    return matched

"""
Inbound M2M API Request Signing & Nonce Replay Protection
=========================================================
Provides HMAC-SHA256 request signing and single-use nonce replay defense for
Machine-to-Machine (`X-API-Key`) consumers.

Canonical Signing String:
    f"{METHOD}\\n{PATH}\\n{CANONICAL_QUERY}\\n{TIMESTAMP}\\n{NONCE}\\n{SHA256_HEX(RAW_BODY)}"

Required Headers when signed:
    X-Sentinel-Timestamp: <unix_epoch_seconds>
    X-Sentinel-Nonce: <16..128 chars [A-Za-z0-9._-]>
    X-Sentinel-Signature-256: sha256=<hex(HMAC_SHA256(signing_secret, canonical_string))>
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import time
from urllib.parse import parse_qsl, urlencode

from fastapi import HTTPException, Request, status

from config import settings

logger = logging.getLogger("aml.request_signing")

_NONCE_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}$")
_LOCAL_NONCE_CACHE: dict[str, float] = {}
_LOCAL_NONCE_MAX_ENTRIES = 10000


def generate_request_signing_secret() -> str:
    """Generates a 256-bit high-entropy per-API-key HMAC request signing secret."""
    return f"whsig_{secrets.token_hex(32)}"


def canonicalize_query_string(raw_query: str) -> str:
    """Produces a deterministic sorted query string for HMAC canonicalization."""
    if not raw_query:
        return ""
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    pairs.sort(key=lambda kv: (kv[0], kv[1]))
    return urlencode(pairs, doseq=True)


def compute_request_signature(
    *,
    signing_secret: str,
    method: str,
    path: str,
    query: str,
    timestamp: str,
    nonce: str,
    raw_body: bytes,
) -> str:
    """Computes `sha256=<hex>` HMAC-SHA256 over the canonical HTTP request string."""
    body_sha256 = hashlib.sha256(raw_body or b"").hexdigest()
    canonical = "\n".join(
        [
            method.upper().strip(),
            path,
            canonicalize_query_string(query),
            str(timestamp).strip(),
            str(nonce).strip(),
            body_sha256,
        ]
    ).encode("utf-8")
    digest = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _cleanup_local_nonces(now: float) -> None:
    if len(_LOCAL_NONCE_CACHE) > _LOCAL_NONCE_MAX_ENTRIES:
        expired = [k for k, exp in _LOCAL_NONCE_CACHE.items() if exp <= now]
        for k in expired:
            _LOCAL_NONCE_CACHE.pop(k, None)
        if len(_LOCAL_NONCE_CACHE) > _LOCAL_NONCE_MAX_ENTRIES:
            _LOCAL_NONCE_CACHE.clear()


async def _claim_replay_nonce(*, tenant_id: str, key_id: str, nonce: str, ttl_seconds: int) -> bool:
    """
    Atomically claims a single-use request nonce.
    Returns True if newly claimed, False if already seen (replay detected!).
    Fails closed (503) in hardened environments if Redis is unavailable.
    """
    redis_key = f"sig:nonce:{tenant_id}:{key_id}:{nonce}"
    try:
        from database.redis_db import get_async_redis_client

        redis = await get_async_redis_client()
        if redis is not None:
            claimed = await redis.set(redis_key, "1", nx=True, ex=ttl_seconds)
            return bool(claimed)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Redis request-signature nonce store unavailable: %s", exc)
        if getattr(settings, "is_hardened", settings.is_production):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Replay protection service temporarily unavailable; signed request rejected (fail-closed).",
            )

    if getattr(settings, "is_hardened", settings.is_production):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Replay protection service unavailable; signed request rejected (fail-closed).",
        )

    now = time.time()
    _cleanup_local_nonces(now)
    existing_exp = _LOCAL_NONCE_CACHE.get(redis_key)
    if existing_exp is not None and existing_exp > now:
        return False
    _LOCAL_NONCE_CACHE[redis_key] = now + ttl_seconds
    return True


async def verify_signed_api_request(
    *,
    request: Request,
    signing_secret: str | None,
    tenant_id: str,
    key_id: str,
    tolerance_seconds: int | None = None,
) -> None:
    """
    Validates X-Sentinel-Timestamp, X-Sentinel-Nonce, and X-Sentinel-Signature-256
    headers on an incoming M2M request against the key's dedicated signing secret.
    """
    if not signing_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key is configured for request signing but lacks an active signing secret.",
            headers={"WWW-Authenticate": "X-API-Key"},
        )

    ts_header = (request.headers.get("x-sentinel-timestamp") or "").strip()
    nonce_header = (request.headers.get("x-sentinel-nonce") or "").strip()
    sig_header = (request.headers.get("x-sentinel-signature-256") or "").strip()

    if not ts_header or not nonce_header or not sig_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "REQUEST_SIGNATURE_REQUIRED",
                "message": "Signed API request requires X-Sentinel-Timestamp, X-Sentinel-Nonce, and X-Sentinel-Signature-256 headers.",
            },
            headers={"WWW-Authenticate": "X-API-Key"},
        )

    try:
        ts_val = int(ts_header)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Sentinel-Timestamp header (must be Unix epoch seconds).",
        )

    effective_tolerance = (
        tolerance_seconds
        if tolerance_seconds is not None
        else max(30, int(getattr(settings, "request_signature_tolerance_seconds", 300)))
    )
    now_epoch = int(time.time())
    if abs(now_epoch - ts_val) > effective_tolerance:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "REQUEST_TIMESTAMP_EXPIRED",
                "message": f"Request timestamp is outside the permitted ±{effective_tolerance}s replay window.",
            },
        )

    if not _NONCE_RE.fullmatch(nonce_header):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid X-Sentinel-Nonce format (expected 16-128 alphanumeric/._- characters).",
        )

    raw_body = await request.body()
    raw_query = request.url.query or ""
    expected_sig = compute_request_signature(
        signing_secret=signing_secret,
        method=request.method,
        path=request.url.path,
        query=raw_query,
        timestamp=ts_header,
        nonce=nonce_header,
        raw_body=raw_body,
    )

    if not hmac.compare_digest(expected_sig, sig_header):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "INVALID_REQUEST_SIGNATURE",
                "message": "HMAC-SHA256 request signature verification failed.",
            },
        )

    ttl_seconds = max(effective_tolerance * 2, 600)
    is_fresh_nonce = await _claim_replay_nonce(
        tenant_id=tenant_id,
        key_id=key_id,
        nonce=nonce_header,
        ttl_seconds=ttl_seconds,
    )
    if not is_fresh_nonce:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "REPLAY_ATTACK_DETECTED",
                "message": "Duplicate X-Sentinel-Nonce detected; replayed request rejected.",
            },
        )

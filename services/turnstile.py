"""
Cloudflare Turnstile Bot Mitigation Service (Section 9 Hardened)
================================================================
Provides canonical server-side validation of Cloudflare Turnstile challenge tokens
to prevent credential stuffing and automated bot attacks on authentication endpoints:
  - Fail-closed in hardened environments (prod/staging) if secret missing or test key
  - Optional `expected_hostname` and `expected_action` validation against siteverify
  - Single-use SHA-256 token digest replay cache (prevents intra-window replay)
  - Prometheus `aml_bot_challenges_total{outcome}` counter
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from urllib.parse import urlparse

import httpx

from config import settings
from observability.prometheus import record_bot_challenge
from services.http_client import CircuitOpenError, request_with_resilience

logger = logging.getLogger(__name__)

TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

# Official Cloudflare Turnstile always-pass test secret key (strictly local dev/test ONLY)
TURNSTILE_TEST_SECRET = "1x0000000000000000000000000000000AA"

_REPLAY_TTL_SECONDS = 300.0
_MAX_REPLAY_ENTRIES = 4096
_seen_tokens: dict[str, float] = {}
_seen_lock = threading.Lock()


def reset_turnstile_replay_cache() -> None:
    """Clears local single-use Turnstile replay cache (used by tests)."""
    with _seen_lock:
        _seen_tokens.clear()


def _mark_token_used_if_fresh(token: str) -> bool:
    """Returns True if token digest has NOT been seen within TTL, marking it used atomically."""
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = time.monotonic()
    with _seen_lock:
        exp = _seen_tokens.get(digest)
        if exp is not None and exp > now:
            return False
        if len(_seen_tokens) >= _MAX_REPLAY_ENTRIES:
            stale = [k for k, v in _seen_tokens.items() if v <= now]
            for k in stale:
                del _seen_tokens[k]
            if len(_seen_tokens) >= _MAX_REPLAY_ENTRIES:
                del _seen_tokens[next(iter(_seen_tokens))]
        _seen_tokens[digest] = now + _REPLAY_TTL_SECONDS
    return True


def _resolve_expected_hostname(explicit: str | None) -> str:
    if explicit and explicit.strip():
        return explicit.strip().lower()
    cfg = (getattr(settings, "turnstile_expected_hostname", "") or "").strip().lower()
    if cfg:
        return cfg
    pub = (getattr(settings, "public_base_url", "") or "").strip()
    if pub:
        parsed = urlparse(pub)
        if parsed.hostname:
            return parsed.hostname.lower()
    return ""


async def verify_turnstile_token(
    token: str | None,
    remote_ip: str | None = None,
    *,
    expected_hostname: str | None = None,
    expected_action: str | None = None,
) -> bool:
    """
    Verifies a Turnstile CAPTCHA token against the Cloudflare siteverify API.
    - Hardened environments (production / prod / staging): strictly require
      settings.turnstile_secret_key and NEVER fall back to Cloudflare's always-pass
      test secret (fixes P0-05).
    - Development / test environments: permits local bypass when token is omitted
      or a mock token is supplied.
    """
    is_hardened = getattr(settings, "is_hardened", settings.is_production)
    secret = (getattr(settings, "turnstile_secret_key", "") or "").strip()

    if is_hardened:
        if not secret or secret == TURNSTILE_TEST_SECRET:
            logger.error(
                "CRITICAL: TURNSTILE_SECRET_KEY is missing or set to Cloudflare's always-pass test key "
                "in a hardened environment. Failing closed."
            )
            record_bot_challenge("misconfigured")
            raise RuntimeError("TURNSTILE_SECRET_KEY must be configured with a live secret in production/staging.")
    else:
        secret = secret or TURNSTILE_TEST_SECRET

    # In local development or testing mode, allow bypass if token is mock or omitted
    if not token:
        allowed = bool(
            (not is_hardened)
            and (settings.environment in {"development", "test"} or settings.allow_offline_dev)
        )
        record_bot_challenge("dev_bypass" if allowed else "missing_token")
        return allowed

    if token in {"dummy_turnstile_token", "test_token", "cf-test-passed"} and not is_hardened:
        record_bot_challenge("dev_bypass")
        return True

    if not _mark_token_used_if_fresh(token):
        logger.warning("Turnstile replay rejected: challenge token was already consumed.")
        record_bot_challenge("replay_rejected")
        return False

    payload = {
        "secret": secret,
        "response": token,
    }
    if remote_ip:
        payload["remoteip"] = remote_ip

    try:
        resp = await request_with_resilience(
            "POST",
            TURNSTILE_SITEVERIFY_URL,
            target="cloudflare_turnstile",
            timeout=httpx.Timeout(connect=1.5, read=3.0, write=2.0, pool=1.5),
            follow_redirects=False,
            retries=1,
            data=payload,
        )
        if resp.status_code == 200:
            data = resp.json()
            success = bool(data.get("success", False))
            if not success:
                logger.warning("Turnstile verification failed: %s", data.get("error-codes", []))
                record_bot_challenge("failed")
                return False

            req_host = _resolve_expected_hostname(expected_hostname)
            resp_host = str(data.get("hostname") or "").strip().lower()
            if req_host and resp_host and resp_host != req_host:
                logger.warning(
                    "Turnstile hostname mismatch (expected=%s, got=%s).",
                    req_host,
                    resp_host,
                )
                record_bot_challenge("hostname_mismatch")
                return False

            if expected_action:
                resp_action = str(data.get("action") or "").strip().lower()
                if resp_action and resp_action != expected_action.strip().lower():
                    logger.warning(
                        "Turnstile action mismatch (expected=%s, got=%s).",
                        expected_action,
                        resp_action,
                    )
                    record_bot_challenge("action_mismatch")
                    return False

            record_bot_challenge("passed")
            return True
        logger.warning("Turnstile siteverify endpoint returned HTTP %s", resp.status_code)
        record_bot_challenge("upstream_error")
        return False
    except (CircuitOpenError, Exception) as exc:  # noqa: BLE001
        logger.warning("Turnstile siteverify unreachable: %s", exc)
        record_bot_challenge("unreachable_fail_closed" if is_hardened else "unreachable_dev_open")
        return not is_hardened

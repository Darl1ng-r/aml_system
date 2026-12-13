"""
Enterprise OpenID Connect (OIDC) SSO Service (P0-6)
===================================================
Supports Okta, Microsoft Entra ID (Azure AD), Google Workspace, and Auth0 via:
  - OIDC Discovery (`/.well-known/openid-configuration`) cached in Redis (1h TTL)
  - RFC 7636 PKCE (`S256`) + cryptographic single-use `state` & `nonce` (Redis 300s TTL)
  - JWKS ID-token signature, issuer, audience, and nonce verification (`PyJWKClient`)
  - Least-privilege IdP group -> 5-tier AML RBAC role resolution
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from collections import OrderedDict
from typing import Any

import httpx
import jwt
from jwt import PyJWKClient

from database.redis_db import get_async_redis_client
from services.siem_forwarder import validate_siem_destination_url

logger = logging.getLogger("aml.sso")

SSO_STATE_TTL_SECONDS = 300
DISCOVERY_CACHE_TTL_SECONDS = 3600

# Bounded in-process fallback state store for single-node dev when Redis is offline
_LOCAL_STATE_MAX = 1000
_local_sso_states: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

# Strictly ranked 5-tier RBAC hierarchy (IdP groups NEVER auto-grant SUPER_ADMIN)
ROLE_RANK: dict[str, int] = {
    "AUDITOR": 1,
    "L1_ANALYST": 2,
    "L2_INVESTIGATOR": 3,
    "ANALYST": 3,
    "MLRO": 4,
    "ADMIN": 5,
    "TENANT_ADMIN": 5,
}
ALLOWED_SSO_ROLES = set(ROLE_RANK.keys())


def generate_pkce_pair() -> tuple[str, str]:
    """Generates RFC 7636 PKCE (code_verifier, S256 code_challenge)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def resolve_role_from_groups(
    idp_groups: list[str] | str | None,
    group_role_mapping: dict[str, str] | None,
    default_role: str = "L1_ANALYST",
) -> str:
    """
    Maps IdP group memberships to the highest-privilege permitted AML role.
    Prevents automatic SUPER_ADMIN escalation from external IdP claims.
    """
    fallback = default_role.upper() if str(default_role).upper() in ALLOWED_SSO_ROLES else "L1_ANALYST"
    if not idp_groups or not group_role_mapping:
        return fallback

    groups = [idp_groups] if isinstance(idp_groups, str) else list(idp_groups)
    best_role = None
    best_rank = -1

    for group_name in groups:
        mapped = group_role_mapping.get(str(group_name))
        if not mapped:
            continue
        role_upper = str(mapped).upper().strip()
        if role_upper not in ALLOWED_SSO_ROLES:
            continue
        rank = ROLE_RANK[role_upper]
        if rank > best_rank:
            best_rank = rank
            best_role = role_upper

    return best_role or fallback


class SSOStateStoreUnavailableError(RuntimeError):
    """Raised in hardened environments when distributed State Redis is unavailable for OIDC PKCE state."""


async def store_sso_state(state_token: str, payload: dict[str, Any]) -> None:
    """
    Persists single-use PKCE + nonce state in distributed State Redis (300s TTL).
    In hardened environments (production/staging), fails closed instead of writing
    to single-pod in-process memory so multi-replica OIDC callbacks never split-brain.
    """
    from config import settings

    is_hardened = bool(getattr(settings, "is_hardened", settings.is_production))
    try:
        redis = await get_async_redis_client()
        if redis:
            await redis.set(f"sso:state:{state_token}", json.dumps(payload), ex=SSO_STATE_TTL_SECONDS)
            return
        if is_hardened:
            raise SSOStateStoreUnavailableError(
                "Distributed State Redis unavailable; refusing in-process OIDC state fallback in hardened mode."
            )
    except SSOStateStoreUnavailableError:
        raise
    except Exception as exc:
        if is_hardened:
            logger.exception("Fail-closed: Redis SSO state write failed in hardened mode")
            raise SSOStateStoreUnavailableError(
                "Distributed State Redis unavailable; cannot persist OIDC state in hardened mode."
            ) from exc
        logger.debug(f"Redis SSO state write fallback: {exc}")

    _local_sso_states[state_token] = (time.monotonic() + SSO_STATE_TTL_SECONDS, payload)
    _local_sso_states.move_to_end(state_token)
    while len(_local_sso_states) > _LOCAL_STATE_MAX:
        _local_sso_states.popitem(last=False)


async def consume_sso_state(state_token: str) -> dict[str, Any] | None:
    """
    Atomically consumes a single-use SSO state entry (prevents CSRF & replay attacks).
    In hardened environments (production/staging), never consults process-local memory
    and fails closed when State Redis is unreachable.
    """
    if not state_token:
        return None

    from config import settings

    is_hardened = bool(getattr(settings, "is_hardened", settings.is_production))

    local_payload: dict[str, Any] | None = None
    if not is_hardened:
        # Always pop local fallback first so a split-brain Redis timeout-after-write can NEVER allow replay
        local_entry = _local_sso_states.pop(state_token, None)
        local_payload = local_entry[1] if (local_entry and local_entry[0] >= time.monotonic()) else None

    try:
        redis = await get_async_redis_client()
        if redis:
            key = f"sso:state:{state_token}"
            if hasattr(redis, "getdel"):
                raw = await redis.getdel(key)
            else:
                raw = await redis.get(key)
                if raw:
                    await redis.delete(key)
            if raw:
                return json.loads(raw)
            return None if is_hardened else local_payload
        if is_hardened:
            raise SSOStateStoreUnavailableError(
                "Distributed State Redis unavailable; refusing in-process OIDC state lookup in hardened mode."
            )
    except SSOStateStoreUnavailableError:
        raise
    except Exception as exc:
        if is_hardened:
            logger.exception("Fail-closed: Redis SSO state consume failed in hardened mode")
            raise SSOStateStoreUnavailableError(
                "Distributed State Redis unavailable; cannot validate OIDC state in hardened mode."
            ) from exc
        logger.debug(f"Redis SSO state consume fallback: {exc}")

    return local_payload


import time as _time

from jwt import PyJWKSet

from services.http_client import request_with_resilience

_JWKS_CACHE_TTL_SECONDS = 3600
_jwks_doc_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_jwk_clients_cache: dict[str, PyJWKClient] = {}


async def fetch_oidc_discovery(issuer_url: str) -> dict[str, Any]:
    """Fetches & caches an IdP's OpenID Connect Discovery metadata (HTTPS + anti-SSRF + Cache Redis)."""
    from services.cache_aside import cache_aside

    clean_issuer = (await asyncio.to_thread(validate_siem_destination_url, issuer_url)).rstrip("/")
    discovery_url = f"{clean_issuer}/.well-known/openid-configuration"
    issuer_hash = hashlib.sha256(clean_issuer.encode("utf-8")).hexdigest()[:16]

    async def _load_discovery() -> dict[str, Any]:
        resp = await request_with_resilience(
            "GET",
            discovery_url,
            target="oidc_discovery",
            timeout=httpx.Timeout(connect=2.0, read=5.0, write=3.0, pool=2.0),
            follow_redirects=False,
            retries=1,
        )
        if resp.status_code != 200:
            raise ValueError(f"OIDC discovery failed for '{discovery_url}' (HTTP {resp.status_code}).")
        doc = resp.json()

        # OIDC Discovery §4.3: Verify discovery `issuer` matches configured issuer_url (prevents IdP mix-up attacks)
        doc_issuer = str(doc.get("issuer") or "").strip().rstrip("/")
        if not doc_issuer or doc_issuer != clean_issuer:
            raise ValueError(
                f"OIDC discovery issuer mismatch: expected '{clean_issuer}', got '{doc_issuer or '<missing>'}'."
            )

        for req_field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not doc.get(req_field):
                raise ValueError(f"OIDC discovery document missing mandatory field '{req_field}'.")
            # AUTHN-07: Validate every nested OIDC discovery URL against SSRF / non-HTTPS / metadata IPs
            doc[req_field] = await asyncio.to_thread(validate_siem_destination_url, str(doc[req_field]))
        return doc

    return await cache_aside.get_or_load(
        namespace="sso_discovery",
        tenant_id="global",
        key=issuer_hash,
        loader=_load_discovery,
        base_ttl=DISCOVERY_CACHE_TTL_SECONDS,
    )


async def _fetch_oidc_jwks_async(jwks_uri: str, force_refresh: bool = False) -> dict[str, Any]:
    """
    P1-12: Fetches OIDC JWKS asynchronously via pooled httpx with follow_redirects=False
    with L1 in-memory + L2 Cache Redis caching (jittered TTL + single-flight stampede defense).
    """
    from services.cache_aside import build_cache_key, cache_aside

    safe_jwks_uri = await asyncio.to_thread(validate_siem_destination_url, jwks_uri)
    now = _time.monotonic()
    if not force_refresh:
        mem = _jwks_doc_cache.get(safe_jwks_uri)
        if mem and (now - mem[0]) < _JWKS_CACHE_TTL_SECONDS:
            return mem[1]

    jwks_hash = hashlib.sha256(safe_jwks_uri.encode("utf-8")).hexdigest()[:16]

    async def _load_jwks() -> dict[str, Any]:
        resp = await request_with_resilience(
            "GET",
            safe_jwks_uri,
            target="oidc_jwks",
            timeout=httpx.Timeout(connect=2.0, read=5.0, write=3.0, pool=2.0),
            follow_redirects=False,
            retries=1,
        )
        if resp.status_code != 200:
            raise jwt.InvalidTokenError(f"Failed to retrieve IdP JWKS (HTTP {resp.status_code}).")
        doc = resp.json()
        if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
            raise jwt.InvalidTokenError("Malformed IdP JWKS payload.")
        return doc

    if force_refresh:
        await cache_aside.invalidate_keys(
            [build_cache_key("sso_jwks", "global", jwks_hash)],
            namespace="sso_jwks",
        )

    doc = await cache_aside.get_or_load(
        namespace="sso_jwks",
        tenant_id="global",
        key=jwks_hash,
        loader=_load_jwks,
        base_ttl=_JWKS_CACHE_TTL_SECONDS,
    )
    _jwks_doc_cache[safe_jwks_uri] = (now, doc)
    return doc


def _select_signing_key_from_jwks(jwks_doc: dict[str, Any], id_token: str) -> Any:
    header = jwt.get_unverified_header(id_token)
    kid = header.get("kid")
    jwk_set = PyJWKSet.from_dict(jwks_doc)
    if kid is None:
        if len(jwk_set.keys) == 1:
            return jwk_set.keys[0].key
        raise jwt.InvalidTokenError("OIDC ID token missing 'kid' header while IdP JWKS exposes multiple keys.")
    for jwk in jwk_set.keys:
        if jwk.key_id == kid:
            return jwk.key
    raise jwt.InvalidTokenError("No matching JWK found for OIDC ID token kid.")


async def verify_oidc_id_token_async(
    id_token: str,
    jwks_uri: str,
    client_id: str,
    issuer: str,
    expected_nonce: str,
    signing_key_override: Any = None,
) -> dict[str, Any]:
    """Non-blocking OIDC ID Token verifier with cached async JWKS fetch & key-rotation retry."""
    if not expected_nonce:
        raise jwt.InvalidTokenError("Missing expected OIDC nonce.")

    if signing_key_override is not None:
        key = signing_key_override
    else:
        jwks_doc = await _fetch_oidc_jwks_async(jwks_uri, force_refresh=False)
        try:
            key = _select_signing_key_from_jwks(jwks_doc, id_token)
        except jwt.InvalidTokenError:
            # One forced cache refresh on unknown kid to handle IdP key rotation seamlessly
            jwks_doc = await _fetch_oidc_jwks_async(jwks_uri, force_refresh=True)
            key = _select_signing_key_from_jwks(jwks_doc, id_token)

    return verify_oidc_id_token(
        id_token=id_token,
        jwks_uri=jwks_uri,
        client_id=client_id,
        issuer=issuer,
        expected_nonce=expected_nonce,
        signing_key_override=key,
    )


def verify_oidc_id_token(
    id_token: str,
    jwks_uri: str,
    client_id: str,
    issuer: str,
    expected_nonce: str,
    signing_key_override: Any = None,
) -> dict[str, Any]:
    """
    Cryptographically verifies an OIDC ID Token using the IdP's JWKS keys,
    validating signature, exp, aud, iss, and nonce claims.
    Uses a cached PyJWKClient with explicit 5s timeout if called synchronously.
    """
    if not expected_nonce:
        raise jwt.InvalidTokenError("Missing expected OIDC nonce.")

    if signing_key_override is not None:
        key = signing_key_override
    else:
        safe_jwks_uri = validate_siem_destination_url(jwks_uri)
        jwk_client = _jwk_clients_cache.get(safe_jwks_uri)
        if jwk_client is None:
            jwk_client = PyJWKClient(safe_jwks_uri, cache_keys=True, lifespan=_JWKS_CACHE_TTL_SECONDS, timeout=5)
            _jwk_clients_cache[safe_jwks_uri] = jwk_client
        key = jwk_client.get_signing_key_from_jwt(id_token).key

    from config import settings

    required_claims = ["exp", "sub", "iss", "aud"]
    if getattr(settings, "is_hardened", settings.is_production):
        required_claims.append("iat")

    claims = jwt.decode(
        id_token,
        key,
        algorithms=["RS256", "ES256", "RS384", "RS512"],
        audience=client_id,
        issuer=issuer,
        options={"verify_exp": True, "verify_aud": True, "verify_iss": True, "require": required_claims},
    )

    # OIDC Core §3.1.3.7 (#4-#5): Multi-audience tokens MUST include azp == client_id;
    # whenever azp is present, it MUST match client_id.
    raw_aud = claims.get("aud")
    token_azp = claims.get("azp")
    if isinstance(raw_aud, list) and len(raw_aud) > 1:
        if not token_azp or not hmac.compare_digest(str(token_azp), str(client_id)):
            raise jwt.InvalidAudienceError("Multi-audience OIDC ID token missing matching 'azp' claim.")
    elif token_azp is not None and not hmac.compare_digest(str(token_azp), str(client_id)):
        raise jwt.InvalidAudienceError("OIDC ID token 'azp' claim does not match client_id.")

    # Reject ID tokens with implausibly far-future iat (> 5 min clock skew)
    raw_iat = claims.get("iat")
    if raw_iat is not None and float(raw_iat) > time.time() + 300:
        raise jwt.ImmatureSignatureError("OIDC ID token 'iat' claim is too far in the future.")

    token_nonce = str(claims.get("nonce") or "")
    if not token_nonce or not hmac.compare_digest(token_nonce, str(expected_nonce)):
        raise jwt.InvalidTokenError("OIDC ID token nonce mismatch (possible replay attack).")

    return claims

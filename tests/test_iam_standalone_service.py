"""
Test Suite: Standalone IAM Microservice & Auth Client
=====================================================
Tests the isolated IAM application routes, downstream token validation client,
and zero-trust protection against internal header spoofing.
"""

from unittest.mock import MagicMock

import httpx
import pytest
from fastapi import HTTPException, Request

from config import settings
from services.auth import create_access_token
from services.iam.app import iam_app
from services.iam.client import DownstreamAuthValidator, UserClaims


def test_iam_service_routes_registered():
    """Verifies that IAM app exposes authentication and cryptographic discovery endpoints."""

    def _collect_paths(routes, prefix: str = "") -> set[str]:
        found: set[str] = set()
        for r in routes:
            if hasattr(r, "original_router"):
                inc_prefix = getattr(getattr(r, "include_context", None), "prefix", "") or ""
                found |= _collect_paths(r.original_router.routes, prefix + inc_prefix)
            else:
                p = getattr(r, "path", "")
                if p:
                    found.add(prefix + p)
        return found

    routes = _collect_paths(iam_app.routes)
    assert "/.well-known/jwks.json" in routes
    assert "/health/liveness" in routes
    assert "/health/readiness" in routes
    assert "/api/v1/auth/login" in routes or any("/auth" in r for r in routes)


@pytest.mark.anyio
async def test_iam_jwks_discovery_endpoint():
    """Verifies that the JWKS endpoint returns valid RFC 7517 JSON Web Key Set."""
    transport = httpx.ASGITransport(app=iam_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/.well-known/jwks.json")
        assert resp.status_code == 200
        data = resp.json()
        assert "keys" in data
        assert isinstance(data["keys"], list)


@pytest.mark.anyio
async def test_iam_liveness_probe():
    """Verifies Kubernetes liveness probe."""
    transport = httpx.ASGITransport(app=iam_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health/liveness")
        assert resp.status_code == 200
        assert resp.json()["status"] == "UP"
        assert resp.json()["service"] == "iam-service"


def test_downstream_auth_validator_with_trusted_gateway_token():
    """Verifies that downstream services accept gateway headers when accompanied by the internal token."""
    validator = DownstreamAuthValidator()

    # Simulate request with Envoy-injected trusted headers + internal token
    mock_request = MagicMock(spec=Request)
    mock_request.headers = {
        "x-user-id": "usr-12345",
        "x-tenant-id": "ten-99999",
        "x-user-roles": "ComplianceOfficer,Analyst",
        "x-user-name": "alice_compliance",
        "x-mfa-verified": "true",
        "x-internal-gateway-token": settings.internal_gateway_secret,
    }

    claims = validator.validate_request(mock_request)
    assert isinstance(claims, UserClaims)
    assert claims.user_id == "usr-12345"
    assert claims.tenant_id == "ten-99999"
    assert claims.username == "alice_compliance"
    assert "ComplianceOfficer" in claims.roles
    assert "Analyst" in claims.roles
    assert claims.is_mfa_authenticated is True


def test_downstream_auth_validator_rejects_spoofed_headers():
    """Security Test: Verifies that forged identity headers without a valid gateway token are blocked with 403."""
    validator = DownstreamAuthValidator()

    # Simulate an attacker forging headers without the internal gateway secret
    mock_request = MagicMock(spec=Request)
    mock_request.headers = {
        "x-user-id": "usr-attacker",
        "x-tenant-id": "ten-victim",
        "x-user-roles": "Admin",
    }
    mock_request.client = MagicMock(host="192.168.1.100")

    with pytest.raises(HTTPException) as exc_info:
        validator.validate_request(mock_request)

    assert exc_info.value.status_code == 403
    assert "Spoofed or unverified internal gateway headers" in exc_info.value.detail


def test_downstream_auth_validator_with_jwt():
    """Verifies that downstream validator parses signed JWT correctly."""
    token = create_access_token(
        data={
            "sub": "usr-88888",
            "username": "bob_analyst",
            "tenant_id": "ten-77777",
            "roles": ["Auditor"],
            "type": "access",
        }
    )

    validator = DownstreamAuthValidator()
    mock_request = MagicMock(spec=Request)
    mock_request.headers = {
        "Authorization": f"Bearer {token}",
    }

    claims = validator.validate_request(mock_request)
    assert claims.user_id == "usr-88888"
    assert claims.tenant_id == "ten-77777"
    assert claims.username == "bob_analyst"
    assert claims.roles == ["Auditor"]

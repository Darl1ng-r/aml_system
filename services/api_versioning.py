"""
Pure-ASGI API Versioning & Lifecycle Header Middleware (RFC 8594)
=================================================================
1. Emits `X-API-Version: <version>` on every `/api/v1/*` HTTP response.
2. Emits optional RFC 8594 `Deprecation`, `Sunset`, and `Link: <...>; rel="successor-version"`
   headers when configured via environment variables (`API_DEPRECATION_DATE`, `API_SUNSET_DATE`).
3. Rejects unsupported `/api/vN/*` major versions (e.g., `/api/v2/*`) with a structured
   HTTP 400 JSON error envelope listing supported versions instead of an opaque 404.
"""

from __future__ import annotations

import json
import re

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from config import settings
from observability.middleware import correlation_id_var, get_current_trace_id

SUPPORTED_API_MAJOR_VERSIONS: frozenset[str] = frozenset({"v1"})
_API_VERSION_PATH_RE = re.compile(r"^/api/(v\d+)(?:/|$)")


async def _send_unsupported_version_error(send: Send, requested_version: str) -> None:
    payload = {
        "detail": {
            "code": "UNSUPPORTED_API_VERSION",
            "message": f"API version '{requested_version}' is not supported.",
            "supported_versions": sorted(SUPPORTED_API_MAJOR_VERSIONS),
        },
        "correlation_id": correlation_id_var.get("") or None,
        "trace_id": get_current_trace_id(),
    }
    body = json.dumps(payload).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 400,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
                (b"x-api-version", str(getattr(settings, "api_version_header", "1.0")).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class APIVersioningMiddleware:
    """Pure-ASGI middleware enforcing major version routing & lifecycle headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        match = _API_VERSION_PATH_RE.match(path)
        if not match:
            await self.app(scope, receive, send)
            return

        major_version = match.group(1).lower()
        if major_version not in SUPPORTED_API_MAJOR_VERSIONS:
            await _send_unsupported_version_error(send, major_version)
            return

        api_ver = str(getattr(settings, "api_version_header", "1.0") or "1.0").strip()
        deprecation = str(getattr(settings, "api_deprecation_date", "") or "").strip()
        sunset = str(getattr(settings, "api_sunset_date", "") or "").strip()
        successor = str(getattr(settings, "api_successor_url", "") or "").strip()

        async def send_wrapper(message: Message) -> None:
            if message.get("type") == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-API-Version"] = api_ver
                if deprecation:
                    headers["Deprecation"] = deprecation
                if sunset:
                    headers["Sunset"] = sunset
                if successor:
                    headers.append("Link", f'<{successor}>; rel="successor-version"')
            await send(message)

        await self.app(scope, receive, send_wrapper)

"""
Pure-ASGI Request Body Size Limit, Content-Type, JSON Depth & Slowloris Guard Middleware
========================================================================================
Protects FastAPI / Starlette from payload DoS, decompression bombs, content-type smuggling,
deeply nested JSON CPU exhaustion, and slow-body (Slowloris) attacks before parsers run:
  - Enforces strict Content-Length AND streaming byte-count caps (handles chunked encoding)
  - Default API body cap: 2 MiB (covers large SAR XMLs while blocking abuse)
  - Evidence & RFI upload endpoints: 26 MiB (25 MiB file + multipart metadata overhead)
  - Rejects compressed inbound request bodies (`Content-Encoding: gzip/deflate/br/zstd`) -> 415
  - Enforces strict `Content-Type` allowlist on mutation endpoints -> 415
  - Bounds JSON nesting depth (<=16) and container size (<=1000) before Pydantic -> 400
  - Bounds per-chunk body read timeout (10s Slowloris protection) -> 408
  - Pre-validates unauthenticated `/api/v1/rfi/public/{token}/submit` token format
    BEFORE python-multipart spools uploaded bytes to RAM/tmpfs (fixes P1-02 & P1-03).
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Iterable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from services.json_schema import JSONSchemaValidationError, validate_json_complexity

DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024       # 2 MiB for JSON / form payloads
UPLOAD_MAX_BODY_BYTES = 26 * 1024 * 1024       # 26 MiB for 25 MiB evidence/RFI uploads
CSP_REPORT_MAX_BODY_BYTES = 16 * 1024          # 16 KiB hard ceiling for unauthenticated CSP reports
DEFAULT_CHUNK_READ_TIMEOUT_SECONDS = 10.0      # Slowloris per-chunk read ceiling

_UPLOAD_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/api/v1/cases/[^/]+/evidence/?$"),
    re.compile(r"^/api/v1/rfi/public/[^/]+/submit/?$"),
)
_FORM_ALLOWED_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/api/v1/auth/token/?$"),
    re.compile(r"^/api/v1/auth/login/?$"),
    re.compile(r"^/api/v1/auth/sso/"),
    re.compile(r"^/api/v1/rfi/public/[^/]+/submit/?$"),
)
_CSP_REPORT_PATH_PATTERN = re.compile(r"^/api/v1/security/csp-report/?$")
_RFI_SUBMIT_PATTERN = re.compile(r"^/api/v1/rfi/public/([^/]+)/submit/?$")
_DISALLOWED_CONTENT_ENCODINGS: frozenset[str] = frozenset({"gzip", "x-gzip", "deflate", "br", "zstd", "compress"})


class _PayloadTooLargeError(Exception):
    pass


class _BodyReadTimeoutError(Exception):
    pass


async def _send_json_error(send: Send, status_code: int, detail: str) -> None:
    from observability.middleware import correlation_id_var, get_current_trace_id

    payload = {
        "detail": detail,
        "correlation_id": correlation_id_var.get("") or None,
        "trace_id": get_current_trace_id(),
    }
    body = json.dumps(payload).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _get_header(headers: Iterable[tuple[bytes, bytes]], target: bytes) -> str | None:
    for name, value in headers:
        if name.lower() == target:
            try:
                return value.decode("latin-1").strip()
            except (UnicodeDecodeError, AttributeError):
                return None
    return None


def _media_type(content_type: str | None) -> str:
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def _is_json_media_type(media: str) -> bool:
    return media == "application/json" or (media.startswith("application/") and media.endswith("+json"))


def _format_limit(max_bytes: int) -> str:
    if max_bytes >= 1024 * 1024:
        return f"{max_bytes // (1024 * 1024)} MB"
    return f"{max(1, max_bytes // 1024)} KiB"


class RequestBodySizeLimitMiddleware:
    """Pure ASGI middleware enforcing body size, encoding, content-type, JSON depth, and read timeouts."""

    def __init__(
        self,
        app: ASGIApp,
        default_max_bytes: int = DEFAULT_MAX_BODY_BYTES,
        upload_max_bytes: int = UPLOAD_MAX_BODY_BYTES,
        upload_patterns: Iterable[re.Pattern[str]] = _UPLOAD_PATH_PATTERNS,
        chunk_read_timeout_seconds: float = DEFAULT_CHUNK_READ_TIMEOUT_SECONDS,
    ) -> None:
        self.app = app
        self.default_max_bytes = int(default_max_bytes)
        self.upload_max_bytes = int(upload_max_bytes)
        self.upload_patterns = tuple(upload_patterns)
        self.chunk_read_timeout_seconds = max(1.0, float(chunk_read_timeout_seconds))

    def _is_upload_path(self, path: str) -> bool:
        return any(pat.match(path) for pat in self.upload_patterns)

    def _is_form_allowed_path(self, path: str) -> bool:
        return any(pat.match(path) for pat in _FORM_ALLOWED_PATH_PATTERNS)

    def _is_csp_report_path(self, path: str) -> bool:
        return bool(_CSP_REPORT_PATH_PATTERN.match(path))

    def _limit_for_path(self, path: str) -> int:
        if self._is_upload_path(path):
            return self.upload_max_bytes
        if self._is_csp_report_path(path):
            return min(self.default_max_bytes, CSP_REPORT_MAX_BODY_BYTES)
        return self.default_max_bytes

    def _is_content_type_allowed(self, path: str, media: str) -> bool:
        if _is_json_media_type(media):
            return True
        if self._is_csp_report_path(path) and media == "application/csp-report":
            return True
        if self._is_upload_path(path) and media == "multipart/form-data":
            return True
        return bool(
            self._is_form_allowed_path(path)
            and media in ("application/x-www-form-urlencoded", "multipart/form-data")
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        if method in {"GET", "HEAD", "OPTIONS"}:
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        headers = scope.get("headers") or []

        # 1. Reject compressed inbound request bodies (decompression bomb defense)
        content_encoding = _get_header(headers, b"content-encoding")
        if content_encoding:
            encodings = {e.strip().lower() for e in content_encoding.split(",") if e.strip()}
            if encodings & _DISALLOWED_CONTENT_ENCODINGS:
                await _send_json_error(
                    send,
                    415,
                    "Compressed inbound request bodies (Content-Encoding) are not accepted.",
                )
                return

        # 2. P1-03: Reject malformed unauthenticated RFI tokens BEFORE multipart spooling
        rfi_match = _RFI_SUBMIT_PATTERN.match(path)
        if rfi_match:
            raw_token = rfi_match.group(1)
            try:
                from services.rfi import parse_rfi_token
                tenant_id, _ = parse_rfi_token(raw_token)
            except (ValueError, TypeError, AttributeError):
                tenant_id = None
            if not tenant_id:
                await _send_json_error(send, 404, "Invalid documentation request link.")
                return

        max_bytes = self._limit_for_path(path)

        # 3. Fast-path Content-Length header check
        raw_content_length = _get_header(headers, b"content-length")
        declared_length: int | None = None
        if raw_content_length is not None:
            try:
                declared_length = int(raw_content_length)
            except ValueError:
                await _send_json_error(send, 400, "Invalid Content-Length header.")
                return
            if declared_length < 0:
                await _send_json_error(send, 400, "Invalid Content-Length header.")
                return
            if declared_length > max_bytes:
                await _send_json_error(
                    send,
                    413,
                    f"Request payload too large (limit: {_format_limit(max_bytes)}).",
                )
                return

        # 4. Strict Content-Type check on non-empty API mutations
        raw_content_type = _get_header(headers, b"content-type")
        media = _media_type(raw_content_type)
        has_body_hint = (declared_length is not None and declared_length > 0) or bool(
            _get_header(headers, b"transfer-encoding")
        )
        if path.startswith("/api/") and (media or has_body_hint) and (
            not media or not self._is_content_type_allowed(path, media)
        ):
            await _send_json_error(
                send,
                415,
                f"Unsupported Media Type '{media or 'missing'}'. Expected 'application/json'.",
            )
            return

        # 5. For bounded JSON API requests (<=2 MiB, or <=16 KiB CSP reports), buffer with Slowloris timeout + validate JSON complexity
        is_csp_json = self._is_csp_report_path(path) and media == "application/csp-report"
        if path.startswith("/api/") and (_is_json_media_type(media) or is_csp_json) and not self._is_upload_path(path):
            chunks: list[bytes] = []
            bytes_received = 0
            while True:
                try:
                    message = await asyncio.wait_for(receive(), timeout=self.chunk_read_timeout_seconds)
                except TimeoutError:
                    await _send_json_error(
                        send,
                        408,
                        f"Request body read timed out after {self.chunk_read_timeout_seconds:.0f}s.",
                    )
                    return
                if message.get("type") == "http.disconnect":
                    return
                if message.get("type") == "http.request":
                    chunk = message.get("body") or b""
                    bytes_received += len(chunk)
                    if bytes_received > max_bytes:
                        await _send_json_error(
                            send,
                            413,
                            f"Request payload too large (limit: {_format_limit(max_bytes)}).",
                        )
                        return
                    if chunk:
                        chunks.append(chunk)
                    if not message.get("more_body", False):
                        break

            full_body = b"".join(chunks)
            if full_body.strip():
                try:
                    parsed_json = json.loads(full_body)
                    validate_json_complexity(parsed_json)
                except JSONSchemaValidationError as complexity_err:
                    await _send_json_error(send, 400, str(complexity_err))
                    return
                except (json.JSONDecodeError, UnicodeDecodeError):
                    # Let FastAPI produce its standard 422 JSON decode error envelope
                    pass

            replayed = False

            async def replay_receive() -> Message:
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": full_body, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}

            await self.app(scope, replay_receive, send)
            return

        # 6. Streaming byte-counter + Slowloris chunk-timeout wrapper for uploads & non-JSON routes
        bytes_received = 0
        limit_exceeded = False
        read_timed_out = False
        response_started = False

        async def bounded_receive() -> Message:
            nonlocal bytes_received, limit_exceeded, read_timed_out
            try:
                message = await asyncio.wait_for(receive(), timeout=self.chunk_read_timeout_seconds)
            except TimeoutError:
                read_timed_out = True
                raise _BodyReadTimeoutError()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                bytes_received += len(chunk)
                if bytes_received > max_bytes:
                    limit_exceeded = True
                    raise _PayloadTooLargeError()
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if limit_exceeded or read_timed_out:
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, tracking_send)
        except _PayloadTooLargeError:
            limit_exceeded = True
        except _BodyReadTimeoutError:
            read_timed_out = True

        if limit_exceeded and not response_started:
            await _send_json_error(
                send,
                413,
                f"Request payload too large (limit: {_format_limit(max_bytes)}).",
            )
        elif read_timed_out and not response_started:
            await _send_json_error(
                send,
                408,
                f"Request body read timed out after {self.chunk_read_timeout_seconds:.0f}s.",
            )

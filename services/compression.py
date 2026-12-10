"""
Pure-ASGI Brotli + GZip Response Compression Middleware (Section 5: Performance)
================================================================================
Replaces gzip-only `GZipMiddleware` with a zero-BaseHTTPMiddleware ASGI compressor:
  - Prefers Brotli (`br`, quality=4) whenever the client advertises `Accept-Encoding: br`
    and `brotli` is installed (typically 15-25% smaller than gzip on JSON/HTML/JS/CSS).
  - Falls back transparently to GZip (`gzip`, compresslevel=5) when `gzip` is accepted.
  - Skips responses smaller than `minimum_size`, `204`/`304`, already-encoded payloads,
    Server-Sent Events (`text/event-stream`), and already-compressed binary MIME types
    (`image/*`, `font/woff2`, `application/pdf`, `application/zip`, etc.).
  - Appends `Accept-Encoding` to `Vary` and updates `Content-Length` cleanly so
    browsers, CDNs, and reverse proxies cache variants safely.
"""

from __future__ import annotations

import gzip
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

try:
    import brotli as _brotli
except ImportError:  # pragma: no cover
    _brotli = None  # type: ignore[assignment]

_SKIP_CONTENT_TYPE_PREFIXES: tuple[str, ...] = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "text/event-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/octet-stream",
)


def _select_encoding(accept_encoding: str) -> str | None:
    """Parses `Accept-Encoding` honoring q-values; prefers `br` over `gzip` on ties."""
    if not accept_encoding:
        return None
    prefs: dict[str, float] = {}
    for raw_part in accept_encoding.split(","):
        part = raw_part.strip()
        if not part:
            continue
        tokens = [t.strip() for t in part.split(";")]
        enc = tokens[0].lower()
        q = 1.0
        for param in tokens[1:]:
            if param.lower().startswith("q="):
                try:
                    q = float(param[2:].strip())
                except ValueError:
                    q = 0.0
        if q > 0.0:
            prefs[enc] = max(prefs.get(enc, 0.0), q)

    br_q = prefs.get("br", 0.0) if _brotli is not None else 0.0
    gz_q = prefs.get("gzip", 0.0)
    if br_q == 0.0 and gz_q == 0.0 and prefs.get("*", 0.0) > 0.0:
        return "br" if _brotli is not None else "gzip"
    if br_q > 0.0 and br_q >= gz_q:
        return "br"
    if gz_q > 0.0:
        return "gzip"
    return None


def _is_compressible_content_type(content_type: str) -> bool:
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if not ctype:
        return True
    return not ctype.startswith(_SKIP_CONTENT_TYPE_PREFIXES)


def _append_vary_accept_encoding(headers: MutableHeaders) -> None:
    existing = headers.get("vary")
    if not existing:
        headers["Vary"] = "Accept-Encoding"
        return
    parts = [p.strip().lower() for p in existing.split(",")]
    if "accept-encoding" not in parts:
        headers["Vary"] = f"{existing}, Accept-Encoding"


class CompressionMiddleware:
    """Pure-ASGI Brotli + GZip compression middleware (zero BaseHTTPMiddleware)."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        minimum_size: int = 1000,
        brotli_quality: int = 4,
        gzip_level: int = 5,
    ) -> None:
        self.app = app
        self.minimum_size = max(0, int(minimum_size))
        self.brotli_quality = max(0, min(11, int(brotli_quality)))
        self.gzip_level = max(1, min(9, int(gzip_level)))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        req_headers = Headers(scope=scope)
        encoding = _select_encoding(req_headers.get("accept-encoding", ""))
        if not encoding:
            await self.app(scope, receive, send)
            return

        start_message: Message | None = None
        passthrough = False
        streaming_mode = False
        body_chunks: list[bytes] = []
        compressor: Any = None
        gz_buf: Any = None

        async def _send_wrapper(message: Message) -> None:
            nonlocal start_message, passthrough, streaming_mode, compressor, gz_buf

            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
                headers = MutableHeaders(scope=message)
                content_type = headers.get("content-type", "")
                already_encoded = bool(headers.get("content-encoding"))

                if (
                    status_code in (204, 304)
                    or status_code < 200
                    or already_encoded
                    or not _is_compressible_content_type(content_type)
                ):
                    passthrough = True
                    await send(message)
                    return

                start_message = message
                return

            if message["type"] == "http.response.body":
                if passthrough or start_message is None:
                    await send(message)
                    return

                chunk = message.get("body") or b""
                more_body = bool(message.get("more_body", False))

                if not more_body and not streaming_mode:
                    # Single-shot buffered body: compress cleanly or skip if below minimum_size
                    full_body = b"".join(body_chunks) + chunk
                    body_chunks.clear()
                    headers = MutableHeaders(scope=start_message)

                    if len(full_body) < self.minimum_size:
                        await send(start_message)
                        await send({"type": "http.response.body", "body": full_body, "more_body": False})
                        return

                    if encoding == "br" and _brotli is not None:
                        compressed = _brotli.compress(full_body, quality=self.brotli_quality)
                    else:
                        compressed = gzip.compress(full_body, compresslevel=self.gzip_level)

                    # Only emit compressed payload if it actually saves bytes
                    if len(compressed) < len(full_body):
                        headers["Content-Encoding"] = encoding
                        headers["Content-Length"] = str(len(compressed))
                        _append_vary_accept_encoding(headers)
                        await send(start_message)
                        await send({"type": "http.response.body", "body": compressed, "more_body": False})
                    else:
                        await send(start_message)
                        await send({"type": "http.response.body", "body": full_body, "more_body": False})
                    return

                # Multi-chunk streaming body (e.g., chunked CSV/NDJSON exports): stream-compress on the fly
                if not streaming_mode:
                    streaming_mode = True
                    headers = MutableHeaders(scope=start_message)
                    headers["Content-Encoding"] = encoding
                    if "content-length" in headers:
                        del headers["content-length"]
                    _append_vary_accept_encoding(headers)
                    await send(start_message)

                    if encoding == "br" and _brotli is not None:
                        compressor = _brotli.Compressor(quality=self.brotli_quality)
                    else:
                        import io

                        gz_buf = io.BytesIO()
                        compressor = gzip.GzipFile(mode="wb", fileobj=gz_buf, compresslevel=self.gzip_level)

                out = b""
                if encoding == "br" and _brotli is not None:
                    if chunk:
                        out += compressor.process(chunk)
                    if not more_body:
                        out += compressor.finish()
                else:
                    if chunk:
                        compressor.write(chunk)
                    if not more_body:
                        compressor.close()
                    out = gz_buf.getvalue()
                    gz_buf.seek(0)
                    gz_buf.truncate(0)

                await send({"type": "http.response.body", "body": out, "more_body": more_body})
                return

            await send(message)

        await self.app(scope, receive, _send_wrapper)

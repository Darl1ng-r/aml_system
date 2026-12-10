"""
Image Recompression & Metadata-Stripping Sanitizer (Section 10)
===============================================================
Destroys image-borne attack vectors and privacy leaks prior to persistent storage:
  1. Decompression / pixel-bomb defense (`Image.MAX_IMAGE_PIXELS` + explicit max
     width/height verified BEFORE pixel decoding).
  2. Strict container format verification (Pillow-detected format MUST match the
     canonical server-verified MIME: PNG, JPEG, or WebP).
  3. Optional multi-frame / animated image rejection (`IMAGE_REJECT_ANIMATED=true`).
  4. Orientation normalization via `ImageOps.exif_transpose()` prior to stripping.
  5. Complete destruction of EXIF, GPS coordinates, XMP, IPTC, ICC profiles, JPEG
     COM/APPn comments, PNG `tEXt`/`zTXt`/`iTXt` chunks, steganographic polyglots,
     and trailing bytes appended past `EOI` (`FFD9`) / `IEND` by copying raw pixel
     buffers onto a fresh `Image.frombytes()` canvas and re-encoding cleanly.
  6. Preserves dual SHA-256 forensic chain-of-custody hashes (`original_sha256` +
     `sanitized_sha256`) for immutable AML/BSA audit logging.
  7. Runs CPU-bound decoding inside `asyncio.to_thread()` with a bounded timeout
     so the FastAPI event loop is never blocked.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import logging
from dataclasses import dataclass

logger = logging.getLogger("aml.image_sanitizer")

_MIME_TO_PIL_FORMAT: dict[str, str] = {
    "image/png": "PNG",
    "image/jpeg": "JPEG",
    "image/webp": "WEBP",
}


class ImageSanitizationError(ValueError):
    """Raised when an uploaded image fails integrity, dimension, pixel-bomb, or encode checks."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class ImageSanitizationResult:
    """Output of image decode + metadata strip + deterministic recompression."""

    data: bytes
    canonical_mime: str
    original_sha256: str
    sanitized_sha256: str
    original_size: int
    sanitized_size: int
    width: int
    height: int
    recompressed: bool
    metadata_stripped: bool


def _record_metric(fmt: str, outcome: str) -> None:
    try:
        from observability.prometheus import record_image_recompression

        record_image_recompression(fmt, outcome)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Image recompression metric skipped: %s", exc)


def sanitize_and_recompress_image(
    data: bytes,
    canonical_mime: str,
    *,
    max_pixels: int | None = None,
    max_dimension: int | None = None,
    jpeg_quality: int | None = None,
    webp_quality: int | None = None,
    reject_animated: bool | None = None,
    max_output_bytes: int | None = None,
) -> ImageSanitizationResult:
    """
    Synchronously decodes, validates, strips all metadata/trailing bytes from,
    and re-encodes a PNG, JPEG, or WebP payload.
    """
    from config import settings

    mime = (canonical_mime or "").split(";")[0].strip().lower()
    expected_fmt = _MIME_TO_PIL_FORMAT.get(mime)
    if not expected_fmt:
        raise ImageSanitizationError(
            "UNSUPPORTED_IMAGE_MIME",
            f"Image recompression does not support MIME type '{mime}'.",
        )

    orig_sha = hashlib.sha256(data).hexdigest()
    orig_size = len(data)
    if orig_size == 0:
        _record_metric(expected_fmt.lower(), "rejected")
        raise ImageSanitizationError("EMPTY_IMAGE", "Uploaded image is empty.")

    try:
        from PIL import Image, ImageOps, UnidentifiedImageError
    except ImportError as exc:
        _record_metric(expected_fmt.lower(), "error")
        logger.critical("Pillow is required for image recompression but is not installed: %s", exc)
        raise ImageSanitizationError(
            "IMAGE_ENGINE_UNAVAILABLE",
            "Image sanitization engine is unavailable.",
        ) from exc

    eff_max_pixels = max(1, int(max_pixels if max_pixels is not None else getattr(settings, "image_max_pixels", 25_000_000)))
    eff_max_dim = max(1, int(max_dimension if max_dimension is not None else getattr(settings, "image_max_dimension", 8192)))
    eff_jpeg_q = max(50, min(95, int(jpeg_quality if jpeg_quality is not None else getattr(settings, "image_jpeg_quality", 88))))
    eff_webp_q = max(50, min(95, int(webp_quality if webp_quality is not None else getattr(settings, "image_webp_quality", 88))))
    eff_reject_anim = bool(
        reject_animated if reject_animated is not None else getattr(settings, "image_reject_animated", True)
    )
    eff_max_out = int(
        max_output_bytes
        if max_output_bytes is not None
        else getattr(settings, "max_evidence_bytes_image", 10 * 1024 * 1024)
    )

    # Guard Pillow's global decompression bomb ceiling strictly before open()
    Image.MAX_IMAGE_PIXELS = eff_max_pixels

    try:
        with Image.open(io.BytesIO(data), formats=[expected_fmt]) as img:
            detected_fmt = (img.format or "").upper()
            if detected_fmt != expected_fmt:
                _record_metric(expected_fmt.lower(), "rejected")
                raise ImageSanitizationError(
                    "IMAGE_FORMAT_MISMATCH",
                    f"Decoded image format '{detected_fmt}' does not match expected '{expected_fmt}'.",
                )

            width, height = img.size
            if width <= 0 or height <= 0:
                _record_metric(expected_fmt.lower(), "rejected")
                raise ImageSanitizationError("INVALID_DIMENSIONS", "Image has non-positive dimensions.")
            if width > eff_max_dim or height > eff_max_dim:
                _record_metric(expected_fmt.lower(), "rejected")
                raise ImageSanitizationError(
                    "IMAGE_DIMENSIONS_EXCEEDED",
                    f"Image dimensions ({width}x{height}) exceed maximum allowed ({eff_max_dim}x{eff_max_dim}).",
                )
            if (width * height) > eff_max_pixels:
                _record_metric(expected_fmt.lower(), "rejected")
                raise ImageSanitizationError(
                    "IMAGE_PIXEL_BOMB",
                    f"Image pixel count ({width * height}) exceeds decompression bomb limit ({eff_max_pixels}).",
                )

            n_frames = int(getattr(img, "n_frames", 1) or 1)
            is_animated = bool(getattr(img, "is_animated", False)) or n_frames > 1
            if eff_reject_anim and is_animated:
                _record_metric(expected_fmt.lower(), "rejected")
                raise ImageSanitizationError(
                    "ANIMATED_IMAGE_REJECTED",
                    "Animated multi-frame images are not permitted.",
                )

            # Force full pixel decode before touching orientation/buffers
            img.load()
            had_metadata = bool(img.info)

            # Apply safe EXIF rotation so camera/ID photos stay upright once EXIF is stripped
            normalized = ImageOps.exif_transpose(img)
            norm_w, norm_h = normalized.size
            if norm_w > eff_max_dim or norm_h > eff_max_dim or (norm_w * norm_h) > eff_max_pixels:
                _record_metric(expected_fmt.lower(), "rejected")
                raise ImageSanitizationError(
                    "IMAGE_DIMENSIONS_EXCEEDED",
                    "Transposed image exceeds maximum dimension or pixel limits.",
                )

            # Convert to canonical safe pixel mode
            if expected_fmt == "JPEG":
                if normalized.mode in ("RGBA", "LA", "PA"):
                    bg = Image.new("RGB", normalized.size, (255, 255, 255))
                    rgba = normalized.convert("RGBA")
                    bg.paste(rgba, mask=rgba.getchannel("A"))
                    converted = bg
                elif normalized.mode != "RGB":
                    converted = normalized.convert("RGB")
                else:
                    converted = normalized
                target_mode = "RGB"
            else:
                has_alpha = normalized.mode in ("RGBA", "LA", "PA") or (
                    normalized.mode == "P" and "transparency" in normalized.info
                )
                target_mode = "RGBA" if has_alpha else "RGB"
                converted = normalized.convert(target_mode) if normalized.mode != target_mode else normalized

            # Rebuild onto a brand-new pixel canvas so zero EXIF/GPS/XMP/ICC/comment chunks survive
            raw_pixels = converted.tobytes()
            clean_canvas = Image.frombytes(target_mode, converted.size, raw_pixels)

            out = io.BytesIO()
            if expected_fmt == "PNG":
                clean_canvas.save(out, format="PNG", optimize=True, compress_level=6)
            elif expected_fmt == "JPEG":
                clean_canvas.save(
                    out,
                    format="JPEG",
                    quality=eff_jpeg_q,
                    optimize=True,
                    progressive=False,
                    subsampling="4:2:0",
                )
            else:  # WEBP
                clean_canvas.save(
                    out,
                    format="WEBP",
                    quality=eff_webp_q,
                    method=4,
                    exact=False,
                )

            sanitized_bytes = out.getvalue()
            if not sanitized_bytes:
                _record_metric(expected_fmt.lower(), "error")
                raise ImageSanitizationError("EMPTY_REENCODED_IMAGE", "Image re-encoding produced empty output.")
            if len(sanitized_bytes) > eff_max_out:
                _record_metric(expected_fmt.lower(), "rejected")
                raise ImageSanitizationError(
                    "REENCODED_SIZE_EXCEEDED",
                    f"Recompressed image ({len(sanitized_bytes)} bytes) exceeds limit ({eff_max_out} bytes).",
                )

            sanitized_sha = hashlib.sha256(sanitized_bytes).hexdigest()
            _record_metric(expected_fmt.lower(), "recompressed")
            return ImageSanitizationResult(
                data=sanitized_bytes,
                canonical_mime=mime,
                original_sha256=orig_sha,
                sanitized_sha256=sanitized_sha,
                original_size=orig_size,
                sanitized_size=len(sanitized_bytes),
                width=clean_canvas.size[0],
                height=clean_canvas.size[1],
                recompressed=True,
                metadata_stripped=had_metadata or (sanitized_bytes != data),
            )
    except ImageSanitizationError:
        raise
    except Image.DecompressionBombError as bomb_exc:
        _record_metric(expected_fmt.lower(), "rejected")
        raise ImageSanitizationError(
            "IMAGE_PIXEL_BOMB",
            "Image rejected: decompression bomb pixel limit exceeded.",
        ) from bomb_exc
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as dec_exc:
        _record_metric(expected_fmt.lower(), "rejected")
        raise ImageSanitizationError(
            "CORRUPT_OR_INVALID_IMAGE",
            f"Uploaded {expected_fmt} image could not be decoded cleanly.",
        ) from dec_exc


async def sanitize_image_async(
    data: bytes,
    canonical_mime: str,
    *,
    max_output_bytes: int | None = None,
    timeout_seconds: float = 10.0,
) -> ImageSanitizationResult:
    """
    Async wrapper running Pillow decode & recompression off the event loop via
    `asyncio.to_thread()` with a strict timeout.
    """
    from config import settings

    if not bool(getattr(settings, "image_recompression_enabled", True)):
        sha = hashlib.sha256(data).hexdigest()
        return ImageSanitizationResult(
            data=data,
            canonical_mime=canonical_mime,
            original_sha256=sha,
            sanitized_sha256=sha,
            original_size=len(data),
            sanitized_size=len(data),
            width=0,
            height=0,
            recompressed=False,
            metadata_stripped=False,
        )

    try:
        return await asyncio.wait_for(
            asyncio.to_thread(
                sanitize_and_recompress_image,
                data,
                canonical_mime,
                max_output_bytes=max_output_bytes,
            ),
            timeout=max(1.0, float(timeout_seconds)),
        )
    except TimeoutError as exc:
        _record_metric((canonical_mime or "unknown").split("/")[-1], "timeout")
        raise ImageSanitizationError(
            "IMAGE_SANITIZE_TIMEOUT",
            "Image recompression timed out while decoding upload.",
        ) from exc

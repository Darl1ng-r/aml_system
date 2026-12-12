"""
Pluggable Evidence Locker Storage & Malware Scanning Service (P0-3 / Sections 9 & 10)
=====================================================================================
Provides regulator-grade isolated evidence storage with:
  1. SHA-256 cryptographic chain-of-custody digests verified on upload & download.
  2. Layered malware scanning: deep static pre-AV inspection + ClamAV TCP `zINSTREAM`
     with periodic `drain()` backpressure and fail-closed hardened-mode enforcement.
  3. Pluggable Storage Backends with strict tenant, bucket, and prefix isolation:
       - `LocalEvidenceBackend` (dev / single-node only; forbidden in hardened envs):
         `0o700` tenant directories, non-executable `0o600` files, `O_NOFOLLOW`
         symlink-race protection, `stat.S_ISREG` verification.
       - `S3EvidenceBackend` (AWS S3 / MinIO / GCS S3-interop using pure-Python SigV4):
         isolated `evidence/`, `quarantine/`, and `exports/` prefixes, cross-bucket
         rejection, SSE-KMS encryption, SigV4-signed `content-length` on pre-signed
         PUT uploads, forced `response-content-disposition: attachment` & `no-store`
         on pre-signed GET downloads, and 5-year BSA S3 Object Lock `COMPLIANCE` on
         live `evidence/` objects (while permitting ephemeral `quarantine/` purge).
"""

import asyncio
import errno
import hashlib
import hmac
import logging
import os
import stat
import struct
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import quote, urlparse

import httpx

from config import settings

logger = logging.getLogger("aml.evidence_storage")

# Pre-signed S3 URL expiry bounds (1 minute min, 15 minutes max)
PRESIGN_MIN_EXPIRY_SECONDS = 60
PRESIGN_MAX_EXPIRY_SECONDS = 900
PRESIGN_DEFAULT_EXPIRY_SECONDS = 300

# Strictly allowlisted storage namespace prefixes separating unscanned, live & export objects
ALLOWED_STORAGE_PREFIXES: frozenset[str] = frozenset({"evidence", "quarantine", "exports"})

# Periodic ClamAV TCP flush interval to bound in-flight socket buffer memory
_CLAMAV_CHUNK_BYTES = 32768
_CLAMAV_DRAIN_EVERY_BYTES = 1024 * 1024  # 1 MiB

# Standard AV industry EICAR test string (safe non-malicious detection verifier)
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_namespace_segment(value: str, label: str) -> str:
    cleaned = str(value or "").strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or "\x00" in cleaned
        or "\r" in cleaned
        or "\n" in cleaned
    ):
        raise ValueError(f"Invalid {label} for evidence storage operation.")
    return cleaned


def _validate_storage_prefix(prefix: str) -> str:
    cleaned = str(prefix or "evidence").strip().strip("/").lower()
    if cleaned not in ALLOWED_STORAGE_PREFIXES:
        raise ValueError(f"Invalid storage namespace prefix '{cleaned}'.")
    return cleaned


async def scan_bytes_for_malware(
    data: bytes,
    *,
    filename: str | None = None,
    content_type: str | None = None,
) -> tuple[bool, str]:
    """
    Layered upload malware & virus scanning gate:
      1. Deep static pre-AV inspection (`services.malware_scanner.inspect_upload_payload`):
         EICAR, executable headers (PE/ELF/Mach-O/LNK/OLE2/shebang), script/HTML/PHP
         polyglots, strict magic-byte <-> MIME checks (preserving headerless `.txt`,
         `.csv`, `.json`), ZIP/OOXML streaming bomb / zip-slip / XXE / external-template
         guards, VBA macros, ransomware extensions, and raw + FlateDecode PDF checks.
      2. When `settings.clamav_enabled` is True, streams bytes via ClamAV `zINSTREAM`
         with periodic `drain()` backpressure flushing.
      3. Fails closed in hardened environments (production/staging) if ClamAV is
         required (`clamav_required_in_hardened=True`) yet disabled or unreachable.
    """
    from observability.prometheus import record_malware_scan
    from services.malware_scanner import inspect_upload_payload

    static_ok, static_status = inspect_upload_payload(
        data,
        filename=filename,
        content_type=content_type,
    )
    if not static_ok:
        reason_tag = static_status.split(":", 1)[-1].split("(", 1)[0][:48]
        record_malware_scan("blocked", reason_tag)
        logger.warning(
            "Malware scanner rejected upload (filename=%s, status=%s).",
            filename or "<unnamed>",
            static_status,
        )
        return False, static_status

    is_hardened = bool(getattr(settings, "is_hardened", settings.is_production))
    if not getattr(settings, "clamav_enabled", False):
        if is_hardened and getattr(settings, "clamav_required_in_hardened", True):
            record_malware_scan("error", "clamav_disabled_hardened")
            logger.error("CRITICAL: CLAMAV_ENABLED=false in hardened environment; failing closed on upload.")
            return False, "SCAN_UNAVAILABLE_CLAMAV_DISABLED"
        record_malware_scan("clean", "static_only")
        return True, "CLEAN"

    host = getattr(settings, "clamav_host", "localhost")
    port = int(getattr(settings, "clamav_port", 3310))
    scan_timeout = max(5.0, float(getattr(settings, "clamav_scan_timeout_seconds", 15.0)))
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3.0)
        try:
            writer.write(b"zINSTREAM\x00")
            since_drain = 0
            for idx in range(0, len(data), _CLAMAV_CHUNK_BYTES):
                chunk = data[idx : idx + _CLAMAV_CHUNK_BYTES]
                writer.write(struct.pack("!I", len(chunk)) + chunk)
                since_drain += len(chunk)
                if since_drain >= _CLAMAV_DRAIN_EVERY_BYTES:
                    await asyncio.wait_for(writer.drain(), timeout=scan_timeout)
                    since_drain = 0
            writer.write(struct.pack("!I", 0))
            await asyncio.wait_for(writer.drain(), timeout=scan_timeout)
            raw_resp = await asyncio.wait_for(reader.read(1024), timeout=scan_timeout)
            resp_text = raw_resp.decode("utf-8", errors="ignore").strip("\x00\r\n ")
            if resp_text.endswith("OK"):
                record_malware_scan("clean", "clamav_ok")
                return True, "CLEAN_CLAMAV"
            if "FOUND" in resp_text:
                record_malware_scan("blocked", "clamav_found")
                logger.critical("ClamAV rejected infected evidence upload: %s", resp_text)
                return False, "INFECTED"
            record_malware_scan("error", "clamav_unexpected_response")
            logger.warning("Unexpected ClamAV response: %s", resp_text)
            return False, "SCAN_ERROR"
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception as close_exc:  # noqa: BLE001
                logger.debug("ClamAV writer close ignored: %s", close_exc)
    except Exception:
        logger.exception("ClamAV scan connection failed (%s:%s)", host, port)
        if is_hardened:
            record_malware_scan("error", "clamav_unavailable_fail_closed")
            return False, "SCAN_UNAVAILABLE_FAIL_CLOSED"
        record_malware_scan("clean", "clamav_skipped_dev")
        return True, "CLEAN_SCAN_SKIPPED_DEV"


class EvidenceStorageBackend(Protocol):
    backend_name: str

    async def put_object(
        self, tenant_id: str, object_key: str, data: bytes, content_type: str, *, prefix: str = "evidence"
    ) -> str: ...
    async def get_object(
        self, tenant_id: str, storage_key: str, *, allowed_prefixes: tuple[str, ...] = ("evidence",)
    ) -> bytes: ...
    async def delete_object(
        self, tenant_id: str, storage_key: str, *, allowed_prefixes: tuple[str, ...] = ("evidence",)
    ) -> None: ...


class LocalEvidenceBackend:
    """
    Dev/single-node filesystem storage backend (forbidden in hardened envs).
    Enforces strict tenant directory jailing (`0o700`), non-executable object
    permissions (`0o600`), `O_NOFOLLOW` symlink-race defense, and `S_ISREG` checks.
    """

    backend_name = "local"

    def __init__(self, base_dir: str):
        self.base_dir = os.path.realpath(base_dir)
        os.makedirs(self.base_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.base_dir, 0o700)
        except OSError as exc:
            logger.debug("Unable to chmod evidence base_dir: %s", exc)

    def _tenant_dir(self, tenant_id: str, *, prefix: str = "evidence", create: bool = True) -> str:
        clean_tenant = _validate_namespace_segment(tenant_id, "tenant_id")
        clean_prefix = _validate_storage_prefix(prefix)
        # Keep `base_dir/{tenant_id}` layout for `evidence` (backward-compatible)
        # and isolate `quarantine` / `exports` under dedicated sibling subtrees.
        if clean_prefix == "evidence":
            raw_dir = os.path.join(self.base_dir, clean_tenant)
        else:
            raw_dir = os.path.join(self.base_dir, f"_{clean_prefix}", clean_tenant)
        if create:
            os.makedirs(raw_dir, mode=0o700, exist_ok=True)
            try:
                os.chmod(raw_dir, 0o700)
            except OSError as exc:
                logger.debug("Unable to chmod tenant evidence dir: %s", exc)
        real_dir = os.path.realpath(raw_dir)
        if os.path.commonpath([self.base_dir, real_dir]) != self.base_dir:
            raise ValueError("Storage tenant directory escapes evidence root.")
        return real_dir

    def _safe_path(
        self,
        tenant_id: str,
        candidate: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("evidence",),
        create_dir: bool = True,
    ) -> str:
        if not candidate or "\x00" in candidate:
            raise ValueError("Invalid storage path.")
        if os.path.islink(candidate):
            raise ValueError("Refusing to access symlink inside evidence storage.")
        resolved = os.path.realpath(candidate)
        for pfx in allowed_prefixes:
            tenant_dir = self._tenant_dir(tenant_id, prefix=pfx, create=create_dir)
            if os.path.commonpath([tenant_dir, resolved]) == tenant_dir and resolved != tenant_dir:
                return resolved
        raise ValueError("Storage path escapes tenant evidence boundary.")

    async def put_object(
        self,
        tenant_id: str,
        object_key: str,
        data: bytes,
        content_type: str,
        *,
        prefix: str = "evidence",
    ) -> str:
        clean_obj = _validate_namespace_segment(object_key, "object_key")
        clean_prefix = _validate_storage_prefix(prefix)
        tenant_dir = self._tenant_dir(tenant_id, prefix=clean_prefix, create=True)
        raw_target = os.path.join(tenant_dir, clean_obj)
        target = self._safe_path(tenant_id, raw_target, allowed_prefixes=(clean_prefix,), create_dir=True)

        def _write() -> None:
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(target, flags, 0o600)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("Refusing to follow symlink during evidence write.") from exc
                raise
            try:
                os.fchmod(fd, 0o600)
            except OSError as exc:
                logger.debug("Unable to fchmod evidence file: %s", exc)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)

        await asyncio.to_thread(_write)
        return target

    async def get_object(
        self,
        tenant_id: str,
        storage_key: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("evidence",),
    ) -> bytes:
        target = self._safe_path(tenant_id, storage_key, allowed_prefixes=allowed_prefixes, create_dir=False)

        def _read() -> bytes:
            if not os.path.exists(target):
                raise FileNotFoundError(f"Evidence file missing: {os.path.basename(storage_key)}")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(target, flags)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("Refusing to follow symlink during evidence read.") from exc
                raise
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("Evidence path is not a regular file.")
                with os.fdopen(fd, "rb") as fh:
                    return fh.read()
            except Exception:
                try:
                    os.close(fd)
                except OSError as close_exc:
                    logger.debug("Evidence fd close ignored: %s", close_exc)
                raise

        return await asyncio.to_thread(_read)

    async def delete_object(
        self,
        tenant_id: str,
        storage_key: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("evidence",),
    ) -> None:
        target = self._safe_path(tenant_id, storage_key, allowed_prefixes=allowed_prefixes, create_dir=False)

        def _delete() -> None:
            if os.path.islink(target):
                raise ValueError("Refusing to delete symlink inside evidence storage.")
            if os.path.exists(target):
                os.remove(target)

        await asyncio.to_thread(_delete)


def _sigv4_sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _sigv4_sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sigv4_sign(k_date, region)
    k_service = _sigv4_sign(k_region, service)
    return _sigv4_sign(k_service, "aws4_request")


class S3EvidenceBackend:
    """
    Zero-dependency AWS Signature V4 S3/MinIO/GCS evidence backend with
    strict bucket/tenant/prefix isolation, SSE-KMS encryption, SigV4-signed
    `content-length` on pre-signed PUTs, forced `attachment` downloads,
    and optional 5-year BSA S3 Object Lock (`COMPLIANCE`) on `evidence/`.
    """

    backend_name = "s3"

    def __init__(
        self,
        bucket: str | None = None,
        endpoint: str | None = None,
        region: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        kms_key_id: str | None = None,
        worm_enabled: bool | None = None,
    ):
        self.bucket = bucket or getattr(settings, "evidence_s3_bucket", "")
        self.region = region or getattr(settings, "evidence_s3_region", "us-east-1")
        self.endpoint = (endpoint or getattr(settings, "evidence_s3_endpoint", "")).rstrip("/")
        if (
            self.endpoint
            and getattr(settings, "is_hardened", settings.is_production)
            and not self.endpoint.lower().startswith("https://")
        ):
            raise ValueError("CRITICAL: Plaintext HTTP S3 evidence endpoint is forbidden in hardened environments.")
        self.access_key = access_key or getattr(settings, "evidence_s3_access_key", "")
        self.secret_key = secret_key or getattr(settings, "evidence_s3_secret_key", "")
        self.kms_key_id = kms_key_id if kms_key_id is not None else getattr(settings, "evidence_kms_key_id", "")
        self.worm_enabled = (
            worm_enabled if worm_enabled is not None else bool(getattr(settings, "evidence_worm_enabled", False))
        )

    def _extract_validated_s3_key(
        self,
        tenant_id: str,
        storage_key: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("evidence",),
    ) -> tuple[str, str]:
        """
        Validates that `storage_key` belongs to `self.bucket`, `tenant_id`, and one of
        `allowed_prefixes` with zero path traversal or control characters.
        Returns `(matched_prefix, s3_key)`.
        """
        clean_tenant = _validate_namespace_segment(tenant_id, "tenant_id")
        raw_key = str(storage_key or "").strip()
        if not raw_key or "\x00" in raw_key or "\r" in raw_key or "\n" in raw_key or "\\" in raw_key:
            raise ValueError("Invalid S3 evidence key.")
        bucket_prefix = f"s3://{self.bucket}/"
        if raw_key.startswith("s3://"):
            if not self.bucket or not raw_key.startswith(bucket_prefix):
                raise ValueError("S3 evidence key targets a different bucket.")
            s3_key = raw_key[len(bucket_prefix) :]
        else:
            s3_key = raw_key.lstrip("/")
        if ".." in s3_key.split("/") or ".." in s3_key:
            raise ValueError("S3 evidence key escapes tenant namespace.")
        for pfx in allowed_prefixes:
            clean_pfx = _validate_storage_prefix(pfx)
            expected_head = f"{clean_pfx}/{clean_tenant}/"
            if s3_key.startswith(expected_head) and len(s3_key) > len(expected_head):
                return clean_pfx, s3_key
        raise ValueError("S3 evidence key escapes tenant namespace.")

    def _resolve_object_url_parts(self, s3_key: str) -> tuple[str, str, str]:
        encoded_key = quote(s3_key.lstrip("/"), safe="/-_.~")
        if self.endpoint:
            base = self.endpoint
            url = f"{base}/{self.bucket}/{encoded_key}"
            parsed = urlparse(url)
            host = parsed.netloc
            canonical_uri = parsed.path
        else:
            host = f"{self.bucket}.s3.{self.region}.amazonaws.com"
            canonical_uri = f"/{encoded_key}"
            url = f"https://{host}{canonical_uri}"
        return url, host, canonical_uri

    def _build_url_and_headers(
        self,
        method: str,
        s3_key: str,
        payload: bytes = b"",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[str, dict[str, str]]:
        now = datetime.now(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        url, host, canonical_uri = self._resolve_object_url_parts(s3_key)

        payload_hash = hashlib.sha256(payload).hexdigest()
        headers: dict[str, str] = {
            "host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if extra_headers:
            for k, v in extra_headers.items():
                headers[k.lower()] = v

        sorted_keys = sorted(headers.keys())
        canonical_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)
        canonical_request = f"{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"

        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )
        signing_key = _sigv4_signing_key(self.secret_key, date_stamp, self.region, "s3")
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        out_headers = dict(headers)
        out_headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        return url, out_headers

    def _generate_presigned_url(
        self,
        method: str,
        s3_key: str,
        *,
        expires_in: int = PRESIGN_DEFAULT_EXPIRY_SECONDS,
        signed_headers_map: dict[str, str] | None = None,
        extra_query_params: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Generates a pure-Python AWS Signature V4 query-string pre-signed URL (S3 / MinIO / GCS interop)."""
        if not self.bucket:
            raise ValueError("S3 evidence bucket is not configured.")
        if not self.access_key or not self.secret_key:
            raise ValueError("S3 evidence credentials are required to mint pre-signed URLs.")

        ttl = max(PRESIGN_MIN_EXPIRY_SECONDS, min(PRESIGN_MAX_EXPIRY_SECONDS, int(expires_in)))
        now = datetime.now(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"

        base_url, host, canonical_uri = self._resolve_object_url_parts(s3_key)
        headers_to_sign: dict[str, str] = {"host": host}
        if signed_headers_map:
            for k, v in signed_headers_map.items():
                headers_to_sign[k.lower().strip()] = str(v).strip()

        sorted_header_keys = sorted(headers_to_sign.keys())
        canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_header_keys)
        signed_headers = ";".join(sorted_header_keys)

        query_params: dict[str, str] = {
            "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
            "X-Amz-Credential": f"{self.access_key}/{credential_scope}",
            "X-Amz-Date": amz_date,
            "X-Amz-Expires": str(ttl),
            "X-Amz-SignedHeaders": signed_headers,
        }
        if extra_query_params:
            for k, v in extra_query_params.items():
                query_params[str(k)] = str(v)

        canonical_querystring = "&".join(
            f"{quote(k, safe='-_.~')}={quote(query_params[k], safe='-_.~')}"
            for k in sorted(query_params.keys())
        )
        canonical_request = (
            f"{method}\n{canonical_uri}\n{canonical_querystring}\n"
            f"{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
        )
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )
        signing_key = _sigv4_signing_key(self.secret_key, date_stamp, self.region, "s3")
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        signed_url = f"{base_url}?{canonical_querystring}&X-Amz-Signature={signature}"
        return {
            "url": signed_url,
            "method": method,
            "storage_key": f"s3://{self.bucket}/{s3_key}",
            "object_key": s3_key,
            "expires_in": ttl,
            "expires_at": (now + timedelta(seconds=ttl)).isoformat(),
            "required_headers": {k: v for k, v in headers_to_sign.items() if k != "host"},
        }

    def generate_presigned_put_url(
        self,
        tenant_id: str,
        object_key: str,
        content_type: str,
        *,
        expires_in: int = PRESIGN_DEFAULT_EXPIRY_SECONDS,
        prefix: str = "evidence",
        content_length: int | None = None,
    ) -> dict[str, Any]:
        """
        Mints a short-lived SigV4 pre-signed PUT URL scoped strictly to `(prefix, tenant_id)`
        with mandatory SSE encryption and optional SigV4-signed `content-length` enforcement.
        """
        clean_tenant = _validate_namespace_segment(tenant_id, "tenant_id")
        clean_obj = _validate_namespace_segment(object_key, "object_key")
        clean_prefix = _validate_storage_prefix(prefix)

        s3_key = f"{clean_prefix}/{clean_tenant}/{clean_obj}"
        signed_headers_map: dict[str, str] = {"content-type": content_type}
        if content_length is not None:
            size_int = int(content_length)
            if size_int < 1:
                raise ValueError("Pre-signed upload content_length must be >= 1 byte.")
            signed_headers_map["content-length"] = str(size_int)
        if self.kms_key_id:
            signed_headers_map["x-amz-server-side-encryption"] = "aws:kms"
            signed_headers_map["x-amz-server-side-encryption-aws-kms-key-id"] = self.kms_key_id
        else:
            signed_headers_map["x-amz-server-side-encryption"] = "AES256"

        result = self._generate_presigned_url(
            "PUT",
            s3_key,
            expires_in=expires_in,
            signed_headers_map=signed_headers_map,
        )
        result["prefix"] = clean_prefix
        return result

    def generate_presigned_get_url(
        self,
        tenant_id: str,
        storage_key: str,
        *,
        expires_in: int = PRESIGN_DEFAULT_EXPIRY_SECONDS,
        download_filename: str | None = None,
        content_type: str | None = None,
        allowed_prefixes: tuple[str, ...] = ("evidence",),
    ) -> dict[str, Any]:
        """
        Mints a short-lived SigV4 pre-signed GET URL after verifying strict tenant,
        bucket, and namespace boundaries. ALWAYS forces `attachment` download disposition
        and `private, no-store` caching.
        """
        from services.upload_security import build_content_disposition

        _, s3_key = self._extract_validated_s3_key(
            tenant_id,
            storage_key,
            allowed_prefixes=allowed_prefixes,
        )
        fallback_name = os.path.basename(s3_key) or "evidence.bin"
        extra_query: dict[str, str] = {
            "response-content-disposition": build_content_disposition(download_filename or fallback_name),
            "response-cache-control": "private, no-store, max-age=0",
        }
        if content_type:
            clean_ct = str(content_type).split(";")[0].strip().lower()
            if clean_ct:
                extra_query["response-content-type"] = clean_ct

        return self._generate_presigned_url(
            "GET",
            s3_key,
            expires_in=expires_in,
            extra_query_params=extra_query,
        )

    async def put_object(
        self,
        tenant_id: str,
        object_key: str,
        data: bytes,
        content_type: str,
        *,
        prefix: str = "evidence",
    ) -> str:
        clean_tenant = _validate_namespace_segment(tenant_id, "tenant_id")
        clean_obj = _validate_namespace_segment(object_key, "object_key")
        clean_prefix = _validate_storage_prefix(prefix)

        s3_key = f"{clean_prefix}/{clean_tenant}/{clean_obj}"
        extra: dict[str, str] = {"content-type": content_type}
        if self.kms_key_id:
            extra["x-amz-server-side-encryption"] = "aws:kms"
            extra["x-amz-server-side-encryption-aws-kms-key-id"] = self.kms_key_id
        else:
            extra["x-amz-server-side-encryption"] = "AES256"

        # Apply 5-year BSA Object Lock COMPLIANCE strictly to immutable `evidence/` objects
        if self.worm_enabled and clean_prefix == "evidence":
            retain_until = (datetime.now(UTC) + timedelta(days=365 * 5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            extra["x-amz-object-lock-mode"] = "COMPLIANCE"
            extra["x-amz-object-lock-retain-until-date"] = retain_until

        url, headers = self._build_url_and_headers("PUT", s3_key, payload=data, extra_headers=extra)
        from services.http_client import request_with_resilience

        resp = await request_with_resilience(
            "PUT",
            url,
            target="s3_evidence",
            timeout=httpx.Timeout(connect=3.0, read=15.0, write=15.0, pool=2.0),
            follow_redirects=False,
            retries=2,
            content=data,
            headers=headers,
        )
        if resp.status_code not in (200, 201):
            logger.error("S3 evidence PUT failed (HTTP %s): %s", resp.status_code, resp.text[:200])
            raise RuntimeError(f"S3 evidence PUT failed (HTTP {resp.status_code})")
        return f"s3://{self.bucket}/{s3_key}"

    async def head_object(
        self,
        tenant_id: str,
        storage_key: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("evidence", "quarantine"),
    ) -> dict[str, Any]:
        """Checks staged/live object metadata (e.g., Content-Length before downloading from quarantine)."""
        _, s3_key = self._extract_validated_s3_key(
            tenant_id,
            storage_key,
            allowed_prefixes=allowed_prefixes,
        )
        url, headers = self._build_url_and_headers("HEAD", s3_key)
        from services.http_client import request_with_resilience

        resp = await request_with_resilience(
            "HEAD",
            url,
            target="s3_evidence",
            timeout=httpx.Timeout(connect=3.0, read=10.0, write=5.0, pool=2.0),
            follow_redirects=False,
            retries=2,
            headers=headers,
        )
        if resp.status_code == 404:
            raise FileNotFoundError(f"S3 evidence not found: {s3_key}")
        if resp.status_code != 200:
            raise RuntimeError(f"S3 evidence HEAD failed (HTTP {resp.status_code})")
        raw_len = resp.headers.get("content-length", "0")
        try:
            content_length = max(0, int(raw_len))
        except ValueError:
            content_length = 0
        return {
            "content_length": content_length,
            "content_type": resp.headers.get("content-type", ""),
            "etag": resp.headers.get("etag", "").strip('"'),
        }

    async def get_object(
        self,
        tenant_id: str,
        storage_key: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("evidence",),
    ) -> bytes:
        _, s3_key = self._extract_validated_s3_key(
            tenant_id,
            storage_key,
            allowed_prefixes=allowed_prefixes,
        )
        url, headers = self._build_url_and_headers("GET", s3_key)
        from services.http_client import request_with_resilience

        resp = await request_with_resilience(
            "GET",
            url,
            target="s3_evidence",
            timeout=httpx.Timeout(connect=3.0, read=15.0, write=5.0, pool=2.0),
            follow_redirects=False,
            retries=2,
            headers=headers,
        )
        if resp.status_code == 404:
            raise FileNotFoundError(f"S3 evidence not found: {s3_key}")
        if resp.status_code != 200:
            raise RuntimeError(f"S3 evidence GET failed (HTTP {resp.status_code})")
        return resp.content

    async def delete_object(
        self,
        tenant_id: str,
        storage_key: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("evidence",),
    ) -> None:
        matched_prefix, s3_key = self._extract_validated_s3_key(
            tenant_id,
            storage_key,
            allowed_prefixes=allowed_prefixes,
        )
        if self.worm_enabled and matched_prefix == "evidence":
            raise PermissionError("Cannot delete WORM-locked regulatory evidence under 5-year BSA retention.")
        url, headers = self._build_url_and_headers("DELETE", s3_key)
        from services.http_client import request_with_resilience

        resp = await request_with_resilience(
            "DELETE",
            url,
            target="s3_evidence",
            timeout=httpx.Timeout(connect=3.0, read=10.0, write=5.0, pool=2.0),
            follow_redirects=False,
            retries=2,
            headers=headers,
        )
        if resp.status_code not in (200, 202, 204, 404):
            raise RuntimeError(f"S3 evidence DELETE failed (HTTP {resp.status_code})")


DEFAULT_LOCAL_EVIDENCE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "storage", "evidence")
)


def get_evidence_storage_backend(local_base_dir: str | None = None) -> EvidenceStorageBackend:
    mode = str(getattr(settings, "evidence_storage_backend", "local")).strip().lower()
    bucket = str(getattr(settings, "evidence_s3_bucket", "") or "").strip()
    if mode == "s3" and bucket:
        return S3EvidenceBackend()
    if getattr(settings, "is_hardened", settings.is_production):
        raise RuntimeError(
            "CRITICAL: Local pod filesystem evidence storage is forbidden in hardened environments "
            "(production/staging). Configure EVIDENCE_STORAGE_BACKEND=s3 and EVIDENCE_S3_BUCKET "
            "to keep the application tier 100% stateless."
        )
    return LocalEvidenceBackend(local_base_dir or DEFAULT_LOCAL_EVIDENCE_DIR)

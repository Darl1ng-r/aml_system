"""
Pluggable KMS Envelope Encryption Service (Section 9)
=====================================================
Implements NIST SP 800-57 two-tier envelope encryption (`KEK -> DEK`):
  - `LocalHKDFKMSProvider`: Wraps 256-bit CSPRNG DEKs using AES-256-GCM under
    the master KEK (`PII_ENCRYPTION_KEY`, with transparent unwrap fallback to
    `PII_ENCRYPTION_KEY_PREVIOUS`). Zero external dependencies for dev/single-node.
  - `VaultTransitKMSProvider`: Delegates DEK generation and unwrap to HashiCorp
    Vault Transit (`transit/datakey/plaintext/{key}` and `transit/decrypt/{key}`)
    with tenant-scoped context binding.
  - `AWSKMSProvider`: Delegates to AWS KMS (`GenerateDataKey` / `Decrypt`) with
    mandatory `EncryptionContext={"tenant_id": ..., "service": "aml-sentinel"}`.

Includes a bounded, thread-safe TTL DEK cache (`max 256 entries`) invalidated
automatically when Vault rotates `aml/encryption`. Plaintext DEKs are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import secrets
import threading
import time
from typing import Any, Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("aml.kms")

_MAX_DEK_CACHE_ENTRIES = 256
_dek_cache: dict[tuple[str, str, str], tuple[bytes, float]] = {}
_dek_cache_lock = threading.Lock()


class KMSError(RuntimeError):
    """Raised when KMS data-key generation or unwrapping fails."""


class KMSProvider(Protocol):
    provider_name: str

    def generate_data_key(self, *, tenant_id: str | None = None, key_id: str | None = None) -> tuple[bytes, bytes]:
        """Returns `(plaintext_dek_32_bytes, wrapped_dek_bytes)`."""
        ...

    def decrypt_data_key(
        self, wrapped_dek: bytes, *, tenant_id: str | None = None, key_id: str | None = None
    ) -> bytes:
        """Unwraps `wrapped_dek` into the 32-byte plaintext DEK."""
        ...


def _cache_ttl_seconds() -> float:
    from config import settings

    return max(0.0, float(getattr(settings, "kms_dek_cache_ttl_seconds", 300)))


def _dek_cache_key(provider_name: str, key_id: str, tenant_id: str | None, wrapped_dek: bytes) -> tuple[str, str, str]:
    digest = hashlib.sha256(wrapped_dek).hexdigest()
    return (provider_name, f"{key_id}:{tenant_id or 'global'}", digest)


def _get_cached_dek(cache_key: tuple[str, str, str]) -> bytes | None:
    now = time.monotonic()
    with _dek_cache_lock:
        entry = _dek_cache.get(cache_key)
        if entry is None:
            return None
        dek, exp = entry
        if exp <= now:
            del _dek_cache[cache_key]
            return None
        return dek


def _put_cached_dek(cache_key: tuple[str, str, str], dek: bytes) -> None:
    ttl = _cache_ttl_seconds()
    if ttl <= 0:
        return
    with _dek_cache_lock:
        if len(_dek_cache) >= _MAX_DEK_CACHE_ENTRIES:
            now = time.monotonic()
            expired = [k for k, (_, exp) in _dek_cache.items() if exp <= now]
            for k in expired:
                del _dek_cache[k]
            if len(_dek_cache) >= _MAX_DEK_CACHE_ENTRIES:
                oldest = next(iter(_dek_cache))
                del _dek_cache[oldest]
        _dek_cache[cache_key] = (dek, time.monotonic() + ttl)


def invalidate_dek_cache() -> None:
    """Flushes all cached plaintext DEKs (called after Vault rotation or key change)."""
    with _dek_cache_lock:
        _dek_cache.clear()


class LocalHKDFKMSProvider:
    """Wraps 256-bit random DEKs with AES-256-GCM under the HKDF-derived master KEK."""

    provider_name = "local"

    def __init__(self, default_key_id: str = "aml-pii") -> None:
        self.default_key_id = default_key_id

    @staticmethod
    def _aad(key_id: str, tenant_id: str | None) -> bytes:
        return f"kms:local:{key_id}:{tenant_id or 'global'}".encode()

    @staticmethod
    def _derive_keks(key_id: str, tenant_id: str | None) -> list[bytes]:
        from services.encryption import _derive_key, _resolve_raw_key_material

        primary = _resolve_raw_key_material(previous=False)
        if not primary:
            raise KMSError("Primary KEK material is unavailable.")
        info = f"aml-kms-kek-v3:{key_id}".encode()
        keks = [_derive_key(primary, info=info, salt_prefix="aml-kms-kek-salt-2026", tenant_id=tenant_id)]
        prev = _resolve_raw_key_material(previous=True)
        if prev:
            prev_kek = _derive_key(prev, info=info, salt_prefix="aml-kms-kek-salt-2026", tenant_id=tenant_id)
            if prev_kek != keks[0]:
                keks.append(prev_kek)
        return keks

    def generate_data_key(self, *, tenant_id: str | None = None, key_id: str | None = None) -> tuple[bytes, bytes]:
        kid = key_id or self.default_key_id
        kek = self._derive_keks(kid, tenant_id)[0]
        dek = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        wrapped = nonce + AESGCM(kek).encrypt(nonce, dek, self._aad(kid, tenant_id))
        _put_cached_dek(_dek_cache_key(self.provider_name, kid, tenant_id, wrapped), dek)
        return dek, wrapped

    def decrypt_data_key(
        self, wrapped_dek: bytes, *, tenant_id: str | None = None, key_id: str | None = None
    ) -> bytes:
        kid = key_id or self.default_key_id
        ck = _dek_cache_key(self.provider_name, kid, tenant_id, wrapped_dek)
        cached = _get_cached_dek(ck)
        if cached is not None:
            return cached
        if len(wrapped_dek) < 28:
            raise KMSError("Wrapped DEK shorter than minimum AES-GCM frame.")
        nonce, ct = wrapped_dek[:12], wrapped_dek[12:]
        aad = self._aad(kid, tenant_id)
        last_err: Exception | None = None
        for kek in self._derive_keks(kid, tenant_id):
            try:
                dek = AESGCM(kek).decrypt(nonce, ct, aad)
                if len(dek) != 32:
                    raise KMSError("Unwrapped DEK has invalid length (expected 32 bytes).")
                _put_cached_dek(ck, dek)
                return dek
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        raise KMSError("Failed to unwrap DEK: authentication failed across active and previous KEKs.") from last_err


class VaultTransitKMSProvider:
    """Envelope encryption provider backed by HashiCorp Vault Transit secrets engine."""

    provider_name = "vault_transit"

    def __init__(self, vault_addr: str = "", token: str = "", default_key_id: str = "aml-pii", mount: str = "transit") -> None:
        self.vault_addr = (vault_addr or os.getenv("VAULT_ADDR", "")).rstrip("/")
        self.token = token or os.getenv("VAULT_TOKEN", "")
        self.default_key_id = default_key_id
        self.mount = mount.strip("/")

    def _resolve_token(self) -> str:
        if self.token:
            return self.token
        try:
            from services.vault_loader import VaultSecretsLoader

            if VaultSecretsLoader._client and VaultSecretsLoader._client._token:
                return VaultSecretsLoader._client._token
        except Exception as exc:  # noqa: BLE001
            logger.debug("VaultTransitKMSProvider token lookup skipped: %s", exc)
        raise KMSError("VaultTransitKMSProvider requires an active Vault token.")

    def _request_sync(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        import httpx

        from config import settings

        if not self.vault_addr:
            raise KMSError("VAULT_ADDR is required for VaultTransitKMSProvider.")
        if getattr(settings, "is_hardened", settings.is_production) and not self.vault_addr.lower().startswith("https://"):
            raise KMSError("Plaintext Vault Transit URL is forbidden in hardened environments.")

        from services.tls_manager import get_ssl_context

        ssl_ctx = get_ssl_context()
        url = f"{self.vault_addr}/v1/{self.mount}/{path.lstrip('/')}"
        resp = httpx.post(
            url,
            headers={"X-Vault-Token": self._resolve_token()},
            json=payload,
            timeout=5.0,
            verify=ssl_ctx if ssl_ctx is not None else True,
            follow_redirects=False,
        )
        if resp.status_code != 200:
            raise KMSError(f"Vault Transit call '{path}' failed with HTTP {resp.status_code}.")
        return resp.json().get("data", {})

    @staticmethod
    def _context_b64(tenant_id: str | None) -> str:
        raw = f"aml-tenant:{tenant_id or 'global'}".encode()
        return base64.b64encode(raw).decode("ascii")

    def generate_data_key(self, *, tenant_id: str | None = None, key_id: str | None = None) -> tuple[bytes, bytes]:
        kid = key_id or self.default_key_id
        data = self._request_sync(
            f"datakey/plaintext/{kid}",
            {"bits": 256, "context": self._context_b64(tenant_id)},
        )
        dek = base64.b64decode(data["plaintext"])
        wrapped = str(data["ciphertext"]).encode("utf-8")
        _put_cached_dek(_dek_cache_key(self.provider_name, kid, tenant_id, wrapped), dek)
        return dek, wrapped

    def decrypt_data_key(
        self, wrapped_dek: bytes, *, tenant_id: str | None = None, key_id: str | None = None
    ) -> bytes:
        kid = key_id or self.default_key_id
        ck = _dek_cache_key(self.provider_name, kid, tenant_id, wrapped_dek)
        cached = _get_cached_dek(ck)
        if cached is not None:
            return cached
        data = self._request_sync(
            f"decrypt/{kid}",
            {
                "ciphertext": wrapped_dek.decode("utf-8"),
                "context": self._context_b64(tenant_id),
            },
        )
        dek = base64.b64decode(data["plaintext"])
        _put_cached_dek(ck, dek)
        return dek


class AWSKMSProvider:
    """Envelope encryption provider backed by AWS KMS (`GenerateDataKey` / `Decrypt`)."""

    provider_name = "aws_kms"

    def __init__(self, default_key_id: str = "", region_name: str | None = None, client: Any = None) -> None:
        self.default_key_id = default_key_id
        self.region_name = region_name
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        import boto3

        kwargs = {"region_name": self.region_name} if self.region_name else {}
        self._client = boto3.client("kms", **kwargs)
        return self._client

    @staticmethod
    def _enc_ctx(tenant_id: str | None) -> dict[str, str]:
        return {"service": "aml-sentinel", "tenant_id": str(tenant_id or "global")}

    def generate_data_key(self, *, tenant_id: str | None = None, key_id: str | None = None) -> tuple[bytes, bytes]:
        kid = key_id or self.default_key_id
        if not kid:
            raise KMSError("AWS KMS key_id / ARN is required.")
        resp = self._get_client().generate_data_key(
            KeyId=kid,
            KeySpec="AES_256",
            EncryptionContext=self._enc_ctx(tenant_id),
        )
        dek = bytes(resp["Plaintext"])
        wrapped = bytes(resp["CiphertextBlob"])
        _put_cached_dek(_dek_cache_key(self.provider_name, kid, tenant_id, wrapped), dek)
        return dek, wrapped

    def decrypt_data_key(
        self, wrapped_dek: bytes, *, tenant_id: str | None = None, key_id: str | None = None
    ) -> bytes:
        kid = key_id or self.default_key_id
        ck = _dek_cache_key(self.provider_name, kid, tenant_id, wrapped_dek)
        cached = _get_cached_dek(ck)
        if cached is not None:
            return cached
        params: dict[str, Any] = {
            "CiphertextBlob": wrapped_dek,
            "EncryptionContext": self._enc_ctx(tenant_id),
        }
        if kid:
            params["KeyId"] = kid
        resp = self._get_client().decrypt(**params)
        dek = bytes(resp["Plaintext"])
        _put_cached_dek(ck, dek)
        return dek


def get_kms_provider(provider_name: str | None = None) -> KMSProvider:
    """Returns the configured KMS envelope provider (`local`, `vault_transit`, or `aws_kms`)."""
    from config import settings

    chosen = (
        provider_name
        or os.getenv("KMS_PROVIDER")
        or getattr(settings, "kms_provider", "local")
        or "local"
    ).strip().lower()
    key_id = str(os.getenv("KMS_KEY_ID") or getattr(settings, "kms_key_id", "aml-pii") or "aml-pii")

    if chosen in ("vault_transit", "vault"):
        return VaultTransitKMSProvider(default_key_id=key_id)
    if chosen == "aws_kms":
        region = os.getenv("EVIDENCE_S3_REGION") or getattr(settings, "evidence_s3_region", "us-east-1")
        return AWSKMSProvider(default_key_id=key_id, region_name=region)
    if chosen == "local":
        return LocalHKDFKMSProvider(default_key_id=key_id)
    raise KMSError(f"Unsupported KMS provider: {chosen!r}")

"""
Field-Level PII Encryption & Blind Index Service (GAP-20 / Section 4 Database)
==============================================================================
Provides NIST SP 800-57 compliant AES-256-GCM authenticated field encryption with:
  1. Per-tenant HKDF-SHA256 key derivation & domain separation
  2. Associated Authenticated Data (AAD) row/column binding (defeats ciphertext swapping)
  3. Zero-downtime key rotation (`PII_ENCRYPTION_KEY` + `PII_ENCRYPTION_KEY_PREVIOUS`)
  4. Separate HKDF-derived deterministic HMAC-SHA256 blind indexes (`compute_blind_index`)
     for indexed equality queries without storing plaintext PII on disk.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import settings

logger = logging.getLogger(__name__)

ENCRYPTION_VERSION_PREFIX = "enc:v1:"
ENCRYPTION_V2_PREFIX = "enc:v2:"
ENCRYPTION_V3_PREFIX = "enc:v3:"


class DecryptionError(ValueError):
    """Raised when an authenticated AES-256-GCM PII payload fails integrity verification."""


def _derive_key(
    key_material: str,
    *,
    info: bytes,
    salt_prefix: str,
    tenant_id: str | None = None,
) -> bytes:
    """Derives a 256-bit (32-byte) key using RFC 5869 HKDF-SHA256 with optional tenant salt."""
    salt = f"{salt_prefix}:{tenant_id}".encode() if tenant_id else salt_prefix.encode()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )
    return hkdf.derive(key_material.encode("utf-8"))


def _derive_aes_key(
    key_material: str,
    info: bytes = b"aml-pii-field-encryption-v1",
    tenant_id: str | None = None,
) -> bytes:
    return _derive_key(
        key_material,
        info=info,
        salt_prefix="aml-system-pii-salt-2026",
        tenant_id=tenant_id,
    )


def _resolve_raw_key_material(*, previous: bool = False) -> str | None:
    """Resolves primary or previous PII master key material from Vault, mounted secret, or env/config."""
    if previous:
        try:
            from services.vault_loader import SecretStore

            vault_prev = SecretStore.get("encryption.pii_key_previous") or SecretStore.get("encryption.field_key_previous")
            if vault_prev:
                return str(vault_prev).strip()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Vault previous PII key lookup skipped: %s", exc)

        prev_file = "/var/run/secrets/pii_encryption_key_previous"
        if os.path.exists(prev_file):
            try:
                with open(prev_file, encoding="utf-8") as f:
                    val = f.read().strip()
                    if val:
                        return val
            except (OSError, ValueError) as exc:
                logger.warning("Failed to read mounted secret %s: %s", prev_file, exc)

        prev_env = os.getenv("PII_ENCRYPTION_KEY_PREVIOUS") or getattr(settings, "pii_encryption_key_previous", "")
        return str(prev_env).strip() or None

    # Primary key resolution priority: Vault -> mounted secret -> env/settings
    try:
        from services.vault_loader import SecretStore

        vault_key = SecretStore.get("encryption.pii_key") or SecretStore.get("encryption.field_key")
        if vault_key:
            return str(vault_key).strip()
    except Exception as exc:  # noqa: BLE001
        logger.debug("Vault PII key lookup skipped: %s", exc)

    secret_file = "/var/run/secrets/pii_encryption_key"
    if os.path.exists(secret_file):
        try:
            with open(secret_file, encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
        except (OSError, ValueError) as exc:
            logger.warning("Failed to read mounted secret %s: %s", secret_file, exc)

    env_key = os.getenv("PII_ENCRYPTION_KEY") or getattr(settings, "pii_encryption_key", None)
    if env_key:
        return str(env_key).strip()

    is_hardened = os.getenv("ENVIRONMENT", "").strip().lower() in ("production", "prod", "staging") or getattr(
        settings, "is_hardened", False
    )
    if is_hardened:
        raise RuntimeError(
            "FATAL (NIST SP 800-57): PII_ENCRYPTION_KEY is required in production environment (and staging). "
            "Reusing JWT secrets or static defaults is prohibited."
        )

    logger.warning(
        "PII_ENCRYPTION_KEY not set. Using ephemeral development key derivation. "
        "DO NOT USE IN PRODUCTION."
    )
    return "dev_insecure_ephemeral_pii_master_key_do_not_use_in_production"


def _get_encryption_key(tenant_id: str | None = None, *, raw_key: str | None = None) -> bytes:
    material = raw_key if raw_key is not None else _resolve_raw_key_material(previous=False)
    assert material is not None
    return _derive_aes_key(material, tenant_id=tenant_id)


def _get_candidate_decryption_keys(tenant_id: str | None = None) -> list[bytes]:
    keys = [_get_encryption_key(tenant_id=tenant_id)]
    prev_material = _resolve_raw_key_material(previous=True)
    if prev_material:
        prev_key = _derive_aes_key(prev_material, tenant_id=tenant_id)
        if prev_key != keys[0]:
            keys.append(prev_key)
    return keys


def compute_blind_index(
    plaintext: str | None,
    *,
    tenant_id: str | None = None,
    context: str = "pii",
) -> str | None:
    """
    Computes a deterministic 64-char hex HMAC-SHA256 blind index for exact-match queries
    on encrypted columns (`WHERE tax_id_hash = $1`). Uses a dedicated HKDF-derived key
    separated from the AES-GCM encryption key and salted per-tenant.
    """
    if not plaintext or not str(plaintext).strip():
        return None
    material = _resolve_raw_key_material(previous=False)
    assert material is not None
    bi_key = _derive_key(
        material,
        info=f"aml-pii-blind-index-v1:{context}".encode(),
        salt_prefix="aml-system-blind-index-salt-2026",
        tenant_id=tenant_id,
    )
    normalized = str(plaintext).strip().lower().encode("utf-8")
    return hmac.new(bi_key, normalized, hashlib.sha256).hexdigest()


def compute_blind_index_candidates(
    plaintext: str | None,
    *,
    tenant_id: str | None = None,
    context: str = "pii",
) -> list[str]:
    """
    Returns candidate HMAC-SHA256 blind indexes (`[active]` or `[active, previous]`)
    for zero-downtime key rotation queries (`WHERE tax_id_hash = ANY($1::text[])`).
    """
    primary_idx = compute_blind_index(plaintext, tenant_id=tenant_id, context=context)
    if not primary_idx:
        return []
    candidates = [primary_idx]
    prev_material = _resolve_raw_key_material(previous=True)
    if prev_material:
        prev_key = _derive_key(
            prev_material,
            info=f"aml-pii-blind-index-v1:{context}".encode(),
            salt_prefix="aml-system-blind-index-salt-2026",
            tenant_id=tenant_id,
        )
        normalized = str(plaintext).strip().lower().encode("utf-8")
        prev_idx = hmac.new(prev_key, normalized, hashlib.sha256).hexdigest()
        if prev_idx != primary_idx:
            candidates.append(prev_idx)
    return candidates


def encrypt_pii_envelope(
    plaintext: str | None,
    tenant_id: str | None = None,
    *,
    aad: str | None = None,
    provider_name: str | None = None,
    key_id: str | None = None,
) -> str | None:
    """
    Encrypts a PII value using two-tier KMS envelope encryption (`enc:v3:`).
    Format: `enc:v3:<provider>:<b64(wrapped_dek)>:<b64(12B nonce + ciphertext + 16B tag)>`.
    """
    if not plaintext:
        return plaintext
    from services.kms import get_kms_provider

    provider = get_kms_provider(provider_name)
    dek, wrapped_dek = provider.generate_data_key(tenant_id=tenant_id, key_id=key_id)
    nonce = secrets.token_bytes(12)
    aad_bytes = aad.encode("utf-8") if aad else None
    ct = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), aad_bytes)
    wrapped_b64 = base64.b64encode(wrapped_dek).decode("ascii")
    body_b64 = base64.b64encode(nonce + ct).decode("ascii")
    return f"{ENCRYPTION_V3_PREFIX}{provider.provider_name}:{wrapped_b64}:{body_b64}"


def decrypt_pii_envelope(
    ciphertext: str,
    tenant_id: str | None = None,
    *,
    aad: str | None = None,
    key_id: str | None = None,
) -> str:
    """Decrypts an `enc:v3:` KMS envelope-encrypted PII payload."""
    if not ciphertext.startswith(ENCRYPTION_V3_PREFIX):
        raise DecryptionError("Ciphertext is not a valid enc:v3 envelope payload.")
    parts = ciphertext[len(ENCRYPTION_V3_PREFIX):].split(":", 2)
    if len(parts) != 3:
        raise DecryptionError("Malformed enc:v3 envelope payload.")
    provider_name, wrapped_b64, body_b64 = parts
    allowed_kms_providers = {"local", "vault", "vault_transit", "aws_kms", "gcp_kms"}
    if provider_name not in allowed_kms_providers:
        raise DecryptionError("Unsupported KMS provider in enc:v3 envelope payload.")
    if (
        getattr(settings, "is_hardened", settings.is_production)
        and provider_name == "local"
        and str(getattr(settings, "kms_provider", "local") or "local").strip().lower() != "local"
    ):
        raise DecryptionError("Downgrade to local KMS provider rejected in hardened environment.")
    try:
        wrapped_dek = base64.b64decode(wrapped_b64.encode("ascii"), validate=True)
        raw = base64.b64decode(body_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise DecryptionError(f"Invalid base64 in enc:v3 envelope payload: {exc}") from exc
    if len(raw) < 28:
        raise DecryptionError("enc:v3 ciphertext frame shorter than minimum AES-GCM size.")

    from services.kms import KMSError, get_kms_provider

    try:
        provider = get_kms_provider(provider_name)
        dek = provider.decrypt_data_key(wrapped_dek, tenant_id=tenant_id, key_id=key_id)
        aad_bytes = aad.encode("utf-8") if aad else None
        pt = AESGCM(dek).decrypt(raw[:12], raw[12:], aad_bytes)
        return pt.decode("utf-8")
    except (KMSError, Exception) as exc:
        raise DecryptionError("enc:v3 envelope PII decryption failed.") from exc


def encrypt_pii(
    plaintext: str | None,
    tenant_id: str | None = None,
    *,
    aad: str | None = None,
) -> str | None:
    """
    Encrypts a sensitive PII string using AES-256-GCM with optional AAD context binding.
    Returns:
        Versioned string 'enc:v1:<base64(12-byte nonce + ciphertext + 16-byte auth tag)>'.
    """
    if not plaintext:
        return plaintext

    key = _get_encryption_key(tenant_id=tenant_id)
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)  # 96-bit unique nonce
    aad_bytes = aad.encode("utf-8") if aad else None
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad_bytes)
    return ENCRYPTION_VERSION_PREFIX + base64.b64encode(nonce + ciphertext).decode("utf-8")


def decrypt_pii(
    ciphertext_b64: str | None,
    tenant_id: str | None = None,
    allow_legacy_plaintext: bool = False,
    *,
    aad: str | None = None,
) -> str | None:
    """
    Decrypts and authenticates an AES-256-GCM ciphertext payload.
    Supports zero-downtime key rotation by falling back to `PII_ENCRYPTION_KEY_PREVIOUS`
    if authentication fails under the active key. Enforces strict AAD binding when provided.
    Raises DecryptionError on tampered or corrupted authenticated ciphertexts.
    """
    if not ciphertext_b64:
        return ciphertext_b64

    if ciphertext_b64.startswith(ENCRYPTION_V3_PREFIX):
        return decrypt_pii_envelope(ciphertext_b64, tenant_id=tenant_id, aad=aad)

    is_versioned = ciphertext_b64.startswith((ENCRYPTION_VERSION_PREFIX, ENCRYPTION_V2_PREFIX))
    if ciphertext_b64.startswith(ENCRYPTION_VERSION_PREFIX):
        b64_body = ciphertext_b64[len(ENCRYPTION_VERSION_PREFIX):]
    elif ciphertext_b64.startswith(ENCRYPTION_V2_PREFIX):
        b64_body = ciphertext_b64[len(ENCRYPTION_V2_PREFIX):]
    else:
        b64_body = ciphertext_b64

    try:
        raw = base64.b64decode(b64_body.encode("utf-8"), validate=True)
    except Exception as e:
        if is_versioned or not allow_legacy_plaintext:
            raise DecryptionError(f"Invalid base64 ciphertext payload: {e}") from e
        return ciphertext_b64

    if len(raw) < 28:  # 12-byte nonce + 16-byte tag minimum
        if is_versioned or not allow_legacy_plaintext:
            raise DecryptionError("Ciphertext payload shorter than minimum AES-GCM frame (28 bytes).")
        return ciphertext_b64

    nonce = raw[:12]
    ciphertext = raw[12:]
    aad_bytes = aad.encode("utf-8") if aad else None

    last_err: Exception | None = None
    for candidate_key in _get_candidate_decryption_keys(tenant_id=tenant_id):
        try:
            plaintext_bytes = AESGCM(candidate_key).decrypt(nonce, ciphertext, aad_bytes)
            return plaintext_bytes.decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            last_err = exc

    logger.error("AES-256-GCM PII authentication/decryption failure (possible tampering, AAD mismatch, or wrong key).")
    raise DecryptionError("PII decryption failed: authentication tag mismatch or wrong key.") from last_err


def decrypt_secret_with_aad(
    ciphertext_b64: str | None,
    *,
    tenant_id: str | None = None,
    aad: str,
    allow_legacy_unbound: bool = True,
) -> str | None:
    """
    Decrypts an AES-256-GCM secret binding strict context AAD (`{tenant_id}:{table}:{col}`).
    When `allow_legacy_unbound=True`, falls back to `aad=None` ONLY for pre-047 rows
    originally encrypted without AAD — any ciphertext encrypted with a DIFFERENT AAD
    still fails GCM authentication tag verification and raises `DecryptionError`.
    """
    if not ciphertext_b64:
        return ciphertext_b64
    try:
        return decrypt_pii(ciphertext_b64, tenant_id=tenant_id, aad=aad)
    except DecryptionError:
        if not allow_legacy_unbound:
            raise
        return decrypt_pii(ciphertext_b64, tenant_id=tenant_id, aad=None)


def needs_reencryption(
    ciphertext_b64: str | None,
    tenant_id: str | None = None,
    *,
    aad: str | None = None,
) -> bool:
    """Returns True if ciphertext was encrypted with a previous key and should be re-encrypted under the active key."""
    if not ciphertext_b64 or not ciphertext_b64.startswith((ENCRYPTION_VERSION_PREFIX, ENCRYPTION_V2_PREFIX)):
        return False
    prefix_len = len(ENCRYPTION_VERSION_PREFIX) if ciphertext_b64.startswith(ENCRYPTION_VERSION_PREFIX) else len(ENCRYPTION_V2_PREFIX)
    try:
        raw = base64.b64decode(ciphertext_b64[prefix_len:].encode("utf-8"), validate=True)
        if len(raw) < 28:
            return False
        aad_bytes = aad.encode("utf-8") if aad else None
        AESGCM(_get_encryption_key(tenant_id=tenant_id)).decrypt(raw[:12], raw[12:], aad_bytes)
        return False
    except Exception:  # noqa: BLE001
        return True

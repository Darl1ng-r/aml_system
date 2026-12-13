"""
Multi-Factor Authentication (MFA) — RFC 6238 TOTP Engine
=========================================================
Implements RFC 6238 Time-based One-Time Password (TOTP) compatible with:
  - Google Authenticator
  - Microsoft Authenticator
  - 1Password / Bitwarden / Authy
  - YubiKey Authenticator

Includes backup single-use recovery code generation and verification.
"""

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
import urllib.parse

logger = logging.getLogger(__name__)


def generate_totp_secret(length: int = 20) -> str:
    """
    Generates a secure cryptographically random Base32 TOTP secret.
    Default 20 bytes (160 bits) yields a 32-character base32 string.
    """
    random_bytes = secrets.token_bytes(length)
    return base64.b32encode(random_bytes).decode("utf-8").replace("=", "")


def get_totp_uri(secret: str, username: str, issuer: str = "AML-Compliance-Portal") -> str:
    """
    Constructs standard otpauth:// URI for authenticator QR codes.
    """
    label = f"{issuer}:{username}"
    params = {
        "secret": secret,
        "issuer": issuer,
        "algorithm": "SHA1",
        "digits": "6",
        "period": "30",
    }
    query_string = urllib.parse.urlencode(params)
    return f"otpauth://totp/{urllib.parse.quote(label)}?{query_string}"


def generate_totp_code(secret: str, for_time: float | None = None, time_step: int = 30, digits: int = 6) -> str:
    """
    Generates a 6-digit TOTP code for a given timestamp according to RFC 6238 & RFC 4226.
    """
    if for_time is None:
        for_time = time.time()

    counter = int(for_time // time_step)
    counter_bytes = struct.pack(">Q", counter)

    # Pad base32 secret if necessary
    padded_secret = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded_secret, casefold=True)

    # RFC 6238 / RFC 4226 TOTP standard requires HMAC-SHA1
    hmac_hash = hmac.new(key, counter_bytes, "sha1").digest()

    # Dynamic truncation (RFC 4226 section 5.4)
    offset = hmac_hash[-1] & 0x0F
    binary = struct.unpack(">I", hmac_hash[offset:offset + 4])[0] & 0x7FFFFFFF
    code = str(binary % (10 ** digits)).zfill(digits)
    return code


def verify_totp_code(secret: str, code: str, window: int = 1, time_step: int = 30) -> bool:
    """
    Validates a 6-digit user-provided TOTP code against the secret.
    Allows clock drift window: window=1 checks [t-30s, t, t+30s].
    Uses constant-time comparison to prevent timing side-channel attacks.
    """
    if not secret or not code:
        return False

    code = str(code).strip()
    if len(code) != 6 or not code.isdigit():
        return False

    current_time = time.time()
    for offset in range(-window, window + 1):
        step_time = current_time + (offset * time_step)
        expected_code = generate_totp_code(secret, for_time=step_time, time_step=time_step)
        if hmac.compare_digest(code, expected_code):
            return True

    return False


def _derive_recovery_key_from_raw(raw_key: str) -> bytes:
    """Derives a domain-separated 32-byte HMAC pepper key for MFA recovery codes."""
    return hmac.new(
        raw_key.encode("utf-8"),
        b"aml-sentinel-mfa-recovery-hmac-v2",
        hashlib.sha256,
    ).digest()


def _recovery_hmac_keys() -> list[tuple[str, bytes]]:
    """
    Returns ordered (prefix, key_bytes) pairs for MFA recovery code verification:
      1. Primary `hmac_v2:` domain-separated key derived from current PII_ENCRYPTION_KEY
      2. Previous `hmac_v2:` key derived from PII_ENCRYPTION_KEY_PREVIOUS (zero-downtime key rotation)
      3. Legacy `hmac_v1:` key for backward compatibility with pre-rotation recovery codes
    """
    keys: list[tuple[str, bytes]] = []
    try:
        import os

        from config import settings
        from services.encryption import _get_encryption_key

        primary_raw = (
            getattr(settings, "pii_encryption_key", "")
            or os.getenv("PII_ENCRYPTION_KEY", "")
            or ""
        ).strip()
        prev_raw = (
            getattr(settings, "pii_encryption_key_previous", "")
            or os.getenv("PII_ENCRYPTION_KEY_PREVIOUS", "")
            or ""
        ).strip()
        if primary_raw:
            keys.append(("hmac_v2", _derive_recovery_key_from_raw(primary_raw)))
        if prev_raw:
            keys.append(("hmac_v2", _derive_recovery_key_from_raw(prev_raw)))
        # Legacy hmac_v1 compatibility (uses current and previous AES key derivation)
        keys.append(("hmac_v1", _get_encryption_key(tenant_id="mfa-recovery-codes")))
        if prev_raw:
            keys.append(("hmac_v1", _get_encryption_key(tenant_id="mfa-recovery-codes", raw_key=prev_raw)))
    except Exception as exc:
        from config import settings

        if getattr(settings, "is_hardened", settings.is_production):
            logger.exception("CRITICAL: MFA recovery HMAC key derivation failed in hardened mode")
            raise RuntimeError(
                "MFA recovery code pepper key unavailable in hardened environment (fail-closed)."
            ) from exc
        logger.debug("Falling back to default MFA recovery HMAC key in dev/test: %s", exc)
    if not keys:
        fallback = hashlib.sha256(b"aml-sentinel-mfa-recovery-fallback").digest()
        keys.append(("hmac_v2", fallback))
        keys.append(("hmac_v1", fallback))
    return keys


def _recovery_hmac_key() -> bytes:
    """Returns the primary server-side pepper key for keyed HMAC-SHA256 recovery code hashing."""
    return _recovery_hmac_keys()[0][1]


def _hash_recovery_code_hmac(code: str) -> str:
    prefix, key = _recovery_hmac_keys()[0]
    digest = hmac.new(key, code.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}:{digest}"


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """
    Generates single-use backup recovery codes with 80 bits of CSPRNG entropy (10 bytes)
    and stores server-peppered HMAC-SHA256 digests (`hmac_v2:<hex>`).
    Returns:
      (plaintext_codes_for_user, hashed_codes_for_database)
    """
    plaintext_codes = []
    hashed_codes = []
    for _ in range(count):
        part1 = secrets.token_hex(5).upper()
        part2 = secrets.token_hex(5).upper()
        code = f"{part1}-{part2}"
        plaintext_codes.append(code)
        hashed_codes.append(_hash_recovery_code_hmac(code))

    return plaintext_codes, hashed_codes


def is_mfa_required_for_role(role: str | None) -> bool:
    """
    Returns True if `settings.mfa_enforced_roles` mandates TOTP MFA enrollment for `role`.
    Accepts comma-separated role names (case-insensitive, e.g. 'SUPER_ADMIN,ADMIN,MLRO').
    """
    if not role:
        return False
    from config import settings

    raw = (getattr(settings, "mfa_enforced_roles", "") or "").strip()
    if not raw:
        return False
    enforced = {r.strip().upper() for r in raw.split(",") if r.strip()}
    return str(role).strip().upper() in enforced


def verify_and_consume_recovery_code(entered_code: str, stored_hashes: list[str]) -> tuple[bool, list[str]]:
    """
    Verifies a backup recovery code across current & previous rotated pepper keys
    (`hmac_v2:`, legacy `hmac_v1:`, and legacy SHA-256).
    If valid, removes the consumed code from the stored list and returns (True, updated_hashes).
    If invalid, returns (False, stored_hashes).
    """
    if not entered_code or not stored_hashes:
        return False, stored_hashes

    normalized = entered_code.strip().upper()
    encoded = normalized.encode("utf-8")
    candidate_digests: list[str] = [
        f"{prefix}:{hmac.new(key, encoded, hashlib.sha256).hexdigest()}"
        for prefix, key in _recovery_hmac_keys()
    ]
    legacy_sha256 = hashlib.sha256(encoded).hexdigest()

    remaining_hashes = []
    found = False
    for h in stored_hashes:
        h_str = str(h)
        if not found:
            if h_str.startswith(("hmac_v2:", "hmac_v1:")):
                if any(hmac.compare_digest(h_str, cand) for cand in candidate_digests):
                    found = True
                    continue
            elif hmac.compare_digest(h_str, legacy_sha256):
                found = True
                continue
        remaining_hashes.append(h)

    return found, remaining_hashes

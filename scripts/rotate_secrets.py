"""
Secret & Key Rotation Utility CLI Script (Section 9)
====================================================
Generates fresh RS256 asymmetric keypairs (2048/3072/4096-bit, default 3072),
256-bit CSPRNG symmetric secrets (`METRICS_SECRET`, `PII_ENCRYPTION_KEY`,
`INTERNAL_GATEWAY_SECRET`, `BACKUP_ENCRYPTION_KEY`) written strictly with mode
0600, and RFC 7469 SPKI SHA-256 certificate pins (never echoing private keys
or raw secret material to stdout).

Usage:
  python scripts/rotate_secrets.py --generate-rsa-key --rsa-bits 3072 --out /tmp/jwt_private.pem
  python scripts/rotate_secrets.py --rotate-symmetric --out /tmp/metrics_secret.key
  python scripts/rotate_secrets.py --compute-spki-pin /path/to/cert.pem
  python scripts/rotate_secrets.py --list-kids
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.secrets_manager import get_jwks


def generate_rsa_keypair_to_file(out_path: str, *, key_size: int = 3072) -> str:
    """Generates an RSA keypair (2048/3072/4096) written with 0600 permissions; returns new kid."""
    if key_size not in (2048, 3072, 4096):
        raise ValueError(f"Unsupported RSA key size: {key_size}. Use 2048, 3072, or 4096.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    kid = "aml-rsa-" + hashlib.sha256(pub_pem).hexdigest()[:12]

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(out_path, flags, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "wb") as f:
        f.write(priv_pem)

    pub_path = f"{out_path}.pub"
    fd_pub = os.open(pub_path, flags, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    with os.fdopen(fd_pub, "wb") as f:
        f.write(pub_pem)

    return kid


def generate_symmetric_secret_to_file(out_path: str, *, num_bytes: int = 32) -> str:
    """Writes a CSPRNG URL-safe symmetric secret (0600 perms); returns a non-sensitive 12-char fingerprint."""
    safe_bytes = max(32, int(num_bytes))
    raw_secret = secrets.token_urlsafe(safe_bytes)
    fingerprint = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()[:12]

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(out_path, flags, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(raw_secret + "\n")
    return fingerprint


def main() -> None:
    parser = argparse.ArgumentParser(description="AML Platform Secret & Key Rotation Tool")
    parser.add_argument(
        "--generate-rsa-key",
        action="store_true",
        help="Generate a new RSA keypair to --out (mode 0600) without printing key material",
    )
    parser.add_argument(
        "--rsa-bits",
        type=int,
        default=3072,
        choices=(2048, 3072, 4096),
        help="RSA key size in bits (default: 3072)",
    )
    parser.add_argument(
        "--rotate-symmetric",
        action="store_true",
        help="Generate a fresh 256-bit CSPRNG symmetric secret to --out (mode 0600)",
    )
    parser.add_argument(
        "--compute-spki-pin",
        type=str,
        default="",
        help="Path to a PEM X.509 certificate to compute its RFC 7469 sha256/<b64> SPKI pin",
    )
    parser.add_argument(
        "--out",
        type=str,
        default=os.path.join(tempfile.gettempdir(), "jwt_private.pem"),
        help="Output path for generated key/secret file",
    )
    parser.add_argument(
        "--list-kids",
        action="store_true",
        help="List currently published JWKS key IDs (public metadata only)",
    )
    args = parser.parse_args()

    if args.compute_spki_pin:
        from services.cert_pinning import compute_spki_pin_from_pem

        pin = compute_spki_pin_from_pem(Path(args.compute_spki_pin).read_bytes())
        print(pin)
        return

    if args.rotate_symmetric:
        fp = generate_symmetric_secret_to_file(args.out)
        print(f"Generated 256-bit symmetric secret (sha256[:12]={fp}) at {args.out} (mode 0600).")
        print("Zero-downtime rotation: move current secret to *_PREVIOUS, store new secret, roll pods, re-encrypt if PII key, then clear *_PREVIOUS.")
        return

    if args.generate_rsa_key:
        kid = generate_rsa_keypair_to_file(args.out, key_size=args.rsa_bits)
        print(f"Generated RS256-{args.rsa_bits} keypair (kid={kid}) at {args.out} (mode 0600) and {args.out}.pub.")
        print("Zero-downtime Vault rotation procedure:")
        print("  1. Save current public key into Vault secret/aml/jwt previous_public_keys.")
        print(f"  2. Write {args.out} into Vault secret/aml/jwt rsa_private_key.")
        print("  3. Roll BOTH aml-fastapi-app AND aml-iam-service deployments.")
        print("  4. Wait for access+refresh TTL grace window, then clear previous_public_keys.")
        print(f"  5. Securely delete local file {args.out}.")
        return

    jwks = get_jwks()
    print(f"Published JWKS keys ({len(jwks.get('keys', []))}):")
    for idx, jwk in enumerate(jwks.get("keys", [])):
        role = "PRIMARY" if idx == 0 else "GRACE_PREVIOUS"
        print(f"  [{idx + 1}] ({role}) alg={jwk.get('alg')} kid={jwk.get('kid')}")


if __name__ == "__main__":
    main()

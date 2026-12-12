#!/usr/bin/env python3
"""
Zero-Downtime PII Field Re-Encryption CLI (Section 9 — Key Rotation)
====================================================================
Sweeps AES-256-GCM encrypted columns encrypted under `PII_ENCRYPTION_KEY_PREVIOUS`
(detected via `needs_reencryption()`) and re-encrypts them atomically in bounded
batches (`FOR UPDATE SKIP LOCKED`) under the active key (or upgrades them to
KMS envelope `enc:v3:` format when `--target-envelope` is supplied), refreshing
companion blind-index columns in the same transaction.

Safety Guarantees:
  - Runs in `--dry-run` mode by default (zero database mutations).
  - Never prints plaintext PII or raw key material to stdout/logs.
  - Strict static allowlist of target table/column identifiers (zero SQL injection).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.encryption import (
    ENCRYPTION_V3_PREFIX,
    compute_blind_index,
    decrypt_secret_with_aad,
    encrypt_pii,
    encrypt_pii_envelope,
    needs_reencryption,
)


@dataclass(frozen=True)
class EncryptedColumnSpec:
    table: str
    id_col: str
    tenant_col: str
    cipher_col: str
    blind_index_col: str | None = None
    blind_index_context: str = "pii"


# Static allowlist of encrypted tables/columns verified against Alembic schema
TARGET_COLUMNS: tuple[EncryptedColumnSpec, ...] = (
    EncryptedColumnSpec("users", "id", "tenant_id", "mfa_secret"),
    EncryptedColumnSpec("api_keys", "id", "tenant_id", "signing_secret_enc"),
    EncryptedColumnSpec("tenant_webhooks", "id", "tenant_id", "signing_secret_enc"),
    EncryptedColumnSpec("sso_providers", "id", "tenant_id", "client_secret_enc"),
    EncryptedColumnSpec("accounts", "id", "tenant_id", "tax_id_enc", "tax_id_hash", "tax_id"),
)


def reencrypt_value(
    ciphertext: str | None,
    *,
    tenant_id: str | None,
    aad: str,
    target_envelope: bool = False,
) -> tuple[str | None, bool, str | None]:
    """
    Pure helper inspecting one ciphertext value.
    Returns `(new_ciphertext, changed, decrypted_plaintext_for_blind_index_only)`.
    """
    if not ciphertext:
        return ciphertext, False, None
    wants_upgrade = target_envelope and not ciphertext.startswith(ENCRYPTION_V3_PREFIX)
    stale_key = needs_reencryption(ciphertext, tenant_id=tenant_id, aad=aad)
    if not stale_key and not wants_upgrade:
        return ciphertext, False, None

    plaintext = decrypt_secret_with_aad(ciphertext, tenant_id=tenant_id, aad=aad, allow_legacy_unbound=True)
    if plaintext is None:
        return ciphertext, False, None
    if target_envelope:
        updated = encrypt_pii_envelope(plaintext, tenant_id=tenant_id, aad=aad)
    else:
        updated = encrypt_pii(plaintext, tenant_id=tenant_id, aad=aad)
    return updated, True, plaintext


async def _table_has_columns(conn: Any, spec: EncryptedColumnSpec) -> bool:
    needed = {spec.id_col, spec.tenant_col, spec.cipher_col}
    if spec.blind_index_col:
        needed.add(spec.blind_index_col)
    rows = await conn.fetch(
        """
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = $1;
        """,
        spec.table,
    )
    existing = {str(r["column_name"]) for r in rows}
    return needed.issubset(existing)


async def _process_spec(
    conn: Any,
    spec: EncryptedColumnSpec,
    *,
    execute: bool,
    batch_size: int,
    target_envelope: bool,
) -> dict[str, Any]:
    if not await _table_has_columns(conn, spec):
        return {"table": spec.table, "column": spec.cipher_col, "status": "skipped_missing_column", "scanned": 0, "updated": 0}

    scanned = 0
    to_rotate = 0
    updated = 0
    if spec not in TARGET_COLUMNS:
        raise ValueError(f"Table/column spec not in static allowlist: {spec}")
    select_sql = (
        f"SELECT {spec.id_col} AS row_id, {spec.tenant_col} AS tenant_id, {spec.cipher_col} AS cipher_val "  # nosec B608
        f"FROM {spec.table} "
        f"WHERE {spec.cipher_col} IS NOT NULL AND {spec.cipher_col} LIKE 'enc:v%' "
        f"ORDER BY {spec.id_col} ASC LIMIT $1"
        + (" FOR UPDATE SKIP LOCKED" if execute else "")
        + ";"
    )

    async with conn.transaction():
        rows = await conn.fetch(select_sql, int(batch_size))
        for r in rows:
            scanned += 1
            tid = str(r["tenant_id"]) if r["tenant_id"] is not None else None
            if spec.table == "users" and spec.cipher_col == "mfa_secret":
                aad = f"{tid or ''}:users:{r['row_id']}:mfa_secret"
            else:
                aad = f"{tid}:{spec.table}:{spec.cipher_col}"
            raw_val = str(r["cipher_val"])
            new_val, changed, plaintext = reencrypt_value(
                raw_val,
                tenant_id=tid,
                aad=aad,
                target_envelope=target_envelope,
            )
            if not changed:
                continue
            to_rotate += 1
            if not execute:
                continue
            if spec.blind_index_col and plaintext is not None:
                new_bi = compute_blind_index(plaintext, tenant_id=tid, context=spec.blind_index_context)
                upd_sql = (
                    f"UPDATE {spec.table} SET {spec.cipher_col} = $1, {spec.blind_index_col} = $2 "  # nosec B608
                    f"WHERE {spec.id_col} = $3;"
                )
                await conn.execute(upd_sql, new_val, new_bi, r["row_id"])
            else:
                upd_sql = (
                    f"UPDATE {spec.table} SET {spec.cipher_col} = $1 WHERE {spec.id_col} = $2;"  # nosec B608
                )
                await conn.execute(upd_sql, new_val, r["row_id"])
            updated += 1

    return {
        "table": spec.table,
        "column": spec.cipher_col,
        "status": "ok",
        "scanned": scanned,
        "eligible_for_rotation": to_rotate,
        "updated": updated,
    }


async def _run(args: argparse.Namespace) -> int:
    import asyncpg
    from services.tls import get_ssl_context

    from config import POSTGRES_URL

    dsn = os.getenv("DATABASE_URL") or POSTGRES_URL
    ssl_ctx = get_ssl_context()
    conn = await asyncpg.connect(dsn, ssl=ssl_ctx) if ssl_ctx is not None else await asyncpg.connect(dsn)
    try:
        results = []
        for spec in TARGET_COLUMNS:
            if args.table and spec.table != args.table:
                continue
            results.append(
                await _process_spec(
                    conn,
                    spec,
                    execute=args.execute,
                    batch_size=max(1, min(2000, int(args.batch_size))),
                    target_envelope=args.target_envelope,
                )
            )
        print(
            json.dumps(
                {
                    "mode": "execute" if args.execute else "dry_run",
                    "target_format": "enc:v3 (KMS envelope)" if args.target_envelope else "enc:v1 (active key)",
                    "results": results,
                },
                indent=2,
            )
        )
        return 0
    finally:
        await conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe batch PII encryption key rotation utility.")
    parser.add_argument("--table", default="", help="Optional single allowlisted table name to inspect/rotate.")
    parser.add_argument("--batch-size", type=int, default=200, help="Max locked rows per batch (default: 200).")
    parser.add_argument("--target-envelope", action="store_true", help="Upgrade enc:v1/v2 ciphertexts to enc:v3 KMS envelope format.")
    parser.add_argument("--execute", action="store_true", help="Apply re-encryption in PostgreSQL (omit for safe --dry-run).")
    args = parser.parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())

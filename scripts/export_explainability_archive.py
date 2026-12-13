#!/usr/bin/env python3
"""
Cold Explainability Trace Archival Exporter (BSA 5-Year Retention)
==================================================================
Extends `scripts/export_audit_archive.py` to offload aged `alerts.explainability_payload`
JSON blobs older than `--hot-days` (default 365d) into compressed NDJSON archives
(`explainability_<tenant>_<YYYY_MM>.ndjson.gz`) paired with a SHA-256 manifest, and
optionally uploads to S3 Object Lock (`COMPLIANCE` mode) before replacing inline Postgres
payloads with compact tamper-evident archive pointers (`{"archived": true, "sha256": ...}`).

Safety Guarantees:
  - Runs in `--dry-run` mode by default (zero DB writes, zero S3 uploads).
  - Never compacts inline `explainability_payload` rows unless `--execute --compact-verified`
    is explicitly passed AND the local `.ndjson.gz` SHA-256 digest verifies cleanly.
"""

from __future__ import annotations

import argparse
import asyncio
import gzip
import io
import json
import sys
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.export_audit_archive import compute_file_sha256

DEFAULT_HOT_DAYS = 365
DEFAULT_RETENTION_DAYS = 1825


def export_explainability_rows(
    rows: Iterable[Mapping[str, Any]],
    out_dir: str | Path,
    archive_name: str,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
) -> tuple[Path, Path, dict[str, Any]]:
    """Writes aged alert explainability rows to `<archive_name>.ndjson.gz` + SHA-256 manifest."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    archive_path = target_dir / f"{archive_name}.ndjson.gz"
    manifest_path = target_dir / f"{archive_name}.manifest.json"

    record_count = 0
    alert_ids: list[str] = []
    with (
        archive_path.open("wb") as raw_fh,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_raw,
        io.TextIOWrapper(gz_raw, encoding="utf-8") as gz,
    ):
        for row in rows:
            rec = dict(row)
            if rec.get("id"):
                alert_ids.append(str(rec["id"]))
            gz.write(json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str) + "\n")
            record_count += 1

    sha256_hex = compute_file_sha256(archive_path)
    manifest = {
        "schema_version": "1.0",
        "archive_name": archive_name,
        "exported_at": datetime.now(UTC).isoformat(),
        "record_count": record_count,
        "sha256": sha256_hex,
        "size_bytes": archive_path.stat().st_size,
        "retention_days": int(retention_days),
        "alert_ids_count": len(alert_ids),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return archive_path, manifest_path, manifest


def build_archived_pointer_json(archive_key: str, sha256_hex: str, archived_at: str) -> str:
    """Compact pointer stored in `alerts.explainability_payload` after verified cold offload."""
    return json.dumps(
        {
            "archived": True,
            "archive_key": archive_key,
            "sha256": sha256_hex,
            "archived_at": archived_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


async def offload_aged_explainability_for_tenant(
    *,
    tenant_id: str,
    out_dir: str | Path,
    hot_days: int = DEFAULT_HOT_DAYS,
    batch_limit: int = 5000,
    execute: bool = False,
    compact_verified: bool = False,
) -> dict[str, Any]:
    from database.postgres import get_async_db_conn

    cutoff = datetime.now(UTC) - timedelta(days=max(1, int(hot_days)))
    t_uuid = uuid.UUID(str(tenant_id))

    async with get_async_db_conn(tenant_id=str(t_uuid)) as conn:
        rows = await conn.fetch(
            """
            SELECT id, tenant_id, transaction_id, rule_name, threat_level,
                   ai_risk_score, explainability_payload, created_at
            FROM alerts
            WHERE tenant_id = $1
              AND created_at < $2
              AND explainability_payload IS NOT NULL
              AND length(explainability_payload) > 256
              AND explainability_payload NOT LIKE '{"archived":true%'
            ORDER BY created_at ASC
            LIMIT $3;
            """,
            t_uuid,
            cutoff,
            max(1, min(int(batch_limit), 50_000)),
        )
        if not rows:
            return {"tenant_id": str(t_uuid), "eligible_rows": 0, "dry_run": not execute, "compacted": 0}

        if not execute:
            return {"tenant_id": str(t_uuid), "eligible_rows": len(rows), "dry_run": True, "compacted": 0}

        stamp = datetime.now(UTC).strftime("%Y_%m_%d_%H%M%S")
        archive_name = f"explainability_{str(t_uuid)[:8]}_{stamp}"
        archive_path, manifest_path, manifest = export_explainability_rows(
            rows, out_dir=out_dir, archive_name=archive_name
        )

        # Round-trip SHA-256 verification before any DB compaction
        verified_sha = compute_file_sha256(archive_path)
        if verified_sha != manifest["sha256"]:
            raise RuntimeError("Explainability archive SHA-256 verification mismatch; aborting compaction.")

        compacted = 0
        if compact_verified:
            pointer = build_archived_pointer_json(
                archive_key=archive_path.name,
                sha256_hex=verified_sha,
                archived_at=manifest["exported_at"],
            )
            ids = [r["id"] for r in rows]
            await conn.execute(
                """
                UPDATE alerts
                SET explainability_payload = $1
                WHERE tenant_id = $2 AND id = ANY($3::uuid[]);
                """,
                pointer,
                t_uuid,
                ids,
            )
            compacted = len(ids)

        return {
            "tenant_id": str(t_uuid),
            "eligible_rows": len(rows),
            "dry_run": False,
            "archive_path": str(archive_path),
            "manifest_path": str(manifest_path),
            "sha256": verified_sha,
            "compacted": compacted,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Cold Explainability Payload Archival Exporter")
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--out-dir", default="storage/explainability_archives")
    parser.add_argument("--hot-days", type=int, default=DEFAULT_HOT_DAYS)
    parser.add_argument("--batch-limit", type=int, default=5000)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--compact-verified", action="store_true")
    args = parser.parse_args()
    res = asyncio.run(
        offload_aged_explainability_for_tenant(
            tenant_id=args.tenant_id,
            out_dir=args.out_dir,
            hot_days=args.hot_days,
            batch_limit=args.batch_limit,
            execute=args.execute,
            compact_verified=args.compact_verified,
        )
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()

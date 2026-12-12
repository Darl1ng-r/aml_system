#!/usr/bin/env python3
"""
Monthly WORM `audit_log` Partition Archive Exporter (BSA 31 CFR § 1010.430)
===========================================================================
Exports monthly `audit_log_YYYY_MM` PostgreSQL partitions older than `--hot-days`
(default 365d) into compressed NDJSON (`<partition>.ndjson.gz`) paired with a
SHA-256 tamper-evident manifest (`<partition>.manifest.json`), and optionally
uploads both artifacts to an S3 bucket using **Object Lock COMPLIANCE mode**
for 5-year (1825-day) immutable retention.

Safety Guarantees:
  - Runs in `--dry-run` mode by default (zero DB writes, zero uploads).
  - Never drops or detaches a partition automatically; `--detach-verified`
    requires `--execute`, a strict `^audit_log_\\d{4}_\\d{2}$` identifier match,
    and a verified SHA-256 digest round-trip against the written `.ndjson.gz`.
"""

from __future__ import annotations

import argparse
import asyncio
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import sys
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_PARTITION_NAME_RE = re.compile(r"^audit_log_(\d{4})_(\d{2})$")
DEFAULT_HOT_DAYS = 365
DEFAULT_RETENTION_DAYS = 1825  # 5 years (BSA 31 CFR 1010.430 / EU AMLD6)


def parse_partition_month(partition_name: str) -> datetime | None:
    """Parses `audit_log_YYYY_MM` into a UTC start-of-month datetime, or None if invalid."""
    m = _PARTITION_NAME_RE.fullmatch(str(partition_name or "").strip())
    if not m:
        return None
    year, month = int(m.group(1)), int(m.group(2))
    if not (1970 <= year <= 2200 and 1 <= month <= 12):
        return None
    return datetime(year, month, 1, tzinfo=UTC)


def is_partition_eligible_for_archive(
    partition_name: str,
    *,
    hot_days: int = DEFAULT_HOT_DAYS,
    now: datetime | None = None,
) -> bool:
    """Returns True iff the partition's entire calendar month is older than `hot_days`."""
    start = parse_partition_month(partition_name)
    if start is None:
        return False
    next_month = (
        datetime(start.year + 1, 1, 1, tzinfo=UTC)
        if start.month == 12
        else datetime(start.year, start.month + 1, 1, tzinfo=UTC)
    )
    ref = now or datetime.now(UTC)
    cutoff = ref - timedelta(days=max(1, int(hot_days)))
    return next_month <= cutoff


def compute_file_sha256(path: Path) -> str:
    """Computes streaming SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def export_rows_to_ndjson_gz(
    rows: Iterable[Mapping[str, Any]],
    out_dir: str | Path,
    partition_name: str,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
) -> tuple[Path, Path, dict[str, Any]]:
    """
    Writes audit rows to `<out_dir>/<partition_name>.ndjson.gz` and generates
    `<out_dir>/<partition_name>.manifest.json` with SHA-256 digest and hash-chain anchors.
    """
    if parse_partition_month(partition_name) is None:
        raise ValueError(f"Refusing invalid audit partition name: {partition_name!r}")

    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    archive_path = target_dir / f"{partition_name}.ndjson.gz"
    manifest_path = target_dir / f"{partition_name}.manifest.json"

    record_count = 0
    first_hash: str | None = None
    last_hash: str | None = None

    with (
        archive_path.open("wb") as raw_fh,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_raw,
        io.TextIOWrapper(gz_raw, encoding="utf-8") as gz,
    ):
        for row in rows:
            rec = dict(row)
            r_hash = rec.get("record_hash")
            if isinstance(r_hash, str) and r_hash:
                if first_hash is None:
                    first_hash = r_hash
                last_hash = r_hash
            gz.write(json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str) + "\n")
            record_count += 1

    exported_at = datetime.now(UTC)
    retain_until = exported_at + timedelta(days=max(DEFAULT_RETENTION_DAYS, int(retention_days)))
    sha256_hex = compute_file_sha256(archive_path)

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "partition": partition_name,
        "archive_filename": archive_path.name,
        "archive_size_bytes": archive_path.stat().st_size,
        "sha256": sha256_hex,
        "record_count": record_count,
        "first_record_hash": first_hash,
        "last_record_hash": last_hash,
        "exported_at": exported_at.isoformat(),
        "retention_days": max(DEFAULT_RETENTION_DAYS, int(retention_days)),
        "object_lock_mode": "COMPLIANCE",
        "retain_until": retain_until.isoformat(),
        "regulatory_basis": [
            "BSA 31 CFR 1010.430",
            "EU AMLD6",
        ],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return archive_path, manifest_path, manifest


def verify_archive_manifest(archive_path: str | Path, manifest_path: str | Path) -> bool:
    """Verifies `.ndjson.gz` size & SHA-256 digest against its companion `.manifest.json`."""
    arc = Path(archive_path)
    man = Path(manifest_path)
    if not arc.exists() or not man.exists():
        return False
    data = json.loads(man.read_text(encoding="utf-8"))
    expected_sha = str(data.get("sha256") or "")
    expected_size = int(data.get("archive_size_bytes", -1))
    if len(expected_sha) != 64 or arc.stat().st_size != expected_size:
        return False
    actual_sha = compute_file_sha256(arc)
    return hmac.compare_digest(actual_sha, expected_sha)


def upload_archive_to_s3_worm(
    archive_path: Path,
    manifest_path: Path,
    *,
    bucket: str,
    prefix: str = "audit-archives",
    retention_days: int = DEFAULT_RETENTION_DAYS,
    endpoint_url: str | None = None,
    region_name: str | None = None,
    expected_bucket_owner: str | None = None,
) -> list[str]:
    """Uploads archive + manifest to S3 with Object Lock COMPLIANCE retention."""
    import boto3

    client_kwargs: dict[str, Any] = {}
    if endpoint_url:
        client_kwargs["endpoint_url"] = endpoint_url
    if region_name:
        client_kwargs["region_name"] = region_name
    s3 = boto3.client("s3", **client_kwargs)

    retain_until = datetime.now(UTC) + timedelta(days=max(DEFAULT_RETENTION_DAYS, int(retention_days)))
    uploaded_keys: list[str] = []
    clean_prefix = prefix.strip("/")
    owner_account_id = (expected_bucket_owner or os.getenv("AUDIT_ARCHIVE_S3_EXPECTED_BUCKET_OWNER") or "").strip()

    for file_path, content_type in (
        (archive_path, "application/gzip"),
        (manifest_path, "application/json"),
    ):
        key = f"{clean_prefix}/{file_path.name}" if clean_prefix else file_path.name
        with file_path.open("rb") as fh:
            put_kwargs: dict[str, Any] = {
                "Bucket": bucket,
                "Key": key,
                "Body": fh.read(),
                "ContentType": content_type,
                "ObjectLockMode": "COMPLIANCE",
                "ObjectLockRetainUntilDate": retain_until,
                "ServerSideEncryption": "aws:kms",
            }
            if owner_account_id:
                s3.put_object(**put_kwargs, ExpectedBucketOwner=owner_account_id)
            else:
                s3.put_object(**put_kwargs)
        uploaded_keys.append(key)
    return uploaded_keys


async def _run_export(args: argparse.Namespace) -> int:
    import asyncpg

    from config import POSTGRES_URL, settings

    dsn = os.getenv("DATABASE_URL") or POSTGRES_URL
    retention_days = max(
        DEFAULT_RETENTION_DAYS,
        int(args.retention_days or getattr(settings, "audit_archive_retention_days", DEFAULT_RETENTION_DAYS)),
    )

    conn = await asyncpg.connect(dsn)
    try:
        rows = await conn.fetch(
            """
            SELECT c.relname AS partition_name
            FROM pg_inherits i
            JOIN pg_class p ON p.oid = i.inhparent
            JOIN pg_class c ON c.oid = i.inhrelid
            WHERE p.relname = 'audit_log'
            ORDER BY c.relname ASC;
            """
        )
        all_parts = [str(r["partition_name"]) for r in rows]
        eligible = [
            p for p in all_parts
            if is_partition_eligible_for_archive(p, hot_days=args.hot_days)
        ]

        summary: dict[str, Any] = {
            "mode": "execute" if args.execute else "dry_run",
            "hot_days": args.hot_days,
            "retention_days": retention_days,
            "total_partitions": len(all_parts),
            "eligible_partitions": eligible,
            "exported": [],
        }

        if not args.execute:
            print(json.dumps(summary, indent=2))
            return 0

        for part in eligible:
            if parse_partition_month(part) is None:
                continue
            part_rows = await conn.fetch(
                f"SELECT * FROM {part} ORDER BY created_at ASC, id ASC;"  # nosec B608  # regex-validated ^audit_log_\d{4}_\d{2}$
            )
            arc_path, man_path, manifest = export_rows_to_ndjson_gz(
                [dict(r) for r in part_rows],
                args.output_dir,
                part,
                retention_days=retention_days,
            )
            verified = verify_archive_manifest(arc_path, man_path)
            if not verified:
                raise RuntimeError(f"SHA-256 verification failed for exported archive {arc_path}")

            entry: dict[str, Any] = {
                "partition": part,
                "archive": str(arc_path),
                "manifest": str(man_path),
                "record_count": manifest["record_count"],
                "sha256": manifest["sha256"],
                "verified": verified,
                "detached": False,
            }

            if args.s3_bucket:
                keys = upload_archive_to_s3_worm(
                    arc_path,
                    man_path,
                    bucket=args.s3_bucket,
                    prefix=args.s3_prefix,
                    retention_days=retention_days,
                    endpoint_url=os.getenv("EVIDENCE_S3_ENDPOINT") or None,
                    region_name=os.getenv("EVIDENCE_S3_REGION") or None,
                    expected_bucket_owner=args.s3_expected_bucket_owner or None,
                )
                entry["s3_keys"] = keys

            if args.detach_verified:
                if args.s3_bucket and not entry.get("s3_keys"):
                    raise RuntimeError(f"Refusing detach of {part}: S3 upload did not complete.")
                await conn.execute(
                    f"ALTER TABLE audit_log DETACH PARTITION {part} CONCURRENTLY;"  # nosec B608
                )
                entry["detached"] = True

            summary["exported"].append(entry)

        print(json.dumps(summary, indent=2))
        return 0
    finally:
        await conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Archive expired monthly WORM audit_log partitions with SHA-256 manifests."
    )
    parser.add_argument("--hot-days", type=int, default=DEFAULT_HOT_DAYS, help="Keep partitions newer than N days online (default: 365).")
    parser.add_argument("--retention-days", type=int, default=DEFAULT_RETENTION_DAYS, help="WORM retention days (minimum 1825 for BSA 5-year compliance).")
    parser.add_argument("--output-dir", default="./audit_archives", help="Local output directory for .ndjson.gz and .manifest.json.")
    parser.add_argument("--s3-bucket", default="", help="Optional S3 bucket with Object Lock enabled for COMPLIANCE archival.")
    parser.add_argument("--s3-prefix", default="audit-archives", help="S3 key prefix for uploaded audit archives.")
    parser.add_argument(
        "--s3-expected-bucket-owner",
        default=os.getenv("AUDIT_ARCHIVE_S3_EXPECTED_BUCKET_OWNER", ""),
        help="Optional AWS Account ID passed as ExpectedBucketOwner for S3 uploads.",
    )
    parser.add_argument("--execute", action="store_true", help="Actually export archives (omit for safe --dry-run).")
    parser.add_argument("--detach-verified", action="store_true", help="Detach partition CONCURRENTLY only after verified SHA-256 export.")
    args = parser.parse_args(argv)

    if args.detach_verified and not args.execute:
        parser.error("--detach-verified requires --execute.")

    return asyncio.run(_run_export(args))


if __name__ == "__main__":
    raise SystemExit(main())

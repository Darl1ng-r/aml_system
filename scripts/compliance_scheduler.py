#!/usr/bin/env python3
"""
Scheduled Compliance Automation Runner (SLA Escalations, QA Sampling & pKYC Delta)
==================================================================================
Invoked periodically by Kubernetes CronJob (`aml-compliance-scheduler`) or cron to
execute tenant-scoped compliance sweeps under PostgreSQL RLS:
  - `--task sla`  : Alert (CRITICAL/HIGH/MEDIUM), Case (RFI-pause aware), & SAR deadline sweeps
  - `--task qa`   : 5-10% Four-Eyes QA sampling of CLOSED_FALSE_POSITIVE alerts
  - `--task pkyc` : Perpetual KYC watchlist delta rescreening (respecting whitelists)
  - `--task all`  : Executes all three sweeps sequentially across active tenants
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from typing import Any

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from database.postgres import close_db_pool, get_async_db_conn, get_async_db_read_conn, init_db_pool
from observability.logging import setup_json_logging
from services.notifications import run_sla_escalation_sweep
from services.pkyc_and_qa import generate_qa_sample_batch, run_pkyc_delta_rescreen

logger = logging.getLogger("aml.compliance_scheduler")


async def _list_active_tenant_ids() -> list[str]:
    async with get_async_db_read_conn(tenant_id=None) as conn:
        rows = await conn.fetch(
            "SELECT id FROM tenants WHERE status = 'ACTIVE' ORDER BY created_at ASC;"
        )
        return [str(r["id"]) for r in (rows or [])]


async def run_scheduled_compliance_tasks(
    task: str = "all",
    *,
    qa_sample_rate: float = 0.10,
    pkyc_limit: int = 500,
) -> dict[str, Any]:
    await init_db_pool()
    results: dict[str, Any] = {"task": task, "tenants_processed": 0, "per_tenant": {}}
    try:
        tenant_ids = await _list_active_tenant_ids()
        for tid in tenant_ids:
            tenant_summary: dict[str, Any] = {}
            try:
                if task in ("sla", "all"):
                    async with get_async_db_conn(tenant_id=tid) as conn, conn.transaction():
                        tenant_summary["sla"] = await run_sla_escalation_sweep(conn=conn, tenant_id=tid)
                if task in ("qa", "all"):
                    async with get_async_db_conn(tenant_id=tid) as conn, conn.transaction():
                        tenant_summary["qa"] = await generate_qa_sample_batch(
                            conn=conn,
                            tenant_id=tid,
                            sample_rate=qa_sample_rate,
                            actor_username="compliance-scheduler",
                        )
                if task in ("pkyc", "all"):
                    async with get_async_db_conn(tenant_id=tid) as conn, conn.transaction():
                        tenant_summary["pkyc"] = await run_pkyc_delta_rescreen(
                            conn=conn,
                            tenant_id=tid,
                            limit=pkyc_limit,
                        )
                results["tenants_processed"] += 1
            except Exception as exc:
                logger.exception("Scheduled compliance sweep failed for tenant %s", tid)
                tenant_summary["error"] = str(exc)
            results["per_tenant"][tid] = tenant_summary
    finally:
        await close_db_pool()
    return results


def main() -> None:
    setup_json_logging()
    parser = argparse.ArgumentParser(description="AML Sentinel Scheduled Compliance Runner")
    parser.add_argument("--task", choices=("sla", "qa", "pkyc", "all"), default="all")
    parser.add_argument("--qa-sample-rate", type=float, default=0.10)
    parser.add_argument("--pkyc-limit", type=int, default=500)
    args = parser.parse_args()
    summary = asyncio.run(
        run_scheduled_compliance_tasks(
            task=args.task,
            qa_sample_rate=args.qa_sample_rate,
            pkyc_limit=args.pkyc_limit,
        )
    )
    print(json.dumps(summary, default=str))


if __name__ == "__main__":
    main()

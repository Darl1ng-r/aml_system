"""
Workflow Operations & Declarative AST Rules Application Service
===============================================================
Coordinates Phase 2 operational compliance features cleanly across `domain/` and `repositories/`:
  - Four-Eyes per-entity, per-rule Snoozing
  - Configurable Triage Inboxes + Priority Routing + Least-Loaded Auto-Assignment
  - Safe Bounded JSON-AST Composable AML Rules (ACTIVE evaluation + dry-run testing)
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal
from typing import Any

from domain.ast_rules_core import (
    ASTValidationError,
    evaluate_ast_expression,
    validate_ast_expression,
)
from repositories.workflow_ops_repo import (
    NON_SNOOZABLE_RULES,
    approve_rule_snooze_repo,
    create_routing_rule_repo,
    create_rule_snooze_repo,
    create_triage_inbox_repo,
    get_active_snoozed_rules_repo,
    list_custom_ast_rules_repo,
    list_routing_rules_repo,
    list_rule_snoozes_repo,
    list_triage_inboxes_repo,
    revoke_rule_snooze_repo,
    route_and_auto_assign_alert_tx,
    upsert_analyst_availability_repo,
    upsert_custom_ast_rule_repo,
)

logger = logging.getLogger("aml.workflow_ops")

__all__ = [
    "NON_SNOOZABLE_RULES",
    "ASTValidationError",
    "approve_rule_snooze_repo",
    "create_custom_ast_rule",
    "create_routing_rule_repo",
    "create_rule_snooze_repo",
    "create_triage_inbox_repo",
    "dry_run_custom_ast_rule",
    "evaluate_tenant_custom_ast_rules",
    "filter_snoozed_rules",
    "list_custom_ast_rules_repo",
    "list_routing_rules_repo",
    "list_rule_snoozes_repo",
    "list_triage_inboxes_repo",
    "revoke_rule_snooze_repo",
    "route_and_auto_assign_alert_tx",
    "upsert_analyst_availability_repo",
]


async def filter_snoozed_rules(
    *,
    tenant_id: str | None,
    triggered_rules: list[str],
    account_id: str | None = None,
    entity_identifiers: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """
    Suppresses non-statutory rules that have an active APPROVED `rule_snoozes` record.
    Returns `(remaining_rules, suppressed_rules)`.
    """
    if not tenant_id or not triggered_rules:
        return list(triggered_rules), []

    active_snoozes = await get_active_snoozed_rules_repo(
        tenant_id=str(tenant_id),
        account_id=account_id,
        entity_identifiers=entity_identifiers,
    )
    if not active_snoozes:
        return list(triggered_rules), []

    remaining: list[str] = []
    suppressed: list[str] = []
    for r in triggered_rules:
        r_upper = str(r).strip().upper()
        if r_upper in active_snoozes and r_upper not in NON_SNOOZABLE_RULES:
            suppressed.append(r)
        else:
            remaining.append(r)
    return remaining, suppressed


async def create_custom_ast_rule(
    *,
    tenant_id: str,
    rule_key: str,
    name: str,
    description: str,
    mode: str,
    ast_expression: dict[str, Any],
    risk_score_floor: Decimal,
    created_by: str,
) -> dict[str, Any]:
    """Validates AST safety bounds before persisting a custom composable rule."""
    validate_ast_expression(ast_expression)
    return await upsert_custom_ast_rule_repo(
        tenant_id=tenant_id,
        rule_key=rule_key,
        name=name,
        description=description,
        mode=mode,
        ast_expression=ast_expression,
        risk_score_floor=risk_score_floor,
        created_by=created_by,
    )


def dry_run_custom_ast_rule(
    *,
    ast_expression: Mapping[str, Any],
    sample_context: Mapping[str, Any],
) -> dict[str, Any]:
    """Pure in-memory dry-run test for compliance officers authoring a JSON-AST rule."""
    node_count = validate_ast_expression(ast_expression)
    matched, reasons = evaluate_ast_expression(ast_expression, sample_context)
    return {
        "valid": True,
        "node_count": node_count,
        "matched": matched,
        "reasons": reasons,
    }


async def evaluate_tenant_custom_ast_rules_with_floors(
    *,
    tenant_id: str | None,
    context: Mapping[str, Any],
    mode: str = "ACTIVE",
) -> tuple[list[tuple[str, list[str]]], float | None]:
    """Evaluates all tenant custom JSON-AST rules in `mode`, returning hits and highest risk_score_floor."""
    if not tenant_id:
        return [], None
    rules = await list_custom_ast_rules_repo(tenant_id=str(tenant_id), mode_filter=mode)
    hits: list[tuple[str, list[str]]] = []
    max_floor: float | None = None
    for rule in rules:
        try:
            matched, reasons = evaluate_ast_expression(rule["ast_expression"], context)
            if matched:
                hits.append((f"CUSTOM_AST:{rule['rule_key']}", reasons))
                raw_floor = rule.get("risk_score_floor")
                if raw_floor is not None:
                    val_f = float(raw_floor)
                    if max_floor is None or val_f > max_floor:
                        max_floor = val_f
        except Exception as exc:  # noqa: BLE001
            logger.warning("Custom AST rule '%s' evaluation skipped: %s", rule.get("rule_key"), exc)
    return hits, max_floor


async def evaluate_tenant_custom_ast_rules(
    *,
    tenant_id: str | None,
    context: Mapping[str, Any],
    mode: str = "ACTIVE",
) -> list[tuple[str, list[str]]]:
    """Evaluates all tenant custom JSON-AST rules in `mode` against the fixed-schema context."""
    hits, _ = await evaluate_tenant_custom_ast_rules_with_floors(
        tenant_id=tenant_id,
        context=context,
        mode=mode,
    )
    return hits


def parse_iso_utc(raw: str) -> datetime:
    return datetime.fromisoformat(raw)

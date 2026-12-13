"""
Pure Bounded Declarative JSON-AST AML Rule Evaluator (Ring 1 — Zero I/O)
========================================================================
Allows compliance officers to compose multi-signal AML detection rules declaratively
over AML Sentinel's fixed relational banking ledger and `AccountRuleSnapshot` without
code deploys, arbitrary code execution (`eval`/`exec`), or dynamic user tables.

Security & Determinism Guarantees:
  - Strict structural validation (`max_depth=6`, `max_nodes=48`) prevents DoS recursion.
  - Strict field allowlist prevents attribute traversal or data leakage.
  - Exact `Decimal` arithmetic (`domain.money.to_decimal`) for all numeric comparisons.
  - Lazy short-circuiting for `AND` / `OR` boolean branches.
  - Pure zero-I/O function returning `(matched: bool, matched_reasons: list[str])`.
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal
from typing import Any

from domain.money import InvalidMoneyError, to_decimal

MAX_AST_DEPTH = 6
MAX_AST_NODES = 48

ALLOWED_LOGICAL_OPS: frozenset[str] = frozenset({"AND", "OR", "NOT"})
ALLOWED_COMPARE_OPS: frozenset[str] = frozenset(
    {
        "==",
        "!=",
        ">",
        ">=",
        "<",
        "<=",
        "IN",
        "NOT_IN",
        "CONTAINS",
        "STARTS_WITH",
        "IS_NULL",
        "IS_NOT_NULL",
    }
)
ALLOWED_CONTEXT_FIELDS: frozenset[str] = frozenset(
    {
        "amount_base_usd",
        "amount_original",
        "currency",
        "country",
        "channel",
        "merchant",
        "sender_bic",
        "receiver_bic",
        "sender_country",
        "receiver_country",
        "kyc_risk_tier",
        "today_count",
        "today_amount_usd",
        "sub_7d_count",
        "sub_7d_amount_usd",
        "conduit_inflow_24h_usd",
        "conduit_outflow_24h_usd",
        "velocity_avg_amount_usd",
        "sanctions_hit",
        "has_reverse_tx",
    }
)
_NUMERIC_FIELDS: frozenset[str] = frozenset(
    {
        "amount_base_usd",
        "amount_original",
        "today_count",
        "today_amount_usd",
        "sub_7d_count",
        "sub_7d_amount_usd",
        "conduit_inflow_24h_usd",
        "conduit_outflow_24h_usd",
        "velocity_avg_amount_usd",
    }
)


class ASTValidationError(ValueError):
    """Raised when a declarative JSON-AST rule violates safety or schema bounds."""


def validate_ast_expression(node: Any) -> int:
    """
    Validates a JSON-AST expression tree against depth, node count, operator, and field allowlists.
    Returns total validated node count. Raises `ASTValidationError` on any violation.
    """
    counter = [0]

    def _walk(cur: Any, depth: int) -> None:
        if depth > MAX_AST_DEPTH:
            raise ASTValidationError(f"AST exceeds maximum nesting depth of {MAX_AST_DEPTH}.")
        counter[0] += 1
        if counter[0] > MAX_AST_NODES:
            raise ASTValidationError(f"AST exceeds maximum node count of {MAX_AST_NODES}.")
        if not isinstance(cur, Mapping):
            raise ASTValidationError("Every AST node must be a JSON object.")

        op = str(cur.get("op") or "").strip().upper()
        if op in ALLOWED_LOGICAL_OPS:
            if op == "NOT":
                child = cur.get("condition")
                if child is None and isinstance(cur.get("conditions"), list) and len(cur["conditions"]) == 1:
                    child = cur["conditions"][0]
                if child is None:
                    raise ASTValidationError("NOT node requires a single 'condition' object.")
                _walk(child, depth + 1)
                return
            children = cur.get("conditions")
            if not isinstance(children, list) or not children:
                raise ASTValidationError(f"{op} node requires a non-empty 'conditions' list.")
            if len(children) > 20:
                raise ASTValidationError(f"{op} node cannot exceed 20 direct children.")
            for c in children:
                _walk(c, depth + 1)
            return

        if op in ALLOWED_COMPARE_OPS:
            field = str(cur.get("field") or "").strip()
            if field not in ALLOWED_CONTEXT_FIELDS:
                raise ASTValidationError(f"Unsupported or disallowed AST field: {field!r}.")
            if op in ("IS_NULL", "IS_NOT_NULL"):
                return
            if "value" not in cur:
                raise ASTValidationError(f"Comparison operator '{op}' requires a 'value'.")
            val = cur["value"]
            if op in ("IN", "NOT_IN"):
                if not isinstance(val, (list, tuple)) or len(val) > 100:
                    raise ASTValidationError(f"Operator '{op}' requires a list of up to 100 items.")
            elif op in (">", ">=", "<", "<="):
                try:
                    to_decimal(val, allow_negative=True, allow_zero=True, field_name=field)
                except InvalidMoneyError as exc:
                    raise ASTValidationError(f"Numeric operator '{op}' requires finite number for '{field}'.") from exc
            return

        raise ASTValidationError(f"Unsupported AST operator: {op!r}.")

    _walk(node, 1)
    return counter[0]


def _to_dec_safe(val: Any) -> Decimal | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return to_decimal(val, allow_negative=True, allow_zero=True)
    except (InvalidMoneyError, ValueError, TypeError):
        return None


def _eval_leaf(node: Mapping[str, Any], ctx: Mapping[str, Any]) -> tuple[bool, list[str]]:
    op = str(node["op"]).strip().upper()
    field = str(node["field"]).strip()
    actual = ctx.get(field)

    if op == "IS_NULL":
        ok = actual is None or actual == ""
        return ok, [f"{field} IS NULL"] if ok else []
    if op == "IS_NOT_NULL":
        ok = actual is not None and actual != ""
        return ok, [f"{field} IS NOT NULL"] if ok else []

    expected = node.get("value")

    if op in (">", ">=", "<", "<="):
        a_dec = _to_dec_safe(actual)
        e_dec = _to_dec_safe(expected)
        if a_dec is None or e_dec is None:
            return False, []
        matched = (
            (op == ">" and a_dec > e_dec)
            or (op == ">=" and a_dec >= e_dec)
            or (op == "<" and a_dec < e_dec)
            or (op == "<=" and a_dec <= e_dec)
        )
        return matched, [f"{field}({a_dec}) {op} {e_dec}"] if matched else []

    if op in ("==", "!="):
        if field in _NUMERIC_FIELDS:
            a_dec = _to_dec_safe(actual)
            e_dec = _to_dec_safe(expected)
            if a_dec is None or e_dec is None:
                return False, []
            ok = (a_dec == e_dec) if op == "==" else (a_dec != e_dec)
            return ok, [f"{field} {op} {expected}"] if ok else []
        if isinstance(expected, bool):
            if actual is None:
                a_bool = False
            elif isinstance(actual, bool):
                a_bool = actual
            elif isinstance(actual, (int, float)):
                a_bool = bool(actual)
            else:
                s_val = str(actual).strip().lower()
                a_bool = s_val in ("true", "1", "yes", "y", "on")
            ok = (a_bool is expected) if op == "==" else (a_bool is not expected)
            return ok, [f"{field} {op} {expected}"] if ok else []
        a_str = "" if actual is None else str(actual).strip().upper()
        e_str = "" if expected is None else str(expected).strip().upper()
        ok = (a_str == e_str) if op == "==" else (a_str != e_str)
        return ok, [f"{field}({a_str}) {op} {e_str}"] if ok else []

    if op in ("IN", "NOT_IN"):
        if field in _NUMERIC_FIELDS:
            a_dec = _to_dec_safe(actual)
            norm_decs = {d for item in (expected or []) if (d := _to_dec_safe(item)) is not None}
            if a_dec is None:
                return False, []
            present = a_dec in norm_decs
            ok = present if op == "IN" else (not present)
            return ok, [f"{field}({a_dec}) {op} {sorted(norm_decs)[:5]}"] if ok else []
        norm_items = {str(item).strip().upper() for item in (expected or [])}
        a_str = "" if actual is None else str(actual).strip().upper()
        present = bool(a_str) and a_str in norm_items
        ok = present if op == "IN" else (not present)
        return ok, [f"{field}({a_str}) {op} {sorted(norm_items)[:5]}"] if ok else []

    if op == "CONTAINS":
        a_str = "" if actual is None else str(actual).upper()
        e_str = str(expected or "").upper()
        ok = bool(e_str) and (e_str in a_str)
        return ok, [f"{field} CONTAINS {e_str}"] if ok else []

    if op == "STARTS_WITH":
        a_str = "" if actual is None else str(actual).upper()
        e_str = str(expected or "").upper()
        ok = bool(e_str) and a_str.startswith(e_str)
        return ok, [f"{field} STARTS_WITH {e_str}"] if ok else []

    return False, []


def evaluate_ast_expression(node: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """
    Validates and evaluates a bounded JSON-AST rule against `context` with lazy short-circuiting.
    Returns `(matched, explanation_reasons)`.
    """
    validate_ast_expression(node)

    def _eval(cur: Mapping[str, Any]) -> tuple[bool, list[str]]:
        op = str(cur["op"]).strip().upper()
        if op == "AND":
            reasons: list[str] = []
            for child in cur["conditions"]:
                ok, child_reasons = _eval(child)
                if not ok:
                    return False, []
                reasons.extend(child_reasons)
            return True, reasons
        if op == "OR":
            for child in cur["conditions"]:
                ok, child_reasons = _eval(child)
                if ok:
                    return True, child_reasons
            return False, []
        if op == "NOT":
            child = cur.get("condition") or cur["conditions"][0]
            ok, _ = _eval(child)
            return (not ok), (["NOT(...)"] if not ok else [])
        return _eval_leaf(cur, context)

    return _eval(node)


def match_routing_conditions(conditions: Mapping[str, Any], alert_ctx: Mapping[str, Any]) -> bool:
    """
    Pure priority/fallthrough inbox routing matcher (Ring 1 — zero I/O).
    Empty `conditions` matches all alerts (catch-all fallback rule).
    """
    if not conditions:
        return True

    threat_levels = conditions.get("threat_levels")
    if isinstance(threat_levels, list) and threat_levels:
        allowed = {str(t).strip().upper() for t in threat_levels}
        if str(alert_ctx.get("threat_level") or "").strip().upper() not in allowed:
            return False

    rules = conditions.get("rules")
    if isinstance(rules, list) and rules:
        allowed_r = {str(r).strip().upper() for r in rules}
        if str(alert_ctx.get("rule_name") or "").strip().upper() not in allowed_r:
            return False

    countries = conditions.get("countries")
    if isinstance(countries, list) and countries:
        allowed_c = {str(c).strip().upper() for c in countries}
        if str(alert_ctx.get("country") or "").strip().upper() not in allowed_c:
            return False

    channels = conditions.get("channels")
    if isinstance(channels, list) and channels:
        allowed_ch = {str(c).strip().upper() for c in channels}
        if str(alert_ctx.get("channel") or "").strip().upper() not in allowed_ch:
            return False

    min_amt = conditions.get("min_amount_usd")
    if min_amt is not None:
        a_dec = _to_dec_safe(alert_ctx.get("amount_base_usd"))
        m_dec = _to_dec_safe(min_amt)
        if a_dec is None or m_dec is None or a_dec < m_dec:
            return False

    return True

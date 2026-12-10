"""
Runtime JSON Schema Validation Engine
=====================================
Provides zero-dependency Draft 2020-12 subset JSON Schema validation for dynamic JSONB
payloads (webhook event envelopes, rule configuration objects, async job payloads)
and structural JSON complexity/depth enforcement across all inbound API requests.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

MAX_JSON_DEPTH = 16
MAX_JSON_CONTAINER_ITEMS = 1000
MAX_JSON_TOTAL_NODES = 25000


class JSONSchemaValidationError(ValueError):
    """Raised when a dynamic JSON document violates its registered JSON Schema."""


def validate_json_complexity(
    data: Any,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_container_items: int = MAX_JSON_CONTAINER_ITEMS,
    max_total_nodes: int = MAX_JSON_TOTAL_NODES,
) -> None:
    """
    Iteratively validates JSON nesting depth, per-container cardinality, and total node
    budget (immune to Python recursion limits / deeply nested JSON CPU DoS).
    """
    stack: list[tuple[Any, int]] = [(data, 1)]
    total_nodes = 0

    while stack:
        current, depth = stack.pop()
        total_nodes += 1
        if total_nodes > max_total_nodes:
            raise JSONSchemaValidationError(
                f"JSON payload exceeds maximum node complexity budget ({max_total_nodes})."
            )
        if depth > max_depth:
            raise JSONSchemaValidationError(
                f"JSON payload exceeds maximum nesting depth ({max_depth})."
            )
        if isinstance(current, dict):
            if len(current) > max_container_items:
                raise JSONSchemaValidationError(
                    f"JSON object exceeds maximum key count ({max_container_items})."
                )
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                else:
                    total_nodes += 1
                    if total_nodes > max_total_nodes:
                        raise JSONSchemaValidationError(
                            f"JSON payload exceeds maximum node complexity budget ({max_total_nodes})."
                        )
        elif isinstance(current, list):
            if len(current) > max_container_items:
                raise JSONSchemaValidationError(
                    f"JSON array exceeds maximum item count ({max_container_items})."
                )
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                else:
                    total_nodes += 1
                    if total_nodes > max_total_nodes:
                        raise JSONSchemaValidationError(
                            f"JSON payload exceeds maximum node complexity budget ({max_total_nodes})."
                        )


def _check_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def validate_against_schema(instance: Any, schema: Mapping[str, Any], *, path: str = "$") -> None:
    """
    Validates a Python JSON value against a strict JSON Schema definition supporting:
    type, required, properties, additionalProperties, enum, pattern, minLength, maxLength,
    minimum, maximum, items, minItems, maxItems.
    """
    expected_type = schema.get("type")
    if isinstance(expected_type, str):
        if not _check_type(instance, expected_type):
            raise JSONSchemaValidationError(f"{path}: expected type '{expected_type}'.")
    elif isinstance(expected_type, list) and not any(_check_type(instance, t) for t in expected_type):
        raise JSONSchemaValidationError(f"{path}: expected one of types {expected_type}.")

    if "enum" in schema and instance not in schema["enum"]:
        raise JSONSchemaValidationError(f"{path}: value not in allowed enum {schema['enum']}.")

    if isinstance(instance, str):
        min_len = schema.get("minLength")
        max_len = schema.get("maxLength")
        if min_len is not None and len(instance) < int(min_len):
            raise JSONSchemaValidationError(f"{path}: string shorter than minLength {min_len}.")
        if max_len is not None and len(instance) > int(max_len):
            raise JSONSchemaValidationError(f"{path}: string longer than maxLength {max_len}.")
        pat = schema.get("pattern")
        if pat and not re.search(pat, instance):
            raise JSONSchemaValidationError(f"{path}: string does not match required pattern.")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if minimum is not None and instance < minimum:
            raise JSONSchemaValidationError(f"{path}: value {instance} < minimum {minimum}.")
        if maximum is not None and instance > maximum:
            raise JSONSchemaValidationError(f"{path}: value {instance} > maximum {maximum}.")

    if isinstance(instance, dict):
        for req_key in schema.get("required") or ():
            if req_key not in instance:
                raise JSONSchemaValidationError(f"{path}: missing required property '{req_key}'.")
        props = schema.get("properties") or {}
        allow_additional = schema.get("additionalProperties", True)
        for k, v in instance.items():
            if k in props:
                validate_against_schema(v, props[k], path=f"{path}.{k}")
            elif allow_additional is False:
                raise JSONSchemaValidationError(f"{path}: unexpected additional property '{k}'.")
            elif isinstance(allow_additional, Mapping):
                validate_against_schema(v, allow_additional, path=f"{path}.{k}")

    if isinstance(instance, list):
        min_items = schema.get("minItems")
        max_items = schema.get("maxItems")
        if min_items is not None and len(instance) < int(min_items):
            raise JSONSchemaValidationError(f"{path}: array shorter than minItems {min_items}.")
        if max_items is not None and len(instance) > int(max_items):
            raise JSONSchemaValidationError(f"{path}: array longer than maxItems {max_items}.")
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for idx, item in enumerate(instance):
                validate_against_schema(item, item_schema, path=f"{path}[{idx}]")


# ── Registered Dynamic JSON Schemas ───────────────────────────────────────────

WEBHOOK_ENVELOPE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["event_id", "event_type", "tenant_id", "occurred_at", "data"],
    "additionalProperties": False,
    "properties": {
        "event_id": {"type": "string", "minLength": 8, "maxLength": 64},
        "event_type": {"type": "string", "minLength": 2, "maxLength": 64, "pattern": r"^[A-Z0-9_]+$"},
        "tenant_id": {"type": "string", "minLength": 8, "maxLength": 64},
        "occurred_at": {"type": "string", "minLength": 10, "maxLength": 64},
        "data": {"type": "object"},
    },
}

RULE_CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "enabled": {"type": "boolean"},
        "threshold": {"type": "number", "minimum": 0, "maximum": 1000000000},
        "window_hours": {"type": "number", "minimum": 0.01, "maximum": 8760},
        "min_count": {"type": "integer", "minimum": 1, "maximum": 10000},
        "risk_weight": {"type": "number", "minimum": 0, "maximum": 1},
        "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
        "countries": {"type": "array", "maxItems": 250, "items": {"type": "string", "minLength": 2, "maxLength": 3}},
        "description": {"type": "string", "maxLength": 1000},
    },
}

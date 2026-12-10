"""
Clean Architecture & SOLID AST Fitness Functions (Section 16)
=============================================================
Executable architectural guardrails inspecting the live Python AST across
AML Sentinel's concentric Clean Architecture rings:
  Ring 1 (`domain/`)       : Pure functional core — ZERO framework/I/O/outer imports
  Ring 2 (`architecture/`) : Ports, CQRS, Event Sourcing, Saga, DI — ZERO router/main imports
  Ring 3 (`schemas/`)      : Transport DTOs — ZERO router/repo/DB/service imports
  Ring 4 (`services/*.py`) : Application services — ZERO router imports
  Ring 5 (`repositories/`) : Data access adapters — ZERO router/main imports
  Ring 6 (`routers/`)      : HTTP delivery controllers — ZERO raw SQL or direct DB calls
"""

from __future__ import annotations

import ast
import pathlib
import re
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent

_DOMAIN_FORBIDDEN = frozenset(
    {
        "fastapi",
        "starlette",
        "asyncpg",
        "redis",
        "httpx",
        "sqlalchemy",
        "aiokafka",
        "neo4j",
        "elasticsearch",
        "database",
        "config",
        "routers",
        "services",
        "repositories",
        "schemas",
        "observability",
        "architecture",
        "main",
    }
)

_ARCHITECTURE_FORBIDDEN = frozenset({"routers", "main"})
_SCHEMAS_FORBIDDEN = frozenset({"routers", "repositories", "database", "services", "main"})
_SERVICES_FORBIDDEN = frozenset({"routers", "main"})
_REPOSITORIES_FORBIDDEN = frozenset({"routers", "main"})

_SQL_LITERAL_RE = re.compile(
    r"\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+[a-z_]+\s+SET|DELETE\s+FROM)\b",
    re.IGNORECASE | re.DOTALL,
)
_DIRECT_DB_RE = re.compile(
    r"(async\s+with\s+.*get_async_db_|conn\.(fetch|fetchrow|fetchval|execute|transaction)\s*\()"
)


def _extract_top_level_imports(py_file: pathlib.Path) -> list[tuple[int, str]]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    out: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out.append((node.lineno, alias.name.split(".")[0]))
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.append((node.lineno, node.module.split(".")[0]))
    return out


def check_layer_imports(
    folder: str,
    forbidden_roots: frozenset[str],
    *,
    root_dir: pathlib.Path = ROOT,
    exclude_files: frozenset[str] = frozenset(),
) -> list[str]:
    violations: list[str] = []
    target = root_dir / folder
    if not target.exists():
        return violations
    for py_file in sorted(target.glob("*.py")):
        if py_file.name in exclude_files:
            continue
        for lineno, top_pkg in _extract_top_level_imports(py_file):
            if top_pkg in forbidden_roots:
                violations.append(f"{folder}/{py_file.name}:{lineno} imports forbidden layer '{top_pkg}'")
    return violations


def check_routers_zero_sql(root_dir: pathlib.Path = ROOT) -> list[str]:
    violations: list[str] = []
    routers_dir = root_dir / "routers"
    for py_file in sorted(routers_dir.glob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                if "MATCH " in val or "MERGE " in val:
                    continue
                if _SQL_LITERAL_RE.search(val) or val.strip().upper() == "SELECT 1":
                    violations.append(f"routers/{py_file.name}:{node.lineno} contains raw SQL literal")
        for idx, line in enumerate(src.splitlines(), start=1):
            if line.strip().startswith("#"):
                continue
            if _DIRECT_DB_RE.search(line):
                violations.append(f"routers/{py_file.name}:{idx} performs direct DB call")
    return violations


def run_all_architecture_fitness_checks(root_dir: pathlib.Path = ROOT) -> dict[str, Any]:
    """Executes all 6 Clean Architecture & SOLID AST fitness rules and returns structured results."""
    checks = {
        "ring1_domain_pure_zero_io": check_layer_imports("domain", _DOMAIN_FORBIDDEN, root_dir=root_dir),
        "ring2_architecture_independent": check_layer_imports(
            "architecture", _ARCHITECTURE_FORBIDDEN, root_dir=root_dir
        ),
        "ring3_schemas_pure_dtos": check_layer_imports("schemas", _SCHEMAS_FORBIDDEN, root_dir=root_dir),
        "ring4_services_no_router_inversion": check_layer_imports(
            "services", _SERVICES_FORBIDDEN, root_dir=root_dir
        ),
        "ring5_repositories_no_router_coupling": check_layer_imports(
            "repositories", _REPOSITORIES_FORBIDDEN, root_dir=root_dir
        ),
        "ring6_routers_zero_raw_sql": check_routers_zero_sql(root_dir=root_dir),
    }
    total_violations = sum(len(v) for v in checks.values())
    return {
        "passed": total_violations == 0,
        "total_violations": total_violations,
        "checks": checks,
    }

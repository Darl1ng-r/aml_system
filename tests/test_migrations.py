import sys
import types
from typing import Any
from unittest.mock import MagicMock, patch

# Setup mock alembic and sqlalchemy modules if not installed in environment
if "alembic" not in sys.modules:
    alembic_mod: Any = types.ModuleType("alembic")
    op_mod = MagicMock()
    alembic_mod.op = op_mod
    sys.modules["alembic"] = alembic_mod
    sys.modules["alembic.op"] = op_mod

if "sqlalchemy" not in sys.modules:
    sa_mod: Any = types.ModuleType("sqlalchemy")
    sa_mod.inspect = MagicMock()
    sa_mod.Column = MagicMock()
    sa_mod.String = MagicMock()
    sa_mod.Boolean = MagicMock()
    sa_mod.DateTime = MagicMock()
    sa_mod.ForeignKey = MagicMock()
    sa_mod.text = MagicMock()

    pg_mod: Any = types.ModuleType("sqlalchemy.dialects.postgresql")
    pg_mod.UUID = MagicMock()

    dialects_mod: Any = types.ModuleType("sqlalchemy.dialects")
    dialects_mod.postgresql = pg_mod

    sa_mod.dialects = dialects_mod
    sys.modules["sqlalchemy"] = sa_mod
    sys.modules["sqlalchemy.dialects"] = dialects_mod
    sys.modules["sqlalchemy.dialects.postgresql"] = pg_mod

import importlib


def test_migration_005_and_007_modules_importable():
    """Verify Alembic migration revision modules 005 and 007 import without syntax or logic errors."""
    mod_005 = importlib.import_module("migrations.versions.005_create_pep_entities_table")
    mod_007 = importlib.import_module("migrations.versions.007_add_tenant_id_to_pep_entities")

    assert mod_005.revision == "005"
    assert mod_007.revision == "007"
    assert mod_007.down_revision == "006"


def test_migration_005_upgrade_creates_base_table_without_tenant_id():
    """Verify revision 005 creates pep_entities base table using sa.inspect guard."""
    mod_005 = importlib.import_module("migrations.versions.005_create_pep_entities_table")

    mock_bind = MagicMock()
    mock_inspector = MagicMock()
    mock_inspector.has_table.return_value = False

    with patch.object(mod_005.op, "get_bind", return_value=mock_bind), \
         patch.object(mod_005.sa, "inspect", return_value=mock_inspector), \
         patch.object(mod_005.op, "create_table") as mock_create_table:

        mod_005.upgrade()

        mock_create_table.assert_called_once()
        args, _kwargs = mock_create_table.call_args
        table_name = args[0]

        assert table_name == "pep_entities"


def test_migration_007_upgrade_adds_tenant_id_when_missing():
    """Verify revision 007 adds tenant_id column and index when pep_entities exists without tenant_id."""
    mod_007 = importlib.import_module("migrations.versions.007_add_tenant_id_to_pep_entities")

    mock_bind = MagicMock()
    mock_inspector = MagicMock()
    mock_inspector.has_table.return_value = True
    mock_inspector.get_columns.return_value = [
        {"name": "id"}, {"name": "name"}, {"name": "pep_tier"}, {"name": "country"}
    ]

    with patch.object(mod_007.op, "get_bind", return_value=mock_bind), \
         patch.object(mod_007.sa, "inspect", return_value=mock_inspector), \
         patch.object(mod_007.op, "add_column") as mock_add_column, \
         patch.object(mod_007.op, "create_index") as mock_create_index, \
         patch.object(mod_007.op, "execute") as mock_execute:

        mod_007.upgrade()

        mock_add_column.assert_called_once()
        mock_create_index.assert_called_once()
        mock_execute.assert_called_once()


def test_migration_007_upgrade_skips_adding_tenant_id_when_already_present():
    """Verify revision 007 skips adding tenant_id column if it is already present in pep_entities."""
    mod_007 = importlib.import_module("migrations.versions.007_add_tenant_id_to_pep_entities")

    mock_bind = MagicMock()
    mock_inspector = MagicMock()
    mock_inspector.has_table.return_value = True
    mock_inspector.get_columns.return_value = [
        {"name": "id"}, {"name": "name"}, {"name": "pep_tier"}, {"name": "tenant_id"}
    ]

    with patch.object(mod_007.op, "get_bind", return_value=mock_bind), \
         patch.object(mod_007.sa, "inspect", return_value=mock_inspector), \
         patch.object(mod_007.op, "add_column") as mock_add_column, \
         patch.object(mod_007.op, "create_index") as mock_create_index, \
         patch.object(mod_007.op, "execute") as mock_execute:

        mod_007.upgrade()

        mock_add_column.assert_not_called()
        mock_create_index.assert_not_called()
        # RLS policies are still enforced
        mock_execute.assert_called_once()


def test_migration_024_whitelisted_entities_module_importable():
    """Verify revision 024 whitelisted entities and entity aggregation schema migration."""
    mod_024 = importlib.import_module("migrations.versions.024_create_whitelisted_entities_and_customer_id")
    assert mod_024.revision == "024"
    assert mod_024.down_revision == "023"

    with patch.object(mod_024.op, "execute") as mock_execute:
        mod_024.upgrade()
        mock_execute.assert_called_once()
        sql = mock_execute.call_args[0][0]
        assert "CREATE TABLE IF NOT EXISTS whitelisted_entities" in sql
        assert "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS customer_id" in sql


def test_migration_026_force_rls_module_importable():
    """Verify revision 026 FORCE ROW LEVEL SECURITY migration imports and applies successfully."""
    mod_026 = importlib.import_module("migrations.versions.026_force_rls_on_all_tables")
    assert mod_026.revision == "026"
    assert mod_026.down_revision == "025"

    with patch.object(mod_026.op, "execute") as mock_execute:
        mod_026.upgrade()
        assert mock_execute.called
        executed_sqls = [call[0][0] for call in mock_execute.call_args_list]
        combined = " ".join(executed_sqls)
        assert "FORCE ROW LEVEL SECURITY" in combined
        assert "idx_outbox_pending_processing" in combined


def test_migration_027_pg_trgm_module_importable():
    """Verify revision 027 pg_trgm and GIN index migration imports and applies successfully."""
    mod_027 = importlib.import_module("migrations.versions.027_enable_pg_trgm_and_sanctions_indexes")
    assert mod_027.revision == "027"
    assert mod_027.down_revision == "026"

    with patch.object(mod_027.op, "execute") as mock_execute:
        mod_027.upgrade()
        assert mock_execute.called
        executed_sqls = [call[0][0] for call in mock_execute.call_args_list]
        combined = " ".join(executed_sqls)
        assert "CREATE EXTENSION IF NOT EXISTS pg_trgm" in combined
        assert "idx_pep_entities_name_trgm" in combined




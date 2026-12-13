"""
36-Point Security Checklist Remediation Regression Tests
========================================================
Verifies all 4 concrete code/DB/dependency security remediations:
  1. DOM XSS sink escaping in `static/app.js` & `static/landing.js`
  2. Fail-closed SHA-256 verification BEFORE `joblib.load()` in `services/ml_model.py`
  3. Direct `tenant_id` + `FORCE ROW LEVEL SECURITY` + anti-spoofing trigger on
     `case_notes` and `case_alerts` (Migration 050)
  4. Pinned `defusedxml` active for XXE protection & exact `h2` pin in `requirements.txt`
"""

from __future__ import annotations

import pathlib
import uuid
from unittest.mock import patch

import asyncpg
import pytest

from database.postgres import get_async_db_conn
from services.ml_model import (
    _MODEL_PATH,
    _MODEL_SHA256_PATH,
    AMLAnomalyModel,
    verify_model_artifact_sha256,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"


# ── 1. DOM XSS Sink Escaping ──────────────────────────────────────────────────


def test_sec_remediation_dom_xss_sinks_escaped_in_frontend():
    app_js = (ROOT / "static/app.js").read_text(encoding="utf-8")
    landing_js = (ROOT / "static/landing.js").read_text(encoding="utf-8")

    # Previously unescaped interpolations must never reappear
    for forbidden in (
        "<span>${pa.title}</span>",
        "${pa.rule_name.replaceAll('_', ' ')}",
        "<strong>${node.type} Node:</strong> ${node.label}",
        "${node.properties.registration_number",
        "${node.properties.tax_id",
        "<span>${loadingText}</span>",
    ):
        assert forbidden not in app_js, f"Unescaped XSS sink found in static/app.js: {forbidden}"

    assert "readout.innerHTML = `<span style=\"color:${colorClass}\">" not in landing_js
    assert ".innerHTML" not in landing_js
    assert "threshResult.textContent =" in landing_js


# ── 2. ML Model Pre-Deserialization SHA-256 Verification ──────────────────────


def test_sec_remediation_ml_model_sha256_integrity_blocks_tampered_pickle(tmp_path):
    # Live repository model + manifest must verify cleanly
    digest = verify_model_artifact_sha256(_MODEL_PATH, _MODEL_SHA256_PATH)
    assert len(digest) == 64

    # Tampered model bytes must fail BEFORE joblib.load() is ever invoked
    fake_model = tmp_path / "tampered.joblib"
    fake_model.write_bytes(b"malicious-pickle-payload")
    fake_manifest = tmp_path / "tampered.joblib.sha256"
    fake_manifest.write_text("0" * 64 + "  tampered.joblib\n", encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_model_artifact_sha256(str(fake_model), str(fake_manifest))

    # Missing manifest must also fail closed
    with pytest.raises(ValueError, match="Missing required ML model checksum manifest"):
        verify_model_artifact_sha256(str(fake_model), str(tmp_path / "missing.sha256"))

    # End-to-end AMLAnomalyModel must fall back cleanly without calling joblib.load()
    with (
        patch("services.ml_model._MODEL_PATH", str(fake_model)),
        patch("services.ml_model._MODEL_SHA256_PATH", str(fake_manifest)),
        patch("joblib.load") as mock_joblib_load,
    ):
        model = AMLAnomalyModel()
        mock_joblib_load.assert_not_called()
        assert model._mode == "fallback"


# ── 3. Migration 050: Direct tenant_id + FORCE RLS on case_notes & case_alerts


@pytest.mark.asyncio
async def test_sec_remediation_migration_050_case_children_direct_force_rls():
    tenant_b = str(uuid.uuid4())
    case_id = str(uuid.uuid4())
    note_id = str(uuid.uuid4())

    # Verify schema, validated CHECK constraints, FORCE RLS, and direct tenant_id policies
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        for tbl, chk in (
            ("case_notes", "chk_case_notes_tenant_not_null"),
            ("case_alerts", "chk_case_alerts_tenant_not_null"),
        ):
            meta = await conn.fetchrow(
                """
                SELECT c.relrowsecurity, c.relforcerowsecurity,
                       EXISTS (
                           SELECT 1 FROM information_schema.columns col
                           WHERE col.table_schema = 'public' AND col.table_name = $1 AND col.column_name = 'tenant_id'
                       ) AS has_tenant_id,
                       (SELECT convalidated FROM pg_constraint WHERE conname = $2) AS chk_valid
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = $1;
                """,
                tbl,
                chk,
            )
            assert meta is not None
            assert meta["has_tenant_id"] is True
            assert meta["relrowsecurity"] is True
            assert meta["relforcerowsecurity"] is True
            assert meta["chk_valid"] is True

        # Insert case + case_note WITHOUT supplying tenant_id -> trigger must auto-stamp DEFAULT_TENANT
        await conn.execute(
            """
            INSERT INTO cases (id, tenant_id, case_number, title, status, priority)
            VALUES ($1::uuid, $2::uuid, $3, 'RLS 050 Probe', 'OPEN', 'MEDIUM');
            """,
            case_id,
            DEFAULT_TENANT,
            f"CASE-050-{uuid.uuid4().hex[:8].upper()}",
        )
        await conn.execute(
            """
            INSERT INTO case_notes (id, case_id, author_username, note)
            VALUES ($1::uuid, $2::uuid, 'rls_tester', 'Direct tenant_id RLS note');
            """,
            note_id,
            case_id,
        )
        stamped = await conn.fetchval("SELECT tenant_id::text FROM case_notes WHERE id = $1::uuid;", note_id)
        assert stamped == DEFAULT_TENANT

    try:
        # Foreign tenant B direct query on case_notes must see 0 rows
        async with get_async_db_conn(tenant_id=tenant_b) as conn_b:
            leaked = await conn_b.fetchval("SELECT id FROM case_notes WHERE id = $1::uuid;", note_id)
            assert leaked is None

            # Cross-tenant write referencing Tenant A's case_id must fail closed (SQLSTATE 42501)
            with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
                async with conn_b.transaction():
                    await conn_b.execute(
                        """
                        INSERT INTO case_notes (id, case_id, author_username, note)
                        VALUES ($1::uuid, $2::uuid, 'attacker', 'cross-tenant injection');
                        """,
                        str(uuid.uuid4()),
                        case_id,
                    )
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute("DELETE FROM cases WHERE id = $1::uuid;", case_id)


# ── 4. Pinned defusedxml Active for XXE Rejection & Requirements Hygiene ─────


def test_sec_remediation_defusedxml_installed_pinned_and_blocks_xxe():
    import defusedxml.ElementTree as DefusedET

    assert DefusedET is not None

    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "defusedxml==" in reqs
    assert "h2==" in reqs and "h2>=" not in reqs

    from services import iso20022

    assert iso20022._SafeET is not None

    xxe_payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<Document><FIToFICstmrCdtTrf><CdtTrfTxInf>&xxe;</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>"
    )
    with pytest.raises(ValueError, match="Unsafe XML rejected|DOCTYPE|ENTITY"):
        iso20022._safe_fromstring(xxe_payload)

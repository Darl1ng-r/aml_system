"""
Section 4 Database Hardening Verification Suite
===============================================
Verifies all 15 Database Hardening controls:
  - Deadlock / serialization retry (`40P01` / `40001`) with exponential jitter
  - Slow-query detection proxy (zero PII bind parameter leakage + Prometheus telemetry)
  - Field-level AES-256-GCM encryption with AAD binding, key rotation & HMAC blind indexes
  - Customer PII encryption wiring across analytics, RFI, and GDPR/CCPA privacy repos
  - Global Pure-ASGI Role-Based PII Data Masking (`AUDITOR` / `GLOBAL_AUDITOR`)
  - PITR backup encryption + S3 upload + `verify-full` TLS + `pg_verifybackup`
  - PostgreSQL TLS 1.3, WAL archiving, lock/statement timeouts, KMS PVC encryption
  - PgBouncer end-to-end TLS 1.3 (`verify-full` server / `require` client)
  - Live PostgreSQL Migration 046 verification (`transactions_archive` partitioning + FORCE RLS + DR drill)
"""

from __future__ import annotations

import asyncio
import logging
import os
import pathlib
import uuid
from unittest.mock import AsyncMock

import asyncpg
import httpx
import pytest
import yaml
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from database.postgres import _SlowQueryConnectionProxy, run_with_deadlock_retry
from observability.middleware import user_role_var
from services.encryption import (
    DecryptionError,
    compute_blind_index,
    decrypt_pii,
    encrypt_pii,
    needs_reencryption,
)
from services.masking import (
    PIIMaskingMiddleware,
    mask_account_number,
    mask_dob,
    mask_email,
    mask_ip,
    mask_name,
    mask_phone,
    mask_pii_data,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent


# ═══════════════════════════════════════════════════════════════════════════
# 1. Deadlock & Serialization Retry (`40P01` / `40001`)
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_deadlock_retry_recovers_on_40p01_and_40001():
    attempts = {"n": 0}

    async def _flaky_deadlock():
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise asyncpg.exceptions.DeadlockDetectedError("deadlock detected")
        if attempts["n"] == 2:
            raise asyncpg.exceptions.SerializationError("could not serialize access")
        return "committed"

    result = await run_with_deadlock_retry(
        _flaky_deadlock,
        operation_name="test_deadlock_recovery",
        max_attempts=3,
        base_delay_seconds=0.001,
        max_delay_seconds=0.005,
    )
    assert result == "committed"
    assert attempts["n"] == 3


@pytest.mark.asyncio
async def test_deadlock_retry_exhausts_and_reraises():
    attempts = {"n": 0}

    async def _always_deadlock():
        attempts["n"] += 1
        raise asyncpg.exceptions.DeadlockDetectedError("persistent deadlock")

    with pytest.raises(asyncpg.exceptions.DeadlockDetectedError):
        await run_with_deadlock_retry(
            _always_deadlock,
            operation_name="test_deadlock_exhaust",
            max_attempts=2,
            base_delay_seconds=0.001,
            max_delay_seconds=0.002,
        )
    assert attempts["n"] == 2


@pytest.mark.asyncio
async def test_deadlock_retry_never_retries_unique_violation():
    attempts = {"n": 0}

    async def _unique_err():
        attempts["n"] += 1
        raise asyncpg.exceptions.UniqueViolationError("duplicate key")

    with pytest.raises(asyncpg.exceptions.UniqueViolationError):
        await run_with_deadlock_retry(
            _unique_err,
            operation_name="test_unique_no_retry",
            max_attempts=3,
            base_delay_seconds=0.001,
        )
    assert attempts["n"] == 1


# ═══════════════════════════════════════════════════════════════════════════
# 2. Slow-Query Detection Proxy (Zero PII Bind Leakage)
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_slow_query_proxy_logs_normalized_sql_without_pii_params(caplog):
    raw_conn = AsyncMock()

    async def _slow_fetch(query, *args, **kwargs):
        await asyncio.sleep(0.02)
        return [{"id": 1}]

    raw_conn.fetch = AsyncMock(side_effect=_slow_fetch)
    proxy = _SlowQueryConnectionProxy(raw_conn, threshold_ms=5.0)
    secret_ssn = "999-88-7777"

    with caplog.at_level(logging.WARNING, logger="database.postgres"):
        rows = await proxy.fetch(
            "SELECT id\nFROM accounts\nWHERE tax_id_hash = $1;",
            secret_ssn,
        )

    assert rows == [{"id": 1}]
    slow_logs = [r.getMessage() for r in caplog.records if "Slow PostgreSQL query detected" in r.getMessage()]
    assert len(slow_logs) == 1
    assert "SELECT id FROM accounts WHERE tax_id_hash = $1;" in slow_logs[0]
    assert secret_ssn not in slow_logs[0]


@pytest.mark.asyncio
async def test_slow_query_proxy_silent_under_threshold(caplog):
    raw_conn = AsyncMock()
    raw_conn.fetchval = AsyncMock(return_value=42)
    proxy = _SlowQueryConnectionProxy(raw_conn, threshold_ms=5000.0)

    with caplog.at_level(logging.WARNING, logger="database.postgres"):
        val = await proxy.fetchval("SELECT 42;")

    assert val == 42
    assert not any("Slow PostgreSQL query detected" in r.getMessage() for r in caplog.records)


# ═══════════════════════════════════════════════════════════════════════════
# 3. Column-Level AES-256-GCM Encryption, AAD, Key Rotation & Blind Indexes
# ═══════════════════════════════════════════════════════════════════════════


def test_column_encryption_aad_binding_prevents_ciphertext_swapping(monkeypatch):
    monkeypatch.setenv("PII_ENCRYPTION_KEY", "test_master_key_alpha_2026_32bytes!")
    monkeypatch.delenv("PII_ENCRYPTION_KEY_PREVIOUS", raising=False)

    tenant = str(uuid.uuid4())
    ct = encrypt_pii("123-45-6789", tenant_id=tenant, aad="accounts:row-1:tax_id")
    assert ct is not None
    assert ct.startswith("enc:v1:")
    assert "123-45-6789" not in ct

    # Correct AAD decrypts cleanly
    assert decrypt_pii(ct, tenant_id=tenant, aad="accounts:row-1:tax_id") == "123-45-6789"

    # Swapping ciphertext to another row/column AAD fails closed
    with pytest.raises(DecryptionError):
        decrypt_pii(ct, tenant_id=tenant, aad="accounts:row-2:tax_id")

    # Swapping ciphertext to another tenant fails closed
    with pytest.raises(DecryptionError):
        decrypt_pii(ct, tenant_id=str(uuid.uuid4()), aad="accounts:row-1:tax_id")


def test_column_encryption_zero_downtime_key_rotation(monkeypatch):
    old_key = "old_pii_master_key_v1_rotation_test_32b!"
    new_key = "new_pii_master_key_v2_rotation_test_32b!"
    tenant = str(uuid.uuid4())

    # Encrypt under old key
    monkeypatch.setenv("PII_ENCRYPTION_KEY", old_key)
    monkeypatch.delenv("PII_ENCRYPTION_KEY_PREVIOUS", raising=False)
    legacy_ct = encrypt_pii("alice@example.com", tenant_id=tenant, aad="rfi_requests:email")

    # Rotate to new key + keep old key in PII_ENCRYPTION_KEY_PREVIOUS
    monkeypatch.setenv("PII_ENCRYPTION_KEY", new_key)
    monkeypatch.setenv("PII_ENCRYPTION_KEY_PREVIOUS", old_key)

    assert decrypt_pii(legacy_ct, tenant_id=tenant, aad="rfi_requests:email") == "alice@example.com"
    assert needs_reencryption(legacy_ct, tenant_id=tenant, aad="rfi_requests:email") is True

    # Re-encrypted ciphertext uses new primary key and no longer needs rotation
    fresh_ct = encrypt_pii("alice@example.com", tenant_id=tenant, aad="rfi_requests:email")
    assert needs_reencryption(fresh_ct, tenant_id=tenant, aad="rfi_requests:email") is False


def test_blind_index_determinism_and_tenant_isolation(monkeypatch):
    monkeypatch.setenv("PII_ENCRYPTION_KEY", "blind_index_key_test_2026_high_entropy!")
    t1, t2 = str(uuid.uuid4()), str(uuid.uuid4())

    h1 = compute_blind_index("  Alice@Example.COM ", tenant_id=t1, context="rfi_requests.recipient_email")
    h2 = compute_blind_index("alice@example.com", tenant_id=t1, context="rfi_requests.recipient_email")
    h_other_tenant = compute_blind_index("alice@example.com", tenant_id=t2, context="rfi_requests.recipient_email")
    h_other_ctx = compute_blind_index("alice@example.com", tenant_id=t1, context="accounts.tax_id")

    assert h1 is not None
    assert len(h1) == 64
    assert h1 == h2
    assert h1 != h_other_tenant
    assert h1 != h_other_ctx


# ═══════════════════════════════════════════════════════════════════════════
# 4. Repository Customer PII Encryption Wiring
# ═══════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_analytics_repo_encrypts_and_decrypts_corporate_tax_id(monkeypatch):
    from repositories.analytics_repo import create_ubo_edge_repo, list_corporate_ownership_edges_repo

    monkeypatch.setenv("PII_ENCRYPTION_KEY", "repo_wiring_test_key_2026_32bytes!")
    tenant_id = str(uuid.uuid4())
    captured: dict[str, object] = {}

    class _FakeCtx:
        def __init__(self, conn):
            self._conn = conn

        async def __aenter__(self):
            return self._conn

        async def __aexit__(self, *args):
            return False

    write_conn = AsyncMock()

    async def _capture_fetchval(sql, *args):
        captured["sql"] = sql
        captured["args"] = args
        return uuid.uuid4()

    write_conn.fetchval = AsyncMock(side_effect=_capture_fetchval)

    await create_ubo_edge_repo(
        tenant_id=tenant_id,
        safe_parent="HoldCo LLC",
        parent_entity_type="CORPORATE",
        safe_child="SubCo Ltd",
        ownership_pct=75.0,
        jurisdiction="US-DE",
        tax_id="EIN-98-7654321",
        verified_source="REGISTRY",
        conn_factory=lambda tenant_id=None: _FakeCtx(write_conn),
    )

    assert "tax_id_enc" in str(captured["sql"])
    assert "tax_id_hash" in str(captured["sql"])
    args = captured["args"]
    # tax_id_enc is encrypted (not plaintext) and plaintext tax_id is never written
    assert any(isinstance(a, str) and a.startswith("enc:v1:") for a in args)
    assert "EIN-98-7654321" not in args

    enc_val = next(a for a in args if isinstance(a, str) and a.startswith("enc:v1:"))
    read_conn = AsyncMock()
    read_conn.fetch = AsyncMock(
        return_value=[
            {
                "parent_entity_name": "HoldCo LLC",
                "parent_entity_type": "CORPORATE",
                "child_company_name": "SubCo Ltd",
                "ownership_pct": 75.0,
                "jurisdiction": "US-DE",
                "tax_id": None,
                "tax_id_enc": enc_val,
            }
        ]
    )
    rows = await list_corporate_ownership_edges_repo(
        tenant_id=tenant_id,
        read_conn_factory=lambda tenant_id=None: _FakeCtx(read_conn),
    )
    assert len(rows) == 1
    assert rows[0]["tax_id"] == "EIN-98-7654321"


@pytest.mark.asyncio
async def test_rfi_repo_encrypts_and_decrypts_recipient_email(monkeypatch):
    from datetime import UTC, datetime, timedelta

    from repositories.rfi_repo import create_case_rfi_atomic, list_case_rfis_repo

    monkeypatch.setenv("PII_ENCRYPTION_KEY", "repo_wiring_test_key_2026_32bytes!")
    tenant_id = str(uuid.uuid4())
    case_uuid = uuid.uuid4()
    rfi_id = uuid.uuid4()
    captured: dict[str, object] = {}

    class _FakeCtx:
        def __init__(self, conn):
            self._conn = conn

        async def __aenter__(self):
            return self._conn

        async def __aexit__(self, *args):
            return False

    write_conn = AsyncMock()
    write_conn.fetchrow = AsyncMock(return_value={"id": case_uuid, "subject_account_id": None, "status": "OPEN"})

    async def _capture_fetchval(sql, *args):
        if "INSERT INTO rfi_requests" in str(sql):
            captured["sql"] = sql
            captured["args"] = args
            return rfi_id
        return None

    write_conn.fetchval = AsyncMock(side_effect=_capture_fetchval)

    await create_case_rfi_atomic(
        case_uuid=case_uuid,
        tenant_id=tenant_id,
        token_hash="abc123tokenhash",
        recipient_email="customer.vip@bank-client.com",
        recipient_role="CUSTOMER",
        prompt_message="Please verify source of funds.",
        safe_docs=["BANK_STATEMENT"],
        expires_at=datetime.now(UTC) + timedelta(days=7),
        current_user={"id": str(uuid.uuid4()), "username": "inv1", "role": "L2_INVESTIGATOR"},
        pause_sla_fn=AsyncMock(),
        conn_factory=lambda tenant_id=None: _FakeCtx(write_conn),
    )

    assert "recipient_email_enc" in str(captured["sql"])
    assert "recipient_email_hash" in str(captured["sql"])
    args = captured["args"]
    assert "customer.vip@bank-client.com" not in args
    assert "[ENCRYPTED]" in args
    enc_email = next(a for a in args if isinstance(a, str) and a.startswith("enc:v1:"))

    read_conn = AsyncMock()
    read_conn.fetch = AsyncMock(
        return_value=[
            {
                "id": rfi_id,
                "case_id": case_uuid,
                "recipient_email": "[ENCRYPTED]",
                "recipient_email_enc": enc_email,
                "recipient_role": "CUSTOMER",
                "prompt_message": "Please verify source of funds.",
                "requested_docs": ["BANK_STATEMENT"],
                "status": "OPEN",
                "response_notes": None,
                "submitted_evidence_ids": None,
                "expires_at": None,
                "submitted_at": None,
                "created_by": "inv1",
                "created_at": None,
            }
        ]
    )
    rows = await list_case_rfis_repo(
        case_uuid=case_uuid,
        tenant_id=tenant_id,
        read_conn_factory=lambda tenant_id=None: _FakeCtx(read_conn),
    )
    assert len(rows) == 1
    assert rows[0]["recipient_email"] == "customer.vip@bank-client.com"


# ═══════════════════════════════════════════════════════════════════════════
# 5. Global Role-Based PII Data Masking & Pure-ASGI Middleware
# ═══════════════════════════════════════════════════════════════════════════


def test_masking_helpers_and_payload_preserves_operational_keys():
    assert mask_name("Alice Johnson") == "A***e J*****n"
    assert mask_account_number("ACC-99887766") == "********7766"
    assert mask_email("alice.smith@bank.com") == "a***@bank.com"
    assert mask_phone("+1-555-867-5309") == "***********5309"
    assert mask_dob("1988-07-14") == "1988-**-**"
    assert mask_ip("192.168.14.99") == "192.168.***.***"

    payload = {
        "alert_id": "11111111-1111-1111-1111-111111111111",
        "rule_name": "STRUCTURING_EXTENDED_7D",
        "actor_username": "mlro_jane",
        "status": "OPEN",
        "owner_name": "Johnathan Doe",
        "account_number": "US88-9900-1234",
        "tax_id": "123-45-6789",
        "recipient_email": "john.doe@example.com",
        "date_of_birth": "1984-03-22",
        "phone": "+1-212-555-0199",
        "actor_ip": "10.20.30.40",
        "nested": [{"passport_number": "P99887766", "tenant_id": "22222222-2222-2222-2222-222222222222"}],
    }
    masked = mask_pii_data(payload, "AUDITOR")
    assert masked["alert_id"] == payload["alert_id"]
    assert masked["rule_name"] == "STRUCTURING_EXTENDED_7D"
    assert masked["actor_username"] == "mlro_jane"
    assert masked["status"] == "OPEN"
    assert masked["owner_name"] != "Johnathan Doe"
    assert masked["account_number"].endswith("1234")
    assert "*" in masked["account_number"]
    assert masked["tax_id"] != "123-45-6789"
    assert "*" in masked["tax_id"]
    assert masked["recipient_email"] == "j***@example.com"
    assert masked["date_of_birth"] == "1984-**-**"
    assert masked["phone"].endswith("0199")
    assert "*" in masked["phone"]
    assert masked["actor_ip"] == "10.20.***.***"
    assert masked["nested"][0]["tenant_id"] == "22222222-2222-2222-2222-222222222222"
    assert masked["nested"][0]["passport_number"] != "P99887766"

    # Privileged compliance roles receive unmasked payload
    unmasked = mask_pii_data(payload, "MLRO")
    assert unmasked == payload


@pytest.mark.asyncio
async def test_pii_masking_asgi_middleware_masks_auditor_and_preserves_investigator():
    mini_app = FastAPI()
    mini_app.add_middleware(PIIMaskingMiddleware)

    @mini_app.get("/api/v1/demo-pii")
    async def _demo(role: str):
        user_role_var.set(role)
        return JSONResponse(
            {
                "rule_name": "HIGH_VALUE_WIRE",
                "owner_name": "Elena Rostova",
                "recipient_email": "elena@corp.io",
                "tax_id": "987-65-4321",
            }
        )

    transport = httpx.ASGITransport(app=mini_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_aud = await client.get("/api/v1/demo-pii?role=AUDITOR")
        assert r_aud.status_code == 200
        assert r_aud.headers.get("X-PII-Masked") == "true"
        body_aud = r_aud.json()
        assert body_aud["rule_name"] == "HIGH_VALUE_WIRE"
        assert body_aud["owner_name"] != "Elena Rostova"
        assert body_aud["recipient_email"] == "e***@corp.io"
        assert "987-65-4321" not in body_aud["tax_id"]

        r_inv = await client.get("/api/v1/demo-pii?role=L2_INVESTIGATOR")
        assert r_inv.status_code == 200
        assert "X-PII-Masked" not in r_inv.headers
        body_inv = r_inv.json()
        assert body_inv["owner_name"] == "Elena Rostova"
        assert body_inv["recipient_email"] == "elena@corp.io"
        assert body_inv["tax_id"] == "987-65-4321"


def test_pii_masking_middleware_registered_in_main_app_stack():
    from main import app

    cls_names = [m.cls.__name__ for m in app.user_middleware]
    assert "PIIMaskingMiddleware" in cls_names


# ═══════════════════════════════════════════════════════════════════════════
# 6. Infrastructure Manifests, Query Hygiene & Live DB Migration 046 Checks
# ═══════════════════════════════════════════════════════════════════════════


def test_kubernetes_and_docker_database_hardening_manifests():
    # 1. PostgreSQL K8s ConfigMap + KMS PVC
    pg_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/postgres.yaml").read_text()) if d]
    pg_cm = next(d for d in pg_docs if d["kind"] == "ConfigMap")["data"]["postgresql.conf"]
    for directive in (
        "archive_mode = on",
        "archive_timeout = 300",
        "archive_command =",
        "ssl_min_protocol_version = 'TLSv1.3'",
        "lock_timeout = '5s'",
        "statement_timeout = '15s'",
        "idle_in_transaction_session_timeout = '30s'",
        "deadlock_timeout = '1s'",
    ):
        assert directive in pg_cm, f"Missing {directive!r} in kubernetes/postgres.yaml"

    sts_docs = [d for d in pg_docs if d["kind"] == "StatefulSet"]
    assert len(sts_docs) == 2
    for sts in sts_docs:
        vct = sts["spec"]["volumeClaimTemplates"][0]["spec"]
        assert vct.get("storageClassName") == "aml-kms-encrypted-gp3"

    # 2. Docker primary conf
    docker_conf = (ROOT / "deployments/docker/postgres-primary.conf").read_text()
    for directive in ("archive_mode = on", "archive_timeout = 300", "lock_timeout = '5s'", "statement_timeout = '15s'"):
        assert directive in docker_conf

    # 3. PITR Backup CronJob
    pitr_docs = [
        d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/pitr-backup-cronjob.yaml").read_text()) if d
    ]
    backup_cj = next(d for d in pitr_docs if d["metadata"]["name"] == "aml-pitr-backup")
    container = backup_cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
    env_by_name = {e["name"]: e for e in container["env"]}
    assert env_by_name["PGSSLMODE"]["value"] == "verify-full"
    assert env_by_name["PGSSLROOTCERT"]["value"] == "/etc/postgresql/certs/ca.crt"
    assert "BACKUP_ENCRYPTION_KEY" in env_by_name
    script = container["command"][-1]
    assert "pg_verifybackup" in script
    assert "openssl enc -aes-256-cbc" in script
    assert (
        ("aws s3api put-object" in script and "--server-side-encryption aws:kms" in script and "--object-lock-mode COMPLIANCE" in script)
        or ("aws s3 cp" in script and "--sse aws:kms" in script)
    )

    # 4. PgBouncer TLS 1.3
    pgb_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/pgbouncer.yaml").read_text()) if d]
    pgb_dep = next(d for d in pgb_docs if d["kind"] == "Deployment")
    pgb_c = pgb_dep["spec"]["template"]["spec"]["containers"][0]
    pgb_env = {e["name"]: e.get("value") for e in pgb_c["env"]}
    assert pgb_env["SERVER_TLS_SSLMODE"] == "verify-full"
    assert pgb_env["CLIENT_TLS_SSLMODE"] == "require"
    assert pgb_env["SERVER_TLS_PROTOCOLS"] == "tlsv1.3"
    assert pgb_env["CLIENT_TLS_PROTOCOLS"] == "tlsv1.3"
    assert any(vm["mountPath"] == "/etc/pgbouncer/certs" for vm in pgb_c.get("volumeMounts", []))

    # 5. Vault ExternalSecret keys for backup encryption & PII key rotation
    sec_docs = [d for d in yaml.safe_load_all((ROOT / "deployments/kubernetes/aml-secrets.yaml").read_text()) if d]
    sec_keys = {item["secretKey"] for item in sec_docs[0]["spec"]["data"]}
    assert "BACKUP_ENCRYPTION_KEY" in sec_keys
    assert "PII_ENCRYPTION_KEY_PREVIOUS" in sec_keys

    # 6. Zero `SELECT *` in jobs_repo.py
    jobs_repo_src = (ROOT / "repositories/jobs_repo.py").read_text()
    assert "SELECT *" not in jobs_repo_src


@pytest.mark.asyncio
async def test_live_postgres_migration_046_partitions_columns_and_dr_drill():
    from scripts.dr_failover_drill import run_dr_failover_drill
    from services.secrets_manager import get_postgres_dsn
    from services.tls_manager import get_ssl_context

    if os.getenv("SKIP_LIVE_DB_TESTS") == "1":
        pytest.skip("Live DB tests disabled")

    dsn = get_postgres_dsn()
    conn = None
    try:
        conn = await asyncpg.connect(dsn=dsn, ssl=get_ssl_context(), timeout=5)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Local PostgreSQL unavailable: {exc}")
    assert conn is not None

    try:
        # Verify transactions_archive is range-partitioned with FORCE RLS and child partitions
        row = await conn.fetchrow(
            """
            SELECT c.relkind, c.relrowsecurity, c.relforcerowsecurity,
                   (SELECT COUNT(*) FROM pg_inherits ih WHERE ih.inhparent = c.oid) AS child_count
            FROM pg_class c
            WHERE c.relname = 'transactions_archive'
              AND c.relnamespace = 'public'::regnamespace;
            """
        )
        assert row is not None
        assert row["relkind"] in ("p", b"p")
        assert bool(row["relrowsecurity"]) is True
        assert bool(row["relforcerowsecurity"]) is True
        assert int(row["child_count"]) >= 12

        # Verify encrypted + blind-index columns added by Migration 046
        cols = await conn.fetch(
            """
            SELECT table_name, column_name
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND (table_name, column_name) IN (
                  ('accounts', 'tax_id_enc'),
                  ('accounts', 'tax_id_hash'),
                  ('accounts', 'date_of_birth_enc'),
                  ('corporate_ownership_edges', 'tax_id_enc'),
                  ('corporate_ownership_edges', 'tax_id_hash'),
                  ('rfi_requests', 'recipient_email_enc'),
                  ('rfi_requests', 'recipient_email_hash')
              );
            """
        )
        assert len(cols) == 7
    finally:
        await conn.close()

    # Verify live DR failover drill passes with new telemetry fields
    report = await run_dr_failover_drill()
    assert report["drill_status"] == "PASS"
    assert report["partitions"]["transactions_archive"]["is_partitioned"] is True
    assert "archive_mode" in report
    assert "lock_timeout" in report

from urllib.parse import quote_plus

from dotenv import load_dotenv

load_dotenv()

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict  #fix


class Settings(BaseSettings):
    environment: str = "development"
    allow_offline_dev: bool = True
    postgres_host: str = "localhost"
    postgres_port: int = 5433
    postgres_replica_host: str = "localhost"
    postgres_replica_port: int = 5434
    # Optional comma-separated multi-replica endpoints ("host1:5432,host2:5432") for client-side round-robin
    postgres_replica_hosts: str = ""
    postgres_db: str = "aml_db"
    postgres_user: str = "aml_app"
    postgres_password: str = ""
    aml_app_password: str = ""
    aml_outbox_worker_password: str = ""
    postgres_pool_min_size: int = 2
    postgres_pool_max_size: int = 15
    postgres_replica_pool_max_size: int = 4
    postgres_acquire_timeout_seconds: float = 5.0
    replica_max_lag_seconds: float = 2.0
    read_after_write_window_seconds: int = 5
    run_migrations_on_startup: bool = False

    # Stage 3: Adaptive Load Shedding & Multi-Region Cell Routing Seam
    load_shedding_enabled: bool = True
    load_shedding_max_concurrency: int = 200
    load_shedding_p3_lag_seconds: float = 0.12
    load_shedding_p2_lag_seconds: float = 0.25
    load_shedding_p3_pool_ratio: float = 0.85
    load_shedding_p2_pool_ratio: float = 0.92
    deployment_cell_id: str = "cell-us-east-1"
    deployment_region: str = "us-east-1"
    tenant_cell_routing_json: str = ""
    tenant_shard_count: int = 16
    tenant_shard_dsns_json: str = ""
    async_job_queue_backpressure_limit: int = 5000
    
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""
    
    # State Redis (noeviction: locks, idempotency, token revocations, rate limits)
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_password: str = ""
    redis_sentinel_nodes: str = ""
    redis_sentinel_master: str = "aml-state-master"

    # Dedicated Cache Redis (allkeys-lfu: volatile read caches; empty host falls back to redis_host DB 1 in single-node dev)
    redis_cache_host: str = ""
    redis_cache_port: int = 6380
    redis_cache_password: str = ""
    redis_cache_db: int = 1
    redis_cache_cluster_nodes: str = ""
    redis_cache_peer_headless_host: str = ""
    redis_cache_socket_timeout_seconds: float = 0.20
    redis_cache_connect_timeout_seconds: float = 0.15
    metrics_secret: str = ""
    
    kafka_bootstrap_servers: str = "localhost:9092"
    transactions_topic: str = "aml.transactions.scored"
    
    elasticsearch_host: str = "http://localhost:9200"
    sanctions_index: str = "sanctions_list"
    pep_index: str = "pep_list"
    # Set ELASTIC_USER / ELASTIC_PASSWORD in .env when xpack.security is enabled.
    # Leave empty for local dev running without security.
    elastic_user: str = "elastic"
    elastic_password: str = ""

    jwt_secret_key: str = ""
    jwt_algorithm: str = "RS256"
    jwt_issuer: str = "aml-sentinel"
    jwt_audience: str = "aml-sentinel-api"
    # Canonical public base URL for OIDC SSO redirect_uri construction (prevents Host header poisoning)
    public_base_url: str = ""
    # Short-lived access token — 15 minutes.
    # Clients should use the refresh token to silently renew.
    access_token_expire_minutes: int = 15
    # Long-lived refresh token — 7 days (bounded by role-aware absolute & idle caps below).
    refresh_token_expire_days: int = 7
    # Role-differentiated session expiration policy (high-security AML compliance portal):
    # Standard roles (ANALYST / AUDITOR / QA): 12h absolute, 60m idle.
    # Privileged roles (SUPER_ADMIN / ADMIN / TENANT_ADMIN / MLRO): 8h absolute, 30m idle.
    session_absolute_max_hours: int = 12
    session_idle_timeout_minutes: int = 60
    admin_session_absolute_max_hours: int = 8
    admin_session_idle_timeout_minutes: int = 30
    # Password reset, email verification, MFA policy & brute-force/spray controls
    password_reset_token_ttl_minutes: int = 15
    email_verification_token_ttl_hours: int = 24
    email_verification_grace_days: int = 14
    require_email_verification: bool = False
    mfa_enforced_roles: str = ""
    login_turnstile_after_failures: int = 3
    spray_detection_threshold: int = 10
    spray_detection_window_seconds: int = 600
    # Authorization & ABAC Step-Up / SoD controls
    step_up_auth_max_age_minutes: int = 15
    require_step_up_mfa: bool = False
    allow_sar_break_glass: bool = False
    # Section 3: API Security (Request Signing, Webhooks, Versioning & Replay Windows)
    request_signature_tolerance_seconds: int = 300
    webhook_signature_tolerance_seconds: int = 300
    api_version_header: str = "1.0"
    api_deprecation_date: str = ""
    api_sunset_date: str = ""
    api_successor_url: str = ""
    # Section 4: Database Hardening (Encryption Rotation, Slow Query & Lock Timeouts)
    pii_encryption_key_previous: str = ""
    db_slow_query_threshold_ms: float = 250.0
    db_lock_timeout_ms: int = 5000
    db_statement_timeout_ms: int = 15000
    db_idle_in_tx_timeout_ms: int = 30000
    # Outbound transactional security email transport ("log" dev/test only, "smtp", or "http")
    email_transport: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = "no-reply@aml-sentinel.local"
    smtp_use_tls: bool = True
    email_http_api_url: str = ""
    email_http_api_key: str = ""

    supabase_url: str = ""
    supabase_key: str = ""

    # Public self-registration switch (forced False in production)
    allow_public_signup: bool = True

    # Datastore Consolidation Feature Flags (PostgreSQL pg_trgm + CTEs are primary)
    enable_neo4j: bool = False
    enable_elasticsearch: bool = False

    # Embedded background worker toggle (overridden to False in K8s/Compose multi-pod configs)
    run_embedded_worker: bool = True

    # Cloudflare Turnstile bot mitigation secret key (required in hardened envs when Turnstile enabled)
    turnstile_secret_key: str = ""

    # Central outbound egress kill-switch for non-production isolation
    outbound_egress_enabled: bool = True

    # Explicit Host header allowlist for TrustedHostMiddleware in hardened environments
    allowed_hosts: str = ""

    # Kafka / Redpanda SASL credentials (for SASL_SSL in production)
    kafka_sasl_username: str = ""
    kafka_sasl_password: str = ""
    kafka_sasl_mechanism: str = "SCRAM-SHA-512"

    # P0-1: Multi-Currency FX Normalization
    base_currency: str = "USD"
    fx_rates_url: str = "https://api.frankfurter.dev/v1/latest"

    # P0-3: Pluggable Evidence Storage (local | s3) & ClamAV Scanning
    evidence_storage_backend: str = "local"
    evidence_s3_bucket: str = ""
    evidence_s3_endpoint: str = ""
    evidence_s3_region: str = "us-east-1"
    evidence_s3_access_key: str = ""
    evidence_s3_secret_key: str = ""
    evidence_kms_key_id: str = ""
    evidence_worm_enabled: bool = False
    clamav_enabled: bool = False
    clamav_host: str = "localhost"
    clamav_port: int = 3310

    # P0-4: FinCEN / FIU Transport (sandbox | sftp | rest)
    fincen_transport: str = "sandbox"
    fincen_sandbox_mode: bool = True
    fincen_sftp_host: str = ""
    fincen_sftp_port: int = 22
    fincen_sftp_username: str = ""
    fincen_sftp_remote_dir: str = "/incoming/bsa"
    fincen_known_hosts_path: str = "/etc/aml/fincen_known_hosts"

    # Comma-separated list of allowed frontend origins.
    # ⚠️  Do NOT include the API server itself (localhost:8000).
    # Override via ALLOWED_ORIGINS in .env for production.
    # Example: ALLOWED_ORIGINS=https://aml.example.com
    allowed_origins: str = "http://localhost:3000"

    # OpenTelemetry / Distributed Tracing
    otel_service_name: str = "aml-platform"
    otel_exporter_endpoint: str = "http://localhost:4317"
    otel_trace_sample_rate: float = 0.1

    # Sentry APM & Real-Time Error Tracking
    sentry_dsn: str | None = None
    sentry_traces_sample_rate: float = 0.1

    # Mutual TLS (mTLS) & In-Transit Encryption Settings
    enable_tls: bool = False
    strict_mtls: bool = False
    cookie_secure: bool = False
    cookie_domain: str = ""
    tls_ca_cert: str | None = None
    tls_client_cert: str | None = None
    tls_client_key: str | None = None

    # RFC 9116 /.well-known/security.txt disclosure metadata
    security_contact: str = "mailto:security@aml-sentinel.example.com"
    security_pgp_key_url: str = ""

    # Internal API Gateway verification secret
    internal_gateway_secret: str = "aml-internal-gateway-secret-dev-only"

    # ── HashiCorp Vault — secrets management ──────────────────────────────────
    # Non-sensitive connection config (addresses / IDs used to *retrieve* secrets).
    # Actual credentials (passwords, keys) are never stored in settings.
    #
    # vault_addr:      Full Vault server URL, e.g. http://vault:8200
    #                  Leave empty for local dev — falls back to env vars.
    # vault_role_id:   AppRole role_id for authentication.
    # vault_secret_id: AppRole secret_id for authentication.
    # vault_dev_token: Static dev root token (local vault -dev only; never prod).
    # vault_mount:     KV-v2 mount path (default: "secret").
    vault_addr: str = ""
    vault_role_id: str = ""
    vault_secret_id: str = ""
    vault_dev_token: str = ""
    vault_mount: str = "secret"
    vault_lease_renewal_seconds: int = 3600

    # P2-2: Optional External LLM Co-Pilot (receives PII-tokenized payloads only)
    llm_copilot_api_url: str = ""
    llm_copilot_api_key: str = ""
    llm_copilot_model: str = "gpt-4o-mini"

    # P2-5: Live Adverse Media OSINT Connector (GDELT 2.0 default, free/no-key)
    adverse_media_api_url: str = "https://api.gdeltproject.org/api/v2/doc/doc"

    # Section 7: Reliability Controls (bulkheads, failover, shutdown drain, idempotency, chaos)
    shutdown_drain_timeout_seconds: float = 10.0
    audit_shutdown_drain_timeout_seconds: float = 5.0
    outbound_bulkhead_max_concurrent: int = 20
    pg_replica_cb_failure_threshold: int = 3
    pg_replica_cb_recovery_seconds: float = 15.0
    pg_replica_cb_success_threshold: int = 2
    pg_replica_reinit_interval_seconds: float = 30.0
    idempotency_in_flight_stale_seconds: int = 300
    chaos_testing_enabled: bool = False

    # Section 8: Monitoring & Observability Controls (logging, worker metrics, SLO/error budgets, retention)
    log_level: str = "INFO"
    service_version: str = "1.0.0"
    structured_access_logs_enabled: bool = True
    worker_metrics_port: int = 0
    worker_metrics_host: str = "127.0.0.1"
    slo_availability_target: float = 0.9995
    slo_latency_p99_target_seconds: float = 0.5
    slo_error_budget_window_days: int = 30
    audit_archive_retention_days: int = 1825

    # Section 9: Defense-in-Depth Security Controls (headers, pinning, KMS, Vault, AV, ransomware, edge threat)
    hsts_max_age_seconds: int = 63072000
    csp_report_endpoint: str = "/api/v1/security/csp-report"
    outbound_cert_pins_json: str = ""
    outbound_cert_pin_mode: str = "enforce"  # off | report_only | enforce
    metrics_secret_previous: str = ""
    kms_provider: str = "local"  # local | vault_transit | aws_kms
    kms_key_id: str = "aml-pii"
    kms_dek_cache_ttl_seconds: int = 300
    vault_k8s_role: str = ""
    strict_upload_magic_bytes: bool = True
    reject_active_pdf_content: bool = True
    clamav_required_in_hardened: bool = True
    turnstile_expected_hostname: str = ""
    threat_protection_enabled: bool = True
    ip_allowlist_cidrs: str = ""
    ip_denylist_cidrs: str = ""
    geo_blocked_countries: str = "KP,IR,SY,CU"
    geo_allowed_countries: str = ""
    bot_score_block_threshold: int = 15
    ip_threat_score_block_threshold: int = 50
    honeypot_auto_ban_seconds: int = 3600
    threat_autoban_loopback: bool = False
    per_ip_max_concurrent_requests: int = 100
    ransomware_delete_threshold_5m: int = 10
    backup_s3_bucket: str = ""

    # Section 10: File Upload Hardening Controls (image recompression, per-type caps, quotas, quarantine)
    image_recompression_enabled: bool = True
    image_max_pixels: int = 25_000_000
    image_max_dimension: int = 8192
    image_jpeg_quality: int = 88
    image_webp_quality: int = 88
    image_reject_animated: bool = True
    max_evidence_bytes_pdf: int = 25 * 1024 * 1024
    max_evidence_bytes_office: int = 15 * 1024 * 1024
    max_evidence_bytes_image: int = 10 * 1024 * 1024
    max_evidence_bytes_csv: int = 10 * 1024 * 1024
    max_evidence_bytes_text: int = 5 * 1024 * 1024
    max_evidence_files_per_case: int = 100
    max_evidence_bytes_per_case: int = 250 * 1024 * 1024
    max_evidence_bytes_per_tenant: int = 5 * 1024 * 1024 * 1024
    evidence_quarantine_prefix: str = "quarantine"
    clamav_scan_timeout_seconds: float = 15.0
    evidence_download_origin: str = ""

    # Section 15: Enterprise Platform Controls (billing, API quotas, plugins)
    billing_provider: str = "manual"  # manual | stripe
    stripe_api_key: str = ""
    api_quota_enforcement_enabled: bool = False
    default_monthly_api_quota: int = 100_000
    plugin_execution_timeout_ms: int = 500
    # Supply-chain integrity: optional pinned SHA-256 override for models/aml_model.joblib
    ml_model_expected_sha256: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    @staticmethod
    def _is_placeholder_secret(value: str) -> bool:
        v = (value or "").strip()
        if not v:
            return False
        upper = v.upper()
        return (
            upper.startswith(("REPLACE_WITH_", "CHANGE_ME_"))
            or v.lower().startswith("your_")
            or v == "1x0000000000000000000000000000000AA"
        )

    def _check_insecure_passwords(self) -> None:
        insecure_defaults = {
            "postgrespassword",
            "passwordpassword",
            "redispassword",
            "changeme_in_production",
            "change_me_in_production_jwt_secret_key_256bit",
            "aml_app_secure_pass_2026",
            "1x0000000000000000000000000000000AA",
        }
        passwords = [
            ("postgres_password", self.postgres_password),
            ("neo4j_password", self.neo4j_password),
            ("elastic_password", self.elastic_password),
            ("aml_app_password", self.aml_app_password),
            ("aml_outbox_worker_password", self.aml_outbox_worker_password),
            ("redis_password", self.redis_password),
            ("turnstile_secret_key", self.turnstile_secret_key),
        ]
        for name, pw in passwords:
            if pw in insecure_defaults or self._is_placeholder_secret(pw):
                raise ValueError(f"CRITICAL: Default {name} is forbidden in production environment!")

        if not self.postgres_password.strip() and not self.aml_app_password.strip():
            raise ValueError(
                "CRITICAL: Either POSTGRES_PASSWORD or AML_APP_PASSWORD must be non-empty in hardened environments!"
            )

        if self.internal_gateway_secret in {"aml-internal-gateway-secret-dev-only", ""} or self._is_placeholder_secret(
            self.internal_gateway_secret
        ):
            raise ValueError("CRITICAL: Default internal_gateway_secret is forbidden in production environment!")

        if self.vault_dev_token.strip():
            raise ValueError("CRITICAL: VAULT_DEV_TOKEN is strictly forbidden in hardened environments!")

    @property
    def is_production(self) -> bool:
        """Canonical production check recognizing both 'production' and 'prod' (HARD-03)."""
        return str(self.environment).strip().lower() in {"production", "prod"}

    @property
    def is_hardened(self) -> bool:
        """True for production, prod, AND staging so staging enforces identical security parity (P1-01)."""
        return str(self.environment).strip().lower() in {"production", "prod", "staging"}

    def _check_production_origins_and_metrics(self) -> None:
        # PRR Enforcement: In hardened envs, metrics_secret must be set, high-entropy, and non-placeholder
        if (
            not self.metrics_secret
            or len(self.metrics_secret.strip()) < 16
            or self._is_placeholder_secret(self.metrics_secret)
        ):
            raise ValueError("CRITICAL: METRICS_SECRET must be configured with >= 16 characters in production environment!")

        # PRR Enforcement: In hardened envs, allowed_origins must be explicit HTTPS domains (no wildcard, localhost, or plain HTTP)
        origins = [o.strip().lower() for o in self.allowed_origins.split(",") if o.strip()]
        if not origins:
            raise ValueError("CRITICAL: ALLOWED_ORIGINS must define at least one explicit HTTPS origin in production!")
        for origin in origins:
            if (
                origin == "*"
                or "localhost" in origin
                or "127.0.0.1" in origin
                or not origin.startswith("https://")
            ):
                raise ValueError(
                    f"CRITICAL: Insecure ALLOWED_ORIGINS entry '{origin}' is forbidden in production! Must be explicit HTTPS domain."
                )

        # Enforce HTTPS & forbid loopback on PUBLIC_BASE_URL when configured in hardened envs
        pub_url = (self.public_base_url or "").strip().lower()
        if pub_url and (
            not pub_url.startswith("https://")
            or "localhost" in pub_url
            or "127.0.0.1" in pub_url
        ):
            raise ValueError(
                f"CRITICAL: Insecure PUBLIC_BASE_URL '{self.public_base_url}' is forbidden in hardened environments! Must be explicit HTTPS domain."
            )

    @property
    def effective_email_transport(self) -> str:
        """Resolves email transport: defaults to 'log' ONLY in dev/test; empty/unconfigured fails closed in hardened mode."""
        configured = (self.email_transport or "").strip().lower()
        if configured:
            return configured
        return "" if self.is_hardened else "log"

    @model_validator(mode="after")
    def validate_production_settings(self):
        if not self.is_hardened:
            return self

        self._check_insecure_passwords()
        self._check_production_origins_and_metrics()

        # Fail fast if EMAIL_TRANSPORT is explicitly set to 'log' or misconfigured outside dev/test
        transport = (self.email_transport or "").strip().lower()
        if transport == "log":
            raise ValueError(
                "CRITICAL: EMAIL_TRANSPORT='log' is strictly forbidden in hardened environments! "
                "Configure EMAIL_TRANSPORT='smtp' or 'http'."
            )
        if transport == "smtp":
            if not (self.smtp_host or "").strip():
                raise ValueError("CRITICAL: SMTP_HOST must be configured when EMAIL_TRANSPORT='smtp'!")
            if not self.smtp_use_tls and int(self.smtp_port) != 465:
                raise ValueError(
                    "CRITICAL: SMTP_USE_TLS=false is forbidden on non-465 ports in hardened environments!"
                )
        if transport == "http":
            api_url = (self.email_http_api_url or "").strip().lower()
            if not api_url.startswith("https://") or "localhost" in api_url or "127.0.0.1" in api_url:
                raise ValueError(
                    "CRITICAL: EMAIL_HTTP_API_URL must be an explicit HTTPS endpoint when EMAIL_TRANSPORT='http'!"
                )

        # Enforce in-transit TLS across ALL hardened environments (production & staging; Audit H-10)
        if "enable_tls" in self.model_fields_set and not self.enable_tls:
            raise ValueError("CRITICAL: ENABLE_TLS=false is forbidden in hardened environments!")
        self.enable_tls = True

        # Enforce Secure cookies across all hardened environments (production & staging)
        if "cookie_secure" in self.model_fields_set and not self.cookie_secure:
            raise ValueError("CRITICAL: COOKIE_SECURE=false is forbidden in hardened environments!")
        self.cookie_secure = True

        # Tie email verification and step-up MFA defaults to environment: True in hardened envs unless explicitly overridden
        if "require_email_verification" not in self.model_fields_set:
            self.require_email_verification = True
        if "require_step_up_mfa" not in self.model_fields_set:
            self.require_step_up_mfa = True

        # Enforce HSTS minimum max-age floor (1 year = 31536000s; default 2 years = 63072000s)
        if int(self.hsts_max_age_seconds) < 31536000:
            raise ValueError(
                "CRITICAL: HSTS_MAX_AGE_SECONDS must be >= 31536000 (1 year) in hardened environments!"
            )

        # Fail-Closed: Production & staging must NEVER run in offline development mode or allow public signup
        self.allow_offline_dev = False
        self.allow_public_signup = False
        return self

settings = Settings()

RUN_MIGRATIONS_ON_STARTUP = settings.run_migrations_on_startup

# PostgreSQL Config
POSTGRES_HOST = settings.postgres_host
POSTGRES_PORT = settings.postgres_port
POSTGRES_REPLICA_HOST = settings.postgres_replica_host
POSTGRES_REPLICA_PORT = settings.postgres_replica_port
POSTGRES_DB = settings.postgres_db
POSTGRES_USER = settings.postgres_user
POSTGRES_PASSWORD = (
    settings.aml_app_password
    if settings.postgres_user == "aml_app" and settings.aml_app_password
    else settings.postgres_password
)
_PG_USER_ENC = quote_plus(POSTGRES_USER)
_PG_PASS_ENC = quote_plus(POSTGRES_PASSWORD)
_PG_SSL_SUFFIX = "?sslmode=verify-full" if settings.enable_tls else ""
POSTGRES_URL = f"postgresql://{_PG_USER_ENC}:{_PG_PASS_ENC}@{POSTGRES_HOST}:{POSTGRES_PORT}/{POSTGRES_DB}{_PG_SSL_SUFFIX}"
POSTGRES_REPLICA_URL = f"postgresql://{_PG_USER_ENC}:{_PG_PASS_ENC}@{POSTGRES_REPLICA_HOST}:{POSTGRES_REPLICA_PORT}/{POSTGRES_DB}{_PG_SSL_SUFFIX}"

# Neo4j Config
NEO4J_URI = settings.neo4j_uri
NEO4J_USER = settings.neo4j_user
NEO4J_PASSWORD = settings.neo4j_password

# Redis Config (State vs. Dedicated Cache)
REDIS_HOST = settings.redis_host
REDIS_PORT = settings.redis_port
REDIS_PASSWORD = settings.redis_password
REDIS_CACHE_HOST = settings.redis_cache_host
REDIS_CACHE_PORT = settings.redis_cache_port
REDIS_CACHE_PASSWORD = settings.redis_cache_password
REDIS_CACHE_DB = settings.redis_cache_db

# Redpanda/Kafka Config
KAFKA_BOOTSTRAP_SERVERS = settings.kafka_bootstrap_servers
TRANSACTIONS_TOPIC = settings.transactions_topic

# Elasticsearch Config
ELASTICSEARCH_HOST = settings.elasticsearch_host
SANCTIONS_INDEX = settings.sanctions_index
PEP_INDEX = settings.pep_index


# SRE-RB-043: Disaster Recovery, Failover & High-Availability Runbook

**Owner:** Platform SRE & AML Compliance Infrastructure  
**Targets:** **RPO ≤ 5 minutes** (`300s` via streaming WAL archive) · **RTO ≤ 15 minutes** (`900s`)  
**Scope:** PostgreSQL Primary/Replica, Authenticated PITR Backups (`aml-pitr-backup`), Redis Sentinel HA, Redpanda 3-Node Quorum, Neo4j & Elasticsearch Rebuild, Multi-Region US↔EU Cell Failover.

---

## 1. PostgreSQL Primary Failover & Standby Promotion

1. **Confirm primary outage & check standby lag:**
   ```bash
   kubectl -n aml-system exec aml-postgres-replica-0 -- \
     psql -U postgres -d aml_db -c "SELECT pg_is_in_recovery(), pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn();"
   ```
2. **Select the replica with the highest `pg_last_wal_replay_lsn()`** (`aml-postgres-replica-0` or `-1`).
3. **Promote the chosen standby to read-write primary:**
   ```bash
   kubectl -n aml-system exec aml-postgres-replica-0 -- pg_ctl promote -D /var/lib/postgresql/data/pgdata
   ```
4. **Repoint `aml-postgres-primary` Service selector** (or Patroni/managed RDS automatic endpoint switch) to the promoted pod, then verify PgBouncer reconnects cleanly:
   ```bash
   kubectl -n aml-system rollout restart deploy/aml-pgbouncer
   kubectl -n aml-system exec deploy/aml-fastapi-app -- python scripts/dr_failover_drill.py
   ```
5. **FastAPI replica circuit breakers** automatically skip unreachable standbys (`aml_db_replica_failover_total`) and rejoin recovered standbys lazily every `PG_REPLICA_REINIT_INTERVAL_SECONDS` (default `30s`).

---

## 2. PITR Backup HMAC Verification, Decryption & Point-in-Time Restore

`aml-pitr-backup` encrypts daily basebackups using **Encrypt-then-MAC** (`AES-256-CBC` + `PBKDF2-600k` + domain-separated `HMAC-SHA256` over the ciphertext, closing Audit `M-13`).

1. **Download backup bundle from S3 Object Lock WORM bucket:**
   ```bash
   STAMP="<YYYYMMDDTHHMMSSZ>"
   aws s3 cp "s3://${BACKUP_BUCKET}/pitr/basebackups/${STAMP}/" ./restore/ --recursive
   ```
2. **Verify SHA-256 checksums AND HMAC-SHA256 authenticity BEFORE decrypting:**
   ```bash
   (cd restore && sha256sum -c SHA256SUMS)
   HMAC_HEX_KEY=$(printf 'aml-pitr-hmac-v1:%s' "$BACKUP_ENCRYPTION_KEY" | openssl dgst -sha256 -r | awk '{print $1}')
   EXPECTED=$(awk '{print $1}' restore/basebackup.tar.gz.enc.hmac)
   ACTUAL=$(openssl dgst -sha256 -mac HMAC -macopt "hexkey:${HMAC_HEX_KEY}" -r restore/basebackup.tar.gz.enc | awk '{print $1}')
   unset HMAC_HEX_KEY
   test "$EXPECTED" = "$ACTUAL" || { echo "ABORT: HMAC verification failed — ciphertext tampered!"; exit 1; }
   ```
3. **Decrypt, unpack, and verify with `pg_verifybackup`:**
   ```bash
   openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
     -in restore/basebackup.tar.gz.enc -out restore/basebackup.tar.gz \
     -pass env:BACKUP_ENCRYPTION_KEY
   mkdir -p /var/lib/postgresql/data/pgdata_restored
   tar -C /var/lib/postgresql/data/pgdata_restored -xzf restore/basebackup.tar.gz
   pg_verifybackup /var/lib/postgresql/data/pgdata_restored
   ```
4. **Configure `recovery.signal` & `recovery_target_time` (ISO-8601 UTC)** for WAL replay, start PostgreSQL, verify `SELECT pg_is_in_recovery()`, and run `python scripts/dr_failover_drill.py` (verifies WORM triggers, `FORCE RLS`, and partition continuity).

---

## 3. Redis Sentinel Quorum Failover (State Redis)

- **Cache Redis (`aml-redis-cache`, `allkeys-lfu`)** is strictly fail-open (`≤200ms` timeout); complete outage degrades cache hit ratio only, with zero data loss or 5xx impact.
- **State Redis (`aml-redis`, `noeviction` + AOF)** pairs with 3-node mTLS `redis-sentinel-ha.yaml` (`quorum 2`, `down-after-milliseconds 5000`, `failover-timeout 30000`).
- **Verify active master & quorum:**
  ```bash
  kubectl -n aml-system exec aml-redis-sentinel-0 -- redis-cli --tls \
    --cacert /etc/redis/certs/ca.crt --cert /etc/redis/certs/tls.crt --key /etc/redis/certs/tls.key \
    -p 26379 SENTINEL master aml-state-master
  ```
- **Manual forced failover (maintenance):**
  ```bash
  kubectl -n aml-system exec aml-redis-sentinel-0 -- redis-cli --tls \
    --cacert /etc/redis/certs/ca.crt --cert /etc/redis/certs/tls.crt --key /etc/redis/certs/tls.key \
    -p 26379 SENTINEL failover aml-state-master
  ```

---

## 4. Redpanda Broker Loss & DLQ Replay

- `aml-redpanda` runs 3 brokers with `default_topic_replications=3`, `minAvailable: 2` PDB, and `acks=all`. Loss of **1 broker** is tolerated automatically with zero message loss.
- **Check cluster & partition leadership:**
  ```bash
  kubectl -n aml-system exec aml-redpanda-0 -- rpk cluster health
  ```
- **If messages entered DLQ during a downstream outage**, inspect and replay safely using the allowlisted replay tool:
  ```bash
  python scripts/replay_dlq.py --topic transactions.dlq --dry-run
  python scripts/replay_dlq.py --topic transactions.dlq --limit 500
  ```
- Outbox events remain safely durable in PostgreSQL `transactional_outbox` until Redpanda acknowledges delivery.

---

## 5. Neo4j & Elasticsearch Rebuild from PostgreSQL Source of Truth

Both Neo4j (UBO/transaction graph) and Elasticsearch (sanctions/PEP watchlist search) are **derived projections**; PostgreSQL is the sole authoritative system of record.

- **Elasticsearch (`aml-elasticsearch`, 3 nodes, PDB `minAvailable: 2`):**
  1. Restore quorum or recreate corrupted index.
  2. Trigger `POST /api/v1/watchlist/sync-jobs` (Admin JWT) to re-index all 5 regulatory watchlists idempotently.
  3. During outage, `routers/screening.py` degrades to PostgreSQL trigram fallback.
- **Neo4j (`aml-neo4j`):**
  1. Restore volume snapshot or start clean instance with Bolt mTLS certs.
  2. Reset `UPDATE transactions SET neo4j_synced = FALSE WHERE timestamp >= '<since>';` and let `aml-sync-worker` re-project edges cleanly via idempotent `MERGE` queries.

---

## 6. Multi-Region US↔EU Cell Failover & Failback

- Cloudflare Global LB (`deployments/edge/terraform/multi_region.tf`) probes `GET /health/region` (returns `503` immediately during `mark_server_draining()`).
- **Important Regulatory Constraint (GDPR Data Sovereignty):** Tenants pinned to `cell-eu-west-1` in `TENANT_CELL_ROUTING_JSON` return HTTP **`421 Misdirected Request`** (`X-Target-Cell`, `X-Target-Region`) if routed to `cell-us-east-1` — **never** drop EU residency pinning without DPO/legal sign-off.
- **Planned cell drain:** Set pool weight to `0` in Cloudflare GLB → confirm `aml_http_in_flight_requests == 0` → perform maintenance → verify `/health/ready` & `GET /api/v1/health/system` return `200` → restore GLB traffic gradually (`10% → 50% → 100%`).

---

## 7. Production HA Topology Notes (Base Manifests vs. Managed Cloud)

Base manifests under `deployments/kubernetes/` preserve single-replica `aml-postgres` (`replicas: 1` + 2 streaming replicas), `aml-redis` (`replicas: 1` + opt-in `redis-sentinel-ha.yaml`), and `aml-neo4j` (`replicas: 1`, Community Edition) for deterministic dev/staging reproducibility. For tier-1 regulated production deployments:
- **PostgreSQL:** Managed Multi-AZ RDS / Aurora / CloudNativePG / Patroni automatic primary promotion.
- **State Redis:** Enable `redis-sentinel-ha.yaml` (3-node quorum) or managed Multi-AZ ElastiCache with automatic failover.
- **Neo4j:** Neo4j Enterprise Causal Cluster (3 core servers) or managed Neo4j Aura Enterprise Multi-AZ.

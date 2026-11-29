#!/usr/bin/env python3
"""
Pre-Launch Scalability & Performance Verification Gate (Section 2)
==================================================================
Verifies all launch-day scalability, CDN offload, HPA pre-warming, frontend
asset budget, dual-Redis isolation, and PgBouncer/PostgreSQL pool-math
invariants before public traffic cutover.

Usage:
  ./.venv/bin/python scripts/verify_launch_scalability.py
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import settings  # noqa: E402

FAILURES: list[str] = []


def check(condition: bool, message: str) -> None:
    if condition:
        print(f"[PASS] {message}")
    else:
        print(f"[FAIL] {message}")
        FAILURES.append(message)


def _load_yaml_docs(rel_path: str) -> list[dict]:
    with open(ROOT / rel_path, "r", encoding="utf-8") as fh:
        return [d for d in yaml.safe_load_all(fh) if d]


def _env_map(container: dict) -> dict[str, str]:
    return {
        item["name"]: str(item.get("value", ""))
        for item in container.get("env", [])
        if "value" in item
    }


def verify_edge_cdn_policy() -> None:
    policy = _load_yaml_docs("deployments/edge/cloudflare-edge-policy.yaml")[0]
    spec = policy["spec"]
    transport = spec["transport"]
    check(transport.get("http3_enabled") is True, "Edge CDN enables HTTP/3")
    check(transport.get("brotli_compression") is True, "Edge CDN enables Brotli (br) compression")
    check(transport.get("tls_min_version") == "1.3", "Edge CDN enforces TLS 1.3 minimum")
    check(transport.get("authenticated_origin_pulls_mtls") is True, "Edge CDN enforces mTLS origin pulls")
    check(transport.get("origin_shield_enabled") is True, "Edge CDN enables Origin Shield")

    rules = {r["id"]: r for r in spec["cache_rules"]}
    dist_rule = rules.get("immutable-hashed-dist-and-fonts")
    check(
        dist_rule is not None
        and dist_rule.get("action") == "CACHE"
        and dist_rule.get("edge_ttl_seconds") == 31536000
        and "immutable" in dist_rule.get("enforce_response_headers", {}).get("Cache-Control", ""),
        "Edge CDN caches content-hashed /static/dist/* & /static/fonts/* for 1 year (immutable)",
    )
    landing_rule = rules.get("public-landing-edge-offload-anonymous")
    check(
        landing_rule is not None
        and landing_rule.get("action") == "CACHE"
        and landing_rule.get("edge_worker_csp_nonce_rewrite") is True,
        "Edge CDN defines anonymous landing-page cache offload with per-request edge CSP nonce rewrite",
    )
    api_rule = rules.get("bypass-all-api-pii-endpoints")
    check(
        api_rule is not None
        and api_rule.get("action") == "BYPASS_CACHE"
        and api_rule.get("enforce_response_headers", {}).get("CDN-Cache-Control") == "no-store",
        "Edge CDN strictly bypasses cache with CDN-Cache-Control: no-store on /api/*",
    )


def verify_hpa_prewarm_and_load_test() -> None:
    overlay_path = ROOT / "deployments/kubernetes/overlays/launch-peak/kustomization.yaml"
    check(overlay_path.exists(), "Launch-peak Kustomize overlay exists")
    if overlay_path.exists():
        kust = _load_yaml_docs("deployments/kubernetes/overlays/launch-peak/kustomization.yaml")[0]
        resources = kust.get("resources", [])
        check("../prod" in resources, "Launch-peak overlay inherits from ../prod")
        for res in resources:
            check((overlay_path.parent / res).resolve().exists(), f"Launch-peak base resource exists: {res}")

        patches_by_target = {
            (p["target"]["kind"], p["target"]["name"]): yaml.safe_load(p["patch"])
            for p in kust.get("patches", [])
        }
        dep_patch = {op["path"]: op["value"] for op in patches_by_target.get(("Deployment", "aml-fastapi-app"), [])}
        hpa_patch = {
            op["path"]: op["value"]
            for op in patches_by_target.get(("HorizontalPodAutoscaler", "aml-fastapi-hpa"), [])
        }
        check(int(dep_patch.get("/spec/replicas", 0)) >= 6, f"Launch-peak pre-warms Deployment replicas >= 6 ({dep_patch.get('/spec/replicas')})")
        check(int(hpa_patch.get("/spec/minReplicas", 0)) >= 6, f"Launch-peak pre-warms HPA minReplicas >= 6 ({hpa_patch.get('/spec/minReplicas')})")
        check(
            int(hpa_patch.get("/spec/behavior/scaleUp/stabilizationWindowSeconds", 999)) <= 15,
            f"Launch-peak accelerates HPA scaleUp stabilization window <= 15s ({hpa_patch.get('/spec/behavior/scaleUp/stabilizationWindowSeconds')}s)",
        )

    k6_text = (ROOT / "load_test_k6.js").read_text(encoding="utf-8")
    check("'3x_spike'" in k6_text and "p0_unexpected_5xx: ['rate==0']" in k6_text, "load_test_k6.js defines 3x_spike profile with zero P0 5xx SLO")


def verify_frontend_assets_and_fonts() -> None:
    check(not (ROOT / "static/hero_banner.jpg").exists(), "Orphaned static/hero_banner.jpg (788 KB) deleted")
    check(not (ROOT / "static/shield_icon.jpg").exists(), "Orphaned static/shield_icon.jpg (436 KB) deleted")

    lucide_path = ROOT / "static/lucide.min.js"
    lucide_bytes = lucide_path.stat().st_size if lucide_path.exists() else 999_999
    check(lucide_bytes < 25_000, f"Tree-shaken static/lucide.min.js < 25 KB ({lucide_bytes} bytes)")

    manifest_path = ROOT / "static/dist/asset-manifest.json"
    check(manifest_path.exists(), "Minified content-hashed asset manifest static/dist/asset-manifest.json exists")
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assets = manifest.get("assets", {})
        check(len(assets) >= 10, f"Asset manifest tracks >= 10 JS/CSS bundles ({len(assets)} built)")
        check(
            manifest.get("total_min_bytes", 1) < manifest.get("total_raw_bytes", 0),
            f"Minified bundles smaller than raw sources ({manifest.get('total_raw_bytes')} B -> {manifest.get('total_min_bytes')} B)",
        )
        hash_ok = True
        for name, meta in assets.items():
            dist_file = ROOT / "static" / meta["dist"]
            if not dist_file.exists():
                hash_ok = False
                check(False, f"Missing built dist asset for {name}: {meta['dist']}")
                continue
            actual_sha = hashlib.sha256(dist_file.read_bytes()).hexdigest()
            if actual_sha != meta.get("sha256"):
                hash_ok = False
                check(False, f"SHA-256 mismatch for {meta['dist']}")
        check(hash_ok, "All content-hashed static/dist/* bundles match manifest SHA-256 digests")

    required_fonts = [
        "static/fonts/fonts.css",
        "static/fonts/inter-var-latin.woff2",
        "static/fonts/manrope-var-latin.woff2",
        "static/fonts/jetbrains-mono-var-latin.woff2",
    ]
    for rel in required_fonts:
        p = ROOT / rel
        if rel.endswith(".woff2"):
            is_woff2 = p.exists() and p.read_bytes()[:4] == b"wOF2"
            check(is_woff2, f"Self-hosted WOFF2 binary valid: {rel}")
        else:
            ok_css = p.exists() and "font-display: swap" in p.read_text(encoding="utf-8")
            check(ok_css, f"Self-hosted font stylesheet declares font-display: swap: {rel}")

    external_font_html = []
    for html_file in sorted((ROOT / "static").glob("*.html")):
        content = html_file.read_text(encoding="utf-8")
        if "fonts.googleapis.com" in content or "fonts.gstatic.com" in content:
            external_font_html.append(html_file.name)
    check(not external_font_html, f"Zero external Google Fonts links across static/*.html (violations: {external_font_html})")

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    check(
        "AS assets" in dockerfile
        and "build_frontend_assets.mjs" in dockerfile
        and "COPY --from=assets" in dockerfile,
        "Dockerfile runs deterministic multi-stage frontend asset build (zero Node in runtime)",
    )


def verify_dual_redis_isolation() -> None:
    redis_docs = _load_yaml_docs("deployments/kubernetes/redis.yaml")
    state_sts = next(d for d in redis_docs if d["kind"] == "StatefulSet" and d["metadata"]["name"] == "aml-redis")
    cache_dep = next(d for d in redis_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "aml-redis-cache")

    state_cmd = " ".join(state_sts["spec"]["template"]["spec"]["containers"][0]["command"])
    cache_cmd = " ".join(cache_dep["spec"]["template"]["spec"]["containers"][0]["command"])

    check(
        "--maxmemory-policy noeviction" in state_cmd and "--appendonly yes" in state_cmd,
        "State Redis (aml-redis) enforces noeviction + AOF persistence",
    )
    check(
        "--maxmemory-policy allkeys-lfu" in cache_cmd
        and "--appendonly no" in cache_cmd
        and '--save ""' in cache_cmd
        and int(cache_dep["spec"]["replicas"]) >= 2,
        f"Cache Redis (aml-redis-cache) enforces allkeys-lfu + zero persistence + HA replicas ({cache_dep['spec']['replicas']})",
    )

    cfg = _load_yaml_docs("deployments/kubernetes/aml-config.yaml")[0]["data"]
    check(
        cfg.get("REDIS_HOST") == "aml-redis-service"
        and cfg.get("REDIS_CACHE_HOST") == "aml-redis-cache-service"
        and cfg["REDIS_HOST"] != cfg["REDIS_CACHE_HOST"],
        "aml-config isolates State Redis and Cache Redis onto separate K8s services",
    )


def verify_pgbouncer_and_postgres_pool_math() -> None:
    pgb_docs = _load_yaml_docs("deployments/kubernetes/pgbouncer.yaml")
    pgb_dep = next(d for d in pgb_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "aml-pgbouncer")
    pgb_replicas = int(pgb_dep["spec"]["replicas"])
    pgb_env = _env_map(pgb_dep["spec"]["template"]["spec"]["containers"][0])

    pool_mode = pgb_env["POOL_MODE"]
    max_client_conn = int(pgb_env["MAX_CLIENT_CONN"])
    default_pool_size = int(pgb_env["DEFAULT_POOL_SIZE"])
    reserve_pool_size = int(pgb_env["RESERVE_POOL_SIZE"])
    max_prepared = int(pgb_env["MAX_PREPARED_STATEMENTS"])

    pg_docs = _load_yaml_docs("deployments/kubernetes/postgres.yaml")
    pg_cm = next(d for d in pg_docs if d["kind"] == "ConfigMap")["data"]["postgresql.conf"]
    m_max = re.search(r"max_connections\s*=\s*(\d+)", pg_cm)
    check(m_max is not None, "PostgreSQL postgresql.conf explicitly sets max_connections")
    pg_max_conns = int(m_max.group(1)) if m_max else 0

    rep_sts = next(d for d in pg_docs if d["kind"] == "StatefulSet" and d["metadata"]["name"] == "aml-postgres-replica")
    pg_replica_count = int(rep_sts["spec"]["replicas"])

    fastapi_docs = _load_yaml_docs("deployments/kubernetes/fastapi-app.yaml")
    hpa = next(d for d in fastapi_docs if d["kind"] == "HorizontalPodAutoscaler")
    fastapi_max_replicas = int(hpa["spec"]["maxReplicas"])

    cfg = _load_yaml_docs("deployments/kubernetes/aml-config.yaml")[0]["data"]
    web_concurrency = int(cfg.get("WEB_CONCURRENCY", "2"))
    primary_pool_max = int(settings.postgres_pool_max_size)
    replica_pool_max = int(settings.postgres_replica_pool_max_size)

    pgb_backend_max = pgb_replicas * (default_pool_size + reserve_pool_size)
    pgb_client_capacity = pgb_replicas * max_client_conn
    fastapi_max_client_conns = fastapi_max_replicas * web_concurrency * primary_pool_max
    fastapi_max_replica_conns = fastapi_max_replicas * web_concurrency * replica_pool_max
    replica_total_capacity = pg_replica_count * pg_max_conns

    check(
        pool_mode == "transaction" and max_prepared == 0 and cfg.get("PGBOUNCER_ENABLED") == "true",
        "PgBouncer uses transaction pooling with MAX_PREPARED_STATEMENTS=0 & PGBOUNCER_ENABLED=true",
    )
    check(
        pgb_backend_max <= int(pg_max_conns * 0.8),
        f"PgBouncer backend pool math safe: {pgb_replicas} x ({default_pool_size}+{reserve_pool_size}) = "
        f"{pgb_backend_max} <= 80% of PG max_connections ({pg_max_conns})",
    )
    check(
        fastapi_max_client_conns <= pgb_client_capacity,
        f"PgBouncer client capacity covers max HPA FastAPI scale: "
        f"{fastapi_max_replicas} pods x {web_concurrency} workers x {primary_pool_max} = "
        f"{fastapi_max_client_conns} <= {pgb_client_capacity}",
    )
    check(
        fastapi_max_replica_conns <= replica_total_capacity,
        f"Read Replica capacity covers max HPA FastAPI scale: "
        f"{fastapi_max_replicas} pods x {web_concurrency} workers x {replica_pool_max} = "
        f"{fastapi_max_replica_conns} <= {pg_replica_count} x {pg_max_conns} ({replica_total_capacity})",
    )


def main() -> int:
    print("═══ AML Sentinel Pre-Launch Scalability & Performance Gate ═══")
    verify_edge_cdn_policy()
    verify_hpa_prewarm_and_load_test()
    verify_frontend_assets_and_fonts()
    verify_dual_redis_isolation()
    verify_pgbouncer_and_postgres_pool_math()
    print("══════════════════════════════════════════════════════════════")
    if FAILURES:
        print(f"SCALABILITY GATE FAILED ({len(FAILURES)} violation(s)):")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print("ALL PRE-LAUNCH SCALABILITY & PERFORMANCE CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

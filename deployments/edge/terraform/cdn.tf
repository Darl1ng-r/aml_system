# ════════════════════════════════════════════════════════════════════════════
# AML Sentinel — Cloudflare CDN, HTTP/3, Brotli & Edge Caching (Terraform IaC)
# ════════════════════════════════════════════════════════════════════════════
# Synchronized with `deployments/edge/cloudflare-edge-policy.yaml`.
# Provisions HTTP/3 (QUIC), 0-RTT, Brotli, Early Hints, TLS 1.3, Tiered Cache
# (Origin Shield), and Cache Rules strictly bypassing all /api/* PII endpoints.
# ════════════════════════════════════════════════════════════════════════════

resource "cloudflare_zone_settings_override" "aml_edge_performance" {
  zone_id = var.cloudflare_zone_id

  settings {
    always_use_https = "on"
    min_tls_version  = "1.3"
    http3            = "on"
    zero_rtt         = "on"
    brotli           = "on"
    early_hints      = "on"
    tls_1_3          = "zrt"
    websockets       = "on"
  }
}

resource "cloudflare_tiered_cache" "aml_origin_shield" {
  zone_id = var.cloudflare_zone_id
  value   = "on"
}

resource "cloudflare_ruleset" "aml_cdn_cache_rules" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel CDN Cache & PII Bypass Rules"
  description = "Immutable 1-year edge caching for hashed assets/fonts, 7-day SWR for images, strict BYPASS on /api/* and authenticated routes."
  kind        = "zone"
  phase       = "http_request_cache_settings"

  rules = [
    {
      action      = "set_cache_settings"
      expression  = "(starts_with(http.request.uri.path, \"/static/dist/\") or starts_with(http.request.uri.path, \"/static/fonts/\")) and (http.request.method in {\"GET\" \"HEAD\"})"
      description = "Cache immutable content-hashed bundles & self-hosted WOFF2 fonts for 1 year"
      enabled     = true
      action_parameters = {
        cache = true
        edge_ttl = {
          mode    = "override_origin"
          default = 31536000
        }
        browser_ttl = {
          mode    = "override_origin"
          default = 31536000
        }
        cache_key = {
          ignore_query_strings_order = true
        }
      }
    },
    {
      action      = "set_cache_settings"
      expression  = "starts_with(http.request.uri.path, \"/static/images/\") and (http.request.method in {\"GET\" \"HEAD\"})"
      description = "Cache optimized AVIF/WebP/JPEG images for 7 days at edge with SWR"
      enabled     = true
      action_parameters = {
        cache = true
        edge_ttl = {
          mode    = "override_origin"
          default = 604800
        }
        browser_ttl = {
          mode = "respect_origin"
        }
      }
    },
    {
      action      = "set_cache_settings"
      expression  = "(http.request.uri.path eq \"/.well-known/jwks.json\") and (http.request.method in {\"GET\" \"HEAD\"})"
      description = "Cache public OIDC JWKS keys for 5 minutes at edge"
      enabled     = true
      action_parameters = {
        cache = true
        edge_ttl = {
          mode    = "override_origin"
          default = 300
        }
      }
    },
    {
      action      = "set_cache_settings"
      expression  = "starts_with(http.request.uri.path, \"/api/\") or starts_with(http.request.uri.path, \"/rfi/\") or starts_with(http.request.uri.path, \"/dashboard\") or starts_with(http.request.uri.path, \"/alerts\") or starts_with(http.request.uri.path, \"/cases\") or starts_with(http.request.uri.path, \"/audit\") or len(http.request.headers[\"authorization\"]) > 0"
      description = "Strictly bypass edge cache for all API PII endpoints and authenticated sessions"
      enabled     = true
      action_parameters = {
        cache = false
      }
    },
  ]
}

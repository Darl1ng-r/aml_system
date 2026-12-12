# ════════════════════════════════════════════════════════════════════════════
# AML Sentinel — Cloudflare Enterprise WAF & Edge Rate Limiting (Terraform)
# ════════════════════════════════════════════════════════════════════════════
# Synchronized with `deployments/edge/cloudflare-edge-policy.yaml`.
# Apply via Terraform Cloud / GitOps pipeline with scoped Cloudflare API Token.
# ════════════════════════════════════════════════════════════════════════════

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
  }
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Target Cloudflare Zone ID for AML Sentinel production domain."
}

variable "geo_blocked_countries" {
  type        = list(string)
  default     = ["KP", "IR", "SY", "CU"]
  description = "ISO-3166-1 alpha-2 jurisdictions blocked at edge perimeter (OFAC/FATF sanctions)."
}

resource "cloudflare_ruleset" "aml_waf_custom_rules" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel Custom WAF Rules"
  description = "Blocks embargoed geos, poor IP reputation, low-score bots, recon probes, SSRF metadata, traversal, XXE, and compressed bombs."
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules = [
    {
      action      = "block"
      expression  = "(ip.geoip.country in {\"KP\" \"IR\" \"SY\" \"CU\"}) and not (http.request.uri.path in {\"/health/live\" \"/.well-known/security.txt\"})"
      description = "OFAC/FATF perimeter geo-blocking for comprehensive sanctions jurisdictions"
      enabled     = true
    },
    {
      action      = "block"
      expression  = "(cf.threat_score ge 50) and not (http.request.uri.path eq \"/.well-known/security.txt\")"
      description = "Block high-risk IP reputation sources (Cloudflare threat score >= 50)"
      enabled     = true
    },
    {
      action      = "managed_challenge"
      expression  = "(cf.bot_management.score lt 30) and not cf.bot_management.verified_bot and (http.request.uri.path starts_with \"/api/v1/\")"
      description = "Bot Management challenge for low-score automated API clients"
      enabled     = true
    },
    {
      action      = "block"
      expression  = "(http.request.uri.path in {\"/.env\" \"/.git/config\" \"/wp-login.php\" \"/phpmyadmin\" \"/actuator/env\" \"/actuator/heapdump\"})"
      description = "Edge honeypot/reconnaissance path block"
      enabled     = true
    },
    {
      action      = "block"
      expression  = "(http.request.uri contains \"169.254.169.254\") or (http.request.uri contains \"metadata.google.internal\")"
      description = "Block cloud metadata SSRF probes"
      enabled     = true
    },
    {
      action      = "block"
      expression  = "(http.request.uri.path contains \"..\") or (http.request.uri.path contains \"%2e%2e\")"
      description = "Block URL path traversal attempts"
      enabled     = true
    },
    {
      action      = "block"
      expression  = "(http.request.uri.path contains \"/api/v1/fincen\") and ((http.request.body.raw contains \"<!DOCTYPE\") or (http.request.body.raw contains \"<!ENTITY\"))"
      description = "Block XML External Entity (XXE) injection on FinCEN endpoints"
      enabled     = true
    },
    {
      action      = "block"
      expression  = "(http.request.method in {\"POST\" \"PUT\" \"PATCH\" \"DELETE\"}) and (any(http.request.headers[\"content-encoding\"][*] in {\"gzip\" \"deflate\" \"br\" \"zstd\"}))"
      description = "Block compressed inbound HTTP request bombs"
      enabled     = true
    },
  ]
}

resource "cloudflare_ruleset" "aml_waf_managed_owasp" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel Managed & OWASP CRS WAF"
  description = "Enforces Cloudflare Managed Ruleset + OWASP Core Ruleset (Paranoia Level 2)."
  kind        = "zone"
  phase       = "http_request_firewall_managed"

  rules = [
    {
      action = "execute"
      action_parameters = {
        id = "efb7b8c949ac4650a09736fc376e9aee" # Cloudflare Managed Ruleset
      }
      expression  = "true"
      description = "Execute Cloudflare Managed Ruleset"
      enabled     = true
    },
    {
      action = "execute"
      action_parameters = {
        id = "4814384a9e5d4991b9815dcfc25d2f1f" # Cloudflare OWASP Core Ruleset
        overrides = {
          categories = [
            {
              category = "paranoia-level-2"
              enabled  = true
            },
          ]
        }
      }
      expression  = "true"
      description = "Execute OWASP CRS Paranoia Level 2"
      enabled     = true
    },
  ]
}

resource "cloudflare_ruleset" "aml_edge_rate_limits" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel Edge Rate Limits"
  description = "Edge DDoS and credential-stuffing shields aligned with cloudflare-edge-policy.yaml."
  kind        = "zone"
  phase       = "http_ratelimit"

  rules = [
    {
      action      = "block"
      expression  = "(http.request.uri.path starts_with \"/api/v1/auth/\") and (http.request.method eq \"POST\")"
      description = "Auth brute-force & password-reset edge shield (20 req/60s per IP)"
      enabled     = true
      ratelimit = {
        characteristics     = ["cf.colo.id", "ip.src"]
        period              = 60
        requests_per_period = 20
        mitigation_timeout  = 300
      }
    },
    {
      action      = "managed_challenge"
      expression  = "(http.request.uri.path starts_with \"/api/v1/transactions\") and (http.request.method eq \"POST\")"
      description = "Transaction ingest burst shield (500 req/60s per IP)"
      enabled     = true
      ratelimit = {
        characteristics     = ["cf.colo.id", "ip.src"]
        period              = 60
        requests_per_period = 500
        mitigation_timeout  = 60
      }
    },
    {
      action      = "block"
      expression  = "(http.request.uri.path starts_with \"/\")"
      description = "Global per-IP DDoS ceiling (1200 req/60s aligned with cloudflare-edge-policy.yaml)"
      enabled     = true
      ratelimit = {
        characteristics     = ["cf.colo.id", "ip.src"]
        period              = 60
        requests_per_period = 1200
        mitigation_timeout  = 120
      }
    },
  ]
}

resource "cloudflare_ruleset" "aml_ddos_l7" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel L7 HTTP DDoS Protection"
  description = "High-sensitivity Cloudflare Managed HTTP DDoS ruleset override."
  kind        = "zone"
  phase       = "ddos_l7"

  rules = [
    {
      action = "execute"
      action_parameters = {
        id = "4d21379b4f9f4bb088e0729962c8b3cf" # Cloudflare HTTP DDoS Attack Protection Managed Ruleset
        overrides = {
          action            = "managed_challenge"
          sensitivity_level = "high"
        }
      }
      expression  = "true"
      description = "Execute L7 HTTP DDoS managed protection at high sensitivity"
      enabled     = true
    },
  ]
}

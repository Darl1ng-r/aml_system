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
      version = "~> 4.40"
    }
  }
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Target Cloudflare Zone ID for AML Sentinel production domain."
}

resource "cloudflare_ruleset" "aml_waf_custom_rules" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel Custom WAF Rules"
  description = "Blocks SSRF metadata probes, path traversal, XML/XXE entities, and compressed request bombs."
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules {
    action      = "block"
    expression  = "(http.request.uri contains \"169.254.169.254\") or (http.request.uri contains \"metadata.google.internal\")"
    description = "Block cloud metadata SSRF probes"
    enabled     = true
  }

  rules {
    action      = "block"
    expression  = "(http.request.uri.path contains \"..\") or (http.request.uri.path contains \"%2e%2e\")"
    description = "Block URL path traversal attempts"
    enabled     = true
  }

  rules {
    action      = "block"
    expression  = "(http.request.uri.path contains \"/api/v1/fincen\") and ((http.request.body.raw contains \"<!DOCTYPE\") or (http.request.body.raw contains \"<!ENTITY\"))"
    description = "Block XML External Entity (XXE) injection on FinCEN endpoints"
    enabled     = true
  }

  rules {
    action      = "block"
    expression  = "(http.request.method in {\"POST\" \"PUT\" \"PATCH\" \"DELETE\"}) and (any(http.request.headers[\"content-encoding\"][*] in {\"gzip\" \"deflate\" \"br\" \"zstd\"}))"
    description = "Block compressed inbound HTTP request bombs"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "aml_waf_managed_owasp" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel Managed & OWASP CRS WAF"
  description = "Enforces Cloudflare Managed Ruleset + OWASP Core Ruleset (Paranoia Level 2)."
  kind        = "zone"
  phase       = "http_request_firewall_managed"

  rules {
    action = "execute"
    action_parameters {
      id = "efb7b8c949ac4650a09736fc376e9aee" # Cloudflare Managed Ruleset
    }
    expression  = "true"
    description = "Execute Cloudflare Managed Ruleset"
    enabled     = true
  }

  rules {
    action = "execute"
    action_parameters {
      id = "4814384a9e5d4991b9815dcfc25d2f1f" # Cloudflare OWASP Core Ruleset
      overrides {
        categories {
          category = "paranoia-level-2"
          enabled  = true
        }
      }
    }
    expression  = "true"
    description = "Execute OWASP CRS Paranoia Level 2"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "aml_edge_rate_limits" {
  zone_id     = var.cloudflare_zone_id
  name        = "AML Sentinel Edge Rate Limits"
  description = "Edge DDoS and credential-stuffing shields aligned with cloudflare-edge-policy.yaml."
  kind        = "zone"
  phase       = "http_ratelimit"

  rules {
    action      = "block"
    expression  = "(http.request.uri.path starts_with \"/api/v1/auth/\") and (http.request.method eq \"POST\")"
    description = "Auth brute-force & password-reset edge shield (20 req/60s per IP)"
    enabled     = true
    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 60
      requests_per_period = 20
      mitigation_timeout  = 300
    }
  }

  rules {
    action      = "managed_challenge"
    expression  = "(http.request.uri.path starts_with \"/api/v1/transactions\") and (http.request.method eq \"POST\")"
    description = "Transaction ingest burst shield (500 req/60s per IP)"
    enabled     = true
    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 60
      requests_per_period = 500
      mitigation_timeout  = 60
    }
  }
}

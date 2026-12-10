# ════════════════════════════════════════════════════════════════════════════
# AML Sentinel — Multi-Region Global Load Balancer & Geo-Steering (Terraform)
# ════════════════════════════════════════════════════════════════════════════
# Routes global traffic to regional autonomous cells (cell-us-east-1,
# cell-eu-west-1) using active HTTPS probes on `/health/region`, keeping EU
# traffic inside eu-west-1 for GDPR residency and REST APIs strictly stateless.
# ════════════════════════════════════════════════════════════════════════════

variable "cloudflare_account_id" {
  type        = string
  description = "Cloudflare Account ID owning Global Load Balancer pools."
}

variable "aml_hostname" {
  type        = string
  default     = "aml.example.com"
  description = "Global entry hostname for AML Sentinel."
}

variable "us_east_1_origin_address" {
  type        = string
  description = "Ingress NLB DNS/IP for cell-us-east-1."
}

variable "eu_west_1_origin_address" {
  type        = string
  description = "Ingress NLB DNS/IP for cell-eu-west-1."
}

resource "cloudflare_load_balancer_monitor" "aml_region_health" {
  account_id      = var.cloudflare_account_id
  type            = "https"
  method          = "GET"
  path            = "/health/region"
  expected_codes  = "200"
  expected_body   = "HEALTHY"
  interval        = 30
  timeout         = 5
  retries         = 2
  follow_redirects = false
  allow_insecure  = false
  description     = "Active multi-region cell health probe (/health/region returns 503 during drain)."
}

resource "cloudflare_load_balancer_pool" "cell_us_east_1" {
  account_id      = var.cloudflare_account_id
  name            = "aml-cell-us-east-1"
  description     = "Primary North America autonomous cell (us-east-1)."
  monitor         = cloudflare_load_balancer_monitor.aml_region_health.id
  minimum_origins = 1
  check_regions   = ["ENAM", "WNAM"]

  origins {
    name    = "us-east-1-ingress"
    address = var.us_east_1_origin_address
    enabled = true
    weight  = 1.0
  }
}

resource "cloudflare_load_balancer_pool" "cell_eu_west_1" {
  account_id      = var.cloudflare_account_id
  name            = "aml-cell-eu-west-1"
  description     = "GDPR-sovereign Europe autonomous cell (eu-west-1)."
  monitor         = cloudflare_load_balancer_monitor.aml_region_health.id
  minimum_origins = 1
  check_regions   = ["WEU", "EEU"]

  origins {
    name    = "eu-west-1-ingress"
    address = var.eu_west_1_origin_address
    enabled = true
    weight  = 1.0
  }
}

resource "cloudflare_load_balancer" "aml_global_geo_lb" {
  zone_id          = var.cloudflare_zone_id
  name             = var.aml_hostname
  description      = "Global active-active geo-steered load balancer across US & EU cells."
  proxied          = true
  steering_policy  = "geo"
  session_affinity = "none" # Stateless REST APIs; /ws affinity handled at ingress-ws
  fallback_pool_id = cloudflare_load_balancer_pool.cell_us_east_1.id
  default_pool_ids = [
    cloudflare_load_balancer_pool.cell_us_east_1.id,
    cloudflare_load_balancer_pool.cell_eu_west_1.id,
  ]

  region_pools {
    region = "WEU"
    pool_ids = [
      cloudflare_load_balancer_pool.cell_eu_west_1.id,
      cloudflare_load_balancer_pool.cell_us_east_1.id,
    ]
  }

  region_pools {
    region = "EEU"
    pool_ids = [
      cloudflare_load_balancer_pool.cell_eu_west_1.id,
      cloudflare_load_balancer_pool.cell_us_east_1.id,
    ]
  }

  region_pools {
    region = "ENAM"
    pool_ids = [
      cloudflare_load_balancer_pool.cell_us_east_1.id,
      cloudflare_load_balancer_pool.cell_eu_west_1.id,
    ]
  }

  region_pools {
    region = "WNAM"
    pool_ids = [
      cloudflare_load_balancer_pool.cell_us_east_1.id,
      cloudflare_load_balancer_pool.cell_eu_west_1.id,
    ]
  }
}

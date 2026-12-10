# ════════════════════════════════════════════════════════════════════════════
# AML Sentinel — GitHub Repository Governance & Release Approvals Terraform
# (Section 12: Branch Protection, Required Reviews, Protected Environments,
#  Deployment Approvals, and Native Secret Scanning / Push Protection)
# ════════════════════════════════════════════════════════════════════════════
# Apply in CI or via authorized Platform SRE workstation:
#   terraform -chdir=deployments/cicd/terraform init
#   terraform -chdir=deployments/cicd/terraform plan -var="github_owner=your-org" -var="repository_name=aml-sentinel"
# ════════════════════════════════════════════════════════════════════════════

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.3"
    }
  }
}

variable "github_owner" {
  type        = string
  description = "GitHub organization or user owning the AML Sentinel repository."
  default     = "your-org"
}

variable "repository_name" {
  type        = string
  description = "Target GitHub repository name."
  default     = "aml-sentinel"
}

variable "min_approving_review_count" {
  type        = number
  description = "Minimum distinct PR approvals required before merging to main/master (four-eyes >= 2 in production orgs)."
  default     = 2
  validation {
    condition     = var.min_approving_review_count >= 1 && var.min_approving_review_count <= 6
    error_message = "min_approving_review_count must be between 1 and 6."
  }
}

variable "staging_reviewer_user_ids" {
  type        = list(number)
  description = "GitHub numeric user IDs authorized to approve staging deployments."
  default     = []
}

variable "staging_reviewer_team_ids" {
  type        = list(number)
  description = "GitHub numeric team IDs (e.g., Platform SRE) authorized to approve staging deployments."
  default     = []
}

variable "production_reviewer_user_ids" {
  type        = list(number)
  description = "GitHub numeric user IDs authorized to approve production deployments."
  default     = []
}

variable "production_reviewer_team_ids" {
  type        = list(number)
  description = "GitHub numeric team IDs (Platform SRE + Security/Compliance) required for four-eyes production approvals."
  default     = []
}

variable "production_wait_timer_minutes" {
  type        = number
  description = "Mandatory soak/cancel window (minutes) before a production deployment starts after approval."
  default     = 5
  validation {
    condition     = var.production_wait_timer_minutes >= 5 && var.production_wait_timer_minutes <= 60
    error_message = "Production wait timer must be at least 5 minutes for institutional change control."
  }
}

provider "github" {
  owner = var.github_owner
}

# 1. Repository Security Features (Secret Scanning, Push Protection, Dependabot Alerts)
resource "github_repository" "aml_system" {
  name                        = var.repository_name
  vulnerability_alerts        = true
  delete_branch_on_merge      = true
  allow_squash_merge          = true
  allow_merge_commit          = false
  allow_rebase_merge          = false
  allow_auto_merge            = false
  web_commit_signoff_required = true

  security_and_analysis {
    secret_scanning {
      status = "enabled"
    }
    secret_scanning_push_protection {
      status = "enabled"
    }
  }
}

# 2. Branch Protection Ruleset — main & master (Zero Admin Bypass, Four-Eyes Reviews, Signed Commits)
resource "github_repository_ruleset" "protect_default_branches" {
  name        = "aml-sentinel-main-branch-protection"
  repository  = github_repository.aml_system.name
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["refs/heads/main", "refs/heads/master"]
      exclude = []
    }
  }

  rules {
    deletion                = true
    non_fast_forward        = true
    required_linear_history = true
    required_signatures     = true

    pull_request {
      required_approving_review_count   = var.min_approving_review_count
      dismiss_stale_reviews_on_push     = true
      require_code_owner_review         = true
      require_last_push_approval        = true
      required_review_thread_resolution = true
    }

    required_status_checks {
      strict_required_status_checks_policy = true

      required_check {
        context = "Code Quality, SAST, Secrets, SCA & Manifest Validation"
      }
      required_check {
        context = "Run Alembic Migrations, Pre-Launch Gates & Compliance Test Suite"
      }
      required_check {
        context = "Container Build, CIS Lint, Multi-Format SBOM & Vulnerability Scan"
      }
      required_check {
        context = "CodeQL SAST (python)"
      }
      required_check {
        context = "CodeQL SAST (javascript-typescript)"
      }
      required_check {
        context = "OWASP ZAP OpenAPI + Baseline DAST & Active HTTP Probes"
      }
    }
  }
}

# 3. Release Tag Immutability Ruleset (v* tags)
resource "github_repository_ruleset" "protect_release_tags" {
  name        = "aml-sentinel-release-tag-protection"
  repository  = github_repository.aml_system.name
  target      = "tag"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["refs/tags/v*"]
      exclude = []
    }
  }

  rules {
    deletion            = true
    update              = true
    non_fast_forward    = true
    required_signatures = true
  }
}

# 4. Protected Environments (development, staging, production)
resource "github_repository_environment" "development" {
  repository          = github_repository.aml_system.name
  environment         = "development"
  prevent_self_review = true
  wait_timer          = 0
}

resource "github_repository_environment" "staging" {
  repository          = github_repository.aml_system.name
  environment         = "staging"
  prevent_self_review = true
  wait_timer          = 0

  reviewers {
    users = var.staging_reviewer_user_ids
    teams = var.staging_reviewer_team_ids
  }

  deployment_branch_policy {
    protected_branches     = true
    custom_branch_policies = false
  }
}

resource "github_repository_environment" "production" {
  repository          = github_repository.aml_system.name
  environment         = "production"
  prevent_self_review = true
  wait_timer          = var.production_wait_timer_minutes

  reviewers {
    users = var.production_reviewer_user_ids
    teams = var.production_reviewer_team_ids
  }

  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }
}

resource "github_repository_environment_deployment_policy" "production_main" {
  repository     = github_repository.aml_system.name
  environment    = github_repository_environment.production.environment
  branch_pattern = "main"
}

resource "github_repository_environment_deployment_policy" "production_master" {
  repository     = github_repository.aml_system.name
  environment    = github_repository_environment.production.environment
  branch_pattern = "master"
}

resource "github_repository_environment_deployment_policy" "production_release_tags" {
  repository  = github_repository.aml_system.name
  environment = github_repository_environment.production.environment
  tag_pattern = "v*"
}

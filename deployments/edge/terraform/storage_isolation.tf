# ════════════════════════════════════════════════════════════════════════════
# AML Sentinel — Isolated File Upload & Evidence Storage Terraform (Section 10)
# ════════════════════════════════════════════════════════════════════════════
# Provisions a dedicated private S3 evidence locker isolated from:
#   - The primary web origin (`aml.example.com`) — zero shared cookies / SOP
#   - The application container filesystem (`readOnlyRootFilesystem: true`)
#   - The immutable PITR backup bucket (`aml-pitr-backups-worm-prod`)
#   - The BSA 5-year audit archive bucket (`aml-audit-worm-prod`)
#
# Enforces:
#   - Block Public Access (all 4 flags = true) & BucketOwnerEnforced (ACLs disabled)
#   - Versioning + Customer-Managed KMS CMK encryption (SSE-KMS)
#   - S3 Object Lock enabled (5-year COMPLIANCE set per-object on `evidence/*`)
#   - Separate prefixes: `quarantine/` (24h auto-expire), `evidence/` (WORM), `exports/` (7d expire)
#   - Bucket policy denying plaintext HTTP, non-KMS PUTs, and public ACL grants
#   - Restrictive PUT-only CORS scoped strictly to `var.allowed_upload_origins`
#   - Least-privilege app IAM role (cannot delete `evidence/*` or touch backups)
# ════════════════════════════════════════════════════════════════════════════

variable "evidence_bucket_name" {
  type        = string
  description = "Dedicated S3 bucket name for AML case evidence and staging quarantine."
  default     = "aml-compliance-evidence-prod"
}

variable "evidence_kms_key_arn" {
  type        = string
  description = "Customer-managed AWS KMS key ARN dedicated to evidence encryption."
}

variable "allowed_upload_origins" {
  type        = list(string)
  description = "Strict list of application frontend origins allowed to PUT pre-signed quarantine uploads."
  default     = ["https://aml.example.com"]
}

variable "app_role_arn" {
  type        = string
  description = "IRSA / IAM role ARN assumed by aml-fastapi-app pods."
}

variable "backup_bucket_name" {
  type        = string
  description = "Separate PITR backup bucket explicitly denied to the app evidence role."
  default     = "aml-pitr-backups-worm-prod"
}

variable "access_logs_bucket_name" {
  type        = string
  description = "Dedicated S3 server access logs bucket for regulatory evidence bucket audit logging."
  default     = "aml-s3-access-logs-prod"
}

resource "aws_s3_bucket" "evidence_locker" {
  bucket              = var.evidence_bucket_name
  object_lock_enabled = true

  tags = {
    Service        = "aml-sentinel"
    Classification = "regulatory-forensic-evidence"
    Compliance     = "BSA-5YR-WORM"
    ManagedBy      = "terraform"
  }
}

resource "aws_s3_bucket_logging" "evidence_locker" {
  bucket        = aws_s3_bucket.evidence_locker.id
  target_bucket = var.access_logs_bucket_name
  target_prefix = "s3-access-logs/evidence-locker/"
}

resource "aws_s3_bucket_ownership_controls" "evidence_locker" {
  bucket = aws_s3_bucket.evidence_locker.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "evidence_locker" {
  bucket                  = aws_s3_bucket.evidence_locker.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "evidence_locker" {
  bucket = aws_s3_bucket.evidence_locker.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence_locker" {
  bucket = aws_s3_bucket.evidence_locker.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.evidence_kms_key_arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "evidence_locker" {
  bucket = aws_s3_bucket.evidence_locker.id

  rule {
    id     = "expire-orphaned-quarantine-uploads-24h"
    status = "Enabled"
    filter {
      prefix = "quarantine/"
    }
    expiration {
      days = 1
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  rule {
    id     = "expire-ephemeral-async-exports-7d"
    status = "Enabled"
    filter {
      prefix = "exports/"
    }
    expiration {
      days = 7
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }

  rule {
    id     = "abort-incomplete-evidence-multipart-uploads"
    status = "Enabled"
    filter {
      prefix = "evidence/"
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_s3_bucket_cors_configuration" "evidence_locker" {
  bucket = aws_s3_bucket.evidence_locker.id

  cors_rule {
    allowed_headers = [
      "content-type",
      "content-length",
      "x-amz-server-side-encryption",
      "x-amz-server-side-encryption-aws-kms-key-id",
    ]
    allowed_methods = ["PUT"]
    allowed_origins = var.allowed_upload_origins
    expose_headers  = ["ETag"]
    max_age_seconds = 300
  }
}

resource "aws_s3_bucket_policy" "evidence_locker" {
  bucket = aws_s3_bucket.evidence_locker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.evidence_locker.arn,
          "${aws_s3_bucket.evidence_locker.arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid       = "DenyUnencryptedOrNonKMSUploads"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.evidence_locker.arn}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption" = "aws:kms"
          }
        }
      },
      {
        Sid       = "DenyWrongKMSKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.evidence_locker.arn}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption-aws-kms-key-id" = var.evidence_kms_key_arn
          }
        }
      },
      {
        Sid       = "DenyPublicACLGrants"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "s3:PutObjectAcl",
          "s3:PutObjectVersionAcl",
          "s3:PutBucketAcl",
        ]
        Resource = [
          aws_s3_bucket.evidence_locker.arn,
          "${aws_s3_bucket.evidence_locker.arn}/*",
        ]
      },
    ]
  })
}

data "aws_iam_policy_document" "evidence_app_least_privilege" {
  statement {
    sid    = "AllowQuarantineStageScanAndPurge"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:DeleteObject",
    ]
    resources = ["${aws_s3_bucket.evidence_locker.arn}/quarantine/*"]
  }

  statement {
    sid    = "AllowImmutableEvidenceWriteAndReadOnly"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:PutObjectRetention",
      "s3:GetObject",
    ]
    resources = ["${aws_s3_bucket.evidence_locker.arn}/evidence/*"]
  }

  statement {
    sid    = "AllowAsyncExportWriteAndRead"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:DeleteObject",
    ]
    resources = ["${aws_s3_bucket.evidence_locker.arn}/exports/*"]
  }

  statement {
    sid    = "DenyEvidenceDeleteAndBackupAccess"
    effect = "Deny"
    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:BypassGovernanceRetention",
    ]
    resources = [
      "${aws_s3_bucket.evidence_locker.arn}/evidence/*",
      "arn:aws:s3:::${var.backup_bucket_name}",
      "arn:aws:s3:::${var.backup_bucket_name}/*",
    ]
  }
}

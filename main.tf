# =============================================================================
#  EXPERIMENT 4  --  the "before" state.
#  Just an S3 bucket. SonarQube will flag two security problems here, which
#  you then fix in Experiment 5 (see main-fixed.tf).
# =============================================================================

terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # ---- Local state --------------------------------------------------------
  # Terraform Cloud is not used. State is kept in terraform.tfstate in this
  # folder, and credentials come from `aws configure` / environment variables.
  # No remote backend is configured.
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  description = "AWS region for all resources"
  type        = string
  default     = "eu-north-1"
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name"
  type        = string
  # S3 bucket names are global across every AWS account on earth.
  # Change this to something nobody else has taken.
  default = "t-aws-lab-590019204"
}

resource "aws_s3_bucket" "lab_bucket" {
  bucket = var.bucket_name
}

output "bucket_name" {
  value = aws_s3_bucket.lab_bucket.id
}

output "bucket_arn" {
  value = aws_s3_bucket.lab_bucket.arn
}
# =============================================================================
#  EXPERIMENT 5  --  remediation, iteration 2
#
#  Iteration 1 fixed both findings on the main bucket, but introduced a new
#  logging bucket which the next scan flagged with the SAME two rules.
#  Every new resource must satisfy the same policy.
# =============================================================================

data "aws_caller_identity" "current" {}

# ---------- Logging bucket ----------
resource "aws_s3_bucket" "log_bucket" {
  bucket = "${var.bucket_name}-logs"
}

# One policy for the logging bucket, doing two jobs:
#   1. let the S3 log-delivery service write into it
#   2. deny any request that does not arrive over TLS   (terraform:S6249)
resource "aws_s3_bucket_policy" "log_bucket_policy" {
  bucket = aws_s3_bucket.log_bucket.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "S3ServerAccessLogsPolicy"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.log_bucket.arn}/*"
        Condition = {
          ArnLike = {
            "aws:SourceArn" = [
              aws_s3_bucket.lab_bucket.arn,
              aws_s3_bucket.log_bucket.arn
            ]
          }
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.log_bucket.arn,
          "${aws_s3_bucket.log_bucket.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

# ---------- Fix 1: access logging on the main bucket ----------
# Resolves terraform:S6258 on lab_bucket
resource "aws_s3_bucket_logging" "lab_bucket_logging" {
  bucket        = aws_s3_bucket.lab_bucket.id
  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "access-logs/"

  depends_on = [aws_s3_bucket_policy.log_bucket_policy]
}

# ---------- Fix 2: HTTPS-only on the main bucket ----------
# Resolves terraform:S6249 on lab_bucket
resource "aws_s3_bucket_policy" "lab_bucket_https_only" {
  bucket = aws_s3_bucket.lab_bucket.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.lab_bucket.arn,
          "${aws_s3_bucket.lab_bucket.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

# ---------- Fix 3: the logging bucket needs logging too ----------
# Resolves terraform:S6258 on log_bucket
resource "aws_s3_bucket_logging" "log_bucket_logging" {
  bucket        = aws_s3_bucket.log_bucket.id
  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "self-logs/"

  depends_on = [aws_s3_bucket_policy.log_bucket_policy]
}

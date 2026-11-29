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
#  EXPERIMENT 5  --  the "after" state.
#
#  HOW TO USE: once SonarQube has reported the two findings and you have
#  screenshotted them, append everything below to main.tf:
#
#      cat main-fixed.tf.txt >> main.tf
#
#  Then commit, push, and run terraform apply. Plan should show 4 to add.
# =============================================================================

# ---------- Logging bucket ----------
resource "aws_s3_bucket" "log_bucket" {
  bucket = "${var.bucket_name}-logs"
}

# Allow the S3 log-delivery service to write objects into the logging bucket.
# (ACL-based log delivery no longer works on buckets created after Apr 2023,
#  because Object Ownership defaults to BucketOwnerEnforced. Use a policy.)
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
            "aws:SourceArn" = aws_s3_bucket.lab_bucket.arn
          }
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
        }
      }
    ]
  })
}

data "aws_caller_identity" "current" {}

# ---------- Fix 1: enable access logging on the main bucket ----------
# Resolves: "Make sure that disabling logging is safe here."  (terraform:S6258)
resource "aws_s3_bucket_logging" "lab_bucket_logging" {
  bucket        = aws_s3_bucket.lab_bucket.id
  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "access-logs/"

  depends_on = [aws_s3_bucket_policy.log_bucket_policy]
}

# ---------- Fix 2: deny any request that is not over HTTPS ----------
# Resolves: "No bucket policy enforces HTTPS-only access."  (terraform:S6249)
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

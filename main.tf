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

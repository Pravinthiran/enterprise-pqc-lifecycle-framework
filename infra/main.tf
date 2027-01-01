terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# Point the AWS provider at your local Floci emulator instead of real AWS
provider "aws" {
  access_key                  = "test"
  secret_key                  = "test"
  region                      = "us-east-1"

  # Skip real AWS account validation checks
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true

  # Use path-style URLs for local S3 emulation (http://localhost:4566/<bucket>)
  s3_use_path_style           = true

  endpoints {
    s3  = "http://localhost:4566"
    kms = "http://localhost:4566"
  }
}

# 1. S3 Bucket to store CBOMs, audit logs, and signed destruction receipts
resource "aws_s3_bucket" "pqc_artifacts" {
  bucket = "finpay-pqc-artifacts"

  tags = {
    Project     = "enterprise-pqc-lifecycle-framework"
    ManagedBy   = "terraform"
    Environment = "local-floci"
  }
}

# Enable versioning so historical CBOM snapshots are preserved
resource "aws_s3_bucket_versioning" "pqc_artifacts_versioning" {
  bucket = aws_s3_bucket.pqc_artifacts.id

  versioning_configuration {
    status = "Enabled"
  }
}

# 2. KMS Key for envelope-wrapping PQC/hybrid key material metadata
resource "aws_kms_key" "agility_kek" {
  description             = "Key Encryption Key (KEK) for agilityctl envelope wrapping"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  tags = {
    Project     = "enterprise-pqc-lifecycle-framework"
    ManagedBy   = "terraform"
    Standard    = "NIST-SP-800-57"
  }
}

# Friendly alias so agilityctl can reference the key by name instead of UUID
resource "aws_kms_alias" "agility_kek_alias" {
  name          = "alias/agilityctl-kek"
  target_key_id = aws_kms_key.agility_kek.key_id
}

# 3. Outputs displayed after `terraform apply`
output "s3_bucket_name" {
  value = aws_s3_bucket.pqc_artifacts.bucket
}

output "kms_key_alias" {
  value = aws_kms_alias.agility_kek_alias.name
}

output "kms_key_arn" {
  value = aws_kms_key.agility_kek.arn
}
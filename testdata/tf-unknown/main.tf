# Values that are only known at apply time. The gate must not treat "unknown" as "safe".
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "aws_s3_bucket" "data" {
  bucket = "shipwitness-unknown-test"
}

resource "aws_iam_policy" "admin_on_new_bucket" {
  name = "admin-on-new-bucket"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = aws_s3_bucket.data.arn }]
  })
}

resource "aws_eip" "nat" {
  domain = "vpc"
}

resource "aws_security_group_rule" "from_nat" {
  type              = "ingress"
  security_group_id = "sg-12345678"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["${aws_eip.nat.public_ip}/32"]
}

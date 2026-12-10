terraform {
  required_providers {
    google     = { source = "hashicorp/google" }
    kubernetes = { source = "hashicorp/kubernetes" }
    aws        = { source = "hashicorp/aws" }
  }
}
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
provider "google" {
  project      = "example-project"
  region       = "us-central1"
  access_token = "fake"
}
provider "kubernetes" {
  host  = "https://127.0.0.1:1"
  token = "fake"
}

# ---- AWS
resource "aws_iam_role" "ci" {
  name = "ci"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity",
  Principal = { Federated = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com" } }] })
}
resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.ci.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
resource "aws_iam_user" "bot" { name = "bot" }
resource "aws_iam_access_key" "bot" { user = aws_iam_user.bot.name }
resource "aws_kms_key" "plain" { description = "no policy given" }
resource "aws_s3_bucket" "plain" { bucket = "dv-audit-plain" }
resource "aws_sqs_queue" "plain" { name = "plain" }
resource "aws_sns_topic" "plain" { name = "plain" }
resource "aws_s3_bucket_acl" "pub" {
  bucket = aws_s3_bucket.plain.id
  access_control_policy {
    owner { id = "abc" }
    grant {
      permission = "READ"
      grantee {
        type = "Group"
        uri  = "http://acs.amazonaws.com/groups/global/AllUsers"
      }
    }
  }
}
resource "aws_elasticache_replication_group" "plain" {
  replication_group_id       = "plain"
  description                = "x"
  node_type                  = "cache.t3.micro"
  at_rest_encryption_enabled = false
}
resource "aws_redshift_cluster" "open" {
  cluster_identifier  = "open"
  node_type           = "ra3.large"
  master_username     = "admin1"
  master_password     = "Password1234"
  encrypted           = false
  publicly_accessible = true
}
resource "aws_eks_cluster" "default" {
  name     = "default"
  role_arn = aws_iam_role.ci.arn
  vpc_config { subnet_ids = ["subnet-1", "subnet-2"] }
}
resource "aws_rds_cluster_instance" "quiet" {
  cluster_identifier = "c"
  instance_class     = "db.r6g.large"
  engine             = "aurora-postgresql"
}
resource "aws_cloudwatch_log_group" "quiet" { name = "quiet" }
resource "aws_default_security_group" "open" {
  vpc_id = "vpc-1"
  ingress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---- GCP
resource "google_compute_firewall" "nosource" {
  name    = "nosource"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  target_tags   = ["web"]
  source_ranges = ["0.0.0.0/0"]
}
resource "google_compute_network_firewall_policy_rule" "open" {
  firewall_policy = "pol"
  priority        = 1000
  direction       = "INGRESS"
  action          = "allow"
  rule_name       = "open"
  match {
    src_ip_ranges = ["0.0.0.0/0"]
    layer4_configs {
      ip_protocol = "tcp"
      ports       = ["3389"]
    }
  }
}
resource "google_project_iam_member" "token" {
  project = "example-project"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "user:a@example.com"
}
resource "google_service_account" "sa" { account_id = "audit-sa" }
resource "google_service_account_key" "key" { service_account_id = google_service_account.sa.name }
resource "google_bigquery_dataset" "pub" {
  dataset_id = "pub"
  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers"
  }
  access {
    role          = "OWNER"
    user_by_email = "a@example.com"
  }
}
resource "google_bigquery_dataset" "quiet" { dataset_id = "quiet" }
resource "google_container_cluster" "abac" {
  name               = "abac"
  location           = "us-central1"
  initial_node_count = 1
  enable_legacy_abac = true
  master_authorized_networks_config {
    gcp_public_cidrs_access_enabled = true
    cidr_blocks { cidr_block = "10.0.0.0/8" }
  }
}
resource "google_storage_bucket" "quiet" {
  name     = "dv-audit-quiet"
  location = "US"
}

# ---- Kubernetes
resource "kubernetes_daemon_set_v1" "agent" {
  metadata { name = "agent" }
  spec {
    selector { match_labels = { app = "agent" } }
    template {
      metadata { labels = { app = "agent" } }
      spec {
        host_network = true
        host_pid     = true
        container {
          name  = "agent"
          image = "agent:1"
          security_context { privileged = true }
        }
        volume {
          name = "sock"
          host_path { path = "/var/run/docker.sock" }
        }
      }
    }
  }
}
resource "kubernetes_deployment_v1" "quiet" {
  metadata { name = "quiet" }
  spec {
    selector { match_labels = { app = "quiet" } }
    template {
      metadata { labels = { app = "quiet" } }
      spec {
        container {
          name  = "web"
          image = "web:1"
        }
      }
    }
  }
}
resource "kubernetes_cluster_role_v1" "escalate" {
  metadata { name = "escalate" }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["clusterroles"]
    verbs      = ["bind", "escalate"]
  }
}
resource "kubernetes_cluster_role_binding_v1" "edit_all" {
  metadata { name = "edit-all" }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "edit"
  }
  subject {
    kind = "Group"
    name = "system:serviceaccounts"
  }
}
resource "kubernetes_cluster_role_binding_v1" "discovery" {
  metadata { name = "discovery" }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "system:service-account-issuer-discovery"
  }
  subject {
    kind = "Group"
    name = "system:unauthenticated"
  }
}

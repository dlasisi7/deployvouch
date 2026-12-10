# Planned offline with fake credentials. The azurerm provider needs a token endpoint to
# configure itself, so run `python3 fake-msi.py &` first.
terraform {
  required_providers {
    aws        = { source = "hashicorp/aws" }
    google     = { source = "hashicorp/google" }
    kubernetes = { source = "hashicorp/kubernetes" }
    helm       = { source = "hashicorp/helm" }
    azurerm    = { source = "hashicorp/azurerm" }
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
  zone         = "us-central1-a"
  access_token = "fake"
}
provider "kubernetes" {
  host  = "https://127.0.0.1:1"
  token = "fake"
}
provider "helm" {
  kubernetes = {
    host  = "https://127.0.0.1:1"
    token = "fake"
  }
}
provider "azurerm" {
  features {}
  subscription_id                 = "00000000-0000-0000-0000-000000000000"
  tenant_id                       = "00000000-0000-0000-0000-000000000001"
  use_msi                         = true
  use_cli                         = false
  msi_endpoint                    = "http://127.0.0.1:8791/token"
  resource_provider_registrations = "none"
}
locals {
  sub    = "/subscriptions/00000000-0000-0000-0000-000000000000"
  rg     = "${local.sub}/resourceGroups/rg"
  subnet = "subnet-00000000000000000"
  lb     = "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/web/0000000000000000"
  tg     = "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/web/0000000000000000"
  cert   = "arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-0000-0000-000000000000"
}

# ---- AWS: flagged
resource "aws_instance" "plain_disk" {
  ami           = "ami-00000000000000000"
  instance_type = "t3.micro"
  root_block_device { encrypted = false }
}
resource "aws_launch_template" "plain_disk" {
  name = "plain"
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size = 20
      encrypted   = false
    }
  }
}
resource "aws_sqs_queue" "no_sse" {
  name                    = "no-sse"
  sqs_managed_sse_enabled = false
}
resource "aws_lb_listener" "old_tls" {
  load_balancer_arn = local.lb
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  certificate_arn   = local.cert
  default_action {
    type             = "forward"
    target_group_arn = local.tg
  }
}
resource "aws_db_parameter_group" "no_ssl" {
  name   = "no-ssl"
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "0"
  }
}
resource "aws_network_acl_rule" "all" {
  network_acl_id = "acl-00000000000000000"
  rule_number    = 100
  egress         = false
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
}
resource "aws_network_acl" "ssh" {
  vpc_id = "vpc-00000000000000000"
  ingress {
    rule_no    = 100
    protocol   = "tcp"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }
}
resource "aws_ec2_managed_prefix_list" "wide" {
  name           = "wide"
  address_family = "IPv4"
  max_entries    = 2
  entry { cidr = "0.0.0.0/0" }
}
resource "aws_vpc_security_group_ingress_rule" "split" {
  count             = 128
  security_group_id = "sg-00000000000000000"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = cidrsubnet("0.0.0.0/0", 8, count.index)
}

# ---- AWS: quiet
resource "aws_instance" "default" {
  ami           = "ami-00000000000000000"
  instance_type = "t3.micro"
}
resource "aws_lb" "public" {
  name    = "public"
  subnets = [local.subnet, "subnet-00000000000000001"]
}
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.public.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.public.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = local.cert
  default_action {
    type             = "forward"
    target_group_arn = local.tg
  }
}
resource "aws_subnet" "public" {
  vpc_id                  = "vpc-00000000000000000"
  cidr_block              = "10.0.0.0/24"
  map_public_ip_on_launch = true
}
resource "aws_network_acl_rule" "ephemeral" {
  network_acl_id = "acl-00000000000000000"
  rule_number    = 110
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 1024
  to_port        = 65535
}
resource "aws_api_gateway_rest_api" "public" { name = "public" }
resource "aws_api_gateway_method" "get" {
  rest_api_id   = aws_api_gateway_rest_api.public.id
  resource_id   = aws_api_gateway_rest_api.public.root_resource_id
  http_method   = "GET"
  authorization = "NONE"
}
resource "aws_sqs_queue" "default" { name = "default" }
resource "aws_autoscaling_group" "web" {
  name                = "web"
  min_size            = 1
  max_size            = 3
  vpc_zone_identifier = [local.subnet]
  launch_template {
    id      = aws_launch_template.plain_disk.id
    version = "$Latest"
  }
}
resource "aws_vpc_security_group_ingress_rule" "offices" {
  count             = 3
  security_group_id = "sg-00000000000000001"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = cidrsubnet("203.0.113.0/24", 2, count.index)
}

# ---- GCP
resource "google_service_account" "app" { account_id = "app-runner" }
resource "google_compute_instance" "default_sa" {
  name         = "default-sa"
  machine_type = "e2-micro"
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface { network = "default" }
  service_account { scopes = ["cloud-platform"] }
}
resource "google_compute_instance" "own_sa" {
  name         = "own-sa"
  machine_type = "e2-micro"
  boot_disk {
    initialize_params { image = "debian-cloud/debian-12" }
  }
  network_interface {
    network = "default"
    access_config {}
  }
  service_account {
    email  = google_service_account.app.email
    scopes = ["cloud-platform"]
  }
}
resource "google_container_node_pool" "default_sa" {
  name       = "default-sa"
  cluster    = "main"
  node_count = 1
  node_config {
    oauth_scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }
}
resource "google_container_node_pool" "own_sa" {
  name       = "own-sa"
  cluster    = "main"
  node_count = 1
  node_config {
    service_account = google_service_account.app.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
  }
}
resource "google_compute_ssl_policy" "old" {
  name            = "old"
  min_tls_version = "TLS_1_0"
}
resource "google_compute_ssl_policy" "modern" {
  name            = "modern"
  min_tls_version = "TLS_1_2"
  profile         = "MODERN"
}
resource "google_project_iam_member" "storage_admin" {
  project = "example-project"
  role    = "roles/storage.admin"
  member  = "group:devs@example.com"
}
resource "google_cloud_run_v2_service" "site" {
  name     = "site"
  location = "us-central1"
  template {
    containers { image = "us-docker.pkg.dev/cloudrun/container/hello" }
  }
}

# ---- Kubernetes and Helm
resource "kubernetes_ingress_v1" "shop" {
  metadata { name = "shop" }
  spec {
    rule {
      host = "shop.example.com"
      http {
        path {
          path = "/"
          backend {
            service {
              name = "shop"
              port { number = 80 }
            }
          }
        }
      }
    }
  }
}
resource "kubernetes_service_v1" "nodeport" {
  metadata { name = "nodeport" }
  spec {
    type     = "NodePort"
    selector = { app = "shop" }
    port { port = 80 }
  }
}
resource "kubernetes_network_policy_v1" "deny" {
  metadata { name = "deny" }
  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}
resource "kubernetes_deployment_v1" "shop" {
  metadata { name = "shop" }
  spec {
    replicas = 2
    selector { match_labels = { app = "shop" } }
    template {
      metadata { labels = { app = "shop" } }
      spec {
        container {
          name  = "shop"
          image = "nginx:1.27"
        }
      }
    }
  }
}
resource "helm_release" "agent" {
  name   = "agent"
  chart  = "${path.module}/chart"
  values = [yamlencode({ agent = { hostNetwork = true, securityContext = { privileged = true } }, service = { type = "LoadBalancer" } })]
  set    = [{ name = "collector.hostPID", value = "true" }]
}
resource "helm_release" "plain" {
  name   = "plain"
  chart  = "${path.module}/chart"
  values = [yamlencode({ replicas = 2, service = { type = "ClusterIP" } })]
}

# ---- Azure: flagged
resource "azurerm_network_security_rule" "ssh" {
  name                        = "ssh"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  resource_group_name         = "rg"
  network_security_group_name = "nsg"
}
resource "azurerm_network_security_group" "inline" {
  name                = "inline"
  location            = "eastus"
  resource_group_name = "rg"
  security_rule {
    name                       = "rdp"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }
}
resource "azurerm_mssql_firewall_rule" "all" {
  name             = "all"
  server_id        = "${local.rg}/providers/Microsoft.Sql/servers/s"
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}
resource "azurerm_storage_container" "pub" {
  name                  = "pub"
  storage_account_id    = "${local.rg}/providers/Microsoft.Storage/storageAccounts/sa"
  container_access_type = "blob"
}
resource "azurerm_role_assignment" "owner" {
  scope                = local.sub
  role_definition_name = "Owner"
  principal_id         = "11111111-1111-1111-1111-111111111111"
}
resource "azurerm_redis_cache" "plain_port" {
  name                 = "dvauditplain"
  location             = "eastus"
  resource_group_name  = "rg"
  capacity             = 1
  family               = "C"
  sku_name             = "Basic"
  non_ssl_port_enabled = true
}
resource "azurerm_cosmosdb_account" "open" {
  name                = "dvauditopen"
  location            = "eastus"
  resource_group_name = "rg"
  offer_type          = "Standard"
  ip_range_filter     = ["0.0.0.0/0"]
  consistency_policy { consistency_level = "Session" }
  geo_location {
    location          = "eastus"
    failover_priority = 0
  }
}

# ---- Azure: quiet
resource "azurerm_network_security_group" "quiet" {
  name                = "quiet"
  location            = "eastus"
  resource_group_name = "rg"
}
resource "azurerm_role_assignment" "reader" {
  scope                = local.sub
  role_definition_name = "Reader"
  principal_id         = "11111111-1111-1111-1111-111111111111"
}
resource "azurerm_resource_group" "quiet" {
  name     = "quiet"
  location = "eastus"
}
resource "azurerm_storage_account" "quiet" {
  name                     = "dvauditquiet"
  resource_group_name      = "rg"
  location                 = "eastus"
  account_tier             = "Standard"
  account_replication_type = "LRS"
}
resource "azurerm_key_vault" "quiet" {
  name                       = "dvauditquiet"
  location                   = "eastus"
  resource_group_name        = "rg"
  tenant_id                  = "00000000-0000-0000-0000-000000000001"
  sku_name                   = "standard"
  rbac_authorization_enabled = true
}
resource "azurerm_public_ip" "vm" {
  name                = "vm"
  location            = "eastus"
  resource_group_name = "rg"
  allocation_method   = "Static"
}
resource "azurerm_service_plan" "apps" {
  name                = "apps"
  location            = "eastus"
  resource_group_name = "rg"
  os_type             = "Linux"
  sku_name            = "B1"
}
resource "azurerm_linux_web_app" "site" {
  name                = "dvauditsite"
  location            = "eastus"
  resource_group_name = "rg"
  service_plan_id     = azurerm_service_plan.apps.id
  https_only          = true
  site_config {}
}

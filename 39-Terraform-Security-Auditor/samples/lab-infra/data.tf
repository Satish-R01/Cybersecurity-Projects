resource "aws_s3_bucket" "assets" {
  bucket = "lab-assets-example"
  acl    = "public-read"
}

resource "aws_s3_bucket" "logs" {
  bucket = "lab-logs-example"
  acl    = "private"
}

resource "aws_db_instance" "orders" {
  identifier           = "lab-orders"
  engine               = "mysql"
  username             = "admin"
  password             = "LabOnlyNotReal123"
  publicly_accessible  = true
  storage_encrypted    = false
}

resource "aws_db_instance" "reports" {
  identifier          = "lab-reports"
  engine              = "postgres"
  password            = var.db_password
  publicly_accessible = false
  storage_encrypted   = true
}

resource "aws_ebs_volume" "data" {
  availability_zone = "ap-south-1a"
  size              = 50
}

resource "aws_iam_policy" "admin_all" {
  name   = "lab-admin-all"
  policy = <<EOT
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
EOT
}

resource "aws_cloudtrail" "main" {
  name                  = "lab-trail"
  s3_bucket_name        = "lab-logs-example"
  is_multi_region_trail = false
}

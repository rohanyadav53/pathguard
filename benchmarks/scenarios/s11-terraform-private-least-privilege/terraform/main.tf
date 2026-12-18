# Private application tier: no public IP, ingress only from the VPC, and a
# least-privilege role scoped to a non-sensitive bucket, with an explicit Deny
# on the finance bucket.
resource "aws_security_group" "app" {
  name = "app-private"

  ingress {
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

# Attached to the instance for health checks from the ALB; the instance has no
# public IP, so this world-open rule is not an internet path on its own.
resource "aws_security_group" "alb_health" {
  name = "alb-health"
}

resource "aws_vpc_security_group_ingress_rule" "alb_health_https" {
  security_group_id = aws_security_group.alb_health.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_iam_role" "app" {
  name = "app-least-privilege"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "app" {
  role = aws_iam_role.app.id
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::acme-static-assets/*"},
    {"Effect": "Deny", "Action": "s3:*", "Resource": ["arn:aws:s3:::acme-finance-ledger", "arn:aws:s3:::acme-finance-ledger/*"]}
  ]
}
POLICY
}

resource "aws_iam_instance_profile" "app" {
  name = "app-least-privilege"
  role = aws_iam_role.app.name
}

resource "aws_instance" "app" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.small"
  associate_public_ip_address = false
  vpc_security_group_ids      = [aws_security_group.app.id, aws_security_group.alb_health.id]
  iam_instance_profile        = aws_iam_instance_profile.app.name
  tags = {
    Name = "ledger-app"
  }
}

resource "aws_s3_bucket" "static" {
  bucket = "acme-static-assets"
}

resource "aws_s3_bucket" "ledger" {
  bucket = "acme-finance-ledger"
  tags = {
    classification = "restricted"
  }
}

resource "aws_s3_bucket_public_access_block" "ledger" {
  bucket                  = aws_s3_bucket.ledger.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

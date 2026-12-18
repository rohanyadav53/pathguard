resource "aws_iam_role" "report_api" {
  name = "report-api-irsa"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:sub" = "system:serviceaccount:reporting:report-api"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "report_api_s3" {
  name = "read-finance-exports"
  role = aws_iam_role.report_api.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.finance.arn, "${aws_s3_bucket.finance.arn}/*"]
    }]
  })
}

resource "aws_s3_bucket" "finance" {
  bucket = "acme-finance-exports"
  tags = {
    data_classification = "confidential"
  }
}

resource "aws_s3_bucket" "public_assets" {
  bucket = "acme-public-assets"
}

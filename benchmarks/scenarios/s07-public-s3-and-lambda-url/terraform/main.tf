# Two ways in: a database-backup bucket with a public-read ACL, and an
# unauthenticated Lambda function URL whose execution role has s3:* on *.
resource "aws_s3_bucket" "backups" {
  bucket = "acme-db-backups"
  tags = {
    classification = "restricted"
  }
}

resource "aws_s3_bucket_public_access_block" "backups" {
  bucket                  = aws_s3_bucket.backups.id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "backups" {
  bucket = aws_s3_bucket.backups.id
  acl    = "public-read"
}

data "aws_iam_policy_document" "lambda_s3" {
  statement {
    effect    = "allow"
    actions   = ["s3:*"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "thumbnailer" {
  name = "thumbnailer-exec"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "thumbnailer_s3" {
  role   = aws_iam_role.thumbnailer.id
  policy = data.aws_iam_policy_document.lambda_s3.json
}

resource "aws_lambda_function" "thumbnailer" {
  function_name = "thumbnailer"
  role          = aws_iam_role.thumbnailer.arn
  runtime       = "nodejs18.x"
  handler       = "index.handler"
  filename      = "thumbnailer.zip"
}

resource "aws_lambda_function_url" "thumbnailer" {
  function_name      = aws_lambda_function.thumbnailer.function_name
  authorization_type = "NONE"
}

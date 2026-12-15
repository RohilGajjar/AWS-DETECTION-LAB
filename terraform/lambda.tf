# ---------------------------------------------------------------------------
# Detection + response Lambda and its least-privilege role.
# ---------------------------------------------------------------------------

data "archive_file" "detector" {
  type        = "zip"
  source_file = "${path.module}/../lambda/detector.py"
  output_path = "${path.module}/build/detector.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "detector" {
  name               = "${var.project_name}-detector-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "basic_logs" {
  role       = aws_iam_role.detector.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "detector" {
  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  # Containment actions - each one is the narrowest API that undoes the attack.
  statement {
    sid       = "RestartCloudTrail"
    actions   = ["cloudtrail:StartLogging"]
    resources = ["arn:${data.aws_partition.current.partition}:cloudtrail:*:${local.account_id}:trail/*"]
  }

  statement {
    sid       = "DisableBackdoorKeys"
    actions   = ["iam:UpdateAccessKey"]
    resources = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:user/*"]
  }

  statement {
    sid       = "CloseOpenSecurityGroups"
    actions   = ["ec2:RevokeSecurityGroupIngress"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "detector" {
  name   = "${var.project_name}-detector-permissions"
  role   = aws_iam_role.detector.id
  policy = data.aws_iam_policy_document.detector.json
}

resource "aws_cloudwatch_log_group" "detector" {
  name              = "/aws/lambda/${var.project_name}-detector"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "detector" {
  function_name    = "${var.project_name}-detector"
  role             = aws_iam_role.detector.arn
  runtime          = "python3.12"
  handler          = "detector.handler"
  filename         = data.archive_file.detector.output_path
  source_code_hash = data.archive_file.detector.output_base64sha256
  timeout          = 30
  memory_size      = 128

  environment {
    variables = {
      SNS_TOPIC_ARN   = aws_sns_topic.alerts.arn
      AUTO_REMEDIATE  = tostring(var.auto_remediate)
      PROTECTED_USERS = join(",", var.protected_users)
      ACCOUNT_ID      = local.account_id
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.detector,
    aws_iam_role_policy_attachment.basic_logs,
  ]
}

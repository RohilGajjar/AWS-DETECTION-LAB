# ---------------------------------------------------------------------------
# EventBridge rules: coarse filters that forward candidate events to the Lambda.
# The Lambda makes the final decision (e.g. "is this CIDR really 0.0.0.0/0?").
# Patterns are pre-encoded to JSON so every map value has the same type.
# ---------------------------------------------------------------------------

locals {
  api_call = "AWS API Call via CloudTrail"

  rules = {
    cloudtrail-tampering = {
      description = "CDL-001: CloudTrail stopped, deleted or modified"
      pattern = jsonencode({
        "detail-type" = [local.api_call]
        detail = {
          eventSource = ["cloudtrail.amazonaws.com"]
          eventName   = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
        }
      })
    }

    iam-persistence = {
      description = "CDL-002..005: new users, keys, console passwords, admin policies"
      pattern = jsonencode({
        "detail-type" = [local.api_call]
        detail = {
          eventSource = ["iam.amazonaws.com"]
          eventName = [
            "CreateUser", "CreateAccessKey", "CreateLoginProfile",
            "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
          ]
        }
      })
    }

    network-exposure = {
      description = "CDL-006: security group ingress added"
      pattern = jsonencode({
        "detail-type" = [local.api_call]
        detail = {
          eventSource = ["ec2.amazonaws.com"]
          eventName   = ["AuthorizeSecurityGroupIngress"]
        }
      })
    }

    s3-exposure = {
      description = "CDL-007..008: bucket policy changes and Block Public Access removal"
      pattern = jsonencode({
        "detail-type" = [local.api_call]
        detail = {
          eventSource = ["s3.amazonaws.com"]
          eventName   = ["PutBucketPolicy", "DeleteBucketPublicAccessBlock"]
        }
      })
    }

    console-signin = {
      description = "CDL-009..010: root logins and logins without MFA"
      pattern = jsonencode({
        "detail-type" = ["AWS Console Sign In via CloudTrail"]
        detail = {
          eventName = ["ConsoleLogin"]
        }
      })
    }
  }
}

resource "aws_cloudwatch_event_rule" "detections" {
  for_each      = local.rules
  name          = "${var.project_name}-${each.key}"
  description   = each.value.description
  event_pattern = each.value.pattern
}

resource "aws_cloudwatch_event_target" "detections" {
  for_each = local.rules
  rule     = aws_cloudwatch_event_rule.detections[each.key].name
  arn      = aws_lambda_function.detector.arn
}

resource "aws_lambda_permission" "eventbridge" {
  for_each      = local.rules
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.detections[each.key].arn
}

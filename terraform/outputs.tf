output "trail_bucket" {
  value = aws_s3_bucket.trail.id
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "lambda_name" {
  value = aws_lambda_function.detector.function_name
}

output "lambda_log_group" {
  value = aws_cloudwatch_log_group.detector.name
}

output "next_step" {
  value = "Check ${var.alert_email} and click 'Confirm subscription' - alerts are not delivered until you do."
}

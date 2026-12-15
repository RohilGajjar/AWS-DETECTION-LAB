variable "region" {
  description = "Deploy region. Keep us-east-1: IAM and other global-service events reach EventBridge only there."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "cdl"
}

variable "alert_email" {
  description = "Email address that receives alerts. You must click the SNS confirmation link."
  type        = string
}

variable "auto_remediate" {
  description = "true = contain threats automatically; false = alert only."
  type        = bool
  default     = true
}

variable "protected_users" {
  description = "IAM user names whose new access keys are never auto-disabled (your own admin user)."
  type        = list(string)
  default     = []
}

variable "log_retention_days" {
  description = "Days to keep CloudTrail objects in S3 and Lambda logs in CloudWatch (small = cheap)."
  type        = number
  default     = 14
}

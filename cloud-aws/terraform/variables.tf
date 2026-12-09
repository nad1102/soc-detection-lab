variable "aws_region" {
  description = "AWS region for the lab resources."
  type        = string
  default     = "ap-southeast-2"
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name for CloudTrail logs."
  type        = string
}

variable "trail_name" {
  description = "CloudTrail trail name."
  type        = string
  default     = "soclab-mgmt-trail"
}

variable "is_multi_region_trail" {
  description = "Whether the trail captures all regions."
  type        = bool
  default     = false
}

variable "enable_logging" {
  description = "Whether CloudTrail logging is enabled after creation."
  type        = bool
  default     = false
}

variable "budget_name" {
  description = "AWS Budget name."
  type        = string
  default     = "soclab-zero-spend"
}

variable "budget_limit_usd" {
  description = "Monthly budget limit in USD."
  type        = string
  default     = "1"
}

variable "budget_alert_usd" {
  description = "Absolute spend threshold in USD for the budget alert."
  type        = string
  default     = "0.01"
}

variable "budget_alert_email" {
  description = "Email address for the budget alert. Do not commit a real address."
  type        = string
}

variable "tags" {
  description = "Tags applied to supported resources."
  type        = map(string)
  default = {
    Project = "soclab"
    Lab     = "cloudtrail-detection"
  }
}

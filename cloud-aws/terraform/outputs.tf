output "log_bucket_name" {
  description = "S3 bucket that receives CloudTrail logs."
  value       = aws_s3_bucket.logs.bucket
}

output "log_bucket_arn" {
  description = "ARN of the CloudTrail log bucket."
  value       = aws_s3_bucket.logs.arn
}

output "trail_arn" {
  description = "ARN of the CloudTrail trail."
  value       = aws_cloudtrail.trail.arn
}

output "budget_name" {
  description = "AWS Budget name."
  value       = aws_budgets_budget.zero_spend.name
}

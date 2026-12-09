# Terraform — CloudTrail detection sandbox

This module describes the same AWS sandbox used by
`../scripts/02-cloudtrail-setup.ps1`:

- private S3 log bucket with all four Block Public Access flags, versioning,
  AES256 encryption, and a 7-day lifecycle rule;
- CloudTrail bucket policy with `AWS:SourceArn` on both statements;
- CloudTrail trail with management events only, `include_global_service_events`,
  configurable multi-region, and configurable logging;
- `soclab-zero-spend` budget with an absolute `$0.01` alert.

## Safety

- **Do not run `terraform apply`** in the shared lab account without explicit
  approval. This module is provided as infrastructure-as-code evidence and
  validation, not as an automatic deployment.
- `enable_logging = false` and `is_multi_region_trail = false` are the safe
  defaults.
- The budget email is a variable; never commit a real address.

## Validate only

```powershell
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
```

`terraform init` downloads the AWS provider; it does not touch AWS. `validate`
does not create resources. Verified on 2026-12-09 with Terraform 1.9.8:
`fmt -check -recursive` exit 0 and `validate` "Success! The configuration is
valid." There is no `terraform apply` in the lab.

## Use

```powershell
Copy-Item terraform.tfvars.example terraform.tfvars
# edit bucket_name and budget_alert_email
terraform init
terraform plan
# only after approval:
# terraform apply
```

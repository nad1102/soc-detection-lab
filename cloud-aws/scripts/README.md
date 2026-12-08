# Reproduce the AWS CloudTrail lab

These are the manual steps used for the lab. Run them only in a dedicated AWS
sandbox account with a budget alert. Do not run them against production.

## 1. Check tools

```powershell
aws --version
sigma --version
aws sts get-caller-identity --profile soclab-sandbox --query Account --output text
```

## 2. Create budget and trail

- Create a budget before any resource (example: `soclab-zero-spend`, limit $1,
  alert at $0.01).
- Create a trail with management events only. For IAM and ConsoleLogin events,
  keep `IncludeGlobalServiceEvents=true` and either use a multi-region trail or
  query `us-east-1` with `lookup-events`.
- Store logs in a private S3 bucket with Block Public Access, versioning and a
  short lifecycle rule.

## 3. Simulate behaviours

Use a dedicated test user/role and a test bucket. Do not use production
identities.

```powershell
aws iam create-user --user-name soclab-attacker-test --profile soclab-sandbox
aws iam create-access-key --user-name soclab-attacker-test --profile soclab-sandbox
aws iam attach-user-policy --user-name soclab-attacker-test `
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile soclab-sandbox
aws sts assume-role --role-arn <soclab-test-role-arn> `
  --role-session-name soclab-test --profile soclab-sandbox
aws cloudtrail stop-logging --name soclab-mgmt-trail --profile soclab-sandbox
aws cloudtrail start-logging --name soclab-mgmt-trail --profile soclab-sandbox
```

## 4. Export and ingest

- Download the S3 log objects for the capture window, including the
  `us-east-1` prefix for IAM global events.
- Merge S3 records with `cloudtrail lookup-events` fallback records.
- Deduplicate by `eventID`, redact account IDs, keys and source IPs, then bulk
  index into Elastic under `cloudtrail-aws-*`.
- Keep the raw NDJSON and a SHA256 manifest.

## 5. Validate rules

```powershell
powershell -File tests\run-tests.ps1
```

The runner has 22 positive/negative cases, uses `$PSScriptRoot` for the repo
root and accepts `SIGMA_CLI` from the environment. GitHub Actions runs the same
suite on push and pull request.

For ELK validation, use the `cloudtrail-aws-current` alias (v2, 87 docs) and the
`cloudtrail-aws` index template; the main index `cloudtrail-aws-2026.12` remains
the 85-doc source snapshot.

## 6. Cleanup

```powershell
aws iam delete-access-key --user-name soclab-attacker-test --access-key-id <id> --profile soclab-sandbox
aws iam detach-user-policy --user-name soclab-attacker-test `
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile soclab-sandbox
aws iam delete-user --user-name soclab-attacker-test --profile soclab-sandbox
aws s3 rb s3://soclab-public-test-<suffix> --force --profile soclab-sandbox
```

Document retained resources (trail, log bucket, budget, admin profile) in
`evidence/cleanup.txt`. Rotate or delete the admin access key when the lab is
finished.

# Reproduce the AWS CloudTrail lab

These are the manual steps used for the lab. Run them only in a dedicated AWS
sandbox account with a budget alert. Do not run them against production.

Helper scripts:

- `01-check-env.ps1` - check AWS CLI, sigma, profile and Elasticsearch.
- `02-cloudtrail-setup.ps1` - create private S3 bucket + CloudTrail bucket policy
  (both statements bound to `AWS:SourceArn`) + trail + management selectors.
- `03-simulate-attacks.ps1` - dry-run by default; `-Execute` creates the test identities/events.
- `04-export-cloudtrail.ps1` - download S3 logs, redact, write NDJSON.
- `05-ingest-elk.ps1` - bulk ingest NDJSON into Elasticsearch; prompts for password.
  Creates a missing index with `bucketPolicy: flattened`, `policyDocument` and
  `policyArn` as `keyword`, both camelCase and PascalCase `eventSelectors` fields,
  and `PublicAccessBlockConfiguration` boolean fields; normalizes only lines whose
  `bucketPolicy` is a raw JSON string; every other line is indexed unchanged to
  preserve ISO-8601 timestamps and avoid PowerShell escaping.
- `06-cleanup.ps1` - dry-run by default; `-Execute` removes test identities/role and stops the trail.

The setup/simulate/cleanup scripts use the `soclab-sandbox` profile. Review the
commands before using `-Execute`; they create or delete real AWS resources.

Runtime-tested in the lab: `01` (exit 0), `02` (created bucket + trail + bucket
policy + management selectors + logging), `03 -Execute` (created user/key,
attached AdministratorAccess, created/assumed role, generated StopLogging and
StartLogging), `04` (243 redacted, de-duplicated records), `05` (243 records
indexed into a fresh flattened index), and `06 -Execute` (deleted user, role,
2 object versions and the bucket, stopped the trail). `02`/`03` were run against
temporary `soclab-verify-*` resources and the trail was deleted afterwards; the
retained `soclab-mgmt-trail` stayed untouched and stopped. `03
-PublicBucket <bucket>` is still the optional S5 path; without it S5 is skipped.

Two PowerShell/AWS CLI pitfalls found during the live run and fixed:

- `file://` JSON must be written compactly; the Windows CLI failed on a
  pretty-printed multi-line selectors file.
- `ConvertTo-Json` unwraps a single-element array. Use
  `ConvertTo-Json -InputObject $array` so `--advanced-event-selectors` receives
  `[...]`, not `{...}`.

## 1. Check tools

```powershell
aws --version
sigma --help   # sigma-cli has no --version flag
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

The runner has 76 positive/negative cases, uses `$PSScriptRoot` for the repo
root and accepts `SIGMA_CLI` from the environment. GitHub Actions runs the same
suite on push and pull request.

For ELK validation, use `cloudtrail-aws-main` (fixed main, 87 docs) or
`cloudtrail-aws-current` (v2, 87 docs) and the `cloudtrail-aws` index template;
`cloudtrail-aws-2026.12` remains the immutable 85-doc source snapshot.

## 6. Cleanup

```powershell
# Preferred: the script deletes access keys, the user, the role, stops the trail,
# and (with -DeleteBucket) removes every version/delete marker before the bucket.
powershell -File scripts\06-cleanup.ps1 -Bucket soclab-public-test-<suffix> -DeleteBucket -Execute
```

`s3 rb --force` alone fails with `BucketNotEmpty` on a versioned bucket, which
is why `06` lists and deletes object versions and delete markers first.

Document retained resources (trail, log bucket, budget, admin profile) in
`evidence/cleanup.txt`. Rotate or delete the admin access key when the lab is
finished.

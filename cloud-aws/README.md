# AWS CloudTrail detection lab

Purpose: capture real AWS CloudTrail management events in a small sandbox,
simulate ATT&CK behaviours, export the events, and validate Sigma rules against
real fixtures, synthetic edge cases and Elastic.

## Stack

- AWS account sandbox, region `ap-southeast-2` (Sydney).
- CloudTrail `soclab-mgmt-trail` -> S3 `aws-cloudtrail-logs-<account>-d5f347da`.
- The trail was **multi-region during evidence capture** (to include IAM global
  events in `us-east-1`), then switched to **single-region** after capture.
  Logging was stopped after evidence export.
- Elastic 8.17 index `cloudtrail-aws-2026.12` (85 docs), data view
  `cloudtrail-aws-*`.

## Rules (6)

| Rule | Technique | Status |
|---|---|---|
| `aws_console_login_no_mfa.yml` | T1078.004 | PASS real event + negative (event in `ap-southeast-2`) |
| `aws_iam_access_key_created.yml` | T1098.001 | PASS real `us-east-1` event + negative |
| `aws_iam_admin_policy_attached.yml` | T1098.003 | PASS real event + negative |
| `aws_cloudtrail_stopped_or_deleted.yml` | T1562.008 | PASS real event + negative |
| `aws_cloudtrail_updated.yml` | T1562.008 | PASS synthetic event + negative |
| `aws_s3_bucket_policy_public.yml` | T1530 | PASS local real fixture + ELK v2 replay (1 match; negative 0) |

## How to run

```powershell
# from the cloud-aws directory
powershell -File tests\run-tests.ps1
```

The test runner resolves the repo root from `$PSScriptRoot`; it does not depend
on `D:\Ryan`. Set `SIGMA_CLI` if `sigma` is not on PATH.

## Evidence

- `evidence/attack-timeline.csv` - S1-S5 and S1b UTC start/end.
- `evidence/raw/cloudtrail-2026-12-07.ndjson` - 55 records from S3 (redacted).
- `evidence/S1-summary.txt` / `evidence/S3-summary.txt` - redacted CLI evidence.
- `evidence/kibana-discover-cloudtrail.png` - Discover on `cloudtrail-aws-*`.
- `evidence/kibana-v2-public-match.png` - v2 query, public policy match = 1.
- `evidence/kibana-v2-public-negative.png` - v2 query, public + CloudTrail principal = 0.
- `evidence/kibana-v2-console-match.png` - v2 query, ConsoleLogin no-MFA match = 1.
- `evidence/raw/console-login-2026-12-08.ndjson` - redacted real ConsoleLogin event.
- `evidence/hashes.txt` - SHA256 manifest for key files.
- `report/case-study-cloud-01.md` - English case study with the wildcard FP,
  mapping fix and ConsoleLogin region lesson.

## Limitations

- `ConsoleLogin` was recorded in `ap-southeast-2`, not `us-east-1`; use the
  trail home region for console sign-in events in this account.
- The public bucket-policy event was dropped on the original ingest because of a
  mapping conflict. It is validated in the separate `cloudtrail-aws-2026.12-v2`
  index with `bucketPolicy` mapped as `flattened`; the v2 validation index has
  86 docs (85 reindexed + 1 replay). The main index remains 85 docs.
- The trail was switched to single-region after evidence capture. Future IAM and
  ConsoleLogin global events are not in this trail; use
  `cloudtrail lookup-events --region us-east-1` for those.
- `sigma check` 4.1.2 reports four ATT&CK tag warnings. The tags follow
  ATT&CK/SigmaHQ naming; the validator's tag data appears stale for
  `defense_evasion` and `T1562.008`.
- Account ID, access keys and source IPs are redacted in indexed docs.

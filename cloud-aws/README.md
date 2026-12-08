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
- Elastic 8.17 snapshot `cloudtrail-aws-2026.12` (85 docs, immutable original
  ingest); fixed main `cloudtrail-aws-2026.12-main` (85 docs) with
  `bucketPolicy` mapped as `flattened`.
- Validation index `cloudtrail-aws-2026.12-v2` (87 docs: 85 + S3 replay +
  ConsoleLogin replay).
- Aliases: `cloudtrail-aws-main` -> fixed main; `cloudtrail-aws-current` -> v2.
- Index template `cloudtrail-aws` keeps the flattened mapping for future indices.
- Data views: `CloudTrail main (fixed)` and `CloudTrail current (v2)`.

## Rules (6)

| Rule | Technique | Status |
|---|---|---|
| `aws_console_login_no_mfa.yml` | T1078.004 | PASS real event + negative (event in `ap-southeast-2`) |
| `aws_iam_access_key_created.yml` | T1098.001 | PASS real `us-east-1` event + negative |
| `aws_iam_admin_policy_attached.yml` | T1098.003 | PASS real event + negative |
| `aws_cloudtrail_stopped_or_deleted.yml` | T1562.008 | PASS real event + negative |
| `aws_cloudtrail_updated.yml` | T1562.008 | PASS real event + negative |
| `aws_s3_bucket_policy_public.yml` | T1530 | PASS local real fixture + ELK v2 converted query (1 match; negative 0) |

## How to run

```powershell
# from the cloud-aws directory
powershell -File tests\run-tests.ps1
```

The test runner resolves the repo root from `$PSScriptRoot`; it does not depend
on `D:\Ryan`. Set `SIGMA_CLI` if `sigma` is not on PATH. It runs 26 positive and
negative cases and exits non-zero on failure. GitHub Actions runs the same suite
on every push and pull request (`.github/workflows/detections.yml`).

## Evidence

- `evidence/attack-timeline.csv` - S1-S5 and S1b UTC start/end.
- `evidence/raw/cloudtrail-2026-12-07.ndjson` - 55 records from S3 (redacted).
- `evidence/S1-summary.txt` / `evidence/S3-summary.txt` - redacted CLI evidence.
- `evidence/kibana-discover-cloudtrail.png` - Discover on `cloudtrail-aws-*`.
- `evidence/kibana-v2-public-match.png` - v2 query, public policy match = 1.
- `evidence/kibana-v2-public-negative.png` - v2 query, public + CloudTrail principal = 0.
- `evidence/kibana-v2-console-match.png` - v2 query, ConsoleLogin no-MFA match = 1.
- `evidence/kibana-v2-sigma-converted-match.png` - exact `sigma convert` Lucene
  query on v2, match = 1.
- `evidence/raw/console-login-2026-12-08.ndjson` - redacted real ConsoleLogin event.
- `evidence/raw/update-trail-2026-12-08.ndjson` - redacted real UpdateTrail event.
- `evidence/hashes.txt` - SHA256 manifest for key files.
- `report/case-study-cloud-01.md` - English case study with the wildcard FP,
  mapping fix and ConsoleLogin region lesson.

## Limitations

- `ConsoleLogin` was recorded in `ap-southeast-2`, not `us-east-1`; use the
  trail home region for console sign-in events in this account.
- The original snapshot `cloudtrail-aws-2026.12` dropped `bucketPolicy` because
  of a mapping conflict. The fixed main index `cloudtrail-aws-2026.12-main`
  (85 docs) and validation v2 (87 docs) both map it as `flattened`. Use the
  `cloudtrail-aws-main` alias for the fixed main, or `cloudtrail-aws-current`
  for the replay validation index.
- The trail was switched to single-region and stopped after evidence capture.
  Future IAM and ConsoleLogin global events are not in this trail; use
  `cloudtrail lookup-events` in the relevant home region.
- `sigma check` 4.1.2 reports four ATT&CK tag warnings and two escaped-wildcard
  notices (`\*` is intentional). CI runs with `-x attacktag -x
  escaped_wildcard`; local `sigma check` without exclusions will show them.
- Account ID, access keys and source IPs are redacted in indexed docs.

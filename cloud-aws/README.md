# AWS CloudTrail detection lab

Purpose: capture real AWS CloudTrail management events for a small sandbox,
simulate five ATT&CK behaviours, export the events, and validate Sigma rules
against both fixtures and Elastic.

## Stack

- AWS account sandbox, region `ap-southeast-2` (Sydney).
- CloudTrail `soclab-mgmt-trail` -> S3 `aws-cloudtrail-logs-<account>-d5f347da`.
- Trail is **multi-region** (deviation: quick-create; single-region was not
  completed in the console wizard).
- Elastic 8.17 index `cloudtrail-aws-2026.12` (82 docs), data view
  `cloudtrail-aws-*`.

## Rules (5)

| Rule | Technique | Status |
|---|---|---|
| `aws_console_login_no_mfa.yml` | T1078.004 | PENDING (no ConsoleLogin event generated) |
| `aws_iam_access_key_created.yml` | T1098.001 | PASS (real us-east-1 event + negative) |
| `aws_iam_admin_policy_attached.yml` | T1098.003 | PASS (real event + negative) |
| `aws_cloudtrail_stopped_or_deleted.yml` | T1562.008 | PASS (real event + negative) |
| `aws_s3_bucket_policy_public.yml` | T1530 | PASS (real event + negative) |

## How to run

```powershell
# tools (host)
D:\HyperV\python-embed\Scripts\sigma.exe check detections\sigma\cloud
D:\HyperV\python-embed\Scripts\sigma.exe match detections\sigma\cloud\<rule>.yml `
  --events tests\fixtures\<event>.json --product aws --service cloudtrail
powershell -File tests\run-tests.ps1
```

AWS CLI profile: `soclab-sandbox` (host-only credentials, never committed).

## Evidence

- `evidence/attack-timeline.csv` â€” S1â€“S5 UTC start/end.
- `evidence/raw/cloudtrail-2026-12-07.ndjson` â€” 55 records from S3 (redacted).
- `evidence/S1-summary.txt` / `evidence/S3-summary.txt` â€” redacted CLI evidence.
- `evidence/kibana-discover-cloudtrail.png` â€” Discover on `cloudtrail-aws-*`.
- `evidence/hashes.txt` â€” SHA256.

## Limitations

- Multi-region trail, not single-region.
- `CreateAccessKey` event never appeared in CloudTrail lookup/S3; rule untested.
- No console login event was generated; no-MFA rule untested.
- Public bucket-policy event exists in Elastic by `eventID` but the nested
  `bucketPolicy` object was dropped on ingest due a mapping conflict
  (Principal object vs string).
- Account ID, access keys and source IPs are redacted in indexed docs.

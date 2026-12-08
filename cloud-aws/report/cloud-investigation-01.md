# Cloud investigation 01 â€” AWS CloudTrail sandbox

## Summary

Five ATT&CK behaviours were executed in an AWS sandbox (S1â€“S5). CloudTrail
delivered 55 records to S3 plus 38 records via `lookup-events` (fallback),
ingested into Elastic index `cloudtrail-aws-2026.12` (82 docs). Three of five
Sigma rules matched real events; two rules could not be validated because the
expected events were not delivered (CreateAccessKey, ConsoleLogin).

## Scope

- AWS account: sandbox (`<ACCOUNT_ID>`), region `ap-southeast-2`.
- Trail: `soclab-mgmt-trail`, multi-region, management events only.
- Time: 2026-12-07 16:01â€“16:15 UTC.
- Budget: `soclab-zero-spend` ($0.01 threshold) created before resources.

## Data sources

| Source | Records |
|---|---:|
| S3 CloudTrail gzip (8 files) | 55 |
| CloudTrail lookup-events (fallback) | 38 |
| Elastic `cloudtrail-aws-2026.12` | 82 |

Account ID, access keys and source IPs are redacted in indexed documents.

## Timeline

| ID | UTC | eventName | Note |
|---|---|---|---|
| S1 | 16:12:34â€“16:12:39 | CreateUser / CreateAccessKey | attacker user + key |
| S2 | 16:12:39â€“16:12:42 | AttachUserPolicy | AdministratorAccess |
| S3 | 16:12:42â€“16:13:20 | AssumeRole | first denied, then success |
| S4 | 16:13:20â€“16:13:27 | StopLogging / StartLogging | trail test |
| S5 | 16:13:27â€“16:13:34 | PutBucketPolicy | public read on test bucket |

## Detection results

| Rule | S1 | S2 | S3 | S4 | S5 | ELK hits |
|---|---|---|---|---|---|---|
| ConsoleLogin no MFA | â€” | â€” | â€” | â€” | â€” | 0 |
| IAM access key created | miss | â€” | â€” | â€” | â€” | 0 |
| Admin policy attached | â€” | hit | â€” | â€” | â€” | 1 |
| CloudTrail stopped | â€” | â€” | â€” | hit | â€” | 1 |
| S3 public policy | â€” | â€” | â€” | â€” | hit | 1 (by eventID) |

## Tuning notes

No rule was tuned after the first run. No false positives were observed in the
small sandbox dataset.

## Gaps and limitations

- `CreateAccessKey` did not appear in CloudTrail lookup or S3, despite two API
  calls; rule untested.
- No ConsoleLogin event was generated; no-MFA rule untested.
- Trail is multi-region (quick-create) instead of single-region.
- Public bucket-policy doc had to drop `requestParameters.bucketPolicy` on
  ingest due a dynamic mapping conflict (Principal object vs string).
- S6 (manual console login) was not performed.

## Lessons learned

- CloudTrail delivery is not instantaneous; `lookup-events` is useful but was
  also missing CreateAccessKey.
- Dynamic mapping needs explicit types for polymorphic fields such as
  `Principal` (object vs string).
- A zero-spend budget and a dedicated test bucket make the sandbox safe to run.

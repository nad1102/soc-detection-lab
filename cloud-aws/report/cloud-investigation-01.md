# Cloud investigation 01 - AWS CloudTrail sandbox

> **2026-12-18 update:** This report documents the initial 2026-12-07/08 capture (8 rules, 51 tests). The cloud suite now covers **10 Sigma rules and 76/76 Sigma + ELK temp-index tests** (all 10 rules backed by real AWS events/fixtures, including real `PutBucketPublicAccessBlock` & `DeleteBucketPublicAccessBlock` telemetry). See `../README.md` and `../coverage.md` for current totals.

## Summary

ATT&CK behaviours were executed in an AWS sandbox (S1-S5, plus S1b for a second
access key). CloudTrail delivered 55 records to S3, 38 records via
`lookup-events` fallback, and 3 `CreateAccessKey` records from the `us-east-1`
lookup. After deduplication by `eventID`, 85 unique documents were indexed into
Elastic `cloudtrail-aws-2026.12`.

Five rules were validated with real events, one with a real fixture plus an ELK
v2 converted query, and two with synthetic fixtures (IAM inline admin policy,
CloudTrail event selectors). All eight rules have positive and negative tests;
the suite has 51 cases. A false positive in the S3 public policy rule was found
during review and fixed before commit.

## Scope

- AWS account: sandbox (`<ACCOUNT_ID>`), primary region `ap-southeast-2`.
- Trail: `soclab-mgmt-trail`, multi-region during capture; switched to
  single-region and stopped after evidence capture.
- Time: 2026-12-07 16:01-16:20 UTC.
- Budget: `soclab-zero-spend` ($1 limit, $0.01 alert threshold).

## Data sources

| Source | Records |
|---|---:|
| S3 CloudTrail gzip (8 files) | 55 |
| CloudTrail `lookup-events` fallback | 38 |
| `lookup-events` `us-east-1` (CreateAccessKey) | 3 |
| **Raw total** | **96** |
| **Unique by eventID / indexed** | **85** |
| Duplicates removed | 11 |
| Fixed main index | 87 (`cloudtrail-aws-2026.12-main`, bucketPolicy flattened) |
| v2 validation index | 87 (85 reindexed + S3 replay + ConsoleLogin replay) |

The raw S3 NDJSON is a partial snapshot ending at 16:12:36; S2-S5 and S1b are
present in the index via `lookup-events`. Account ID, access keys and source IPs
are redacted.

## Timeline

| ID | UTC | eventName | Note |
|---|---|---|---|
| S1 | 16:12:34-16:12:39 | CreateUser / CreateAccessKey | attacker user + key |
| S1b | 16:18:05 | CreateAccessKey | second key for detection |
| S2 | 16:12:39-16:12:42 | AttachUserPolicy | AdministratorAccess |
| S3 | 16:12:42-16:13:20 | AssumeRole | first denied, then success |
| S4 | 16:13:20-16:13:27 | StopLogging / StartLogging | trail test |
| S5 | 16:13:27-16:13:34 | PutBucketPolicy | public read on test bucket |
| S7 | 2026-12-08 00:43:36 | UpdateTrail | trail switched to single-region |
| S6 | 2026-12-08 02:05:12 | ConsoleLogin | real no-MFA login, `ap-southeast-2` |

## Detection results

| Rule | Result | ELK hits | Notes |
|---|---|---:|---|
| ConsoleLogin no MFA | PASS real | 1 | Event recorded in `ap-southeast-2` |
| IAM access key created | PASS real | 3 | Event found in `us-east-1` |
| Admin policy attached | PASS real | 1 | AdministratorAccess |
| CloudTrail stopped/deleted | PASS real | 1 | StopLogging |
| CloudTrail updated | PASS real | local | Event at 2026-12-08 00:43:36Z |
| S3 public policy | PASS local + ELK converted query | 1 | `sigma convert` Lucene; negative = 0 |
| IAM inline admin policy | PASS synthetic | 4 | 4 positive / 4 negative; ELK regex query 4/0 |
| CloudTrail event selectors | PASS synthetic | 2 | 2 positive / 2 negative; ELK query |

## Tuning notes

- The S3 rule originally used `Principal: '*'`; in Sigma `*` is a wildcard, so it
  matched the CloudTrail service-principal policy too. Fixed with a literal
  `requestParameters.bucketPolicy.Statement.Principal: '\*'`, an
  `Effect: Allow` requirement, and an explicit `PutBucketAcl` selection.
- Added negative tests for the CloudTrail service-principal policy, a private
  ACL, a `Deny` statement with a wildcard principal, an enabled public-access
  block, and failed calls; added positives for a `Principal.AWS` array,
  `authenticated-read`, ACL XML `AllUsers` / `AuthenticatedUsers`,
  `DeleteBucketPublicAccessBlock`, a disabled `PutBucketPublicAccessBlock`, and a raw
  JSON-string policy using a Principal-adjacent regex. Negative raw-string cases
  include a private service principal and a private principal with
  `"Action":"*"`.
- Added `errorCode|exists: true` filters so failed API calls do not alert.
- `05-ingest-elk.ps1` normalizes a raw-string `bucketPolicy` to an object before
  indexing; `flattened` rejects a string value.
- Split `UpdateTrail` out of the high-severity StopLogging/DeleteTrail rule.
- No false-positive rate is claimed: the dataset is too small. The known S3
  false positive was found and fixed.

## Gaps and limitations

- ConsoleLogin is region-agnostic in the rule; the real event was recorded in
  `ap-southeast-2` (trail home region) and the synthetic fixture uses
  `us-east-1`. Query the trail home region for this account.
- The original snapshot dropped `requestParameters.bucketPolicy` because of a
  mapping conflict (object vs string). The fixed main index
  `cloudtrail-aws-2026.12-main` (87 docs, alias `cloudtrail-aws-main`) maps it as
  `flattened`; the validation index v2 (87 docs) also maps it and contains the
  S3/ConsoleLogin replays. The `cloudtrail-aws` template keeps the mapping for
  future indices.
- The trail is single-region and stopped after capture; future IAM/ConsoleLogin
  global events must be queried in the relevant home region.
- `sigma check` 4.1.2 reports only the two intentional `escaped_wildcard`
  notices for `\*` (the two parsed-object branches; the raw-string regex is not
  flagged); the
  ATT&CK tags are valid against ATT&CK 20.1 (`T1685.002` replaced the older
  `T1562.008`). CI excludes only `escaped_wildcard` and requires zero remaining
  issues.
- **Known S3 cross-statement FP:** a policy that mixes a private `Allow`
  statement with a `Deny` statement carrying `Principal: "*"` can cross-match in
  `sigma match` on the parsed object **and** in Elasticsearch `flattened`,
  because `flattened` has no nested boundary between `Statement` array elements.
  Triage before suppressing.
- **Out of scope for the S3 rule:** account-level
  `PutPublicAccessBlock` / `DeletePublicAccessBlock`
  (`s3control.amazonaws.com`) and object-level `PutObjectAcl`.
- IAM inline-admin and CloudTrail event-selector rules use synthetic fixtures;
  `PutInsightSelectors` with an empty array is out of scope.
- Terraform is validated only; no `terraform apply` was run.
- Splunk SPL is conversion-only because Docker was not running.
- No data events (S3 object-level, Lambda) were enabled.

## Lessons learned

- IAM `CreateAccessKey` is a global event; query `us-east-1`, not the primary
  region.
- CloudTrail delivery is not instantaneous; export after the lab finishes and
  reconcile S3 with `lookup-events`.
- Polymorphic fields such as `Principal` need explicit mapping or a normalized
  JSON field before detection rules can rely on them.

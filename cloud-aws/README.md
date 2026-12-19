# AWS CloudTrail detection lab

Purpose: capture real AWS CloudTrail management events in a small sandbox,
simulate ATT&CK behaviors, export the events, and validate Sigma rules against
real fixtures, synthetic edge cases and Elastic.

## Stack

- AWS account sandbox, region `ap-southeast-2` (Sydney).
- CloudTrail `soclab-mgmt-trail` -> S3 `aws-cloudtrail-logs-<account>-d5f347da`.
- The trail was **multi-region during evidence capture** (to include IAM global
  events in `us-east-1`), then switched to **single-region** after capture.
  Logging was stopped after evidence export.
- Elastic 8.17 snapshot `cloudtrail-aws-2026.12` (85 docs, immutable original
  ingest); fixed main `cloudtrail-aws-2026.12-main` (87 docs) with
  `bucketPolicy` mapped as `flattened`.
- Validation index `cloudtrail-aws-2026.12-v2` (87 docs: 85 + S3 replay +
  ConsoleLogin replay).
- Aliases: `cloudtrail-aws-main` -> fixed main; `cloudtrail-aws-current` -> v2.
- Index template `cloudtrail-aws` keeps the flattened mapping and
  `number_of_replicas: 0` for future indices.
- Data views: `CloudTrail main (fixed)`, `CloudTrail current (v2)`, and
  `CloudTrail snapshot (85)` (the old `cloudtrail-aws-*` view was narrowed to the
  immutable snapshot so it no longer counts all three indices).
- Terraform IaC: `terraform/` (`fmt -check` + `validate`; no `apply`).
- Splunk SPL: `../detections/splunk/queries.spl` (conversion-only; Docker was
  not running, so no live Splunk execution).
- ATT&CK Navigator layer: `../detections/attack-navigator-layer.json`.

## Rules (10)

| Rule | Technique | Status |
|---|---|---|
| `aws_console_login_no_mfa.yml` | T1078.004 | PASS real no-MFA event + real Root MFA (`us-west-2`) negative + us-east-1 fixture + federated SSO & MFA negatives |
| `aws_root_account_activity.yml` | T1078.004 | PASS real Root events (`attach-user-policy.json`, `root-console-login-real.json` in `us-west-2` with `MFAUsed: Yes`) + synthetic pos + `AwsServiceEvent`/`invokedBy`/IAMUser negatives (8/8) |
| `aws_iam_access_key_created.yml` | T1098.001 | PASS real `us-east-1` event + negative |
| `aws_iam_admin_policy_attached.yml` | T1098.003 | PASS real event + negative (tagged `persistence` + `privilege-escalation`); ELK temp-index 4/4 (requires `policyArn` keyword) |
| `aws_cloudtrail_stopped_or_deleted.yml` | T1685.002 | PASS real event + negative; ELK temp-index 4/4 |
| `aws_cloudtrail_trail_weakened.yml` | T1685.002 | PASS real `UpdateTrail` (`isMultiRegionTrail: false`) + synthetic + `snsTopicName`-only & failed negatives; ELK temp-index 4/4 |
| `aws_cloudtrail_updated.yml` | T1685.002 | PASS real event + negative (downgraded to `low`; `trail_weakened` is the high-fidelity rule); ELK temp-index 4/4 |
| `aws_s3_bucket_policy_public.yml` | T1530 | PASS real S3 policy + real `PutBucketPublicAccessBlock` & `DeleteBucketPublicAccessBlock` + ELK converted query (22 S3 cases: 13 positives / 9 negatives, 0 negative matches; ELK temp-index 22/22) |
| `aws_iam_inline_admin_policy.yml` | T1098 | PASS real `PutUserPolicy` (`us-east-1`, `13/13` cases) + synthetic (`CreatePolicy`, `*:*`, `NotAction`, reordered keys); ELK temp-index 13/13 |
| `aws_cloudtrail_event_selectors_modified.yml` | T1685.002 | PASS real `PutEventSelectors` (`ap-southeast-2` camelCase, `9/9` cases) + synthetic PascalCase/`advancedEventSelectors`; ELK temp-index 9/9 |

> **Lab finding (Root activity):** Inspecting the real lab `attach-user-policy.json`
> fixture showed that lab admin actions were performed using `userIdentity.type: Root`
> (`mfaAuthenticated: false`). That is the exact operational risk
> `aws_root_account_activity.yml` is designed to catch.
>
> **Lab finding (`policyArn` dynamic `text` mapping):** Running exact
> `sigma convert -t lucene --without-pipeline` queries against existing
> `cloudtrail-aws-main` / `cloudtrail-aws-current` returned `0` hits for
> `aws_iam_admin_policy_attached.yml` (`raw_count=0`), because dynamic mapping
> stores `requestParameters.policyArn` as `text` (splitting on `:` and `/`)
> plus `.keyword`; querying `requestParameters.policyArn.keyword` restored the
> real match (`keyword_count=1`). `05-ingest-elk.ps1` now maps `policyArn` as
> `keyword` for new indices. Recommendation: add `policyArn` `keyword` to the
> `cloudtrail-aws` template or deploy with a `.keyword` field mapping (not
> applied to existing indices due to the lab guardrail).

**ATT&CK version note:** Sigma's validator (sigma-cli 4.1.2 / ATT&CK 20.1) uses
the current MITRE taxonomy. In ATT&CK 20.1 the old `T1562.008` ("Disable Cloud
Logs") is replaced by `T1685.002` ("Disable or Modify Cloud Log") under the
`defense-impairment` tactic. The rules use the current IDs so `sigma check` is
clean; the old ID is kept here only for readers coming from older material.

## S3 public-policy rule

The rule requires an `Allow` statement, so a `Deny` statement with
`Principal: "*"` (for example an `aws:SecureTransport` enforcement policy) is not
an alert. It matches:

- `PutBucketPolicy` with `Effect: Allow` and `Principal: '\*'`;
- `PutBucketPolicy` with `Effect: Allow` and `Principal.AWS: '\*'` (including an
  array containing `"*"`);
- `PutBucketAcl` with `public-read`, `public-read-write`, or
  `authenticated-read`;
- `PutBucketAcl` with an ACL XML `AccessControlPolicy` grant URI containing
  `AllUsers` or `AuthenticatedUsers` (object or array form);
- `DeleteBucketPublicAccessBlock` (bucket-level `s3.amazonaws.com`; account-level
  is `s3control.amazonaws.com` `PutPublicAccessBlock`/`DeletePublicAccessBlock`);
- `PutBucketPublicAccessBlock` where any of `BlockPublicAcls`,
  `IgnorePublicAcls`, `BlockPublicPolicy`, or `RestrictPublicBuckets` inside
  `requestParameters.PublicAccessBlockConfiguration` (PascalCase booleans
  confirmed in real AWS telemetry) is `false`;
- a `PutBucketPolicy` whose `bucketPolicy` is a raw JSON string containing
  `"Allow"` and a **Principal-adjacent** literal `"*"` (regex:
  `"Principal"\s*:\s*("\*"|\{\s*"AWS"\s*:\s*("\*"|\[[^\]]*"\*"[^\]]*\]))`).
  Private raw-string Allow policies with a service principal, or with
  `"Action":"*"` / `"Resource":"*"` but a private principal, are negative tests.
- all of the above only when `errorCode` is absent.

`\*` is a literal escaped wildcard, not a Sigma wildcard. Cloud default reports
two intentional `escaped_wildcard` notices (the parsed-object branches); the
raw-string regex is validated in Sigma and Elasticsearch 8.17. CI excludes only
`escaped_wildcard`.

`05-ingest-elk.ps1` normalizes a raw-string `requestParameters.bucketPolicy`
into an object before indexing, because Elasticsearch `flattened` rejects a
string value for that field. This keeps one mapping for object and string
events; the Sigma rule still covers the raw string for non-Elastic backends.
For the IAM inline-admin rule, `requestParameters.policyDocument` is mapped as
`keyword` so the Lucene regex runs.

## IAM inline/custom admin policy rule

`aws_iam_inline_admin_policy.yml` covers `PutUserPolicy`, `PutRolePolicy`,
`PutGroupPolicy`, `CreatePolicy` (closing the `CreatePolicy` → `AttachUserPolicy`
escalation gap), and `CreatePolicyVersion` when the policy document has `"Allow"`
plus `"Action": "*"`/`"*:*"`/`"iam:*"` or `"NotAction"` on `"Resource": "*"` or
`["*"]`. The checks are split so key order does not matter (`Action`/`Resource`
may come before `Effect`). It requires `errorCode` to be absent. Fixtures include
7 positives and 5 negatives. A policy that mixes a non-Allow statement containing
the literal text `"Allow"` with an admin action/resource in another statement can
cross-match; triage before suppressing.

## CloudTrail event-selector rule

`aws_cloudtrail_event_selectors_modified.yml` covers `PutEventSelectors` with
`IncludeManagementEvents: false`, `ReadWriteType: ReadOnly`, basic
`ExcludeManagementEventSources` (`kms.amazonaws.com`, `rdsdata.amazonaws.com`),
or `advancedEventSelectors` restricting `readOnly = true` or excluding an
`eventSource` (`notEquals`), and excludes failed calls. Both **camelCase** (`includeManagementEvents`, `readWriteType`,
`excludeManagementEventSources`, observed in real AWS CloudTrail telemetry) and
**PascalCase** (synthetic fixtures) are matched explicitly. Full basic and full
`advancedEventSelectors` (`eventCategory equals ["Management"]`) are negative
tests. `advancedEventSelectors` clauses can cross-match across `fieldSelectors`
array objects; simply omitting a Management selector (= absence) and
`PutInsightSelectors` with an empty `insightSelectors` array are documented as
out of scope because Sigma cannot reliably express absence/empty arrays.

## How to run

```powershell
# from the cloud-aws directory (Sigma harness, 76 cases)
powershell -File tests\run-tests.ps1

# live Elastic validation across all 10 rules (76 cases, mirrors 05-ingest-elk.ps1)
powershell -File tests\run-elastic-cloud-tests.ps1 -Elastic "http://192.168.12.3:9200" -CredFile "D:\HyperV\cred.txt"
```

The Sigma test runner resolves the repo root from `$PSScriptRoot`; it does not depend
on `D:\Ryan`. Set `SIGMA_CLI` if `sigma` is not on PATH. It runs **76 positive
and negative cases** and exits non-zero on failure. `tests/run-elastic-cloud-tests.ps1`
runs all **76 cases** against live Elastic using `sigma convert -t lucene --without-pipeline`
and a temp-index mapping mirroring `05-ingest-elk.ps1` (**76/76 PASS**,
`remaining=0`). GitHub Actions validates the Sigma rules and runs the offline
suite on every push and pull request (`.github/workflows/detections.yml`).

## Evidence

- `evidence/attack-timeline.csv` - S1-S5 and S1b UTC start/end.
- `evidence/raw/cloudtrail-2026-12-07.ndjson` - 55 records from S3 (redacted).
- `evidence/S1-summary.txt` / `evidence/S3-summary.txt` - redacted CLI evidence.
- `evidence/kibana-discover-cloudtrail.png` - Discover on the CloudTrail data.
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

- `ConsoleLogin` is region-agnostic in the rule and excludes federated identity
  types (`AssumedRole`, `FederatedUser`, `SAMLUser`, `WebIdentityUser`). Real
  sandbox logins were recorded in `ap-southeast-2` (no-MFA IAMUser),
  `us-west-2` (Root with `MFAUsed: Yes` via `root-console-login-real.json`,
  which proves Root `ConsoleLogin` must be queried in the signin region, not just
  `us-east-1` or `ap-southeast-2`), and the synthetic fixture uses `us-east-1`.
- All 10 cloud rules (76/76 cases, all 10 validated with real AWS CloudTrail
  events/fixtures) are validated via ELK temp-index testing
  (`tests/run-elastic-cloud-tests.ps1`, exact `sigma convert -t lucene --without-pipeline`
  queries, test mapping mirroring `05-ingest-elk.ps1`). Existing immutable
  indices `cloudtrail-aws-main`/`current` map `policyArn` dynamically as `text`+`.keyword`,
  so `--without-pipeline` returns 0 on those legacy indices unless `.keyword` is used.
- The original snapshot `cloudtrail-aws-2026.12` dropped `bucketPolicy` because
  of a mapping conflict. The fixed main index `cloudtrail-aws-2026.12-main`
  (87 docs) and validation v2 (87 docs) both map it as `flattened`.
- The trail was switched to single-region and stopped after evidence capture.
  Future IAM and ConsoleLogin global events are not in this trail; use
  `cloudtrail lookup-events` in the relevant home region.
- `sigma check` reports only the two intentional `escaped_wildcard` notices for
  `\*`. CI runs `sigma check -x escaped_wildcard` and requires zero errors,
  zero condition errors and zero remaining issues.
- **Known cross-statement FP:** mixed Allow+Deny S3 policies or mixed IAM
  policies can cross-match in `sigma match` and Elasticsearch `flattened`.
- **Out of scope:** account-level `PutPublicAccessBlock` /
  `DeletePublicAccessBlock` (`s3control.amazonaws.com`), object-level `PutObjectAcl`, omitted
  Management selectors in `advancedEventSelectors`, and empty
  `PutInsightSelectors`.
- Terraform is validated only (`fmt -check`, `init -backend=false`, `validate`);
  `terraform apply` was not run.
- Splunk SPL is conversion-verified only; Docker was not running, so no live
  Splunk execution was performed.
- Account ID, access keys, principal IDs and source IPs are redacted in indexed
  docs.

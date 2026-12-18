# Cloud coverage matrix

ATT&CK IDs follow the current MITRE taxonomy used by sigma-cli 4.1.2
(ATT&CK 20.1). The former `T1562.008` is now `T1685.002`.

| Technique | Tactic | Rule | Log source | Local test | ELK query | Gap |
|---|---|---|---|---|---|---|
| T1078.004 | Initial Access / Stealth | `aws_console_login_no_mfa.yml` | CloudTrail ConsoleLogin | **PASS real no-MFA + real Root MFA (`us-west-2`) neg + us-east-1 fixture + SSO neg** | **PASS temp ELK** (6/6) + 1 real | Federated roles excluded; Root ConsoleLogin emitted in signin region (`us-west-2`) |
| T1078.004 | Privilege Escalation | `aws_root_account_activity.yml` | CloudTrail `userIdentity.type: Root` | **PASS real (`attach-user-policy.json`, `root-console-login-real.json`) + synthetic pos + `AwsServiceEvent`/`invokedBy`/IAMUser neg** | **PASS temp ELK** (8/8) | Older `attach-user-policy` had `mfaAuthenticated: false`; recent `ConsoleLogin` (`us-west-2`) has `MFAUsed: Yes`; excludes `userIdentity.invokedBy` |
| T1098.001 | Persistence | `aws_iam_access_key_created.yml` | CloudTrail CreateAccessKey | **PASS real** (+ neg) | **PASS temp ELK** (3/3) + 3 real | Event only in `us-east-1` lookup |
| T1098.003 | Persistence / Privilege Escalation | `aws_iam_admin_policy_attached.yml` | CloudTrail Attach*Policy | **PASS real** (+ neg) | **PASS temp ELK** (4/4; `policyArn` keyword) + 1 real (`.keyword`) | Legacy `cloudtrail-aws-main` maps `policyArn` as `text` (`0` without `.keyword`, `1` with `.keyword`); `05` now maps `keyword` |
| T1685.002 | Defense Impairment | `aws_cloudtrail_stopped_or_deleted.yml` | CloudTrail StopLogging / DeleteTrail | **PASS real** (+ neg) | **PASS temp ELK** (4/4) + 1 real | UpdateTrail handled by separate rules |
| T1685.002 | Defense Impairment | `aws_cloudtrail_trail_weakened.yml` | CloudTrail UpdateTrail (security settings) | **PASS real (`update-trail-real.json`) + synthetic + `snsTopicName`-only neg** | **PASS temp ELK** (4/4) | Real event sets `isMultiRegionTrail: false` |
| T1685.002 | Defense Impairment | `aws_cloudtrail_updated.yml` | CloudTrail UpdateTrail (generic, `level: low`) | **PASS real** (+ neg) | **PASS temp ELK** (4/4) + local real | Downgraded to `low`; high-fidelity rule is `trail_weakened` |
| T1530 | Collection | `aws_s3_bucket_policy_public.yml` | CloudTrail PutBucketPolicy / PutBucketAcl / PublicAccessBlock | **PASS real policy + real `PutBucketPublicAccessBlock` & `DeleteBucketPublicAccessBlock`** (+ neg) | **PASS temp ELK** (22/22) + v2 (11; neg 0) | `bucketPolicy` flattened; `PublicAccessBlockConfiguration` PascalCase booleans; raw string normalized by `05` |
| T1098 | Persistence / Privilege Escalation | `aws_iam_inline_admin_policy.yml` | CloudTrail Put*Policy / CreatePolicy / CreatePolicyVersion | **PASS real `PutUserPolicy` (`us-east-1`)** + synthetic (8 pos / 5 neg) | **PASS temp ELK** (13/13) | `policyDocument` must be keyword for regex; key order is not fixed |
| T1685.002 | Defense Impairment | `aws_cloudtrail_event_selectors_modified.yml` | CloudTrail PutEventSelectors (basic + `advancedEventSelectors`) | **PASS real `PutEventSelectors` (`ap-southeast-2` camelCase)** + synthetic PascalCase (6 pos / 3 neg) | **PASS temp ELK** (9/9) | Real CloudTrail logs camelCase (`readWriteType`/`includeManagementEvents`); rule supports both cases; omitted selector/empty `PutInsightSelectors` out of scope |

## S3 rule coverage detail

| Case | Covered | Test |
|---|---|---|
| `PutBucketPolicy` Allow + `Principal: "*"` | Yes | `put-bucket-policy-public.json` (positive) |
| `PutBucketPolicy` Allow + `Principal.AWS: "*"` | Yes | `put-bucket-policy-public-aws.json` (positive) |
| `PutBucketPolicy` Allow + `Principal.AWS: ["...", "*"]` | Yes | `put-bucket-policy-public-aws-array.json` (positive) |
| `PutBucketPolicy` Deny + `Principal: "*"` (e.g. TLS enforcement) | No alert | `put-bucket-policy-deny-wildcard.json` (negative) |
| `PutBucketAcl` `public-read` / `public-read-write` | Yes | `put-bucket-acl-public*.json` (positive) |
| `PutBucketAcl` `authenticated-read` | Yes | `put-bucket-acl-authenticated-read.json` (positive) |
| Failed API call (`errorCode`) | No alert | `put-bucket-policy-public-failed.json` (negative) |
| CloudTrail service-principal policy | No alert | `put-bucket-policy.json` (negative) |
| ACL XML `AccessControlPolicy` grant URIs (`AllUsers` / `AuthenticatedUsers`) | Yes | `put-bucket-acl-xml-allusers.json`, `put-bucket-acl-xml-authusers.json` (positive) |
| `DeleteBucketPublicAccessBlock` (bucket-level `s3.amazonaws.com`) | Yes | `delete-public-access-block.json` (synthetic), `delete-bucket-public-access-block-real.json` (real) |
| `PutBucketPublicAccessBlock` with any protection disabled (`PublicAccessBlockConfiguration` PascalCase) | Yes | `put-bucket-public-access-block-disabled.json` (synthetic), `put-bucket-public-access-block-disabled-real.json` (real); enabled/error are negative |
| Bucket policy stored as raw JSON string | Yes (Sigma + ELK after normalization) | `put-bucket-policy-public-string.json` (positive); `put-bucket-policy-deny-string.json`, `put-bucket-policy-private-allow-string.json`, `put-bucket-policy-private-allow-action-star-string.json` (negative) |
| Mixed policy with both Allow and Deny statements | **Known FP risk** | A private Allow statement + a Deny statement with `Principal: "*"` can cross-match in `sigma match` on the parsed object **and** in Elasticsearch `flattened`, because `flattened` has no nested boundary between `Statement` array elements. Triage before suppressing. |
| Account-level `PutPublicAccessBlock` / `DeletePublicAccessBlock` (`s3control.amazonaws.com`) | **Out of scope** | Not covered by this rule (bucket-level is `s3.amazonaws.com` `PutBucketPublicAccessBlock` / `DeleteBucketPublicAccessBlock`) |
| Object-level `PutObjectAcl` | **Out of scope** | Not covered by this rule |
| `PutInsightSelectors` with empty `insightSelectors` | **Out of scope** | Sigma cannot reliably express an empty array |
| `advancedEventSelectors` omitting a Management selector | **Out of scope** | Absence of a selector block cannot be reliably expressed in Sigma |

The raw-string S3 branch uses a Principal-adjacent regex
(`"Principal"\s*:\s*("\*"|\{\s*"AWS"\s*:\s*("\*"|\[[^\]]*"\*"[^\]]*\]))`), so a
private policy with `"Action":"*"` or `"Resource":"*"` no longer produces a
false positive.

The IAM inline/custom admin rule now includes `CreatePolicy` (closing the
`CreatePolicy` → `AttachUserPolicy` gap), `*:*`, and `NotAction` (`7 pos / 5 neg`),
splitting checks so `Action`/`Resource` may come before `Effect`. Mixed policies
with a non-Allow `"Allow"` string in one statement and admin permissions in
another can cross-match; triage before suppressing.

Tested: **All 10 rules validated with real AWS events/fixtures** (`ConsoleLogin` no-MFA in `ap-southeast-2`, Root `ConsoleLogin` MFA=Yes in `us-west-2` + Root `AttachUserPolicy`, `CreateAccessKey` in `us-east-1`, `AttachUserPolicy` AdministratorAccess, `StopLogging`, `UpdateTrail` generic, `aws_cloudtrail_trail_weakened` via `update-trail-real.json`, `PutUserPolicy` inline admin in `us-east-1`, `PutEventSelectors` ReadOnly camelCase in `ap-southeast-2`, and S3 public policy + `PutBucketPublicAccessBlock` / `DeleteBucketPublicAccessBlock` real telemetry). All ten rules have positive and negative tests; the Sigma suite has
**76 cases** (22 S3 cases: 13 positive / 9 negative; 8 Root cases: 4 positive / 4 negative) and the ELK temp-index suite
(`tests/run-elastic-cloud-tests.ps1`, exact `sigma convert -t lucene --without-pipeline`
queries, test mapping mirroring `05-ingest-elk.ps1`) also passed **76/76** (`remaining=0`).
Note: existing immutable indices `cloudtrail-aws-main`/`current` map
`requestParameters.policyArn` dynamically as `text`+`.keyword`, so the exact
`--without-pipeline` Lucene query returns `0` on `cloudtrail-aws-main`, whereas
`.keyword` returns `1` (the real `AttachUserPolicy` event). Recommendation: add
`policyArn: keyword` to the `cloudtrail-aws` template or deploy with a `.keyword`
field mapping (not applied to existing indices due to the lab guardrail).

# Cloud coverage matrix

ATT&CK IDs follow the current MITRE taxonomy used by sigma-cli 4.1.2
(ATT&CK 20.1). The former `T1562.008` is now `T1685.002`.

| Technique | Tactic | Rule | Log source | Local test | ELK query | Gap |
|---|---|---|---|---|---|---|
| T1078.004 | Initial Access / Stealth | `aws_console_login_no_mfa.yml` | CloudTrail ConsoleLogin | **PASS real + us-east-1 fixture** (+ neg) | 1 | Real event in `ap-southeast-2`; rule is region-agnostic |
| T1098.001 | Persistence | `aws_iam_access_key_created.yml` | CloudTrail CreateAccessKey | **PASS real** (+ neg) | 3 | Event only in `us-east-1` lookup |
| T1098.003 | Persistence / Privilege Escalation | `aws_iam_admin_policy_attached.yml` | CloudTrail Attach*Policy | **PASS real** (+ neg) | 1 | Admin ARN is matched with `endswith` |
| T1685.002 | Defense Impairment | `aws_cloudtrail_stopped_or_deleted.yml` | CloudTrail StopLogging / DeleteTrail | **PASS real** (+ neg) | 1 | UpdateTrail split into its own rule |
| T1685.002 | Defense Impairment | `aws_cloudtrail_updated.yml` | CloudTrail UpdateTrail | **PASS real** (+ neg) | local real | Event at 2026-12-08 00:43:36Z |
| T1530 | Collection | `aws_s3_bucket_policy_public.yml` | CloudTrail PutBucketPolicy / PutBucketAcl / PublicAccessBlock | **PASS real fixture** (+ neg) | **PASS v2 converted query** (11; neg 0) | `bucketPolicy` flattened; raw string normalized by `05` |
| T1098 | Persistence | `aws_iam_inline_admin_policy.yml` | CloudTrail Put*Policy / CreatePolicyVersion | **PASS synthetic** (4 pos / 4 neg) | **PASS temp ELK** (4; neg 0) | `policyDocument` must be keyword for regex; key order is not fixed |
| T1685.002 | Defense Impairment | `aws_cloudtrail_event_selectors_modified.yml` | CloudTrail PutEventSelectors | **PASS synthetic** (2 pos / 2 neg) | **PASS temp ELK** (2; neg 0) | PutInsightSelectors empty-array out of scope |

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
| `DeletePublicAccessBlock` | Yes | `delete-public-access-block.json` (positive) |
| `PutBucketPublicAccessBlock` with any protection disabled | Yes | `put-bucket-public-access-block-disabled.json` (positive); enabled/error are negative |
| Bucket policy stored as raw JSON string | Yes (Sigma + ELK after normalization) | `put-bucket-policy-public-string.json` (positive); `put-bucket-policy-deny-string.json` (negative); `put-bucket-policy-private-allow-string.json` (negative); `put-bucket-policy-private-allow-action-star-string.json` (negative) |
| Mixed policy with both Allow and Deny statements | **Known FP risk** | A private Allow statement + a Deny statement with `Principal: "*"` can cross-match in `sigma match` on the parsed object **and** in Elasticsearch `flattened`, because `flattened` has no nested boundary between `Statement` array elements. Triage before suppressing. |
| Account-level `PutAccountPublicAccessBlock` / `DeleteAccountPublicAccessBlock` (`s3control.amazonaws.com`) | **Out of scope** | Not covered by this rule |
| Object-level `PutObjectAcl` | **Out of scope** | Not covered by this rule |
| `PutInsightSelectors` with empty `insightSelectors` | **Out of scope** | Sigma cannot reliably express an empty array |

The raw-string branch uses a Principal-adjacent regex
(`"Principal"\s*:\s*("\*"|\{\s*"AWS"\s*:\s*("\*"|\[[^\]]*"\*"[^\]]*\]))`), so a
private policy with `"Action":"*"` or `"Resource":"*"` no longer produces a
false positive. It was verified in both `sigma match` and Elasticsearch 8.17
`flattened`.

The IAM inline-admin rule splits the document checks into `contains: '"Allow"'`
plus independent `Action` and `Resource` regexes, so `Action`/`Resource` may come
before `Effect` and a `Resource` array (`["*"]`) is covered. A policy that mixes a
non-Allow statement containing the literal text `"Allow"` with an admin
action/resource in another statement can cross-match in `sigma match` and
Elasticsearch; triage such mixed documents before suppressing. `policyDocument`
must be mapped as `keyword` for the Lucene regex.

Tested: 5 rules with real events (admin policy, access key, StopLogging,
UpdateTrail, ConsoleLogin), 1 rule with a real fixture plus an ELK v2 converted
query (S3 public policy), and 2 rules with synthetic fixtures (IAM inline admin,
CloudTrail event selectors). All eight rules have positive and negative tests;
the suite has 51 cases (20 S3 cases: 11 positive / 9 negative).

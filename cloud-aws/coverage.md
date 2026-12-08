# Cloud coverage matrix

ATT&CK IDs follow the current MITRE taxonomy used by sigma-cli 4.1.2
(ATT&CK 20.1). The former `T1562.008` is now `T1685.002`.

| Technique | Tactic | Rule | Log source | Local test | ELK query | Gap |
|---|---|---|---|---|---|---|
| T1078.004 | Initial Access / Stealth | `aws_console_login_no_mfa.yml` | CloudTrail ConsoleLogin | **PASS real** (+ neg) | 1 | Event recorded in `ap-southeast-2` |
| T1098.001 | Persistence | `aws_iam_access_key_created.yml` | CloudTrail CreateAccessKey | **PASS real** (+ neg) | 3 | Event only in `us-east-1` lookup |
| T1098.003 | Persistence / Privilege Escalation | `aws_iam_admin_policy_attached.yml` | CloudTrail Attach*Policy | **PASS real** (+ neg) | 1 | Admin ARN is matched with `endswith` |
| T1685.002 | Defense Impairment | `aws_cloudtrail_stopped_or_deleted.yml` | CloudTrail StopLogging / DeleteTrail | **PASS real** (+ neg) | 1 | UpdateTrail split into its own rule |
| T1685.002 | Defense Impairment | `aws_cloudtrail_updated.yml` | CloudTrail UpdateTrail | **PASS real** (+ neg) | local real | Event at 2026-12-08 00:43:36Z |
| T1530 | Collection | `aws_s3_bucket_policy_public.yml` | CloudTrail PutBucketPolicy / PutBucketAcl | **PASS real fixture** (+ neg) | **PASS v2 converted query** (1; neg 0) | `bucketPolicy` flattened in v2 |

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
| ACL XML `AccessControlPolicy` grant URIs (`AllUsers` / `AuthenticatedUsers`) | **No** | Documented gap |
| `DeletePublicAccessBlock` / `PutBucketPublicAccessBlock` | **No** | Documented gap |
| Bucket policy stored as raw JSON string | **No** | Documented gap; use the fixed `flattened` index |

Tested: 5 rules with real events (admin policy, access key, StopLogging,
UpdateTrail, ConsoleLogin) and 1 rule with a real fixture plus an ELK v2
converted query (S3 public policy). All six rules have at least one positive and
one negative test; the suite has 29 cases.

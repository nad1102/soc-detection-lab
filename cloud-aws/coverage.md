# Cloud coverage matrix

| Technique | Tactic | Rule | Log source | Local test | ELK query | Gap |
|---|---|---|---|---|---|---|
| T1078.004 | Defense Evasion | `aws_console_login_no_mfa.yml` | CloudTrail ConsoleLogin | **PASS synthetic** (+ neg) | 0 | No real ConsoleLogin event yet |
| T1098.001 | Persistence | `aws_iam_access_key_created.yml` | CloudTrail CreateAccessKey | **PASS real** (+ neg) | 3 | Event only in `us-east-1` lookup |
| T1098.003 | Privilege Escalation | `aws_iam_admin_policy_attached.yml` | CloudTrail Attach*Policy | **PASS real** (+ neg) | 1 | Admin ARN is matched exactly |
| T1562.008 | Defense Evasion | `aws_cloudtrail_stopped_or_deleted.yml` | CloudTrail StopLogging / DeleteTrail | **PASS real** (+ neg) | 1 | UpdateTrail split into its own rule |
| T1562.008 | Defense Evasion | `aws_cloudtrail_updated.yml` | CloudTrail UpdateTrail | **PASS synthetic** (+ neg) | 0 | No real UpdateTrail fixture yet |
| T1530 | Collection | `aws_s3_bucket_policy_public.yml` | CloudTrail PutBucketPolicy / PutBucketAcl | **PASS real fixture** (+ neg) | **PASS v2 replay** (1; neg 0) | `bucketPolicy` flattened in v2 |

Tested: 3 rules with real events (admin policy, access key, StopLogging), 1 rule
with a real fixture and an ELK v2 replay (S3 public policy), 1 rule with a
synthetic event (UpdateTrail), and 1 rule pending a real event (ConsoleLogin).
ConsoleLogin and UpdateTrail are not counted as real-validated until a real
event is captured.

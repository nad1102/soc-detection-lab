# Cloud coverage matrix

| Technique | Tactic | Rule | Log source | Local test | ELK hit | Gap |
|---|---|---|---|---|---|---|
| T1078.004 | Defense Evasion | `aws_console_login_no_mfa.yml` | CloudTrail ConsoleLogin | **PENDING** | 0 | No console login event generated |
| T1098.001 | Persistence | `aws_iam_access_key_created.yml` | CloudTrail CreateAccessKey | **PASS** (+ neg) | 3 | Event only in us-east-1 lookup, not ap-southeast-2 |
| T1098.003 | Privilege Escalation | `aws_iam_admin_policy_attached.yml` | CloudTrail AttachUserPolicy | **PASS** (+ neg) | 1 | â€” |
| T1562.008 | Defense Evasion | `aws_cloudtrail_stopped_or_deleted.yml` | CloudTrail StopLogging | **PASS** (+ neg) | 1 | â€” |
| T1530 | Collection | `aws_s3_bucket_policy_public.yml` | CloudTrail PutBucketPolicy | **PASS** (+ neg) | 1 (by eventID) | nested bucketPolicy dropped on ingest |

Tested: 4/5 rules with real events + negatives. 2 rules untested due missing
telemetry; they are not counted as validated.

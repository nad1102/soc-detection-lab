# Portfolio summary â€” SOC detection lab

Windows lab: five scenarios, five rules, eight hunting queries. Cloud lab: six
CloudTrail rules, 26 positive/negative tests. Numbers below are measured, not
estimated.

| Scenario | ATT&CK | Data | Rule | Evidence |
|---|---|---|---|---|
| 1. Brute force | T1110.001 | Self-generated 4625 burst (lab_a1..a8) | R1 threshold 5/user/10m | `screenshots/scenario-1/` |
| 2. PowerShell | T1059.001 | 4104 `IEX`/`DownloadString` blocks | R2 threshold 3/host/5m | `screenshots/scenario-2/` |
| 3. Cloud sign-in | T1078.004 | Public 5 events + synthetic fixture 250 | R4 New Terms 30d | `screenshots/scenario-3/` (partial) |
| 4. Office macro | T1204.002 | EVTX positive 4 events / OTRF negative 2 | R5 query | `screenshots/scenario-4/` (partial) |
| 5. Scheduled task | T1053.005 | 4698 (13 events) + Sysmon schtasks | hunting Q6 (no rule) | `screenshots/scenario-5/` |

## Key results

- 5 detections (R1, R2, R3, R4, R5); R1/R2 threshold, R3 EQL, R4 New Terms, R5 query.
- 8 queries: Q1 220 Â· Q2 79 Â· Q3 6 Â· Q4 503 Â· Q5 1 Â· Q6 19 Â· Q7 4/2 Â· Q8 1/1.
- Campaign: 5,654 events â†’ 68 alerts (R1 20, R2 48) = 8.5 alerts/incident.
- Tuning: R2 48 â†’ 14 (same 24h data); R3 0 â†’ 4 sequences after accepting LogonType 3.
- Gaps: 2.109 s clean logon; 637.58 s lockout.
- 10 alerts traced end-to-end (4Ã—R1, 3Ã—R3, 2Ã—R2, 1Ã—R4).

## Cloud lab (AWS CloudTrail)

- 6 Sigma rules: ConsoleLogin no-MFA, IAM access key, AdministratorAccess,
  CloudTrail StopLogging/DeleteTrail, UpdateTrail, public S3 policy/ACL.
- 26/26 positive/negative tests; 5 rules validated with real events and 1 with a
  real-event fixture plus an exact Sigma-to-Elastic converted query.
- Windows rules: 10/10 JSON logic fixtures and 10/10 live Elastic queries/EQL
  (R4 uses a cardinality equivalent, not the New Terms engine).
- Real ConsoleLogin and UpdateTrail events captured in `ap-southeast-2`;
  snapshot 85 docs, fixed main 87 docs, validation v2 87 docs; aliases
  `cloudtrail-aws-main` and `cloudtrail-aws-current`.
- The S3 rule first matched the CloudTrail service principal because `*` is a
  Sigma wildcard; fixed and covered by a negative test.
- GitHub Actions runs both the Windows and cloud suites.

## Honest limitations

- Scenario 3 fixture is **synthetic, not real telemetry**; public telemetry is
  only 5 events. ES audit is unavailable on the Basic license.
- Scenario 4 positive comes from EVTX-ATTACK-SAMPLES (2 R5 pairs), not from a
  live Office install.
- Scenario 5 has no dedicated rule (hunting only).
- Scenario 3/4 screenshots are a partial set (2 of 5).
- Atomic executor broken; Windows rule logic is covered by JSON fixtures, live
  emulation was manual.
- The original cloud snapshot lacks the `bucketPolicy` mapping; use
  `cloudtrail-aws-main` (fixed 87-doc index) or `cloudtrail-aws-current` (v2)
  for S3 policy queries.
- Cloud helper scripts create/delete real AWS resources; review before using
  `-Execute`.

# Portfolio summary: SOC detection lab

Windows lab: five scenarios, ten rules (`R1`, `R1b`, `R2`, `R2a`, `R3`, `R4`,
`R5`, `R6`, `R6b`, `R7`), eleven hunting queries. Cloud lab: ten CloudTrail
rules, 76 positive/negative tests. Numbers below are measured, not estimated.

| Scenario | ATT&CK | Data | Rule | Evidence |
|---|---|---|---|---|
| 1. Brute force | T1110.001, T1110.003 | Self-generated 4625 burst (lab_a1..a8) + synthetic spray | R1 threshold 5/user/10m + R1b spray | `screenshots/scenario-1/` |
| 2. PowerShell | T1059.001 | 4104 `IEX`/`DownloadString` blocks | R2 burst 3/host/5m + R2a single cradle/AMSI | `screenshots/scenario-2/` |
| 3. Cloud sign-in | T1078.004 | Public 5 events + synthetic fixture 250 | R4 New Terms 30d | `screenshots/scenario-3/` (partial) |
| 4. Office macro | T1204.002 | EVTX positive 4 events / OTRF negative 2 | R5 EQL | `screenshots/scenario-4/` (partial) |
| 5. Scheduled task | T1053.005 | 4698 (25 lab docs; R6b 5/25) + Sysmon schtasks | R6 + R6b (4698) + Q6 | `screenshots/scenario-5/` |

## Key results

- 10 Windows detections (`R1`, `R1b`, `R2`, `R2a`, `R3`, `R4`, `R5`, `R6`, `R6b`, `R7`); `R3` and `R5..R7` deployed NDJSON are EQL matching `rules.eql`.
- 11 hunting queries: Q1 220 · Q2 79 · Q3 6 · Q4 503 · Q5 1 · Q6 19 (campaign; 25 total 4698) · Q7 4/2 · Q8 1/1;
  Q9/Q10/Q11 are rule-backed R6/R7/R2a queries (not 24h campaign counts).
- Historical campaign (`2026-12-04T02:00–03:05Z`, reported 2026-12-05): 5,654 events → 68 alerts (R1 20, R2 48) = 8.5 alerts/incident; historical tuning R2 48 → 14 (24h).
- Re-ran current rules over the 65m campaign window via Kibana `rules/preview` on 2026-12-18:
  - R1: **20**, R1b: **0**, R2: **8**, R2a: **48**.
  - `rules/R2a.ndjson` configures 10m `host.name` `alert_suppression` for scheduled runs; stateless `rules/preview` still returns 48.
- Tuning: R3 0 → 4 sequences after accepting LogonType 3.
- R6b (Security 4698 `TaskContent`): matched **5 / 25** real lab 4698 events (**4 attack tasks + 1 deliberate lab noise task `\LAB_NOISE`**) and **0 / 20** built-in Windows tasks after removing the `http://` XML `xmlns` trap.
- Gaps: 2.109 s clean logon; 637.58 s lockout.
- 10 alerts traced end-to-end (4×R1, 3×R3, 2×R2, 1×R4).

## Cloud lab (AWS CloudTrail)

- 10 Sigma rules: ConsoleLogin no-MFA (federated excluded), Root account
  activity, IAM access key, AdministratorAccess attached, inline/custom IAM
  admin policy (`CreatePolicy`, `*:*`, `NotAction`), CloudTrail
  StopLogging/DeleteTrail, CloudTrail trail security weakened (high), generic
  UpdateTrail (low), CloudTrail event selectors weakened (basic +
  `advancedEventSelectors`), and public S3 policy/ACL.
- **76/76** Sigma tests and **76/76** ELK temp-index tests pass (`run-elastic-cloud-tests.ps1`, exact `sigma convert -t lucene --without-pipeline` queries, mapping mirrors `05-ingest-elk.ps1`).
- **10/10 rules validated with real AWS events or fixtures:**
  - `ConsoleLogin` no-MFA (`ap-southeast-2`), Root `ConsoleLogin` `MFAUsed: Yes` (`us-west-2`), and Root `AttachUserPolicy`.
  - `CreateAccessKey`, `AttachUserPolicy` admin, `StopLogging`, `UpdateTrail`, and `trail_weakened`.
  - `PutUserPolicy` inline admin (`us-east-1`), `PutEventSelectors` camelCase (`ap-southeast-2`), and S3 public policy plus real `PutBucketPublicAccessBlock`/`DeleteBucketPublicAccessBlock` fixtures.
- Windows rules: **40/40** JSON logic fixtures, **30/30** live Elastic queries/EQL
  (R4 uses cardinality; the real New Terms engine is validated separately by
  `tests/elastic/run-new-terms-test.ps1`, 4 alerts and 3 negatives), and
  **24/24** Kibana `rules/preview` checks against `winlogbeat-8.17.0` mappings.
- Real ConsoleLogin and UpdateTrail events captured in `ap-southeast-2`;
  snapshot 85 docs, fixed main 87 docs, validation v2 87 docs; aliases
  `cloudtrail-aws-main` and `cloudtrail-aws-current`.
- GitHub Actions validates both Sigma directories and runs both JSON suites.

## Limitations

- Scenario 3 fixture is **synthetic, not real telemetry**; public telemetry is
  only 5 events. ES audit is unavailable on the Basic license.
- Scenario 4 positive comes from EVTX-ATTACK-SAMPLES (2 R5 pairs), not from a
  live Office install; WMI macros (`WmiPrvSE.exe`) are not covered.
- Scenario 5 now pairs R6 (`schtasks` fixtures) with **R6b (4698 `TaskContent`)**
  validated on 25 real lab events (omitting `http://` due to XML `xmlns`).
- Scenario 3/4 screenshots are a partial set (2 of 5).
- Atomic executor broken; Windows rule logic is covered by JSON fixtures, live
  emulation was manual.
- **Known S3 cross-statement FP:** mixed Allow+Deny policies can cross-match in
  `sigma match` and Elasticsearch `flattened`. Triage before suppressing.
- **Out of scope for S3 / selectors:** account-level
  `PutPublicAccessBlock`/`DeletePublicAccessBlock` (`s3control.amazonaws.com`), object-level
  `PutObjectAcl`, omitted Management selectors in `advancedEventSelectors`, and
  empty `PutInsightSelectors`.
- **R7 validated with real Sysmon EID 10 telemetry** from `vm-soclab-win01`
  after enabling `lab/sysmon/sysmon-lsass-processaccess.xml` (4/6 live Winlogbeat
  EQL hits on Elastic + masquerade synthetic tests).
- All 10 cloud rules (76/76 cases) are validated via `cloud-aws/tests/run-elastic-cloud-tests.ps1`
  (test mapping mirrors `05-ingest-elk.ps1`, incl. `policyArn: keyword`; legacy
  `cloudtrail-aws-main` requires `.keyword` for `Attach*Policy`).
- Terraform is validated only; no `terraform apply` was run. Splunk SPL is
  conversion-only (22 blocks) because Docker was not running.
- The trail was switched to single-region and stopped after capture.
- Cloud helper scripts create/delete real AWS resources; review before using
  `-Execute`.

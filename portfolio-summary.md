# Portfolio summary — SOC detection lab

Windows lab: five scenarios, seven rules, ten hunting queries. Cloud lab: eight
CloudTrail rules, 51 positive/negative tests. Numbers below are measured, not
estimated.

| Scenario | ATT&CK | Data | Rule | Evidence |
|---|---|---|---|---|
| 1. Brute force | T1110.001 | Self-generated 4625 burst (lab_a1..a8) | R1 threshold 5/user/10m | `screenshots/scenario-1/` |
| 2. PowerShell | T1059.001 | 4104 `IEX`/`DownloadString` blocks | R2 threshold 3/host/5m | `screenshots/scenario-2/` |
| 3. Cloud sign-in | T1078.004 | Public 5 events + synthetic fixture 250 | R4 New Terms 30d | `screenshots/scenario-3/` (partial) |
| 4. Office macro | T1204.002 | EVTX positive 4 events / OTRF negative 2 | R5 query | `screenshots/scenario-4/` (partial) |
| 5. Scheduled task | T1053.005 | 4698 (13 events) + Sysmon schtasks | R6 query + hunting Q6 | `screenshots/scenario-5/` |

## Key results

- 7 Windows detections (R1–R7); R1/R2 threshold, R3 EQL, R4 New Terms, R5 query, R6 scheduled-task query, R7 LSASS process_access query.
- 10 queries: Q1 220 · Q2 79 · Q3 6 · Q4 503 · Q5 1 · Q6 19 · Q7 4/2 · Q8 1/1;
  Q9/Q10 are rule-backed R6/R7 queries (fixture counts, not a 24h campaign).
- Campaign: 5,654 events → 68 alerts (R1 20, R2 48) = 8.5 alerts/incident.
- Tuning: R2 48 → 14 (same 24h data); R3 0 → 4 sequences after accepting LogonType 3.
- Gaps: 2.109 s clean logon; 637.58 s lockout.
- 10 alerts traced end-to-end (4×R1, 3×R3, 2×R2, 1×R4).

## Cloud lab (AWS CloudTrail)

- 8 Sigma rules: ConsoleLogin no-MFA, IAM access key, AdministratorAccess,
  CloudTrail StopLogging/DeleteTrail, UpdateTrail, public S3 policy/ACL,
  inline/custom IAM admin policy, and CloudTrail event selectors weakened.
- 51/51 positive/negative tests; 5 rules validated with real events, 1 with a
  real-event fixture plus an exact Sigma-to-Elastic converted query, and 2 with
  synthetic fixtures (IAM inline admin, event selectors).
- Windows rules: 24/24 JSON logic fixtures and 23/23 live Elastic queries/EQL
  (R4 uses a cardinality equivalent in that suite; the real New Terms engine is
  validated separately by `tests/elastic/run-new-terms-test.ps1`, 4 expected
  alerts and 3 negatives, including historical suppression).
- Real ConsoleLogin and UpdateTrail events captured in `ap-southeast-2`;
  snapshot 85 docs, fixed main 87 docs, validation v2 87 docs; aliases
  `cloudtrail-aws-main` and `cloudtrail-aws-current`.
- The S3 rule previously matched the CloudTrail service principal because `*` is
  a Sigma wildcard. It now requires `Effect: Allow`, uses a literal `\*`, covers
  `Principal.AWS` arrays, ACL XML `AllUsers` / `AuthenticatedUsers`,
  `authenticated-read`, `DeletePublicAccessBlock`, a disabled
  `PutBucketPublicAccessBlock`, and a raw JSON-string policy using a
  Principal-adjacent regex; `Deny` statements, failed calls, an enabled
  public-access block, a private raw-string Allow policy, and a private
  `"Action":"*"` raw-string policy are negative tests.
- GitHub Actions validates both Sigma directories and runs both JSON suites.

## Honest limitations

- Scenario 3 fixture is **synthetic, not real telemetry**; public telemetry is
  only 5 events. ES audit is unavailable on the Basic license.
- Scenario 4 positive comes from EVTX-ATTACK-SAMPLES (2 R5 pairs), not from a
  live Office install.
- Scenario 5 now has R6 (scheduled-task creation); the original Q6 hunt remains
  as a hunting query.
- Scenario 3/4 screenshots are a partial set (2 of 5).
- Atomic executor broken; Windows rule logic is covered by JSON fixtures, live
  emulation was manual.
- **Known S3 cross-statement FP:** a policy that mixes a private `Allow`
  statement with a `Deny` statement carrying `Principal: "*"` can cross-match in
  `sigma match` on the parsed object **and** in Elasticsearch `flattened`,
  because `flattened` has no nested boundary between `Statement` array elements.
  Triage before suppressing.
- **Out of scope for the S3 rule:** account-level
  `PutAccountPublicAccessBlock` / `DeleteAccountPublicAccessBlock`
  (`s3control.amazonaws.com`) and object-level `PutObjectAcl`.
- `05-ingest-elk.ps1` normalizes a string policy to an object before indexing
  because `flattened` rejects a string value.
- R6/R7 use lab-style/synthetic Sysmon fixtures, not live endpoint dumps.
- IAM inline-admin and CloudTrail event-selector rules use synthetic fixtures;
  `PutInsightSelectors` with an empty array is out of scope.
- Terraform is validated only; no `terraform apply` was run. Splunk SPL is
  conversion-only because Docker was not running.
- The trail was switched to single-region and stopped after capture.
- Cloud helper scripts create/delete real AWS resources; review before using
  `-Execute`.

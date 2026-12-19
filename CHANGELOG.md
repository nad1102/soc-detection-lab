# Changelog

## 2026-12-18: P0/P1 public-release hardening and real S3 PublicAccessBlock telemetry

Real S3 PublicAccessBlock telemetry (`aws_s3_bucket_policy_public.yml`, `cloud-aws/tests/fixtures/`):
- Created and immediately cleaned up a temporary bucket in `ap-southeast-2` to capture redacted real `PutBucketPublicAccessBlock` and `DeleteBucketPublicAccessBlock` events.
- Saved `put-bucket-public-access-block-disabled-real.json` and `delete-bucket-public-access-block-real.json`.
- Confirmed `PublicAccessBlockConfiguration` uses PascalCase booleans and bucket deletion logs `DeleteBucketPublicAccessBlock` (account-level uses `s3control.amazonaws.com`).
- Updated the Sigma rule, synthetic fixtures, `05-ingest-elk.ps1`, `detections/splunk/queries.spl`, and both cloud test suites (**76/76** Sigma and ELK).

Root `invokedBy`, `05-ingest-elk.ps1`, Terraform, and CI:
- Added `userIdentity.invokedBy|exists: true` exclusion and `root-invoked-by-service.json` to `aws_root_account_activity.yml`.
- Added camelCase `eventSelectors` and `PublicAccessBlockConfiguration` mappings in `05-ingest-elk.ps1`.
- Enabled `enable_log_file_validation = true` and `DenyInsecureTransport` (`aws:SecureTransport = "false"`) in `cloud-aws/terraform/main.tf` (`fmt -check` and `validate` pass).
- Pinned `sigma-cli==4.1.2` with `--fail-on-error --fail-on-issues` in `.github/workflows/detections.yml`.
- Removed PowerShell 5.1 `NativeCommandError` stderr noise from `cloud-aws/tests/run-tests.ps1`.

Windows rules, NDJSON windows, KQL, and Sysmon docs:
- Split out `R1b-failed-logon-network.yml` to exclude empty, `-`, and loopback IPs.
- Removed a dead `name` field and excluded machine accounts (`*$`) in `R3-fail-then-success.yml`.
- Added `"R3"` to the `NDJSON == rules.eql` check (**40/40** Windows JSON pass).
- Aligned `R2.ndjson` (`from: now-5m`, `group_by: ["host.name"]`) and set `R5..R7.ndjson` to `from: now-6m`.
- Added UUIDs, `enabled: true`, and `alert_suppression` across `R1`, `R1b`, `R2a`, and `R6b`.
- Preserved configured `from` values in `run-rule-preview-tests.ps1` (**24/24** Kibana preview pass).
- Excluded lowercase `system32` paths in KQL Q10.
- Fixed the `0x1f3fff` explanation and documented the `svchost.exe` sensor blind spot plus `CallTrace` triage in `lab/sysmon/README.md`.
- Added an MIT `LICENSE`.

## 2026-12-18: live Sysmon EID 10 and 10/10 real AWS CloudTrail telemetry

R7 live Sysmon EID 10 (`vm-soclab-win01`, `tests/windows/R7-positive.jsonl`, `lab/sysmon/README.md`):
- Snapshotted `vm-soclab-win01` (`snap-pre-eid10`) and applied `sysmon-lsass-processaccess.xml` to `C:\lab\sysmonconfig-with-eid10.xml`.
- Generated benign built-in Windows handle diagnostics and verified **4/6** live `_eql/search` hits on `winlogbeat-8.17.0-2026.12.18`.
- Added the real `tasklist.exe` (`GrantedAccess: 0x1fffff`) event to `R7-positive.jsonl` (38/38 Windows, 30/30 ELK Windows, 17/17 Kibana preview at that milestone).

AWS CloudTrail real telemetry (73/73 Sigma and ELK at that milestone):
- Captured redacted real events for Root `ConsoleLogin` (`us-west-2`, `MFAUsed: Yes`), `PutUserPolicy` inline admin (`us-east-1`), and `PutEventSelectors` ReadOnly (`ap-southeast-2`).
- Confirmed real `PutEventSelectors` emits camelCase (`readWriteType`, `includeManagementEvents`, `excludeManagementEventSources`) vs. PascalCase in synthetic fixtures.
- Updated `aws_cloudtrail_event_selectors_modified.yml` and `detections/splunk/queries.spl` to match both casings.
- Upgraded ATT&CK Navigator techniques `T1003.001` and `T1098` to green (`#1b5e20`).

## 2026-12-18: review fixes

Windows detections and harness:
- Split `R2a-powershell-cradle-amsi.yml` (`rules/R2a.ndjson`) out of R2 so single-event download cradles no longer fall below the 3/host/5m burst threshold.
  Added `Invoke-Expression`, `DownloadFile`, `Net.WebClient`, `Invoke-WebRequest`, `Invoke-RestMethod`, `Start-BitsTransfer`, and AMSI tamper coverage (`from: now-7m`).
- Switched dotted and colon PowerShell terms (`*downloadstring*`, `*net.webclient*`, `*amsiinitfailed*`) to KQL wildcards in `R2.ndjson`, `R2a.ndjson`, and `queries.kql`.
  Kept phrase matching for hyphenated cmdlets like `"Invoke-Expression"` to fix compound-token misses on `message`.
- Aligned R1 Elastic lookback (`now-12m` -> `now-10m`), excluded machine accounts (`*$`), and added `R1b` password-spray (`>= 5` distinct users per IP / 10m).
- Expanded `R5-office-child-shell.yml` with `OUTLOOK.EXE`, `POWERPNT.EXE`, `MSACCESS.EXE` parents and `pwsh.exe`, `cscript.exe`, `wmic.exe`, `msbuild.exe`, `schtasks.exe` children.
  Documented the `WmiPrvSE.exe` WMI-macro gap and `now-10y` lab replay lookback.
- Added `-create`, `%TEMP%`, and `%PUBLIC%` to R6, and added `R6b` (Security 4698 `TaskContent`) to catch `Register-ScheduledTask`/COM tasks.
  Dropped `http://`/`https://` from R6b after live testing showed `xmlns="http://schemas.microsoft.com/..."` caused 25/25 FPs (5/25 real lab hits without it).
- Replaced suffix `\svchost.exe` exclusions in R7 with full paths (`C:\Windows\System32\...` and Defender directories) so `C:\Users\Public\svchost.exe` alerts.
  Added `lab/sysmon/sysmon-lsass-processaccess.xml` and documented why SwiftOnSecurity omits EID 10.
- Converted `rules/R5..R7.ndjson` to EQL matching `rules.eql`, added CI equality checks, and dropped `.ToLowerInvariant()` from Elastic tests.
  Added Kibana `rules/preview` tests and Tier-1 `note` triage guides to all 10 NDJSON rules.
- Documented R3 case-sensitive `sequence by TargetUserName` and `IpAddress "-"` caveats, plus R4 mixed Sentinel/Graph schema and 30d cold-start FP in `mapping.md`.

AWS detections and lab checks:
- Added `CreatePolicy` (closing `CreatePolicy` + `AttachUserPolicy`), `*:*`, and `NotAction` support to `aws_iam_inline_admin_policy.yml`.
  Added `attack.privilege-escalation` tag to `aws_iam_admin_policy_attached.yml`.
- Added `ExcludeManagementEventSources` and `advancedEventSelectors` coverage to `aws_cloudtrail_event_selectors_modified.yml`.
  Added high-fidelity `aws_cloudtrail_trail_weakened.yml` and downgraded generic `UpdateTrail` to `low`.
- Added `aws_root_account_activity.yml` (validated against real lab `attach-user-policy.json`), excluded federated SSO types from `ConsoleLogin` no-MFA, and noted `Condition`-constrained S3 FP risk.
- Validated all 10 cloud rules (69/69 at that milestone) against live Elastic using `sigma convert -t lucene --without-pipeline` in `cloud-aws/tests/run-elastic-cloud-tests.ps1`.
  Found dynamic `text` mapping on `requestParameters.policyArn` misses `Attach*Policy` on legacy `cloudtrail-aws-main` (`raw_count=0`, `keyword_count=1`); added `policyArn: keyword` to `05-ingest-elk.ps1`.

Re-measurement and Splunk attempt:
- Re-evaluated `R1`, `R1b`, `R2`, and `R2a` via Kibana `rules/preview` over `2026-12-04T02:00–03:05Z` (`R1=20`, `R1b=0`, `R2=8`, `R2a=48`).
  Added 10m `host.name` `alert_suppression` to `rules/R2a.ndjson` (17/17 preview tests at that milestone; stateless `rules/preview` still reports 48).
- Tried starting Docker Desktop on Windows Server 2022 for live Splunk testing; the daemon did not come up within 5 minutes, so Docker was stopped and the block recorded in `detections/splunk/README.md`.

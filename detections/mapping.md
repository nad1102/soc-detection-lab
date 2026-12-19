# Sigma → KQL (Kibana) → EQL mapping

> Scope: the `KQL` column uses **Kibana Query Language** against Elastic 8.17,
> where queries were executed. The equivalent **Microsoft Sentinel KQL** is a
> translation only and was **not executed** on Log Analytics (no workspace in this
> lab). Treat Sentinel syntax as untested.

| Rule | Sigma file | KQL / hunting | Elastic rule (`rules/*.ndjson`) | Notes |
|---|---|---|---|---|
| R1 | `sigma/R1-brute-force.yml` | Q1: `event.code:"4625" and winlog.event_data.TargetUserName:* and not winlog.event_data.TargetUserName:*$` | `threshold`: 5 per `TargetUserName` / 10m (`from: now-10m`) | Window aligned to Sigma 10m (was 12m); machine accounts (`*$`) excluded |
| R1b | `sigma/correlations.yml` (`value_count` on `R1b-failed-logon-network.yml`) | `4625` excluding `*$`, `-`, `127.0.0.1`, `::1` | `threshold` + `cardinality`: ≥5 distinct `TargetUserName` per `IpAddress` / 10m | Password spray coverage (`T1110.003`) |
| R2 | `sigma/R2-powershell-4104.yml` | Q2: hybrid wildcard/phrase on `message` | `threshold`: 3 per `host.name` / 5m (`from: now-5m`), suppression 10m | Weak-signal burst rule (`FromBase64String`, standalone keywords) |
| R2a | `sigma/R2a-powershell-cradle-amsi.yml` | Q11: hybrid wildcard/phrase on `message` | `query` (`from: now-7m`): `(download and exec) or amsi` | Single-event high-confidence rule; closes single-cradle FN |
| R3 | `sigma/R3-fail-then-success.yml` | Q1/Q3 raw hunt | `eql` (`rules/R3.ndjson` == `rules.eql`): `sequence by TargetUserName, IpAddress ... runs=5 ... LogonType in ("3","10")` | No portable Sigma sequence primitive; correlation in EQL |
| R4 | `sigma/R4-new-country.yml` | `ResultType:0` | **New Terms**: `UserPrincipalName` + `Location.countryOrRegion`, history 30d | No Sigma equivalent |
| R5 | `sigma/R5-office-child-shell.yml` | Q7 (`ParentImage` Office hunt) | `eql` (`rules/R5.ndjson` == `rules.eql`): 5 Office parents → 13 shells/LOLBins | Deployed NDJSON is EQL (matches `rules.eql` verbatim) |
| R6 | `sigma/R6-scheduled-task-creation.yml` | Q9: `schtasks.exe` `/create` or `-create` + suspicious path/tool | `eql` (`rules/R6.ndjson` == `rules.eql`) | Deployed NDJSON is EQL (matches `rules.eql` verbatim) |
| R6b | `sigma/R6b-scheduled-task-created-4698.yml` | Q6 hunt + 4698 XML check | `eql` (`rules/R6b.ndjson` == `rules.eql`) on `winlog.event_data.TaskContent` | Catches `Register-ScheduledTask`/COM without `schtasks.exe` |
| R7 | `sigma/R7-lsass-memory-access.yml` | Q10: LSASS process_access with full-path exclusions | `eql` (`rules/R7.ndjson` == `rules.eql`) | Deployed NDJSON is EQL; exact full-path exclusions defeat masquerading |

## Field mapping

| Sigma | Elastic (winlogbeat) |
|---|---|
| `EventID` | `winlog.event_id` |
| `TargetUserName` | `winlog.event_data.TargetUserName` |
| `IpAddress` | `winlog.event_data.IpAddress` |
| `LogonType` | `winlog.event_data.LogonType` |
| `ScriptBlockText` | `message` in production (mapped `text`, `standard` analyzer); test index `run-elastic-tests.ps1` maps `ScriptBlockText` as `simple`-analyzed text |
| `ParentImage` / `Image` | `winlog.event_data.ParentImage` / `winlog.event_data.Image` |
| `CommandLine` (R6) | `winlog.event_data.CommandLine` |
| `TaskContent` (R6b) | `winlog.event_data.TaskContent` (mapped `keyword` without `ignore_above` under `winlog.event_data` dynamic template; 25/25 real 4698 events indexed up to 2,309 chars) |
| `TargetImage` / `SourceImage` / `GrantedAccess` (R7) | `winlog.event_data.TargetImage` / `SourceImage` / `GrantedAccess` |
| `Computer` | `host.name` |
| `ResultType` | `ResultType` |
| `Location.countryOrRegion` | `Location.countryOrRegion` |

## Detection notes & live findings

R2 / R2a split and analyzer fix:
- A real download cradle (`IEX (New-Object Net.WebClient).DownloadString(...)`) emits a single 4104 event, so R2's 3-event burst threshold missed it.
- R2a handles single-event `(download and exec)` cradles and AMSI tampering. R2 remains a burst detector for weaker signals (`FromBase64String`, standalone terms) with `from: now-5m`.
- `_analyze` on `message` (`standard` analyzer) showed dotted and colon expressions stay compound tokens (`wc.downloadstring`, `system.net.webclient`, `env:amsiinitfailed`).
- Plain KQL phrase queries (`message:"DownloadString"`, `message:"amsiInitFailed"`) failed in Kibana preview (0 alerts for R2; 2/3 for R2a).
- Switching dotted and colon terms to KQL wildcards (`*downloadstring*`, `*net.webclient*`, `*amsiinitfailed*`) passed all preview tests.
  Hyphenated cmdlets (`"Invoke-Expression"`, `"Invoke-WebRequest"`) stay as phrase queries because `standard` splits them into two tokens.

Deployed == tested for R3, R5, R6, R6b, and R7:
- Previously `rules/R5..R7.ndjson` held untested KQL strings while `run-elastic-tests.ps1` tested EQL from `rules.eql`, hiding case-sensitivity risks on `winlogbeat-*`.
- `R3.ndjson`, `R5.ndjson`, `R6.ndjson`, `R6b.ndjson`, and `R7.ndjson` are now `type: eql` with queries matching `rules.eql` verbatim.
- Offline CI enforces equality, and both `_eql/search` (without lowercasing) and Kibana rule preview verify them (`from: now-6m`; 2020 EVTX replay overrides R5 `from` to `now-10y`).

R6 vs. R6b and the `http://` XML trap:
- R6 covers `schtasks.exe` (`/create` and `-create`, `%TEMP%`, `%PUBLIC%`). R6b checks Security EventID 4698 `TaskContent` to catch `Register-ScheduledTask` and COM tasks.
- Live `winlogbeat-*` inspection confirmed `winlog.event_data.TaskContent` is mapped as `keyword` without `ignore_above`, so all 25 real 4698 docs are searchable.
- Including `'http://'` triggered **25/25 (100%) FPs** because every Task Scheduler XML starts with `xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"`.
- Dropping `http://`/`https://` (URL-in-arguments remains a documented gap) gave **5 / 25** real hits (4 attack tasks + `\LAB_NOISE` running `powershell.exe -File C:\lab\noise.ps1`) and **0 / 20** OS tasks.

R7 telemetry and filter:
- Default SwiftOnSecurity Sysmon omits EventID 10 (`ProcessAccess`) on `lsass.exe`, so R7 initially had synthetic fixtures only (`lab/sysmon/` holds the mergeable snippet and live capture notes).
- Exclusions moved from suffix `\svchost.exe` to exact full paths (`C:\Windows\System32\svchost.exe`, Defender directories) so `C:\Users\Public\svchost.exe` alerts.

R1, R1b, R3, and R4 notes:
- R1 lookback moved from `now-12m` to `now-10m` (matching Sigma) and excludes `*$`. R1b catches password spraying (`>= 5` distinct users per non-loopback IP in 10m).
- EQL `sequence by TargetUserName` in R3 is case-sensitive (4625 logs the typed name, 4624 the canonical SAM name), and local logons may show `IpAddress: "-"`.
  A lowercase normalized field at ingest would fix that in production (not applied here due to the lab pipeline guardrail).
- R4 fixture mixes Sentinel `ResultType` with Graph-style `Location.countryOrRegion` (Sentinel `SigninLogs` uses `LocationDetails.countryOrRegion`).
  Elastic New Terms has a 30-day cold-start window where every user/country pair looks new.

AWS `policyArn` dynamic `text` mapping:
- `sigma convert -t lucene --without-pipeline` for `aws_iam_admin_policy_attached.yml` returned `0` hits on legacy `cloudtrail-aws-main`.
- Dynamic mapping indexes `requestParameters.policyArn` as `text` (splitting on `:` and `/`) plus `.keyword`; querying `.keyword` restored `1` hit.
- `cloud-aws/scripts/05-ingest-elk.ps1` now maps `policyArn` as `keyword` for new indices, and `cloud-aws/tests/run-elastic-cloud-tests.ps1` passed **76/76** with that mapping.
- Recommendation: add `policyArn: keyword` to the `cloudtrail-aws` template or query `.keyword` (legacy indices were left untouched due to the lab guardrail).

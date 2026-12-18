# SOC Detection Lab — Elastic 8.17

Lab-only detection engineering: 5 Windows scenarios (10 rules), 10 AWS CloudTrail
rules, 11 hunting queries, a scripted campaign, alert tuning, and 10 end-to-end
traces on a Windows 10 VM + Docker ELK 8.17.

```text
soc-detection-lab/
├─ README.md · portfolio-summary.md · CHANGELOG.md
├─ detections/
│  ├─ sigma/R1..R7.yml (incl. R2a, R6b) · sigma/correlations.yml
│  ├─ kql/queries.kql · elastic/rules.eql · mapping.md
│  ├─ splunk/queries.spl · attack-navigator-layer.json
├─ rules/R1..R7.ndjson (incl. R1b, R2a, R6b)
├─ lab/sysmon/ (LSASS EID 10 config snippet + live capture notes)
├─ screenshots/scenario-1..5/ (s3/s4 partial)
├─ reports/report-3.md · report-template.md · case-study-windows-01.md
├─ tests/windows/ · tests/run-windows-tests.ps1
├─ tests/elastic/ · tests/elastic/run-elastic-tests.ps1 · run-rule-preview-tests.ps1
└─ cloud-aws/ (10 Sigma rules, 76 tests, scripts, terraform, evidence, case study)
```

Screenshot inventory: `screenshots/MANIFEST.md`. Scenario 3 and 4 are **partial
sets** (dataset-based validation); images were not renamed or recompressed.

## Engineering stories

1. **R3 missed SMB brute force (`LogonType 3`):** Initial R3 only matched
   `LogonType 10` (RDP), producing 0 sequences in a Windows lab where lateral
   logons are predominantly type 3 (SMB). Adding `"3"` alongside `"10"` moved
   R3 from **0 → 4 sequences**.
2. **The Sigma `Principal: '*'` wildcard trap:** Unescaped `Principal: '*'`
   acts as a Sigma wildcard and matched CloudTrail's own service-principal bucket
   policy. Escaping to literal `'\*'`, requiring `Effect: Allow`, and adding a
   Principal-adjacent raw-string regex eliminated the FP across 20 S3 tests.
3. **R2's burst threshold hid single-event download cradles:** Retuning R2 from
   per-event alerting to 3 blocks/host/5m dropped campaign volume from
   **48 → 14 alerts**, but a real `IEX (New-Object Net.WebClient).DownloadString(...)`
   cradle emits only **1** EventID 4104 block and fell below the threshold. Split
   into **R2a** (single-event high-confidence cradle + AMSI tamper) and **R2**
   (burst rule for weaker standalone signals with `now-5m` lookback).
4. **Elasticsearch `standard` analyzer compound-token misses:** `_analyze` and
   Kibana `rules/preview` showed `standard` tokenizes `$wc.DownloadString`,
   `System.Net.WebClient`, and `$env:amsiInitFailed` as single compound tokens
   (`wc.downloadstring`, `system.net.webclient`, `env:amsiinitfailed`), causing
   plain KQL phrase queries to return **0 alerts** for R2 and **2/3** for R2a.
   Switching dotted/colon terms to KQL wildcards while keeping phrases for
   hyphenated cmdlets (`"Invoke-Expression"`) passed all 24 Kibana preview cases.
5. **The R6b `http://` XML namespace trap:** Adding `'http://'` to EventID 4698
   `TaskContent` triggered **25/25 (100%) FPs** on real `winlogbeat-*` logs
   because every Task Scheduler XML begins with
   `xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"`. Removing
   `http://`/`https://` yielded **5/25 real hits** (4 attack tasks + 1
   deliberate lab noise task `\LAB_NOISE`) and **0/20** built-in Windows tasks.
6. **AWS `policyArn` dynamic `text` mapping:** Exact `sigma convert -t lucene --without-pipeline`
   returned `0` hits for `aws_iam_admin_policy_attached.yml` on legacy
   `cloudtrail-aws-main` because dynamic mapping splits `arn:aws:iam::aws:policy/AdministratorAccess`
   on `:` and `/`; querying `.keyword` restored `1` hit. `05-ingest-elk.ps1`
   now maps `policyArn` as `keyword` for new indices (recommended for the
   `cloudtrail-aws` template, not applied to legacy indices due to lab guardrails).

## Problem

- Rules must fire on real events and be explainable, not just return rows.
- Alert volume must be usable: the first campaign hit 8.5 alerts per incident.
- Windows logons are mostly type 3, so a type-10-only R3 misses SMB brute force.
- No Entra tenant: scenario 3 needs public telemetry plus a labelled synthetic fixture.

## What I built

### Windows lab (10 rules)

| Rule | ID | Type | Severity | Logic |
|---|---|---|---|---|
| R1 | `1d4ca631-34da-443e-a185-02c650a1192c` | threshold | medium | 5×4625 per non-machine user / 10m |
| R1b | `f6599bfe-9852-41af-a1d1-0002dea1c404` | threshold (cardinality) | medium | 5 distinct non-machine users from 1 IP / 10m (password spray) |
| R2 | `d4b7e2a1-6c58-4f91-8a3d-2e7b5c9f1a46` | threshold | high | 3 weak-signal keyword blocks per host / 5m (`from: now-5m`) |
| R2a | `9def5440-3ba8-4cb0-a1cd-c0b891a9fcf4` | query | high | Single-event 4104 `(download and IEX/Invoke-Expression)` or AMSI tamper |
| R3 | `22e587a8-3dd9-4b45-8d88-85888ab6dc49` | EQL | medium | 5×4625 → 4624 type 3/10, user+IP, 15m |
| R4 | `c7e2a4d9-6b31-4f58-9a0d-3e5b7c1f8d26` | New Terms | medium | new (UPN, country) success, 30d |
| R5 | `5c1f0a72-9d34-4b7e-8a61-2f0c3d9b7e14` | eql | high | Office parent (5 apps) → shell/LOLBin (13 binaries) |
| R6 | `a98ef5a8-93a1-4769-9da0-7a389de67ced` | eql | medium | schtasks `/create` or `-create` with PowerShell/cmd/mshta/AppData/Temp/Public |
| R6b | `09a241ce-c75e-4ad1-8e6c-2219932fe310` | eql | medium | Security 4698 `TaskContent` with suspicious interpreter/staging path |
| R7 | `20252bb3-e974-4a89-8100-2757956b609c` | eql | high | LSASS process_access with full-path system & Defender exclusions |

R1, R1b, and R2 are base Sigma rules plus Sigma 2.0 `event_count`/`value_count`
correlations in `detections/sigma/correlations.yml`, implemented as Elastic
threshold rules in `rules/R1.ndjson`, `rules/R1b.ndjson`, and `rules/R2.ndjson`.
R3's ordered sequence and R5/R6/R6b/R7 are Elastic EQL rules whose `rules/*.ndjson`
queries match `detections/elastic/rules.eql` verbatim (enforced by tests). Every
`rules/*.ndjson` includes a Tier-1 triage `note`.

### Cloud lab (10 rules)

ConsoleLogin without MFA (federated roles excluded), Root account activity
(real-event validated), IAM access key created, AdministratorAccess attached,
inline/custom IAM admin policy (incl. `CreatePolicy`, `*:*`, `NotAction`),
CloudTrail stopped/deleted, CloudTrail trail security settings weakened (high),
generic UpdateTrail (low), CloudTrail event selectors weakened (basic +
`advancedEventSelectors`), and public S3 bucket policy/ACL. See
`cloud-aws/README.md`.

## MITRE ATT&CK coverage

[`detections/attack-navigator-layer.json`](detections/attack-navigator-layer.json)
is a MITRE ATT&CK Navigator v4.5 layer covering 13 techniques.

Import: open <https://mitre-attack.github.io/attack-navigator/>, choose
**Open Existing Layer -> Upload from local**, and select the JSON file.

| Technique | Tactic | Rule(s) | Validation |
|---|---|---|---|
| T1110.001 Password Guessing | Credential Access | R1, R3 | Lab telemetry + automated tests |
| T1110.003 Password Spraying | Credential Access | R1b | Synthetic fixtures + Elastic/preview tests |
| T1059.001 PowerShell | Execution | R2, R2a | Lab telemetry + Kibana preview + automated tests |
| T1078.004 Cloud Accounts | Initial Access | R4; AWS ConsoleLogin, AWS Root | Real AWS ConsoleLogin & Root activity; R4 fixture + engine test |
| T1204.002 Malicious File | Execution | R5 | Public EVTX + extended uppercase fixtures + preview |
| T1218 System Binary Proxy Execution | Stealth | R5 | Public EVTX + extended fixtures, no live Office install |
| T1053.005 Scheduled Task | Persistence | R6, R6b | R6b validated on 25 real lab 4698 events; R6 fixture-based |
| T1003.001 LSASS Memory | Credential Access | R7 | Real Sysmon EID 10 (`vm-soclab-win01` -> Elastic) + masquerade tests |
| T1098.001 Additional Cloud Credentials | Persistence | AWS CreateAccessKey | Real AWS event + tests |
| T1098.003 Additional Cloud Roles | Persistence / PrivEsc | AWS Attach*Policy | Real AWS event + tests |
| T1098 Account Manipulation | Persistence / PrivEsc | AWS inline/custom admin policy | Real `PutUserPolicy` (`us-east-1`) + 13 Sigma/ELK tests |
| T1685.002 Disable or Modify Cloud Log | Defense Impairment | AWS StopLogging/trail_weakened/Updated/selectors | Real StopLogging, UpdateTrail & PutEventSelectors + tests |
| T1530 Data from Cloud Storage | Collection | AWS S3 public policy/ACL | Real-event fixture + exact Sigma→ELK query |

Dark green in the layer = lab/real telemetry + automated tests; amber =
synthetic/public fixture or engine-specific validation; gray = hunting only.
No SVG/PNG was generated because the Navigator CLI is not installed; the JSON is
the authoritative artifact.

## How I tested

Windows 10 VM with Sysmon, Security audit, PowerShell 4104 → Winlogbeat →
Elastic 8.17; scenarios 1/2/5 self-generated, 3 public 5 events + 250 fixture,
4 EVTX 2 R5 pairs.

- Q1 4625=220 · Q2 4104kw=79 · Q3 4624/LT10=6 · Q4 4648=503 · Q5 masq=1 · Q6 4698=19 (campaign; 25 total across lab, R6b matched 5/25) · Q7 4/2 · Q8 1/1.
- Q9/Q10/Q11 are the rule-backed R6/R7/R2a queries (not 24h campaign counts).
- R3: 3 clusters of 5 failures + 1 success (type 3); R2: 3-block clusters.
- Query result counts measured 2026-12-05 (R1 campaign used the original 12m window before the 10m alignment).
- Screenshots for scenario 3 and 4 are a partial set (dataset-based validation).

## What happened

- Historical campaign (report dated 2026-12-05; telemetry window `2026-12-04T02:00–03:05Z`, `4625=162`, `4104=530`, `4698=6`): **5,654 events → 68 alerts** (R1 20, R2 48) = **8.5:1**.
- Historical tuning: R2 **48 → 14** over 24h (later split with R2a to avoid single-cradle FNs); R3 **0 → 4 sequences** after LogonType 3.
- **Re-measured 2026-12-18 with current rules** (`2026-12-04T02:00–03:05Z` 65m campaign window via Kibana `rules/preview`): **R1 = 20**, **R1b = 0** (no cross-user spray in campaign), **R2 = 8** (burst threshold over 65m vs historical 14 over 24h / 48 per-event), **R2a = 48** (single-event cradles across the 8 clusters; `rules/R2a.ndjson` now configures 10m `host.name` `alert_suppression` to curb burst volume in scheduled runs, though `rules/preview` simulates invocations statelessly and still reports all 48 un-suppressed matches).
- R3 caught the success **2.109 s** after the last failure in a clean run, and
  **637.58 s** in the run where Windows lockout policy intervened. Both runs are
  kept in the index.
- Traces: 10 alerts end-to-end (4×R1, 3×R3, 2×R2, 1×R4).

## Tests

```powershell
# Windows rules: JSON logic, sliding windows, Sigma match, NDJSON==EQL check (40 cases)
powershell -File tests\run-windows-tests.ps1

# Cloud rules: 10 CloudTrail rules, 76 positive/negative cases (Sigma + ELK)
powershell -File cloud-aws\tests\run-tests.ps1
powershell -File cloud-aws\tests\run-elastic-cloud-tests.ps1 -Elastic "http://192.168.12.3:9200" -CredFile "D:\HyperV\cred.txt"

# Optional: run Windows rules against the live ELK lab (30 cases, not CI)
powershell -File tests\elastic\run-elastic-tests.ps1 -Elastic "http://192.168.12.3:9200" -CredFile "D:\HyperV\cred.txt"

# Optional: execute deployed NDJSON rules via Kibana rules/preview (24 cases, not CI)
powershell -File tests\elastic\run-rule-preview-tests.ps1 -Elastic "http://192.168.12.3:9200" -Kibana "http://192.168.12.3:5601" -CredFile "D:\HyperV\cred.txt"
```

The Windows JSON suite covers R1/R1b/R2 sliding windows, R2a single-cradle
split, R3 multi-user/multi-IP/timeout/LogonType 10 cases, R4 first-seen-country
logic, R5 extended process-creation, R6 `schtasks`, R6b `4698` `TaskContent`, R7
LSASS masquerade/Defender exclusions, and EQL-to-NDJSON equality (40/40 cases).
The live ELK suite executes the same queries/EQL against Elastic (30/30 cases),
while `run-rule-preview-tests.ps1` validates the actual `rules/*.ndjson` payloads
against Kibana's detection engine with production `winlogbeat-8.17.0` mappings
(24/24 cases). The cloud suite covers ten CloudTrail rules (76/76 cases). GitHub
Actions validates both Sigma directories and runs the JSON suites on every push
and pull request.

## What I can do for you

- Build and tune Elastic detections from Sigma, catching analyzer/mapping/schema pitfalls before deployment.
- Run purple-team validation and explain every alert (10 traced end-to-end).
- Balance alert fatigue against false negatives: R2/R2a split, R3 type-3 fix, R6b 4698 coverage.
- Map Sigma → KQL/EQL, document gaps, and write reproducible lab reports.

## Limitations

- The probe/query files use **Kibana Query Language** against Elastic. The
  Sigma→Sentinel KQL translations are documentation only and were **not
  executed** in Microsoft Sentinel / Log Analytics (no workspace in this lab).
- Atomic Red Team executor is broken in this lab (`Access is denied`); the Windows
  rule logic is covered by JSON fixtures, but live emulation was manual.
- No licensed Office on the host; scenario 4 uses public telemetry, and WMI macro
  execution (`WmiPrvSE.exe`) is an uncovered gap.
- Elastic audit logging is unavailable on the Basic license and is disabled.
- Scenario 3/4 screenshots are a partial set (2 of 5 each).
- R4 fixture is synthetic (mixed Sentinel/Graph schema); the fast Elastic suite
  uses country cardinality, while the real Kibana New Terms engine is covered by
  `tests/elastic/run-new-terms-test.ps1` (4 expected alerts; failed-login,
  repeat, and historical-suppression negatives).
- R1/R2 windows have ≥15 events, R4 fixture trace has 2.
- R6 `schtasks` uses lab-style fixtures, while **R6b (Security 4698)** was
  validated on 25 real lab events (5/25 hits, 0/20 OS tasks); URL-in-arguments
  is omitted from R6b due to Task XML `xmlns`.
- **R7 uses real Sysmon EventID 10 telemetry** captured from `vm-soclab-win01`
  after merging `lab/sysmon/sysmon-lsass-processaccess.xml` (benign built-in
  handle diagnostics -> 4/6 live Winlogbeat/Elastic EQL hits) alongside
  synthetic masquerade and Defender exclusion fixtures.
- All 10 cloud rules (76/76 cases, all 10 validated with real AWS events/fixtures,
  including real `PutBucketPublicAccessBlock` and `DeleteBucketPublicAccessBlock`)
  are validated on ELK temp indices via
  `cloud-aws/tests/run-elastic-cloud-tests.ps1` (exact `sigma convert -t lucene --without-pipeline`
  queries, test mapping mirroring `05-ingest-elk.ps1` with `policyArn: keyword`).
  Omitting a Management selector in `advancedEventSelectors` and empty
  `PutInsightSelectors` remain out of scope.
- Terraform is **validated only** (`fmt -check`, `init -backend=false`,
  `validate`); `terraform apply` was not run.
- Splunk SPL is **conversion-verified only** (22 blocks); Docker Desktop was not
  running, so no live Splunk execution was performed.
- The ATT&CK Navigator JSON is the authoritative layer; no SVG/PNG was generated.

## Cloud lab

AWS CloudTrail detection lab: `cloud-aws/README.md` (10 rules, 76 tests, evidence).

## Case studies

- `reports/case-study-windows-01.md` - Windows detection lab, R2/R3/R5.
- `cloud-aws/report/case-study-cloud-01.md` - CloudTrail wildcard, mapping, region.

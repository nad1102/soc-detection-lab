# SOC Detection Lab — Elastic 8.17

Lab-only detection engineering: 5 Windows scenarios (7 rules), 8 AWS CloudTrail rules,
10 hunting queries, a scripted campaign, alert tuning, and 10 end-to-end traces on
a Windows 10 VM + Docker ELK 8.17.

```text
soc-detection-lab/
├─ README.md · portfolio-summary.md
├─ detections/
│  ├─ sigma/R1..R7.yml · sigma/correlations.yml
│  ├─ kql/queries.kql · elastic/rules.eql · mapping.md
│  ├─ splunk/queries.spl · attack-navigator-layer.json
├─ rules/R1..R7.ndjson
├─ screenshots/scenario-1..5/ (s3/s4 partial)
├─ reports/report-3.md · report-template.md · case-study-windows-01.md
├─ tests/windows/ · tests/run-windows-tests.ps1
├─ tests/elastic/ · tests/elastic/run-elastic-tests.ps1
└─ cloud-aws/ (8 Sigma rules, 49 tests, scripts, terraform, evidence, case study)
```

Screenshot inventory: `screenshots/MANIFEST.md`. Scenario 3 and 4 are **partial
sets** (dataset-based validation); images were not renamed or recompressed.

## Problem

- Rules must fire on real events and be explainable, not just return rows.
- Alert volume must be usable: the first campaign hit 8.5 alerts per incident.
- Windows logons are mostly type 3, so a type-10-only R3 misses SMB brute force.
- No Entra tenant: scenario 3 needs public telemetry plus a labelled synthetic fixture.

## What I built

### Windows lab (7 rules)

| Rule | ID | Type | Severity | Logic |
|---|---|---|---|---|
| R1 | `1d4ca631-34da-443e-a185-02c650a1192c` | threshold | medium | 5×4625 per user / 10m |
| R2 | `d4b7e2a1-6c58-4f91-8a3d-2e7b5c9f1a46` | threshold | high | 3 keyword blocks per host / 5m |
| R3 | `22e587a8-3dd9-4b45-8d88-85888ab6dc49` | EQL | medium | 5×4625 → 4624 type 3/10, user+IP, 15m |
| R4 | `c7e2a4d9-6b31-4f58-9a0d-3e5b7c1f8d26` | New Terms | medium | new (UPN, country) success, 30d |
| R5 | `5c1f0a72-9d34-4b7e-8a61-2f0c3d9b7e14` | query | high | Office parent → shell/LOLBin |
| R6 | `a98ef5a8-93a1-4769-9da0-7a389de67ced` | query | medium | schtasks `/create` with PowerShell/cmd/mshta/AppData/Temp/Public |
| R7 | `20252bb3-e974-4a89-8100-2757956b609c` | query | high | LSASS process_access with credential-dump rights |

R1 and R2 are base Sigma rules plus Sigma 2.0 `event_count` correlations in
`detections/sigma/correlations.yml`; the same thresholds are implemented as
Elastic rules in `rules/R1.ndjson` and `rules/R2.ndjson`. R3's ordered sequence
is Elastic EQL because Sigma has no portable ordered-sequence primitive. R6 maps
the Security 4698 scheduled-task behaviour to the process_creation form; R7 is
the Sysmon EventID 10 LSASS rule.

### Cloud lab (8 rules)

ConsoleLogin without MFA, IAM access key created, AdministratorAccess attached,
CloudTrail stopped/deleted, CloudTrail updated, public S3 bucket policy/ACL,
inline/custom IAM admin policy, and CloudTrail event selectors weakened.
See `cloud-aws/README.md`.

## MITRE ATT&CK coverage

[`detections/attack-navigator-layer.json`](detections/attack-navigator-layer.json)
is a MITRE ATT&CK Navigator v4.5 layer covering 12 techniques.

Import: open <https://mitre-attack.github.io/attack-navigator/>, choose
**Open Existing Layer -> Upload from local**, and select the JSON file.

| Technique | Tactic | Rule(s) | Validation |
|---|---|---|---|
| T1110.001 Password Guessing | Credential Access | R1, R3 | Lab telemetry + automated tests |
| T1059.001 PowerShell | Execution | R2 | Lab telemetry + automated tests |
| T1078.004 Cloud Accounts | Initial Access | R4; AWS ConsoleLogin | R4 New Terms engine test; real AWS event |
| T1204.002 Malicious File | Execution | R5 | Public EVTX + Sigma/EQL tests |
| T1218 System Binary Proxy Execution | Stealth | R5 | Public EVTX + Sigma/EQL tests |
| T1053.005 Scheduled Task | Persistence | R6 | Lab-style fixtures + Sigma/EQL tests |
| T1003.001 LSASS Memory | Credential Access | R7 | Synthetic Sysmon EID 10 + Sigma/EQL tests |
| T1098.001 Additional Cloud Credentials | Persistence | AWS CreateAccessKey | Real AWS event + tests |
| T1098.003 Additional Cloud Roles | Persistence | AWS AttachUserPolicy | Real AWS event + tests |
| T1098 Account Manipulation | Persistence | AWS inline/custom admin policy | Synthetic fixtures + Sigma/ELK tests |
| T1685.002 Disable or Modify Cloud Log | Defense Impairment | AWS StopLogging/UpdateTrail/selectors | Real events + synthetic selector tests |
| T1530 Data from Cloud Storage | Collection | AWS S3 public policy/ACL | Real-event fixture + exact Sigma→ELK query |

Dark green in the layer = lab/real telemetry + automated tests; amber =
synthetic/public fixture or engine-specific validation; gray = hunting only.
No SVG/PNG was generated because the Navigator CLI is not installed; the JSON is
the authoritative artifact.

## How I tested

Windows 10 VM with Sysmon, Security audit, PowerShell 4104 → Winlogbeat →
Elastic 8.17; scenarios 1/2/5 self-generated, 3 public 5 events + 250 fixture,
4 EVTX 2 R5 pairs.

- Q1 4625=220 · Q2 4104kw=79 · Q3 4624/LT10=6 · Q4 4648=503 · Q5 masq=1 · Q6 4698=19 · Q7 4/2 · Q8 1/1.
- Q9/Q10 are the rule-backed R6/R7 queries (fixture counts, not a 24h campaign).
- R3: 3 clusters of 5 failures + 1 success (type 3); R2: 3-block clusters.
- Query result counts measured 2026-12-05, after the campaign dataset.
- Screenshots for scenario 3 and 4 are a partial set (dataset-based validation).

## What happened

- Campaign: **5,654 events → 68 alerts** (R1 20, R2 48) = **8.5:1**.
- Tuning: R2 **48 → 14** on the same 24h data; R3 **0 → 4 sequences** after LogonType 3.
- R3 caught the success **2.109 s** after the last failure in a clean run, and
  **637.58 s** in the run where Windows lockout policy intervened. Both runs are
  kept in the index.
- Traces: 10 alerts end-to-end (4×R1, 3×R3, 2×R2, 1×R4).

## Tests

```powershell
# Windows rules: JSON logic + sliding-window edge cases (24 cases)
pwsh -File tests\run-windows-tests.ps1

# Cloud rules: 8 CloudTrail rules, 49 positive/negative cases
pwsh -File cloud-aws\tests\run-tests.ps1

# Optional: run Windows rules against the live ELK lab (23 cases, not CI)
pwsh -File tests\elastic\run-elastic-tests.ps1
```

The Windows JSON suite covers R1/R2 sliding windows (including >window
negatives and lowercase R2 keywords), the R3 multi-user/multi-IP/timeout/LogonType
10 cases, the R4 first-seen-country logic, the R5 process-creation rule, R6
scheduled-task creation, and R7 LSASS process_access (24/24 cases). The live
ELK suite executes the same queries/EQL against Elastic (23/23 cases; R4 is a
cardinality equivalent in the fast suite, and the real New Terms engine is
validated separately by `tests/elastic/run-new-terms-test.ps1`; R3/R5/R6/R7
read their EQL from the rule files). The cloud suite covers eight CloudTrail
rules (49/49 cases). GitHub Actions validates both Sigma directories and runs
the JSON suites on every push and pull request.

## What I can do for you

- Build and tune Elastic detections from Sigma, with suppression/threshold decisions documented.
- Run purple-team validation and explain every alert (10 traced end-to-end).
- Reduce alert fatigue without losing coverage: R2 48 → 14, R3 0 → 4 with type-3 coverage.
- Map Sigma → KQL/EQL, document gaps, and write reproducible lab reports.

## Limitations

- The probe/query files use **Kibana Query Language** against Elastic. The
  Sigma→Sentinel KQL translations are documentation only and were **not
  executed** in Microsoft Sentinel / Log Analytics (no workspace in this lab).
- Atomic Red Team executor is broken in this lab (`Access is denied`); the Windows
  rule logic is covered by JSON fixtures, but live emulation was manual.
- No licensed Office on the host; scenario 4 uses public telemetry.
- Elastic audit logging is unavailable on the Basic license and is disabled.
- Scenario 3/4 screenshots are a partial set (2 of 5 each).
- R4 fixture is synthetic; the fast Elastic suite uses country cardinality, while
  the real Kibana New Terms engine is covered by
  `tests/elastic/run-new-terms-test.ps1` (4 expected alerts; failed-login, repeat,
  and historical-suppression negatives).
- R1/R2 windows have ≥15 events, R4 fixture trace has 2.
- R6 uses lab-style `schtasks` fixtures; Security 4698 is mapped, not replayed
  live. R7 uses synthetic Sysmon EventID 10 fixtures, not a live LSASS dump.
- IAM inline-admin and CloudTrail event-selector rules use synthetic fixtures.
  `PutInsightSelectors` with an empty `insightSelectors` array is out of scope.
- Terraform is **validated only** (`fmt -check`, `init -backend=false`,
  `validate`); `terraform apply` was not run.
- Splunk SPL is **conversion-verified only**; Docker Desktop was not running, so
  no live Splunk execution was performed.
- The ATT&CK Navigator JSON is the authoritative layer; no SVG/PNG was generated.

## Cloud lab

AWS CloudTrail detection lab: `cloud-aws/README.md` (rules, tests, evidence).

## Case studies

- `reports/case-study-windows-01.md` - Windows detection lab, R2/R3/R5.
- `cloud-aws/report/case-study-cloud-01.md` - CloudTrail wildcard, mapping, region.

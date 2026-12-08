# SOC Detection Lab â€” Elastic 8.17

Lab-only detection engineering: 5 rules, 8 hunting queries, a scripted campaign,
alert tuning, and 10 end-to-end traces on a Windows 10 VM + Docker ELK 8.17.

```
soc-detection-lab/
â”œâ”€ README.md Â· portfolio-summary.md
â”œâ”€ detections/sigma/R1..R5.yml Â· kql/queries.kql Â· elastic/rules.eql Â· mapping.md
â”œâ”€ rules/R1..R5.ndjson
â”œâ”€ screenshots/scenario-1..5/ (s3/s4 partial)
â””â”€ reports/report-3.md Â· report-template.md
```

Screenshot inventory: `screenshots/MANIFEST.md`. Scenario 3 and 4 are **partial
sets** (dataset-based validation); images were not renamed or recompressed.

## Problem

- Rules must fire on real events and be explainable, not just return rows.
- Alert volume must be usable: the first campaign hit 8.5 alerts per incident.
- Windows logons are mostly type 3, so a type-10-only R3 misses SMB brute force.
- No Entra tenant: scenario 3 needs public telemetry plus a labelled synthetic fixture.

## What I built

| Rule | ID | Type | Severity | Logic |
|---|---|---|---|---|
| R1 | `1d4ca631-34da-443e-a185-02c650a1192c` | threshold | medium | 5Ã—4625 per user / 10m |
| R2 | `d4b7e2a1-6c58-4f91-8a3d-2e7b5c9f1a46` | threshold | high | 3 keyword blocks per host / 5m |
| R3 | `22e587a8-3dd9-4b45-8d88-85888ab6dc49` | EQL | medium | 5Ã—4625 â†’ 4624 type 3/10, user+IP, 15m |
| R4 | `c7e2a4d9-6b31-4f58-9a0d-3e5b7c1f8d26` | New Terms | medium | new (UPN, country) success, 30d |
| R5 | `5c1f0a72-9d34-4b7e-8a61-2f0c3d9b7e14` | query | high | Office parent â†’ shell/LOLBin |

## How I tested

Windows 10 VM with Sysmon, Security audit, PowerShell 4104 â†’ Winlogbeat â†’ Elastic 8.17; scenarios 1/2/5 self-generated, 3 public 5 events + 250 fixture, 4 EVTX 2 R5 pairs.
- Q1 4625=220 Â· Q2 4104kw=79 Â· Q3 4624/LT10=6 Â· Q4 4648=503 Â· Q5 masq=1 Â· Q6 4698=19 Â· Q7 4/2 Â· Q8 1/1.
- R3: 3 clusters of 5 failures + 1 success (type 3); R2: 3-block clusters.
- Query result counts measured 2026-12-05, after the campaign dataset.
- Screenshots for scenario 3 and 4 are a partial set (dataset-based validation).

## What happened

- Campaign: **5,654 events â†’ 68 alerts** (R1 20, R2 48) = **8.5:1**.
- Tuning: R2 **48 â†’ 14** on the same 24h data; R3 **0 â†’ 4 sequences** after LogonType 3.
- R3 caught the success **2.109 s** after the last failure in a clean run, and
  **637.58 s** in the run where Windows lockout policy intervened. Both runs are
  kept in the index.
- Traces: 10 alerts end-to-end (4Ã—R1, 3Ã—R3, 2Ã—R2, 1Ã—R4).

## Tests

```powershell
# Windows rules: R1-R5 logic fixtures
pwsh -File tests\run-windows-tests.ps1

# Cloud rules: 6 CloudTrail rules, 26 positive/negative cases
pwsh -File cloud-aws\tests\run-tests.ps1

# Optional: run Windows rules against the live ELK lab (not CI)
pwsh -File tests\elastic\run-elastic-tests.ps1
```

The Windows JSON suite covers R1/R2 thresholds, the R3 fail-then-success
sequence, the R4 first-seen-country logic and the R5 process-creation rule
(10/10 cases). The live ELK suite runs the same logic as Elastic queries/EQL
(10/10 cases; R4 is a cardinality equivalent, not the New Terms engine). The
cloud suite covers six CloudTrail rules (26/26 cases). GitHub Actions runs the
JSON suites on every push and pull request.

## What I can do for you

- Build and tune Elastic detections from Sigma, with suppression/threshold decisions documented.
- Run purple-team validation and explain every alert (10 traced end-to-end).
- Reduce alert fatigue without losing coverage: R2 48 â†’ 14, R3 0 â†’ 4 with type-3 coverage.
- Map Sigma â†’ KQL/EQL, document gaps, and write reproducible lab reports.
  The `KQL` file is **Kibana Query Language** against Elastic; the Sentinel/Log
  Analytics translations were not executed (no Sentinel workspace in this lab).

## Limitations

- KQL is a translation of the Sigma rules and was tested against the same events in Elastic; it has **not** been executed in Microsoft Sentinel / Log Analytics (no tenant available).
- Atomic Red Team executor is broken in this lab (`Access is denied`); the Windows
  rule logic is covered by JSON fixtures, but live emulation was manual.
- No licensed Office on the host; scenario 4 uses public telemetry.
- Elastic audit logging is unavailable on the Basic license and is disabled.
- Scenario 3/4 screenshots are a partial set (2 of 5 each).
- R4 fixture is synthetic; R1/R2 windows have â‰¥15 events, R4 fixture trace has 2.
- The `KQL` queries are **Kibana Query Language** run on Elastic 8.17. The
  Sigmaâ†’Sentinel KQL translations are documentation only and were **not executed**
  on Microsoft Sentinel / Log Analytics (no workspace available).


## Cloud lab

AWS CloudTrail detection lab: `cloud-aws/README.md` (rules, tests, evidence).

## Case studies

- `reports/case-study-windows-01.md` - Windows detection lab, R2/R3/R5.
- `cloud-aws/report/case-study-cloud-01.md` - CloudTrail wildcard, mapping, region.

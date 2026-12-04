# SOC Detection Lab — Elastic 8.17

A small detection engineering lab: 5 detections, 8 hunting queries, a scripted
attack campaign, alert-volume tuning, and end-to-end traces. Everything runs
against a single Windows 10 VM and a Docker ELK stack (8.17.0).

> Scope: lab-only. Telemetry is partly self-generated, partly public datasets
> (OTRF / EVTX-ATTACK-SAMPLES / splunk attack_data), partly synthetic. This is
> stated per scenario below.

## Problem

The lab needed proof that detections work end-to-end, not just that a query
returns rows:

- rules must fire on real events and be explainable;
- alert volume must be usable (the first campaign produced 6–8 alerts per
  incident — alert fatigue);
- Windows logon telemetry is dominated by network logons (type 3), so a rule
  that only accepts RDP (type 10) misses SMB brute force entirely;
- cloud sign-in has no tenant in the lab, so the sign-in scenario needs public
  telemetry plus a clearly labelled synthetic fixture.

## What I built

| Rule | ID | Type | Severity | Logic |
|---|---|---|---|---|
| R1 brute force | `1d4ca631-34da-443e-a185-02c650a1192c` | threshold | medium | 5×4625 per `TargetUserName` / 10m |
| R2 PowerShell 4104 | `d4b7e2a1-6c58-4f91-8a3d-2e7b5c9f1a46` | threshold | high | 3 keyword blocks per `host.name` / 5m |
| R3 fail → success | `22e587a8-3dd9-4b45-8d88-85888ab6dc49` | EQL | medium | 5×4625 then 4624 `LogonType in ("3","10")`, by user+IP, 15m |
| R4 new country | `c7e2a4d9-6b31-4f58-9a0d-3e5b7c1f8d26` | New Terms | medium | first `(UserPrincipalName, countryOrRegion)` success, 30d history |
| R5 Office → shell | `5c1f0a72-9d34-4b7e-8a61-2f0c3d9b7e14` | query | high | Office parent → cmd/powershell/rundll32/mshta/wscript/regsvr32/certutil/bitsadmin |

The old per-event R2 and the R4 EQL hard-coded `country != "VN"` rule are kept
in the lab as `R2-old (deprecated)` / `R4-old (deprecated)`, disabled, for
comparison. They are not part of the 5 exported rules.

```
soc-detection-lab/
├─ README.md
├─ portfolio-summary.md
├─ detections/
│  ├─ sigma/            R1..R5 .yml
│  ├─ kql/queries.kql   Q1..Q8
│  ├─ elastic/rules.eql R3 + raw filters
│  └─ mapping.md        Sigma → KQL → EQL mapping
├─ rules/               R1..R5 .ndjson (Kibana export)
├─ screenshots/
│  ├─ scenario-1/ 01-overview.png … 05-investigation.png
│  ├─ scenario-2/ 01..05
│  ├─ scenario-3/ 03-detection.png, 04-alert.png   (partial set)
│  ├─ scenario-4/ 02-attack-or-log.png, 03-detection.png (partial set)
│  └─ scenario-5/ 01..05 (04 is alert context, R3)
├─ reports/report-3.md, report-template.md
```

## How I tested

- Windows 10 VM (`vm-soclab-win01`) with Sysmon (SwiftOnSecurity), Security
  audit, PowerShell script-block logging, Winlogbeat 8.17 → Elastic 8.17.
- Scenario 1: failed-logon bursts (4625) from 8 lab accounts.
- Scenario 2: PowerShell 4104 blocks with `IEX` / `DownloadString`.
- Scenario 5: scheduled tasks (4698), including SYSTEM boot/logon triggers.
- Scenario 3: public Azure AD sign-in telemetry (splunk/attack_data,
  5 events: 3×`50074` → 2×`0`) + a 250-event synthetic SigninLogs fixture
  (5×`50126` VN → 1×`0` SG). The fixture is **synthetic, not real telemetry**.
- Scenario 4: OTRF Excel macro dataset (negative: `EXCEL.EXE` →
  `AppVDllSurrogate64.exe`) + EVTX-ATTACK-SAMPLES (positive: `WINWORD.EXE` →
  `rundll32.exe`, `WINWORD.EXE` → `cmd.exe`). **2 R5 pairs.**

### Query volume (measured 2026-12-05)

| Query | Description | Events |
|---|---|---:|
| Q1 | 4625 failed logons | 220 |
| Q2 | 4104 keyword blocks | 79 |
| Q3 | 4624 LogonType 10 | 6 |
| Q4 | 4648 explicit credentials | 503 |
| Q5 | masquerading svchost | 1 |
| Q6 | 4698 task creation | 19 |
| Q7 | Office child process (EVTX / OTRF) | 4 / 2 |
| Q8 | sign-in fail→success (fixture / public) | 1 / 1 sequence |

## What happened

### Campaign

- 5,654 new events in 45 minutes (`4625=162`, `4104=530`, `4698=6`).
- 68 new alerts: R1=20, R2=48 (R3=0 before tuning, R4/R5 unchanged).
- 68 alerts / 8 incidents = **8.5:1** — alert fatigue.

### Tuning

| Rule | Before | After | Change |
|---|---:|---:|---|
| R2 | 48 alerts | **14** on the same 24h data | per-event query → threshold 3 per host / 5m |
| R3 | 0 alerts | **4 sequences / 28 docs** | success leg accepts `LogonType 3` and `10`, grouped by user+IP |

R2 on two 3-block test clusters produced **2 alerts** (1 per cluster, not 3).

### Measured gaps

- Clean failed-logon → success gap: **2.109 s**.
- Lockout gap (old run): **637.58 s** — kept in the index for evidence.

## What I can do for you

- Build and tune Elastic detection rules from Sigma, with suppression and
  threshold decisions documented.
- Run purple-team style validation on Windows telemetry and explain every
  alert (10 alerts traced end-to-end in `reports/report-3.md`).
- Reduce alert fatigue without losing coverage: R2 48 → 14, R3 0 → 4 with
  broader (type 3) coverage.
- Map Sigma rules to KQL/EQL, document gaps, and write reproducible lab
  reports.

### Limitations (stated, not hidden)

- Atomic Red Team executor is broken in this lab (`Access is denied` in
  session 0); test commands were run manually.
- No licensed Office on the host; scenario 4 uses public telemetry.
- Elastic audit logging is **not available on the Basic license**; it is
  disabled. Scenario 3 uses public telemetry + a synthetic fixture.
- Screenshots for scenario 3 and 4 are a **partial set** (2 of 5 each); the
  missing views were not captured before the evidence freeze.
- Alert windows for R1/R2 contain ≥15 events (min 303); the R4 fixture trace
  contains 2 events, because the fixture is small.

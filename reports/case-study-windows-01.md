# Case study: Windows detection lab - from noisy alerts to traced incidents

## Context

I built a Windows 10 lab with Sysmon, Security audit and PowerShell 4104
telemetry shipping into Elastic 8.17. The goal was not to collect rules; it was
to prove each detection on real events, measure the noise, and trace an alert
from first event to a containment decision.

## What I built

- Five ATT&CK scenarios: brute force (T1110.001), PowerShell download cradle
  (T1059.001), cloud sign-in anomaly (T1078.004), Office child process
  (T1204.002), and scheduled-task persistence (T1053.005).
- Seven core Sigma/EQL rules (R1-R7) in the initial 2026-12-05 campaign, later expanded to **10 Windows rules** (`R1`, `R1b`, `R2`, `R2a`, `R3`, `R4`, `R5`, `R6`, `R6b`, `R7`), **11 hunting queries**, and ten end-to-end alert traces. Scenario 5 now pairs R6 (`schtasks.exe`) with R6b (Security 4698 `TaskContent`); R7 adds LSASS `process_access` validated with live Sysmon EID 10 telemetry.
- A scripted campaign: 5,654 events produced 68 alerts, with a clean takeover
  gap of 2.109 s and a 637.58 s gap when a 10/10/10 lockout intervened.

## Problem 1: the sequence only accepted RDP

R3 looked for five failed logons followed by a successful logon, but it only
accepted `LogonType 10` (RDP). SMB brute force uses `LogonType 3`, which is the
more common case. The rule returned zero sequences on data that clearly contained
a takeover.

I accepted both types and grouped by user and source IP. The result was four
sequences instead of zero, with the success event 2.109 s after the last failure
in the clean run. The lockout run produced a 637.58 s gap, which is why the rule
window is 15 minutes rather than 5.

## Problem 2: R2 was firing 48 times for 8 incidents

R2 matched three keyword-bearing PowerShell 4104 events per host in five
minutes. On the campaign data it produced 48 alerts for eight incidents.

I replaced per-event matching with a host threshold and documented the trade-off:
the detection still covers the behaviour, but an attacker who spreads activity
across hosts or slows down can evade it. The same 24-hour data dropped from 48
alerts to 14 without deleting the rule.

## Problem 3: Office child process needed a negative sample

R5 detects WINWORD or EXCEL spawning a shell or LOLBin. A positive-only test
would prove nothing, so I paired four EVTX attack samples with two negative
samples from OTRF. The rule matched the positive pairs and stayed silent on the
negative pair.

The remaining gap is explicit: this is not a live Office install, and a signed
Office add-in that launches a helper would still need triage.

## Result

- Initial campaign (2026-12-05): 7 rules, 10 queries, 10 traced alerts (current lab total: 10 Windows rules, 11 queries, 40/40 JSON tests, 30/30 live Elastic tests, 24/24 Kibana preview tests).
- Campaign: 5,654 events -> 68 alerts; R2 tuned 48 -> 14 on the same data.
- R3: 0 -> 4 sequences after accepting LogonType 3.
- Clean takeover gap 2.109 s; lockout gap 637.58 s.
- Evidence: screenshots per scenario, this case study, and `report-3.md`; the
  other two Tier 1 reports live in the separate
  `soc-investigation-reports-lab` repository.

## What I would do next

- Move the R3/R5 EQL strings into a CI-tested fixture runner; the live Elastic
  suite currently requires the lab cluster.
- Add a second negative sample for R5 from a signed Office add-in.
- Re-run the R4 New Terms engine test against a real tenant with 30 days of
  sign-in history; the engine-level test already passes on the synthetic index.

# Sigma → KQL (Kibana) → EQL mapping

> Scope: the `KQL` column uses **Kibana Query Language** against Elastic 8.17,
> where every query was executed. The equivalent **Microsoft Sentinel KQL** is a
> translation only and was **not executed** on Log Analytics (no workspace in this
> lab). Treat Sentinel syntax as untested.

| Rule | Sigma file | KQL (hunting) | Elastic rule | Notes |
|---|---|---|---|---|
| R1 | `sigma/R1-brute-force.yml` | `event.code:"4625" and winlog.event_data.TargetUserName:*` | threshold: 5 per `TargetUserName` / 10m | Sigma base + Sigma 2.0 `event_count` correlation (10m) |
| R2 | `sigma/R2-powershell-4104.yml` | `winlog.event_id:"4104" and message:("DownloadString" or "IEX" or "FromBase64String" or "amsiInitFailed")` | threshold: 3 per `host.name` / 5m, suppression 10m | Sigma base + Sigma 2.0 `event_count` correlation (5m) |
| R3 | `sigma/R3-fail-then-success.yml` | Q1/Q3 raw hunt | EQL `sequence by TargetUserName, IpAddress ... runs=5 ... LogonType in ("3","10")` | Sigma has no portable ordered sequence; correlation in EQL |
| R4 | `sigma/R4-new-country.yml` | `ResultType:0` | **New Terms**: `UserPrincipalName` + `Location.countryOrRegion`, history 30d | No Sigma equivalent |
| R5 | `sigma/R5-office-child-shell.yml` | Q7 (`ParentImage:*winword.exe`, `*excel.exe`) | EQL: parent Office + child shell list | Sigma uses `ParentImage|endswith` / `Image|endswith` |

## Field mapping

| Sigma | Elastic (winlogbeat) |
|---|---|
| `EventID` | `winlog.event_id` |
| `TargetUserName` | `winlog.event_data.TargetUserName` |
| `IpAddress` | `winlog.event_data.IpAddress` |
| `LogonType` | `winlog.event_data.LogonType` |
| `ScriptBlockText` | `message` in production; the Elastic test index maps `ScriptBlockText` as a `simple`-analyzed text field so long blocks are not capped at 256 characters |
| `ParentImage` / `Image` | `winlog.event_data.ParentImage` / `winlog.event_data.Image` |
| `Computer` | `host.name` |
| `ResultType` | `ResultType` |
| `Location.countryOrRegion` | `Location.countryOrRegion` |

## Detection notes

- R2 was retuned from per-event query to **threshold 3 per host / 5m**, dropping 48 → 14 alerts on the same 24h data.
- R3 previously required LogonType 10 only; now accepts **3 (network) and 10 (RDP)** and groups by user + source IP.
- R4 New Terms cannot handle archived data where `from` is older than the 30d history window; Q8 for the 2023 public archive is run as a separate EQL sequence.

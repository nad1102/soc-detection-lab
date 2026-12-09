# Elastic execution tests (Windows)

These tests execute the Windows rule logic against a live Elastic lab, not only
against JSON fixtures. They are **not** part of GitHub Actions because CI has no
ELK instance.

```powershell
$env:ELK_URL = "http://localhost:9200"
$env:ELK_USER = "elastic"
$env:ELK_PASSWORD = "..."
pwsh -File tests\elastic\run-elastic-tests.ps1
```

`-Elastic`, `-User` and `-Password` override the environment variables. The
script has no hard-coded credential path; `-CredFile <path>` is optional and
reads the `[ELK - Elasticsearch]` section of a local credentials file. The script
creates `soclab-win-*` indices with `number_of_replicas: 0`, bulk-loads the
fixtures, runs the queries, prints PASS/FAIL, and deletes every temporary index
in a `finally` block.

Coverage (23 cases):

- R1: 10-minute buckets over 4625 per user; positive, 4-failure negative, and a
  5-failure fixture spread over 12 minutes.
- R2: 5-minute buckets over 4104 keyword blocks per host, querying the
  `ScriptBlockText` text field (not a 256-byte keyword cap); uppercase,
  lowercase, spread-over-6-minutes negative, and a >300-character script block.
- R3: the actual EQL string from `rules/R3.ndjson`; positive, LogonType 2
  negative, multi-user negative, same-user/different-IP negative,
  success-after-maxspan negative, and LogonType 10 positive.
- R4: `ResultType: 0` filter + country cardinality per UPN. This fast suite is a
  **logic equivalent**, not the Kibana New Terms rule engine. The engine itself
  is validated separately by `run-new-terms-test.ps1` (4 expected alerts, no
  failed-login alert, no duplicate for a repeated term, and historical
  suppression for a country seen 2 days earlier); see
  `new-terms-evidence.md`. A second country seen only in a failed login
  (`ResultType: 50126`) must not match.
- R5: the EQL block from `detections/elastic/rules.eql`.
- R6: schtasks `/create` with PowerShell/cmd/mshta/AppData/Temp/Public; positive
  and negative.
- R7: LSASS process_access with credential-dump rights; positive and negative
  (MsMpEng and `0x1000` are negative).

Expected: `cases=23 pass=23 failures=0` and `cleanup check: remaining=0`.

> R1/R2 in this fast suite use `date_histogram` with `fixed_interval` (tumbling
> buckets) and fixtures start at `00:00Z`. The JSON harness checks a true sliding
> window, and the Kibana threshold rules evaluate a rolling
> `[now-window, now]` window.

## R4 New Terms engine test

```powershell
pwsh -File tests\elastic\run-new-terms-test.ps1
```

This is a scheduler-based test: it creates a temporary `new_terms` rule, waits
for it to run, checks `.alerts-security.alerts-default`, then deletes the rule,
index and alerts. Expected: `R4 New Terms engine: PASS`. See
`new-terms-evidence.md` for the exact assertions.

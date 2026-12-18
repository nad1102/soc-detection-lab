# Elastic execution tests (Windows)

These tests execute the Windows rule logic against a live Elastic lab, not only
against JSON fixtures. They are **not** part of GitHub Actions because CI has no
ELK instance.

```powershell
$env:ELK_URL = "http://localhost:9200"
$env:ELK_USER = "elastic"
$env:ELK_PASSWORD = "..."
powershell -File tests\elastic\run-elastic-tests.ps1
```

`-Elastic`, `-User` and `-Password` override the environment variables. The
script has no hard-coded credential path; `-CredFile <path>` is optional and
reads the `[ELK - Elasticsearch]` section of a local credentials file. The script
creates `soclab-win-*` indices with `number_of_replicas: 0`, bulk-loads the
fixtures (preserving original path casing, without artificial lowercasing), runs
the queries, prints PASS/FAIL, and deletes every temporary index in a `finally`
block.

Coverage (30 cases in `run-elastic-tests.ps1`):

- R1: 10-minute buckets over 4625 per non-machine user; positive, 4-failure
  negative, and 5-failure spread-over-12m negative.
- R1b: 10-minute buckets over 4625 `IpAddress` terms with `TargetUserName`
  cardinality `>= 5`; spray positive and same-user negative.
- R2: 5-minute buckets over 4104 keyword blocks per host, querying `ScriptBlockText`
  (`simple` text); uppercase, lowercase, spread-over-6m negative, and >300-char
  block.
- R2a: single-event `(download and exec) or amsi` logic on `ScriptBlockText`;
  3-event positive and 3-event negative.
- R3: exact EQL string from `rules/R3.ndjson`; positive, LogonType 2 negative,
  multi-user negative, same-user/different-IP negative, success-after-maxspan
  negative, and LogonType 10 positive.
- R4: `ResultType: 0` filter + country cardinality per UPN (logic equivalent;
  New Terms engine is tested by `run-new-terms-test.ps1`).
- R5: exact EQL string from `rules/R5.ndjson` (positive, extended uppercase
  `POWERPNT->WMIC` / `OUTLOOK->mshta`, negative).
- R6: exact EQL string from `rules/R6.ndjson` (`/create` and `-create` positive,
  query/benign negative).
- R6b: exact EQL string from `rules/R6b.ndjson` (Security 4698 `TaskContent`
  positive and vendor/OS `xmlns` negative).
- R7: exact EQL string from `rules/R7.ndjson` (`procdump`/`powershell`/masqueraded
  `C:\Users\Public\svchost.exe` positive; Defender platform path and `0x1000`
  negative).

## Kibana Rule Preview tests (`run-rule-preview-tests.ps1`)

```powershell
powershell -File tests\elastic\run-rule-preview-tests.ps1 -Elastic "http://localhost:9200" -Kibana "http://localhost:5601" -CredFile "D:\HyperV\cred.txt"
```

Executes the **actual** `rules/*.ndjson` payloads (`R1b`, `R2`, `R2a`, `R5`, `R6`,
`R6b`, `R7`) via Kibana `POST /api/detection_engine/rules/preview` against
temporary indices (`soclab-preview-*`) cloned with the real `winlogbeat-8.17.0`
index template mappings and analysis settings (`standard` analyzer on `message`).
This suite surfaced and verified the fix for compound-token misses (`wc.downloadstring`,
`env:amsiinitfailed`) vs hyphenated cmdlets (`"Invoke-Expression"`).

## R4 New Terms engine test

```powershell
powershell -File tests\elastic\run-new-terms-test.ps1
```

Scheduler-based test: creates a temporary `new_terms` rule, waits for it to
run, checks `.alerts-security.alerts-default`, then deletes the rule, index and
alerts. Expected: `R4 New Terms engine: PASS`. See `new-terms-evidence.md`.

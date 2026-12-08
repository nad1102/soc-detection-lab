# R4 New Terms engine — live validation (2026-12-08)

The main 18-case Elastic suite uses country cardinality for R4 because it runs in
seconds and does not depend on the detection-engine scheduler. This is a separate
engine-level test that runs the real Kibana **New Terms** rule.

Reproduce:

```powershell
$env:ELK_URL = "http://<lab>:9200"
$env:KIBANA_URL = "http://<lab>:5601"
$env:ELK_USER = "elastic"
$env:ELK_PASSWORD = "..."
pwsh -File tests/elastic/run-new-terms-test.ps1
```

The script:

1. Creates `soclab-r4-nt-test` with 6 sign-in documents:
   - `nt-positive@example.test` VN success;
   - same UPN JP success;
   - same UPN VN success again (repeat term);
   - `nt-failed-only@example.test` JP **failed** login (`ResultType: 50126`);
   - `nt-same@example.test` VN success twice.
2. Creates a temporary `new_terms` rule with
   `UserPrincipalName` + `Location.countryOrRegion`, `ResultType:0`,
   `history_window_start: now-30d`, 1-minute interval.
3. Waits for the scheduler, queries `.alerts-security.alerts-default`, and
   asserts exactly 3 alerts:
   - `nt-positive@example.test` VN;
   - `nt-positive@example.test` JP;
   - `nt-same@example.test` VN.
4. Asserts:
   - no alert for `nt-failed-only@example.test` (failed login ignored);
   - only one alert for the repeated `nt-same` VN term.
5. Deletes the rule, index and test alerts in `finally`.

Observed output:

```text
PASS R4 New Terms alert count: total=3 expected=3
PASS R4 New Terms nt-positive@example.test|VN: present=True
PASS R4 New Terms nt-positive@example.test|JP: present=True
PASS R4 New Terms nt-same@example.test|VN: present=True
PASS R4 New Terms failed-login negative: failed-only alerts=0
PASS R4 New Terms repeat negative: same-country alerts=1 expected=1
cleanup: rule=soclab-r4-nt-test-... index=soclab-r4-nt-test alerts=deleted
R4 New Terms engine: PASS
```

This closes the earlier caveat that R4 had only been checked with a cardinality
query. The 18-case suite still uses cardinality so it remains fast and
scheduler-independent; this engine test is the authoritative New Terms check.

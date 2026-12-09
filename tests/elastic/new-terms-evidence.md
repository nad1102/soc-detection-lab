# R4 New Terms engine — live validation (2026-12-09)

The main 19-case Elastic suite uses country cardinality for R4 because it runs in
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

The script creates `soclab-r4-nt-test` with 9 sign-in documents:

- `nt-positive@example.test` VN success;
- same UPN JP success;
- same UPN VN success again (repeat term);
- `nt-failed-only@example.test` JP **failed** login (`ResultType: 50126`);
- `nt-same@example.test` VN success twice;
- `nt-existing@example.test` VN success at **T-2 days** (historical baseline);
- `nt-existing@example.test` VN success at **T-2 minutes** (must be suppressed);
- `nt-existing@example.test` JP success at **T-1 minute** (must alert).

It then creates a temporary `new_terms` rule with `UserPrincipalName` +
`Location.countryOrRegion`, `ResultType:0`, `history_window_start: now-30d`,
`from: now-1h`, 1-minute interval. It waits for the scheduler, queries
`.alerts-security.alerts-default`, and asserts exactly 4 alerts:

- `nt-positive@example.test` VN;
- `nt-positive@example.test` JP;
- `nt-same@example.test` VN;
- `nt-existing@example.test` JP.

It also asserts:

- no alert for `nt-failed-only@example.test` (failed login ignored);
- only one alert for the repeated `nt-same` VN term;
- **no alert for `nt-existing@example.test|VN` at T-2 minutes** — the historical
  T-2 days baseline suppresses it. This is the core New Terms behaviour that the
  cardinality test cannot prove.

Observed output:

```text
PASS R4 New Terms alert count: total=4 expected=4
PASS R4 New Terms nt-positive@example.test|VN: present=True
PASS R4 New Terms nt-positive@example.test|JP: present=True
PASS R4 New Terms nt-same@example.test|VN: present=True
PASS R4 New Terms nt-existing@example.test|JP: present=True
PASS R4 New Terms failed-login negative: failed-only alerts=0
PASS R4 New Terms repeat negative: same-country alerts=1 expected=1
PASS R4 New Terms historical suppression: nt-existing VN alerts=0 expected=0
cleanup: rule=soclab-r4-nt-test-... index=soclab-r4-nt-test alerts=deleted
R4 New Terms engine: PASS
```

The script deletes the rule, index and test alerts in `finally`.

This closes the earlier caveat that R4 had only been checked with a cardinality
query. The 19-case suite still uses cardinality so it remains fast and
scheduler-independent; this engine test is the authoritative New Terms check.

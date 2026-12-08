# Elastic execution tests (Windows)

These tests execute the Windows rule logic against a live Elastic lab, not only
against JSON fixtures. They are **not** part of GitHub Actions because CI has no
ELK instance.

```powershell
pwsh -File tests\elastic\run-elastic-tests.ps1
```

Credentials are read from `D:\HyperV\cred.txt` if `-User/-Password` are not
provided. The script creates `soclab-win-*` test indices, bulk-loads the Windows
fixtures, runs the queries, and prints PASS/FAIL.

Coverage:

- R1: Elastic terms aggregation over 4625 per user.
- R2: Elastic bool/wildcard query over 4104 keywords per host.
- R3: Elastic EQL sequence (5×4625 → 4624 type 3/10, 15m).
- R4: Elastic cardinality of country per UPN. This is a **logic equivalent**,
  not the Kibana New Terms rule engine; the New Terms rule itself was evaluated
  manually in the lab.
- R5: Elastic EQL process-creation query.

Expected: `cases=10 pass=10 failures=0`.

# Report 3 — Detection campaign and alert tuning (2026-12-05)

## 1. Campaign setup
- 8 local accounts `lab_a1..lab_a8` (non-admin), 3 test clusters on a1/a2/a3.
- Background noise: notepad/file/net use/service loop via scheduled task `LAB_NOISE` (~65 min).
- 8 brute-force clusters (6 local + 2 remote failures, then 1 success, 6 min apart).
- 8 PowerShell clusters (3 keyword blocks + 5 benign).
- 10 scheduled tasks `LAB_P_01..10` (5 deleted after 2 min).

## 2. Volume
| Metric | Value |
|---|---:|
| Events in window (02:00–02:56Z) | 5,654 |
| 4625 | 162 |
| 4104 | 530 |
| 4698 | 6 |
| Alerts created (R1+R2) | 68 |
| Alerts / incident (8) | 8.5 |

> **Erratum (2026-12-18):** The telemetry window is `2026-12-04T02:00–03:05Z`, verified on 2026-12-18 by counts `4625=162` / `4104=530` / `4698=6` (`5,673` total through `03:05Z`); this report was written on `2026-12-05`.

## 3. Alert tuning
| Rule | Before | After | Change |
|---|---:|---:|---|
| R2 | 48 | 14 (24h) / 2 (2 test clusters) | query → threshold 3 per host / 5m |
| R3 | 0 | 4 sequences / 28 docs | added LogonType 3, group user+IP |
| R1 | 20 | 20 | unchanged threshold |
| R4 | 0 new | 0 | audit unavailable (Basic license) |

## 4. Traces
- 10 alerts traced (4×R1, 3×R3, 2×R2, 1×R4); each ±5 min window.
- R1 min 303 events / avg 949; R2 min 606 / avg 996; R3 2,000; R4 fixture 2.

## 5. Limitations
- No RDP LogonType 10 in automated test; R3 validated with type 3 and a
  separate LogonType 10 fixture.
- ES audit logging is not available on the Basic license (audit disabled).
- R4 public telemetry is only 5 events; fixture is synthetic.

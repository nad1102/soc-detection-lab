# Screenshot manifest

Inventory of `screenshots/` in this repo. Generated 2026-12-04. No image was
renamed, recompressed, or deleted.

| Scenario | File | Size | Pixel | Note |
|---|---|---|---|---|
| 1 | scenario-1/01-overview.png | 362.6 KB | 1000×700 | ok |
| 1 | scenario-1/02-attack.png | 365.2 KB | 1000×700 | name differs from canonical `02-attack-or-log.png` |
| 1 | scenario-1/03-detection-query.png | 349.9 KB | 1000×700 | name differs from canonical `03-detection.png` |
| 1 | scenario-1/04-alert.png | 247.2 KB | 814×849 | low resolution (<900 px wide) |
| 1 | scenario-1/05-investigation.png | 363.5 KB | 799×1566 | low resolution (<900 px wide) |
| 2 | scenario-2/01-overview.png | 365.7 KB | 1000×700 | ok |
| 2 | scenario-2/02-attack.png | 353.7 KB | 1000×700 | name differs from canonical `02-attack-or-log.png` |
| 2 | scenario-2/03-detection-query.png | 360.2 KB | 1000×700 | name differs from canonical `03-detection.png` |
| 2 | scenario-2/04-alert.png | 248.0 KB | 814×849 | low resolution |
| 2 | scenario-2/05-investigation.png | 411.2 KB | 799×1638 | low resolution |
| 3 | scenario-3/03-detection.png | 288.0 KB | 814×849 | low resolution; partial set |
| 3 | scenario-3/04-alert.png | 338.5 KB | 799×1400 | low resolution; partial set |
| 4 | scenario-4/02-attack-or-log.png | 340.1 KB | 814×849 | low resolution; partial set |
| 4 | scenario-4/03-detection.png | 327.5 KB | 814×849 | low resolution; partial set |
| 5 | scenario-5/01-overview.png | 367.0 KB | 1000×700 | ok |
| 5 | scenario-5/02-attack.png | 350.5 KB | 1000×700 | name differs from canonical `02-attack-or-log.png` |
| 5 | scenario-5/03-detection-query.png | 349.8 KB | 1000×700 | name differs from canonical `03-detection.png` |
| 5 | scenario-5/04-alert-context-r3.png | 244.4 KB | 814×849 | R3 alert context, not a 4698 rule; name differs from `04-alert.png` |
| 5 | scenario-5/05-investigation.png | 455.1 KB | 799×1728 | low resolution |

Counts: scenario-1 = 5, scenario-2 = 5, scenario-3 = 2, scenario-4 = 2,
scenario-5 = 5. **Total 19.**

## Missing / partial

- **scenario-3**: missing `01-overview.png`, `02-attack-or-log.png`,
  `05-investigation.png` — **partial set** (dataset-based validation).
- **scenario-4**: missing `01-overview.png`, `04-alert.png`,
  `05-investigation.png` — **partial set** (dataset-based validation).
- Canonical names not present in scenario-1/2/5:
  `02-attack-or-log.png` and `03-detection.png`; scenario-5 also lacks
  `04-alert.png` (has `04-alert-context-r3.png`).

## Duplicates

None — 19 unique SHA-256 hashes.

## Integrity

- 0 zero-byte or unreadable files; all images open with System.Drawing.
- 11 images are <900 px wide → low resolution (noted above).
- No image exceeds 3 MB.

## Visual check

The agent opened these three images on 2026-12-04 and confirmed **host
`vm-soclab-win01`, query bar, and time range** are visible:

| File | Host | Query bar | Time range |
|---|---|---|---|
| scenario-1/03-detection-query.png | yes | yes | yes |
| scenario-2/03-detection-query.png | yes | yes | yes |
| scenario-5/03-detection-query.png | yes | yes | yes |

## Rename list (not applied)

These are the canonical-name fixes for the owner; images were left untouched:

- `scenario-1/02-attack.png` → `02-attack-or-log.png`
- `scenario-1/03-detection-query.png` → `03-detection.png`
- `scenario-2/02-attack.png` → `02-attack-or-log.png`
- `scenario-2/03-detection-query.png` → `03-detection.png`
- `scenario-5/02-attack.png` → `02-attack-or-log.png`
- `scenario-5/03-detection-query.png` → `03-detection.png`
- `scenario-5/04-alert-context-r3.png` → `04-alert.png` (keep the R3-context note)

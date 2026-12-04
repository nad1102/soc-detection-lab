# Screenshot manifest

Inventory of `screenshots/` in this repo. Updated 2026-12-04 after renaming and
re-capturing the low-resolution set. No image was cropped or edited by hand.

| Scenario | File | Size | Pixel | Note |
|---|---|---|---|---|
| 1 | scenario-1/01-overview.png | 362.6 KB | 1000×700 | original capture |
| 1 | scenario-1/02-attack-or-log.png | 365.2 KB | 1000×700 | original capture |
| 1 | scenario-1/03-detection.png | 349.9 KB | 1000×700 | original capture |
| 1 | scenario-1/04-alert.png | 751.1 KB | **1440×1400** | re-captured |
| 1 | scenario-1/05-investigation.png | 939.5 KB | **1440×2121** | re-captured |
| 2 | scenario-2/01-overview.png | 365.7 KB | 1000×700 | original capture |
| 2 | scenario-2/02-attack-or-log.png | 353.7 KB | 1000×700 | original capture |
| 2 | scenario-2/03-detection.png | 360.2 KB | 1000×700 | original capture |
| 2 | scenario-2/04-alert.png | 400.9 KB | **1440×928** | re-captured |
| 2 | scenario-2/05-investigation.png | 611.2 KB | **1440×1942** | re-captured |
| 3 | scenario-3/03-detection.png | 389.3 KB | **1440×900** | re-captured; partial set |
| 3 | scenario-3/04-alert.png | 625.2 KB | **1440×1943** | re-captured; partial set |
| 4 | scenario-4/02-attack-or-log.png | 449.4 KB | **1440×900** | re-captured; partial set |
| 4 | scenario-4/03-detection.png | 468.5 KB | **1440×900** | re-captured; partial set |
| 5 | scenario-5/01-overview.png | 367.0 KB | 1000×700 | original capture |
| 5 | scenario-5/02-attack-or-log.png | 350.5 KB | 1000×700 | original capture |
| 5 | scenario-5/03-detection.png | 349.8 KB | 1000×700 | original capture |
| 5 | scenario-5/04-alert-context-r3.png | 448.0 KB | **1440×984** | re-captured; R3 alert context (not a 4698 rule) |
| 5 | scenario-5/05-investigation.png | 784.7 KB | **1440×2135** | re-captured |

Counts: scenario-1 = 5, scenario-2 = 5, scenario-3 = 2, scenario-4 = 2,
scenario-5 = 5. **Total 19.**

## Missing / partial

- **scenario-3**: missing `01-overview.png`, `02-attack-or-log.png`,
  `05-investigation.png` — **partial set (dataset-based)**.
- **scenario-4**: missing `01-overview.png`, `04-alert.png`,
  `05-investigation.png` — **partial set (dataset-based)**.
- scenario-5 keeps `04-alert-context-r3.png` on purpose: it is an R3 alert,
  not a 4698 task rule; renaming it to `04-alert.png` would misrepresent it.

## Duplicates

None — 19 unique SHA-256 hashes.

## Integrity

- 0 zero-byte or unreadable files; all images open with System.Drawing.
- 10 re-captured images are **1440 px wide**.
- 9 original images remain **1000 px wide** (≥900 px, so they were not in the
  `<900 px` low-resolution re-capture list; they are still below 1200 px).
- No image exceeds 3 MB.

## Visual check

Three representative images were opened and confirmed to show **host
`vm-soclab-win01`, query bar, and time range**:

| File | Host | Query bar | Time range |
|---|---|---|---|
| scenario-1/03-detection.png | yes | yes | yes |
| scenario-2/03-detection.png | yes | yes | yes |
| scenario-5/03-detection.png | yes | yes | yes |

# Splunk SPL conversions

Generated with:

```powershell
sigma convert -t splunk --without-pipeline detections\sigma\R*.yml
sigma convert -t splunk --without-pipeline cloud-aws\detections\sigma\cloud\*.yml
```

`pySigma-backend-splunk` 3.1.0 was installed and `sigma list targets` shows the
`splunk` target. The SPL file contains conversions for all 15 rules (R1–R7 and
the 8 AWS rules).

## Live Splunk status

**NOT EXECUTED.** Docker Desktop is not running on the lab host
(`docker version` cannot reach `npipe:////./pipe/dockerDesktopLinuxEngine`), so a
Splunk Enterprise Free container was not started. The SPL is therefore
**conversion-verified only**; it has not been executed against a live Splunk
index. Do not claim otherwise.

The Elastic lab remains the live execution environment for this repo. If Docker
is started later, the intended validation is:

1. Start Splunk Free with enough RAM/disk, isolated from the ELK containers.
2. Ingest redacted CloudTrail NDJSON and Windows JSON fixtures.
3. Run each SPL block from `queries.spl` and record positive/negative matches in
   `tests/splunk/splunk-validation-evidence.md`.
4. Stop and remove the temporary container.

Until then, treat `queries.spl` as a syntax/conversion artifact, not a live
Splunk validation.

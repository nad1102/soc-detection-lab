# Splunk SPL conversions

Generated with:

```powershell
sigma convert -t splunk --without-pipeline detections\sigma\R*.yml
sigma convert -t splunk --without-pipeline detections\sigma\R1-brute-force.yml detections\sigma\R2-powershell-4104.yml detections\sigma\correlations.yml
sigma convert -t splunk --without-pipeline cloud-aws\detections\sigma\cloud\*.yml
```

`pySigma-backend-splunk` 3.1.0 was installed and `sigma list targets` shows the
`splunk` target. The SPL file contains **22 blocks**: 9 Windows base rules
(`R1`, `R2`, `R2a`, `R3`, `R4`, `R5`, `R6`, `R6b`, `R7`), 10 AWS CloudTrail rules,
and 3 Sigma 2.0 correlations (`R1` event_count, `R2` event_count, and `R1b`
`value_count` password spray).

## Live Splunk status

**NOT EXECUTED: Splunk live blocked (Docker Desktop daemon did not start on Windows Server 2022)**
(`com.docker.service` started and `Docker Desktop.exe` launched, but `docker version`
did not expose `Server:` within the 5-minute timeout on `npipe:////./pipe/dockerDesktopLinuxEngine`,
so Docker Desktop and the service were stopped again). A Splunk Enterprise Free
container was therefore not started; the SPL remains **conversion-verified only**
(22 blocks) and has not been executed against a live Splunk index. Do not claim
otherwise.

The Elastic lab remains the live execution environment for this repo. If Docker
is started later, the intended validation is:

1. Start Splunk Free with enough RAM/disk, isolated from the ELK containers.
2. Ingest redacted CloudTrail NDJSON and Windows JSON fixtures.
3. Run each SPL block from `queries.spl` and record positive/negative matches in
   `tests/splunk/splunk-validation-evidence.md`.
4. Stop and remove the temporary container.

Until then, treat `queries.spl` as a syntax/conversion artifact, not a live
Splunk validation.

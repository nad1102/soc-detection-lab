# Sysmon Event ID 10 (LSASS ProcessAccess) — Lab Telemetry Fix & Capture

## Background

The Windows lab endpoint (`vm-soclab-win01`) originally used the default **SwiftOnSecurity** Sysmon configuration (`C:\lab\sysmonconfig-export.xml`), which leaves `<ProcessAccess onmatch="include">` empty to avoid high event volume. As a result, Sysmon Event ID 10 against `lsass.exe` was absent (`0` events) until the targeted `<ProcessAccess>` rules were merged.

## Live lab capture completed (2026-12-18)

1. Created Hyper-V checkpoint `snap-pre-eid10` on `vm-soclab-win01` before altering Sysmon configuration.
2. Merged the two `<RuleGroup>` blocks from `sysmon-lsass-processaccess.xml` (`SOCLAB_LSASS_Access` `onmatch="include"` for `C:\Windows\system32\lsass.exe` and `SOCLAB_LSASS_Exclusions` `onmatch="exclude"` for verified full-path system binaries and Windows Defender directories) into `C:\lab\sysmonconfig-with-eid10.xml` (keeping `C:\lab\sysmonconfig-export.xml` untouched as backup).
3. Applied the config cleanly with Sysmon v15.22:
   ```powershell
   C:\Windows\Sysmon64.exe -c C:\lab\sysmonconfig-with-eid10.xml
   ```
4. Generated benign built-in Windows diagnostic handle-open telemetry (no third-party dump utilities):
   ```powershell
   (Get-Process -Name lsass).Modules | Select-Object -First 1 ModuleName | Out-Null
   $p = Get-Process -Name lsass; $null = $p.Handle
   tasklist.exe /m /fi "imagename eq lsass.exe" | Out-Null
   ```
5. Verified **6** Sysmon Event ID 10 records in `Microsoft-Windows-Sysmon/Operational`, shipped by Winlogbeat to `winlogbeat-8.17.0-2026.12.18` on Elastic (`http://192.168.12.3:9200`), and confirmed **4/6** live `_eql/search` hits using the exact `rules/R7.ndjson` EQL query (`powershell.exe` `0x1410`, `wmiprvse.exe` `0x1410`, `tasklist.exe` `0x1410`, `tasklist.exe` `0x1fffff`), while lower-privilege handles (`0x1000`, `0x1f3fff`) did not alert.
6. Exported the real `tasklist.exe` (`GrantedAccess: 0x1fffff`) event to `tests/windows/R7-positive.jsonl` alongside the synthetic masquerade test case (`C:\Users\Public\svchost.exe`).

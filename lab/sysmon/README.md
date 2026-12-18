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
5. Verified **6** Sysmon Event ID 10 records in `Microsoft-Windows-Sysmon/Operational`, shipped by Winlogbeat to `winlogbeat-8.17.0-2026.12.18` on Elastic (`http://192.168.12.3:9200`), and confirmed **4/6** live `_eql/search` hits using the exact `rules/R7.ndjson` EQL query (`powershell.exe` `0x1410`, `wmiprvse.exe` `0x1410`, `tasklist.exe` `0x1410`, `tasklist.exe` `0x1fffff`), while `0x1000` (low-privilege `PROCESS_QUERY_LIMITED_INFORMATION`) and `0x1f3fff` (high-privilege `STANDARD_RIGHTS_ALL | PROCESS_VM_READ | ...` emitted by `$p.Handle`) did not alert — `0x1f3fff` includes `PROCESS_VM_READ` (`0x10`) and was missed solely because `R7`'s exact-mask allowlist omits `0x1f3fff`, demonstrating the exact-mask list limitation versus bitwise `0x10` matching.
6. Exported the real `tasklist.exe` (`GrantedAccess: 0x1fffff`) event to `tests/windows/R7-positive.jsonl` alongside the synthetic masquerade test case (`C:\Users\Public\svchost.exe`).

## Blind Spots & Triage Notes

- **Sensor-level `svchost.exe` injection blind spot (`sysmon-lsass-processaccess.xml`)**: `SOCLAB_LSASS_Exclusions` excludes `C:\Windows\System32\svchost.exe` at the Sysmon driver/sensor level (`onmatch="exclude"`). While this prevents log flooding and still catches masqueraded paths like `C:\Users\Public\svchost.exe`, any attacker who injects or hollows into legitimate `C:\Windows\System32\svchost.exe` and opens `lsass.exe` from inside that process will not produce a Sysmon Event ID 10 record. Mitigate by monitoring process hollowing/remote thread injection (`Sysmon EID 8` `CreateRemoteThread` targeting `svchost.exe`).
- **`CallTrace` triage (`dbgcore.dll` / `comsvcs.dll` / `UNKNOWN` vs benign `dbghelp.dll`)**: In live lab capture, `tasklist.exe /m` opened `lsass.exe` with `GrantedAccess: 0x1fffff` and loaded `dbghelp.dll` in `CallTrace`. During triage, distinguish benign module-enumeration (`tasklist /m` calling `dbghelp.dll`) from credential-dumping call stacks containing `dbgcore.dll` (e.g., `MiniDumpWriteDump`), `comsvcs.dll` (`MiniDump`), or unbacked `UNKNOWN` memory regions (reflective DLL / shellcode injection).

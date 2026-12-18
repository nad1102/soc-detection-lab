# Sysmon Event ID 10 (LSASS ProcessAccess) — Lab Telemetry Gap & Fix

## Why R7 had only synthetic fixtures

The Windows lab endpoint (`vm-soclab-win01`) uses the default **SwiftOnSecurity** Sysmon configuration, which intentionally does **not** log Event ID 10 (`ProcessAccess`) against `lsass.exe` due to high event volume. As a result, R7 (`R7-lsass-memory-access.yml`) could never fire on live lab telemetry.

## User-only steps to capture real LSASS EID 10 evidence

Do **not** modify a running baseline without snapshotting first:

1. Take a Hyper-V checkpoint of `vm-soclab-win01` (e.g. `snap-pre-eid10`).
2. Merge the `<ProcessAccess>` include/exclude `<RuleGroup>` blocks from `sysmon-lsass-processaccess.xml` into your active Sysmon config XML inside `<EventFiltering>`.
3. Apply the updated config in an elevated prompt:
   ```powershell
   Sysmon64.exe -c C:\path\to\sysmonconfig-with-lsass.xml
   ```
4. Inside `C:\lab` (or a temporary Defender-excluded folder inside the snapshot), run a controlled dump test:
   ```powershell
   procdump64.exe -accepteula -ma lsass.exe C:\lab\lsass.dmp
   # or:
   rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <LSASS_PID> C:\lab\lsass.dmp full
   ```
5. Export the resulting Sysmon Event ID 10 record from `Microsoft-Windows-Sysmon/Operational` (or Winlogbeat in Elastic), redact host/user identifiers if needed, and replace `tests/windows/R7-positive.jsonl` (keeping the masquerade test case).
6. Delete `C:\lab\lsass.dmp` or revert the snapshot after capture.

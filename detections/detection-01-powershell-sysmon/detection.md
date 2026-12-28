# Elastic Detection 01 — PowerShell Process Execution

## 1. Summary

Surfaces Windows PowerShell process creation events from Sysmon Event ID 1 on the Windows endpoint using Elastic ES|QL. This is a visibility/triage detection, not a high-confidence malicious alert.

| Property | Value |
|---|---|
| Detection ID | `DET-0001` |
| Platform | Elastic Security (ES|QL) |
| Elastic `rule_id` | `72618348-ad92-42bf-bc86-5525ce5a7120` |
| Status | experimental (not yet tested against a live Elastic deployment) |
| Severity | low |
| Owner | `s3d-0x` |
| MITRE ATT&CK | `T1059.001` — Command and Scripting Interpreter: PowerShell |
| Schedule | every 5 minutes (`interval: 5m`), lookback `now-9m` |

## 2. Objective

Identify PowerShell process creation events using Sysmon telemetry stored in Elastic.

## 3. Data Source

| Field | Value |
|---|---|
| Index pattern | `logs-windows.sysmon_operational-*` |
| Host | `win10` |
| Event ID | `1` — Process Create |
| Expected fields | `event.code`, `host.name`, `process.executable`, `process.parent.executable`, `process.command_line`, `user.name`, `winlog.event_data.IntegrityLevel` |

**Status note:** these fields and index mappings are assumed from Elastic's Windows Sysmon integration; they have not been verified against a live Elastic deployment yet.

## 4. Detection Logic

1. Read Sysmon operational documents from `logs-windows.sysmon_operational-*`.
2. Filter `event.code == "1"` (Process Create).
3. Scope to `host.name == "win10"`.
4. Match `process.executable` ending in `\powershell.exe` (case-insensitive).
5. Normalize multi-value `user.name` with `MV_CONCAT(user.name, "; ")`.
6. Return the process, parent process, command line, user, host, and integrity level.

## 5. ES|QL Query

```esql
FROM logs-windows.sysmon_operational-*
| WHERE event.code == "1"
    AND host.name == "win10"
    AND ENDS_WITH(TO_LOWER(process.executable), "\\powershell.exe")
| EVAL User = MV_CONCAT(user.name, "; ")
| KEEP @timestamp, host.name, User, process.parent.executable, process.executable, process.command_line, winlog.event_data.IntegrityLevel
```

> Compared with the initial PR #3 query, `SORT @timestamp DESC` and `LIMIT 10` were removed: a detection rule should evaluate all matching events in the rule window, not only the newest 10 documents.

## 6. Validation

### Current status (2026-12-28): pending

- Static validation passes via `scripts/validate_detections.py`.
- ES|QL has **not** been executed against a live Elastic deployment yet.
- Planned validation (Phases 4–7):
  1. Verify index pattern and field mappings.
  2. Run the query against `win10` Sysmon data in Elastic.
  3. Verify expected results against known benign PowerShell activity in the lab.
  4. Test rule creation via Elastic Detection Rules API.
  5. Mark `validation.status: passed` and enable deployment.

## 7. Investigation Procedure

1. Review host, user, parent process, process image, command line, and integrity level.
2. Compare with known benign PowerShell activity in the lab (`CompatTelRunner.exe`, `explorer.exe`).
3. Look for suspicious parents (Office apps, browsers, `wscript.exe`, `mshta.exe`, `cmd.exe`) and suspicious arguments (`-EncodedCommand`, `-NoProfile`, `-WindowStyle Hidden`, `DownloadString`, `IEX`, `FromBase64String`).
4. Pivot to related Sysmon events in Elastic (network connection, DNS query, file creation).
5. Record findings and classify as benign or suspicious.

## 8. Limitations

- PowerShell execution is common and usually benign; this is a visibility filter, not a high-confidence alert.
- Only covers Windows PowerShell (`powershell.exe`); `pwsh.exe` and `powershell_ise.exe` are not included yet.
- Depends on Elastic Windows Sysmon integration fields being mapped as expected.
- Not yet validated against live Elastic telemetry.
- Scope is limited to `host.name == "win10"`.

## 9. Files

| File | Purpose |
|---|---|
| `detection.yml` | Metadata, Elastic rule settings, validation status |
| `search.esql` | ES|QL detection query |
| `detection.md` | This documentation |

## 10. Change Log

| Date | Change |
|---|---|
| 2026-12-27 | Initial Elastic folder and ES|QL query contributed by `secure0` in PR #3 |
| 2026-12-28 | Converted to detection-as-code package: added `detection.yml`, docs, removed `SORT`/`LIMIT`, moved generic template out of detections |
| 2026-12-28 | Repository pivoted to Elastic-only; package moved to `detections/detection-01-powershell-sysmon/` |

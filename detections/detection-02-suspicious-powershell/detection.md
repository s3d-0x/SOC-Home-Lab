# Elastic Detection 02 — Suspicious PowerShell Command Line

## 1. Summary

Detects Windows PowerShell process creation events (Sysmon Event ID 1) on `win10` whose command line contains suspicious indicators associated with encoded commands, in-memory execution, download cradles, Base64 decoding, or hidden windows.

| Property | Value |
|---|---|
| Detection ID | `DET-0002` |
| Platform | Elastic Security (ES|QL) |
| Elastic `rule_id` | `cf7f496c-8fec-4eab-b949-23a4fec73434` |
| Status | experimental (not yet tested against a live Elastic deployment) |
| Severity | medium |
| Risk score | 47 |
| Owner | `s3d-0x` |
| MITRE ATT&CK | `T1059.001` — Command and Scripting Interpreter: PowerShell |
| Schedule | every 5 minutes (`interval: 5m`), lookback `now-9m` |
| Enabled | `false` (pending live validation) |

## 2. Objective

Identify PowerShell process creation events with suspicious command-line arguments to support analyst triage of potential script-based execution, download-and-execute activity, or obfuscation on the lab Windows endpoint.

## 3. Data Source

| Field | Value |
|---|---|
| Index pattern | `logs-windows.sysmon_operational-*` |
| Host | `win10` |
| Event ID | `1` — Process Create |
| Expected fields | `event.code`, `host.name`, `process.executable`, `process.parent.executable`, `process.command_line`, `user.name`, `winlog.event_data.IntegrityLevel` |

**Status note:** these fields and index mappings are assumed from Elastic's Windows Sysmon integration; they have not been verified against a live Elastic deployment yet.

## 4. Detection Logic

1. Read Sysmon operational documents from `logs-windows.sysmon_operational-*` (bounded index pattern, not `*`).
2. Filter `event.code == "1"` (Process Create).
3. Scope to `host.name == "win10"`.
4. Match `process.executable` ending in `\powershell.exe` (case-insensitive via `TO_LOWER`).
5. Match `process.command_line` (case-insensitive via `TO_LOWER`) containing any of:
   - `EncodedCommand` (covers `-EncodedCommand` / `-enc`)
   - `Invoke-Expression` (in-memory execution)
   - `DownloadString` / `DownloadFile` (download cradles)
   - `FromBase64String` (Base64 decoding)
   - `WindowStyle Hidden` (hidden window execution)
6. Normalize multi-value `user.name` with `MV_CONCAT(user.name, "; ")`.
7. Return timestamp, host, user, parent process, process image, command line, and integrity level for triage. No `SORT` or `LIMIT` so the detection rule evaluates all matching events in the rule window.

## 5. ES|QL Query

```esql
FROM logs-windows.sysmon_operational-*
| WHERE event.code == "1"
    AND host.name == "win10"
    AND ENDS_WITH(TO_LOWER(process.executable), "\\powershell.exe")
    AND (
        TO_LOWER(process.command_line) LIKE "*encodedcommand*"
        OR TO_LOWER(process.command_line) LIKE "*invoke-expression*"
        OR TO_LOWER(process.command_line) LIKE "*downloadstring*"
        OR TO_LOWER(process.command_line) LIKE "*downloadfile*"
        OR TO_LOWER(process.command_line) LIKE "*frombase64string*"
        OR TO_LOWER(process.command_line) LIKE "*windowstyle hidden*"
    )
| EVAL User = MV_CONCAT(user.name, "; ")
| KEEP @timestamp, host.name, User, process.parent.executable, process.executable, process.command_line, winlog.event_data.IntegrityLevel
```

## 6. Validation

### Current status (2026-12-29): pending

- Static validation passes via `scripts/validate_detections.py`.
- ES|QL has **not** been executed against a live Elastic deployment yet.
- Field names and index mappings are assumed until tested against live Elastic.
- Planned validation (Phases 4–7):
  1. Verify index pattern and field mappings.
  2. Run the query against `win10` Sysmon data in Elastic.
  3. Verify expected results against known benign and suspicious PowerShell test activity in the lab.
  4. Test rule creation via the Elastic Detection Rules API.
  5. Mark `validation.status: passed` and enable deployment.

## 7. Investigation Procedure

1. Review host, user, parent process, process image, command line, and integrity level.
2. Determine whether the parent process is expected (for example `explorer.exe` vs. Office apps, browsers, `wscript.exe`, `mshta.exe`, or `cmd.exe`).
3. Decode Base64 content for `-EncodedCommand` only in a safe environment and inspect for download or execution behavior.
4. Check for follow-on activity in Sysmon telemetry (network connections, DNS queries, file creation, child processes).
5. Confirm whether the activity corresponds to known lab or administrative scripts.
6. Record findings and classify as benign or suspicious.

## 8. Limitations

- PowerShell is frequently used legitimately; these indicators can match benign administrative or lab scripts and require analyst review.
- Only covers Windows PowerShell (`powershell.exe`); `pwsh.exe` and `powershell_ise.exe` are not included yet.
- Aliases and alternate encodings not listed (for example `iex`, `iwr`, `-enc`, `-w hidden`) may be missed unless they contain the matched substrings.
- Command-line matching uses simple substring `LIKE` patterns, not full argument parsing, and may be evaded by obfuscation.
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
| 2026-12-29 | Added Detection 02 package: suspicious PowerShell command-line detection on `win10` (Sysmon Event ID 1), `validation.status: pending` |

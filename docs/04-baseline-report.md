# SILENT BREACH – Baseline Analysis Report

*Status: preliminary. This is a short snapshot, not a full baseline of normal activity.*

## 1. Scope

| Item | Value |
|---|---|
| Host | `SOC-LAB-W11` (Windows 11) |
| Data | Sysmon Event ID 1 in index `silent_breach` |
| Window | 2026-12-15, 13:01:00 to 13:05:00 (UTC+05:30) |
| Filter | Excluded events whose Image or ParentImage is under the Splunk folder |
| Result | 16 process creations |

The window overlaps Simulation 1, so test activity is separated below. Source: evidence [E10](../evidence/report-01/E10_surrounding-window.png).

## 2. Observations

| Group | Count | Examples | Assessment |
|---|---|---|---|
| Simulation 1 | 6 | PowerShell console, `conhost.exe`, two encoded runs, two `whoami.exe` | Controlled test, not baseline |
| Windows background | 7 | `dllhost.exe`, `RuntimeBroker.exe`, `backgroundTaskHost.exe`, `smartscreen.exe` | Expected |
| Windows Terminal | 2 | Terminal components | Expected |
| User application | 1 | `Notepad.exe` from `explorer.exe` | Opened by the lab operator |

## 3. Other Observations

- Splunk's own processes are the most frequent Event ID 1 entries in this lab, so they are filtered during review and kept in the index.
- `__PSScriptPolicyTest_*` files appear 64 times across all collected data, from `powershell.exe` and `sdiagnhost.exe`. This is a tuning candidate.
- The same binary is logged as both `C:\\WINDOWS\\...` and `C:\\Windows\\...`, so group on `lower(Image)`.

## 4. Unexplained Activity

No unexpected process creations were identified in this window. This says nothing about activity outside it.

## 5. Limitations and Next Step

Four minutes on one host cannot define normal behaviour. The next step is a longer capture with no test activity, summarised by process and parent:

```spl
index=silent_breach EventID=1
| eval process=lower(Image), parent=lower(ParentImage)
| stats count by process parent
| sort - count
```

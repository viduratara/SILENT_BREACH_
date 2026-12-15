# SILENT BREACH – Investigation Report 01: Encoded PowerShell Execution

| Field | Value |
|---|---|
| Alert | SB - Encoded PowerShell Execution |
| Host / User | `SOC-LAB-W11` / `SOC-LAB-W11\LabUser` |
| Date | 2026-12-15 |
| Time zone | India Standard Time, UTC+05:30 (shown on the Triggered Alerts page; cross-checked against the start time embedded in each ProcessGuid) |
| Alert fired | 2026-12-15 13:05:02 India Standard Time |
| Analyst | Taraka Divya Ketha |
| Verdict | **Benign: controlled lab simulation** |
| Confidence | High |

## 1. Summary

The alert fired for two PowerShell processes started with an encoded command, 8 seconds apart, from the same interactive PowerShell console. Both decode to `whoami`. Each run created one child process (`whoami.exe`) and two PowerShell policy-test files in the Temp folder, and neither made a network connection. The activity was an authorized simulation. Judged on the telemetry alone, it shows no malicious indicators.

## 2. Trigger

Detection **SB - Encoded PowerShell Execution** (Sysmon Event ID 1: `powershell.exe` or `pwsh.exe` with an encoded-command switch followed by 16 or more Base64 characters). The scheduled search returned two events (E1).

## 3. Evidence

| ID | Evidence | Screenshot |
|---|---|---|
| E0 | Triggered Alerts: SB - Encoded PowerShell Execution fired 2026-12-15 13:05:02 India Standard Time, severity Medium, scheduled, digest mode | [E0](../evidence/report-01/E0_triggered-alerts.png) |
| E1 | Alert search result: two matching process-creation events | [E1](../evidence/report-01/E1_alert-search-results.png) |
| E2 | Event 1 for each run, with ProcessId and ProcessGuid | [E2a](../evidence/report-01/E2a_run1-process.png), [E2b](../evidence/report-01/E2b_run2-process.png) |
| E3 | Full event timeline for each run, searched by ProcessGuid or ParentProcessGuid | [E3a left](../evidence/report-01/E3a_run1-timeline-left.png), [E3a right](../evidence/report-01/E3a_run1-timeline-right.png), [E3b left](../evidence/report-01/E3b_run2-timeline-left.png), [E3b right](../evidence/report-01/E3b_run2-timeline-right.png) |
| E4 | No Event 3 for either ProcessGuid (last 24 hours) | [E4a](../evidence/report-01/E4a_run1-no-network.png), [E4b](../evidence/report-01/E4b_run2-no-network.png) |
| E5 | Sensor check: Event 3 is logged for `powershell.exe` (2026-12-05 21:46:08.475, TCP 443) | [E5](../evidence/report-01/E5_event3-sensor-proof.png) |
| E6 | Decode of `dwBoAG8AYQBtAGkA` returns `whoami` | [E6](../evidence/report-01/E6_decode.png) |
| E7 | `__PSScriptPolicyTest_*` file-creation counts by Image, all time | [E7](../evidence/report-01/E7_policytest-noise.png) |
| E8 | Event 1 for the console, PID 11492: created 2026-12-15 13:01:54.135 by `explorer.exe` (PID 5144) under `SOC-LAB-W11\LabUser` | [E8](../evidence/report-01/E8_console-parent.png) |
| E9 | Sysmon configuration captured after the runs: `silentbreach.xml` (copy in `config/`), schema 4.91, SHA256 `6E6AE03E0929113E75A420BCBBD9DD232D748DF2FD8224B09207D686579C261D`; network connection enabled for six listed processes, file create for Temp and Downloads | [E9](../evidence/report-01/E9_sysmon-config.png) |
| E10 | Surrounding-window review: all process creations 13:01:00 to 13:05:00 (16 events), excluding events whose Image or ParentImage is under the Splunk folder | [E10](../evidence/report-01/E10_surrounding-window.png) |

Key values:

- Command line (both runs): `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA`
- Run 1: ProcessGuid `{601125dd-ed25-6b20-9a53-000000006600}`, PID 2420, parent PID 11492, child `whoami.exe` PID 13156
- Run 2: ProcessGuid `{601125dd-ed2d-6b20-ae53-000000006600}`, PID 4592, parent PID 11492, child `whoami.exe` PID 15144

## 4. Timeline (2026-12-15, UTC+05:30)

**Run 1**

| Time | Event | Observation |
|---|---|---|
| 13:02:53.171 | 1 | Encoded PowerShell created (PID 2420, parent PID 11492) |
| 13:02:53.372 | 11 | `__PSScriptPolicyTest_mnooac0s.djn.ps1` created in the user's Temp folder |
| 13:02:53.375 | 11 | `__PSScriptPolicyTest_btqakvtm.d43.psm1` created in the user's Temp folder |
| 13:02:53.916 | 1 | `whoami.exe` created (PID 13156, parent PID 2420) |
| 13:02:54.019 | 5 | PowerShell (PID 2420) terminated |

**Run 2** (7.98 seconds later)

| Time | Event | Observation |
|---|---|---|
| 13:03:01.152 | 1 | Encoded PowerShell created (PID 4592, parent PID 11492) |
| 13:03:01.258 | 11 | `__PSScriptPolicyTest_xgjkhzx3.bjv.ps1` created in the user's Temp folder |
| 13:03:01.259 | 11 | `__PSScriptPolicyTest_jdg3oawl.f4r.psm1` created in the user's Temp folder |
| 13:03:01.551 | 1 | `whoami.exe` created (PID 15144, parent PID 4592) |
| 13:03:01.596 | 5 | PowerShell (PID 4592) terminated |

**Alert:** the alert fired at 13:05:02 (E0), 2 minutes 1 second after Run 2.

## 5. Process relationships

```
explorer.exe  (PID 5144)
└─ powershell.exe  (interactive console, PID 11492, started 13:01:54.135)
   ├─ powershell.exe -NoProfile -EncodedCommand ...   Run 1 (PID 2420)
   │  ├─ file create: __PSScriptPolicyTest_* x2  (Temp)
   │  └─ whoami.exe  (PID 13156)
   └─ powershell.exe -NoProfile -EncodedCommand ...   Run 2 (PID 4592)
      ├─ file create: __PSScriptPolicyTest_* x2  (Temp)
      └─ whoami.exe  (PID 15144)
```

The parent link is shown by `ParentImage` (`powershell.exe`) and `ParentProcessId` (11492) on both runs (E3). Each `whoami.exe` links to its encoded PowerShell parent by ParentProcessId; the identical command lines and the 8-second gap indicate the same command was entered twice.

The console (PID 11492) was created at 13:01:54.135 by `explorer.exe` (PID 5144) under the same user, 59 seconds before Run 1 (E8).

## 6. Analysis

- **What ran:** the encoded string decodes to `whoami`, which prints the current user's identity (E6).
- **Who and from where:** both runs were launched under `SOC-LAB-W11\LabUser` by an existing PowerShell console (PID 11492), which was itself started from explorer.exe 59 seconds before Run 1 (E8): the pattern of a person opening a window and typing in it.
- **Child activity:** the only child of each run was `whoami.exe`.
- **File activity:** each run created two files named `__PSScriptPolicyTest_*` (one `.ps1`, one `.psm1`) in the Temp folder. They match PowerShell's own script-policy test, and across all collected data they appear 64 times, from `powershell.exe` and `sdiagnhost.exe` (E7). Their contents are not visible to Sysmon.
- **Network:** no Event 3 exists for either ProcessGuid (E4). The absence is meaningful because Event 3 collection for `powershell.exe` was demonstrated on 2026-12-05 (E5), and the Event 11 events in E3 come from the same configuration file, whose current state is captured in E9.
- **Verified observation:** the Temp path is under a profile folder whose name differs from the account name Sysmon reports (`LabUser`). On the host, `whoami` returns that account and the `USERPROFILE` variable returns the profile folder in the file path, so both names refer to the same user.
- **Surrounding activity:** between 13:01:00 and 13:05:00, with Splunk's own processes excluded, 16 process creations occurred (E10). Six belong to this investigation: the console, its `conhost.exe`, the two runs and their `whoami.exe` children. Seven are standard Windows background activity (service-host children such as `dllhost.exe`, `RuntimeBroker.exe`, `backgroundTaskHost.exe` and `smartscreen.exe`), two are Windows Terminal components, and one is `Notepad.exe` started by `explorer.exe` 21 seconds before Run 1 and launched by the lab operator, unrelated to the PowerShell activity. Nothing ran from Temp or Downloads, and no other PowerShell, `cmd.exe` or script host started.

## 7. Verdict

**Benign: controlled lab simulation.**

Basis: the decoded command is harmless; the process was started from an interactive PowerShell console; the only child was `whoami.exe`; the only files created are the standard PowerShell policy-test files; there was no network activity.

What would have changed the verdict: a decoded command that downloads or executes content; a parent that is not an interactive shell (an Office application, a browser or a script host); any Event 3 from the process; additional child processes; or an account that should not be running PowerShell.

## 8. Limitations

- The ancestry above explorer.exe (PID 5144) was not examined.
- The Event 5 search was keyed to the encoded PowerShell ProcessGuid, so the termination of `whoami.exe` is not shown.
- There is no PowerShell Script Block Logging (Event 4104), so the decode was manual and the command's effects are inferred from child processes.
- Registry and persistence telemetry are not collected, so absence of persistence is not claimed.
- Sysmon does not show file contents or command output.
- The surrounding-activity review (E10) covers process creations in a four-minute window only; registry changes and most network activity are not collected.
- The Event 3 rule covers only listed processes; connections from other processes would not appear.
- Single host, short window, and the second run's purpose rests on the identical command line and timing.

## 9. Recommendations and detection feedback

- **In a real case:** confirm with the user whether the command was intentional, decode before judging, and check how the parent console was started.
- **Event 11 noise:** the policy-test files will fire on every PowerShell start. Candidate exclusion for the refinement stage: that filename pattern for `powershell.exe` and `sdiagnhost.exe` within Temp, applied to the file rule rather than as a blanket filename exclusion.
- **Case normalization:** the same PowerShell binary appears as `C:\WINDOWS\System32\...` (34 events) and `C:\Windows\System32\...` (28 events) in E7. Group and exclude on `lower(Image)`, or counts and exclusions will silently split.
- **Detection result:** the alert caught both runs. Observed latency: the alert fired at 13:05:02, 2 minutes 9 seconds after Run 1 and 2 minutes 1 second after Run 2, consistent with the 5-minute schedule over a 15-minute window.

## 10. References

Pattern reference only, not a claim of an attack: PowerShell (MITRE ATT&CK T1059.001) and command obfuscation (T1027.010).

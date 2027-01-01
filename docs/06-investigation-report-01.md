# Investigation Report 01: Encoded PowerShell Execution

- **Project:** Silent Breach (home SOC lab)
- **Date of activity:** 15 December 2026, times in IST (UTC+05:30)
- **Host / user:** SOC-LAB-W11 / LabUser
- **Activity type:** Authorised, locally generated simulation
- **Analyst:** Taraka Divya Ketha
- **Verdict:** Benign controlled simulation (confidence: high)

## 1. Summary
The alert fired for two encoded PowerShell commands run 8 seconds apart from the same console. Both decode to `whoami`. Each started `whoami.exe` and created two PowerShell policy-test files. No network connection was recorded.

## 2. Scenario
Stage 1 of the Silent Breach storyline: an intruder runs a command while hiding its text with encoding.

```
"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
```

## 3. Timeline

| Time | Source | Run 1 | Run 2 |
|---|---|---|---|
| Encoded PowerShell created | Sysmon ID 1 | 13:02:53.171 (PID 2420) | 13:03:01.152 (PID 4592) |
| Policy-test `.ps1` created | Sysmon ID 11 | 13:02:53.372 | 13:03:01.258 |
| Policy-test `.psm1` created | Sysmon ID 11 | 13:02:53.375 | 13:03:01.259 |
| `whoami.exe` created | Sysmon ID 1 | 13:02:53.916 (PID 13156) | 13:03:01.551 (PID 15144) |
| PowerShell ended | Sysmon ID 5 | 13:02:54.019 | 13:03:01.596 |

The alert fired at **13:05:02**.

- Run 1 ProcessGuid: `{601125dd-ed25-6b20-9a53-000000006600}`
- Run 2 ProcessGuid: `{601125dd-ed2d-6b20-ae53-000000006600}`

## 4. Process tree

```
explorer.exe (PID 5144)
└─ powershell.exe (console, PID 11492, started 13:01:54)
   ├─ powershell.exe -EncodedCommand (Run 1, PID 2420)
   │  └─ whoami.exe (PID 13156)
   └─ powershell.exe -EncodedCommand (Run 2, PID 4592)
      └─ whoami.exe (PID 15144)
```

## 5. Analysis
- **Command:** the encoded string decodes to `whoami`, which shows the current user.
- **Origin:** an interactive console opened from Explorer 59 seconds before the first run.
- **Child processes:** only `whoami.exe`.
- **Files:** the `__PSScriptPolicyTest_*` files match PowerShell's script policy check. This pattern appears 64 times in the collected data.
- **Network:** no Event ID 3 was recorded for either process. This alone does not prove there was no connection, because short PowerShell runs in Report 02 also lacked Event ID 3. The decoded command does not call for one.
- **User name:** the profile folder name differs from the account name `LabUser`; `whoami` and `USERPROFILE` on the host confirmed they are the same user.
- **Surrounding activity:** from 13:01 to 13:05, excluding Splunk, there were 16 process creations: 6 from this test, 7 Windows background, 2 Windows Terminal and 1 Notepad opened by the operator. Nothing ran from Temp or Downloads.

## 6. Detection
Alert **SB - Encoded PowerShell Execution**:

```
index=silent_breach EventID=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s-(e|ec|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
| table _time host User ParentImage Image CommandLine ProcessGuid
```
This rule matches Sysmon Event ID 1 where `powershell.exe` or `pwsh.exe` has an encoded-command switch followed by 16 or more Base64 characters.

It runs every 5 minutes over a 15-minute window. It caught both runs, about 2 minutes after they ran.

## 7. MITRE ATT&CK
| Technique | Name |
|---|---|
| T1059.001 | PowerShell |
| T1027.010 | Command Obfuscation |

## 8. Verdict
**Benign.** The decoded command is harmless, it was launched from an interactive console, the only child was `whoami.exe`, and nothing suspicious appeared around it.

It would be treated differently if the command downloaded or ran content, the parent were an Office app, browser or script host, or unexpected processes or connections appeared.

## 9. Response if this were unplanned
1. Decode the command before judging it.
2. Confirm with the user whether they ran it.
3. Check how the parent console was started.
4. Isolate the host if the activity is unexplained.

## 10. Limitations
- No Script Block Logging (Event 4104), so the command was decoded manually.
- No registry or persistence telemetry.
- Sysmon does not show file contents or command output.
- Processes above Explorer were not examined.
- The surrounding review covers process creation in a 4-minute window on one host.

## 11. Detection tuning ideas
- Exclude the policy-test file pattern for `powershell.exe` and `sdiagnhost.exe` in Temp only.
- Compare `lower(Image)`, as Windows paths appear with different capitalisation.

## 12. Evidence

| ID | Shows | Screenshot |
|---|---|---|
| E0 | Alert triggered | [E0](../evidence/report-01/E0_triggered-alerts.png) |
| E1 | Alert search results | [E1](../evidence/report-01/E1_alert-search-results.png) |
| E2 | Process creation | [Run 1](../evidence/report-01/E2a_run1-process.png), [Run 2](../evidence/report-01/E2b_run2-process.png) |
| E3 | Timelines | [1 left](../evidence/report-01/E3a_run1-timeline-left.png), [1 right](../evidence/report-01/E3a_run1-timeline-right.png), [2 left](../evidence/report-01/E3b_run2-timeline-left.png), [2 right](../evidence/report-01/E3b_run2-timeline-right.png) |
| E4 | No network event recorded | [Run 1](../evidence/report-01/E4a_run1-no-network.png), [Run 2](../evidence/report-01/E4b_run2-no-network.png) |
| E5 | Event 3 logged for PowerShell on 5 December | [E5](../evidence/report-01/E5_event3-sensor-proof.png) |
| E6 | Command decode | [E6](../evidence/report-01/E6_decode.png) |
| E7 | Policy-test file counts | [E7](../evidence/report-01/E7_policytest-noise.png) |
| E8 | Console parent | [E8](../evidence/report-01/E8_console-parent.png) |
| E9 | Sysmon configuration | [E9](../evidence/report-01/E9_sysmon-config.png) |
| E10 | Surrounding activity | [E10](../evidence/report-01/E10_surrounding-window.png) |

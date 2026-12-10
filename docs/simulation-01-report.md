# SILENT BREACH – Investigation Report 01: Encoded PowerShell Execution

| | |
|---|---|
| Alert | SB - Encoded PowerShell Execution |
| Alert fired | 2026-12-10, 19:55:02, India Standard Time |
| Host / User | SOC-LAB-W11 / labuser |
| Analyst | Taraka Divya Ketha |
| Verdict | **Benign: controlled lab simulation** (confidence: high) |

## 1. Summary
On [date], the alert fired for PowerShell started with an encoded command.
Sysmon showed the command decodes to `whoami`, launched interactively under
the logged-in user, with no network connections and no further activity
beyond one short-lived child process. The activity was an authorized
simulation, and the telemetry alone shows no malicious indicators.

## 2. Trigger
Detection SB - Encoded PowerShell Execution (Sysmon Event ID 1, powershell.exe
with an encoded-command switch and 16+ Base64 characters). Two matching process
instances were returned, with different ProcessGuids and the same parent.

## 3. Evidence
| S.No | Evidence | Reference |
|---|---|---|
| 1 | EventID 1: encoded PowerShell, PID 15840, ProcessGuid {601125dd-b612-6b1a-e407-000000006400}, full CommandLine: "C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA | [screenshot] |
| 2 | EventID 1: whoami.exe, PID 14468, ParentProcessGuid = E1 ProcessGuid | [screenshot] |
| 3 | EventID 11 x2: `__PSScriptPolicyTest_*` files in user Temp, created by E1 | [screenshot] |
| 4 | EventID 5: whoami.exe and E1 terminated | [screenshot] |
| 5 | Decoded command: `whoami` | [screenshot] |
| 6 | No EventID 3 for E1's ProcessGuid | [screenshot] |

## 4. Timeline ([date], [zone])
| Time | Event | Observation |
|---|---|---|
| 20:59:04.256 | 1 | Encoded PowerShell created |
| 20:59:04.397 | 11 | First Temp file created |
| 20:59:04.398 | 11 | Second Temp file created |
| 20:59:04.652 | 1 | whoami.exe created |
| 20:59:04.685 | 5 | whoami.exe terminated |
| 20:59:04.712 | 5 | PowerShell terminated |
| 21:10:01  | n/a | Alert fired (11 minutes after execution) |

## 5. Process tree
explorer.exe  [confirm after parent check]
└─ powershell.exe -EncodedCommand ...   (PID 15840)
   ├─ file create: __PSScriptPolicyTest_* x2 (Temp)
   └─ whoami.exe   (PID 14468)

Second instance: [what the comparison showed: command line, time, parent].

## 6. Analysis
- The decoded command only prints the current user's identity.
- Launched under [user] by [parent]: [is that plausible, and why].
- The Temp files match PowerShell's own script-policy test and are not
  evidence of dropped content.
- No Event 3, even though powershell.exe is in the Event 3 include list and
  the config was active (Event 11 from the same process proves it).
- No children other than whoami.exe.

## 7. Verdict
Benign. Basis: harmless decoded command, interactive parent, no network
activity, no other children. Ground truth: authorized simulation.
What would change this: a decoded download or execution command, an
unexpected parent (e.g. an Office process), or an outbound connection.

## 8. Limitations
- No PowerShell Script Block Logging, so the decode was done by hand.
- Registry persistence is not collected, so "no persistence" is not claimed.
- File contents and command output are not visible to Sysmon.
- Single host, short time window.

## 9. Recommendations and detection feedback
- In a real case: confirm intent with the user, and decode before judging.
- Tuning note: every PowerShell start creates the Temp policy-test files,
  which will be noisy in the Event 11 rule. Candidate exclusion for Stage 7.
- Technique reference: PowerShell (MITRE T1059.001), command obfuscation
  (T1027.010). A pattern reference, not a claim of an attack.

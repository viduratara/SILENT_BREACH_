# SILENT BREACH – Investigation Report 01

## 1. Summary

A Splunk detection identified encoded PowerShell execution on a Windows endpoint. Sysmon telemetry was correlated using ProcessGuid and ParentProcessGuid to reconstruct the process lifecycle.

## 2. Trigger

Detection: SB - Encoded PowerShell Execution.

The detection identified PowerShell process creation containing an encoded-command-style parameter and Base64-looking content.

Two distinct PowerShell process instances were identified, each with a different ProcessGuid but the same ParentProcessGuid.

## 3. Evidence

- Event ID 1: Two encoded PowerShell process creation events.
- Event ID 11: Two temporary-file creation events associated with the investigated PowerShell process.
- Event ID 1: Child process creation (`whoami.exe`).
- Event ID 5: Child process termination.
- Event ID 5: Investigated PowerShell process termination.
- ParentProcessGuid correlation identified Explorer.exe as the parent image.
- Decoded command: `whoami`.

## 4. Timeline

For the investigated execution:

| Time | Event | Observation |
|---|---|---|
| 20:59:04.256 | 1 | Encoded PowerShell created |
| 20:59:04.397 | 11 | First temporary file created |
| 20:59:04.398 | 11 | Second temporary file created |
| 20:59:04.652 | 1 | whoami.exe created |
| 20:59:04.685 | 5 | whoami.exe terminated |
| 20:59:04.712 | 5 | PowerShell terminated |

## 5. Process Relationships

- Parent image: explorer.exe.
- Investigated process: powershell.exe, PID 15840.
- Child process: whoami.exe, PID 14468.
- The child's ParentProcessGuid matched the investigated PowerShell ProcessGuid.

A second PowerShell process instance was also observed. It had a different ProcessGuid but the same ParentProcessGuid. Its execution pattern was similar.

## 6. Analysis

The decoded command was `whoami`, which displays the current user identity.

Two temporary files were created in the user's AppData Local Temp directory. Their filenames used the `__PSScriptPolicyTest_` naming pattern, consistent with PowerShell script-policy testing activity.

The child process `whoami.exe` was created and subsequently terminated. The investigated PowerShell process also terminated.

No matching Event ID 3 network connection events were returned by the process-specific search. Collection coverage still requires verification.

## 7. Verdict

Pending final network-telemetry verification and comparison of both PowerShell executions.

## 8. Limitations

- Event ID 11 establishes file creation but not file contents.
- Event ID 3 collection has not yet been verified.
- The reason for the two separate PowerShell executions has not yet been established.
- No conclusion about endpoint-wide network activity can be made from the process-specific search alone.

## 9. Next Steps

- Verify Sysmon Event ID 3 collection.
- Compare the two PowerShell process instances and their command lines.
- Finalize the verdict based on the complete available evidence.

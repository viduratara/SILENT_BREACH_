# SILENT BREACH – Baseline Analysis Report

## 1. Environment
- OS: Windows 11
- SIEM: Splunk Enterprise
- Telemetry: Sysmon
- Index: silent_breach
- Analysis: Normal system activity

## 2. Observations

| Process | Parent Process | User | Classification |
|---|---|---|---|
| splunk-optimize.exe | splunkd.exe | NT SERVICE\Splunkd | Expected Splunk background activity |
| hostname.exe | powershell.exe | Windows user | Controlled administrative activity |
| Other observed processes | Record actual values | Record actual values | Pending assessment |

## 3. Expected Activity
- Windows background processes
- Splunk background maintenance
- Normal PowerShell and CMD activity
- Routine user application execution

## 4. Unexplained Activity
No confirmed malicious activity identified during this baseline exercise.

Any process that could not be confidently explained should be recorded here for further investigation.

## 5. Noise Assessment
- Sysmon captures normal system activity.
- Splunk background processes contribute to event volume.
- SPL filtering helps isolate relevant process activity.
- Original telemetry is preserved.

## 6. Conclusion
The initial baseline established visibility into normal Windows process execution, user activity, command lines and parent-child relationships.

Further controlled simulations will be performed to evaluate detection and investigation capabilities.

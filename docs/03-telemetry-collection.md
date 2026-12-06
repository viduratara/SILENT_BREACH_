# SILENT BREACH — Telemetry Collection and Ingestion

## 1. Objective

The objective of this stage is to establish endpoint telemetry collection using Sysmon and make the collected Sysmon endpoint telemetry searchable in Splunk Enterprise.

Sysmon provides detailed information about system activity, including process creation, process termination, file creation, and network connections.

Splunk Enterprise is used to collect, index, and analyze these events.

## 2. Telemetry Collection Architecture

The telemetry collection workflow is:

Windows 11  
↓  
Sysmon Service  
↓  
Microsoft-Windows-Sysmon/Operational  
↓  
Local Splunk Enterprise WinEventLog Input 
↓  
Splunk Index  
↓  
SPL Searches and Investigation

## 3. Sysmon Configuration and Verification

Sysmon was installed as a standalone utility on the Windows endpoint.

### Installation Details

- Executable: `C:\Windows\System32\Sysmon.exe`
- Service name: `Sysmon`
- Service status: Running

### Event Channel

The Sysmon event channel used for collection is:

`Microsoft-Windows-Sysmon/Operational`

The event channel was verified as enabled.

Sysmon events were inspected through Windows Event Viewer under:

Applications and Services Logs  
→ Microsoft  
→ Windows  
→ Sysmon  
→ Operational

## 4. Splunk Event Log Collection

Splunk Enterprise was configured to collect the Sysmon Operational event channel using a Windows Event Log input.

The relevant input stanza is:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
renderXml = 1
```

The effective index assignment should be verified against the active Splunk configuration.

### Configuration Explanation

| Setting | Purpose |
|---|---|
| WinEventLog | Specifies a Windows Event Log input |
| Microsoft-Windows-Sysmon/Operational | Identifies the Sysmon event channel |
| disabled = 0 | Enables the input |
| renderXml = 1 | Collects events in XML-rendered format |

The configuration was checked through Splunk configuration troubleshooting and effective configuration inspection.

## 5. Splunk Indexing

A dedicated Splunk index named:

`silent_breach`

is used for project investigation searches.

Example search:

```spl
index=silent_breach
| stats count by EventCode
| sort - count
```

This search provides an overview of the event distribution in the collected telemetry.

## 6. Telemetry Validation

The following validation activities were performed:

1. Verified that the Sysmon service was running.
2. Confirmed that the Sysmon Operational channel was enabled.
3. Confirmed that Sysmon events were being generated.
4. Configured Splunk to monitor the Sysmon Operational channel.
5. Checked the effective Splunk input configuration.
6. Verified that events were searchable in Splunk.
7. Confirmed the availability of process-related event records.

## 7. Sysmon Event Categories

The following event types are relevant to the project:

| Event ID | Event Description | Investigation Use |
|---|---|---|
| 1 | Process Create | Process execution and parent-child relationships |
| 3 | Network Connection | Process-associated network activity |
| 5 | Process Terminated | Process lifecycle analysis |
| 11 | File Create | File creation monitoring |
| 22 | DNS Query | DNS activity investigation |

The presence and collection of each event category must be validated before using it in an investigation.

## 8. Telemetry Collection Challenges

During setup, troubleshooting was required to establish reliable communication between Sysmon and Splunk.

Challenges included:

- Verifying the correct Windows Event Log channel.
- Troubleshooting Splunk input configuration.
- Checking effective configuration using Splunk diagnostic commands.
- Resolving Splunk service and Web interface issues.
- Verifying that events were indexed in the intended project index.

These checks helped establish the endpoint telemetry collection pipeline.

## 9. Current Outcome

The Sysmon Operational event channel is generating events, and Sysmon telemetry is available for searching in the `silent_breach` Splunk index.

Process creation and termination events have been used for initial baseline analysis and process correlation.

Further investigation will extend the collected telemetry into process-tree reconstruction, file activity, and network activity analysis.


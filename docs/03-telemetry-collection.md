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
- Schema version: 4.91
- Configuration: custom [silentbreach.xml](../sysmon/silentbreach.xml) (the initial install used the built-in defaults)

| Event ID | Collection rule |
|---|---|
| 1, 5 | All process creations and terminations |
| 3 | Only `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe` |
| 11 | Only files created in Temp, Downloads and `\SilentBreach\sim3\` |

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

Sysmon events are routed to the `silent_breach` index. Older copies from earlier setup remain in `main`, so project searches specify the index.

### Configuration Explanation

| Setting | Purpose |
|---|---|
| WinEventLog | Specifies a Windows Event Log input |
| Microsoft-Windows-Sysmon/Operational | Identifies the Sysmon event channel |
| disabled = 0 | Enables the input |
| renderXml = 1 | Collects events in XML-rendered format |

The configuration was checked through Splunk configuration troubleshooting and effective configuration inspection.

## 5. Splunk Indexing

A dedicated Splunk index named: `silent_breach` is used for project investigation searches.

Example search:

```spl
index=silent_breach
| stats count by EventID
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

## 7. Field Extraction

A field extraction built by hand from one sample event did not work reliably across event types. It was replaced by a generic rule (`REPORT-sysmon_data_kv`) that turns each Sysmon `<Data Name='...'>` item into a search field. A field can still be blank when an event type does not have it (Event 11 has no destination fields).

`props.conf` (search app):

```ini
REPORT-sysmon_data_kv = sysmon_data_kv
```

`transforms.conf` (search app):

```ini
[sysmon_data_kv]
REGEX = <Data Name='([^']+)'>([^<]*)</Data>
FORMAT = $1::$2
CLEAN_KEYS = false
```

The regex captures each field name and value. `CLEAN_KEYS = false` keeps the names exactly as Sysmon writes them.

## 8. Sysmon Event Categories

| Event ID | Event | Investigation use | Collected |
|---|---|---|---|
| 1 | Process Create | Execution and parent-child relationships | Yes |
| 3 | Network Connection | Process network activity | Listed processes only |
| 5 | Process Terminated | Process lifecycle | Yes |
| 11 | File Create | File activity | Temp, Downloads and `\SilentBreach\sim3\` only |
| 22 | DNS Query | DNS activity | Not collected yet |

## 9. Challenges

- Sysmon events did not appear in Splunk at first; the event channel and input settings had to be checked.
- Events were landing in two indexes; new events now go only to `silent_breach`.
- Splunk service and Web interface issues had to be resolved.

## 10. Current Outcome

Sysmon telemetry is searchable in silent_breach. It supports three detections, three investigation reports and a dashboard.

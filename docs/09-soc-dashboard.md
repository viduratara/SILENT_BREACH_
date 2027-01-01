# SILENT BREACH: SOC Investigation Dashboard

## 1. Purpose
One view for checking fired alerts and investigating Sysmon activity in `silent_breach`.

![SOC Investigation Dashboard](../evidence/dashboard/soc-dashboard.png)

## 2. Panels
| Panel | Question it answers |
|---|---|
| Total Events, Process Creations, Network Connections, File Creations | How much activity is there? |
| Alerts Fired | Which detection triggered, and when? |
| Sysmon EventID Distribution | Which event types make up the data? |
| Investigation Timeline | What happened, in what order? |
| Process, Network and File Creation over time | When did activity spike? |
| Process Execution Details | What ran, and what started it? |
| Network Connection Details | Which process connected where? |
| File Creation Details | Which process created which file? |

## 3. How to use it
1. Check Alerts Fired.
2. Set the time range around the activity.
3. Read the timeline.
4. Follow the ProcessGuid into the process, network and file tables.

## 4. Limitations
- Counts include normal background activity and PowerShell policy-test files.
- Alert time is when the search fired, not when the activity happened.
- Network and file panels show only what the Sysmon configuration collects.

# Process Investigation and Process Tree Reconstruction

## 1. Objective

The objective of this investigation is to understand Windows process execution and reconstruct parent-child process relationships using Sysmon telemetry in Splunk.

The investigation focuses on:
- Process creation and termination.
- Process IDs (PID).
- ProcessGUID and ParentProcessGUID.
- Parent-child process relationships.
- Correlation of Sysmon Event ID 1 and Event ID 5.

## 2. Sysmon Events Used

| Event ID | Description | Investigation purpose |
|---|---|---|
| 1 | Process Create | Identify process creation and parent relationships |
| 5 | Process Terminated | Identify process termination |

## 3. Understanding Process Identifiers

- **ProcessId:** Windows process identifier. It can be reused after a process terminates.
- **ProcessGuid:** Sysmon identifier for a specific process instance.
- **ParentProcessId:** PID of the process that created the current process.
- **ParentProcessGuid:** ProcessGUID of the process that created the current process.

ProcessGUID is useful for correlating historical events without relying exclusively on potentially reused PIDs.

## 4. Process Lifecycle Correlation

The following SPL search correlates process creation and termination events using ProcessGUID.

```spl
index=silent_breach EventCode IN (1,5)
| stats
    values(EventCode) as Events
    values(Image) as Image
    values(ProcessId) as PID
    earliest(_time) as FirstSeenEpoch
    latest(_time) as LastSeenEpoch
    by ProcessGuid
| eval FirstSeen=strftime(FirstSeenEpoch,"%Y-%m-%d %H:%M:%S.%3N")
| eval LastSeen=strftime(LastSeenEpoch,"%Y-%m-%d %H:%M:%S.%3N")
| eval DurationSeconds=round(LastSeenEpoch-FirstSeenEpoch,3)
| table Image PID ProcessGuid Events FirstSeen LastSeen DurationSeconds
```

### Interpretation

- FirstSeen represents the earliest observed event for a process GUID.
- LastSeen represents the latest observed event.
- Events indicates which event IDs were observed.
- DurationSeconds represents the time between the earliest and latest observed events.

## 5. Process Tree Reconstruction

Process relationships are established by matching:

`Child.ParentProcessGuid = Parent.ProcessGuid`

This allows an analyst to identify which process instance created a child process.

### Evidence and observations

**Initial observations from the lab:**

- Multiple command executions were observed.
- The commands shared a ParentProcessGUID.
- Each command had its own ProcessGUID.
- Event ID 1 and Event ID 5 for the same observed process instance shared the same ProcessGUID.

**Pending investigation:**

- Identify the actual parent process.
- Verify the parent-child relationships using ProcessGUID.
- Determine whether the parent's Event ID 1 exists in the collected telemetry.
- Construct the process tree using actual event evidence.

## 6. Investigation Conclusion

ProcessGUID provides a reliable correlation mechanism for identifying individual process instances across Sysmon events.

ParentProcessGUID helps reconstruct process lineage and understand how processes were initiated.

Final findings will be added after validating the parent-child relationships against the collected telemetry.

---

*Note: This investigation uses controlled activity in a Windows lab environment. Normal process execution is not classified as malicious without supporting evidence.*

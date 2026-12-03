# SILENT BREACH — Lab Environment

## 1. Environment Overview

SILENT BREACH is developed in a locally hosted Windows 11 environment.

Sysmon is installed directly on the Windows host to collect endpoint activity, while Splunk Enterprise is used to ingest, index, search, and analyze the collected telemetry.

The environment is designed to support practical endpoint monitoring and SOC investigation without requiring multiple virtual machines.

## 2. Hardware Environment

| Component | Configuration |
|---|---|
| Operating System | Windows 11 |
| System Memory | 8 GB RAM |
| Storage | Local D: drive |
| Lab Type | Local endpoint monitoring lab |
| Administrative Access | Available |

Storage availability varies depending on the system's other workloads and installed applications.

## 3. Software and Tools

| Software | Version / Details | Purpose |
|---|---|---|
| Windows 11 | Host operating system | Endpoint |
| Sysmon | Version 10.0.26 | Endpoint telemetry |
| Splunk Enterprise | Version 10.4.0 | SIEM and log analysis |
| Windows Event Viewer | Built-in Windows utility | Inspect event logs |
| PowerShell | Windows PowerShell | System administration and test activity |
| GitHub | Repository hosting | Project documentation |

## 4. Sysmon Installation

Sysmon is installed as a standalone Windows Sysinternals utility.

Installation location:

`C:\Windows\System32\Sysmon.exe`

Windows service:

`Sysmon`

Service status was verified as Running.

### Sysmon Event Channel

The monitored event channel is:

`Microsoft-Windows-Sysmon/Operational`

The channel was verified as enabled and generating Sysmon events.

This channel contains endpoint activity records that can be inspected through Windows Event Viewer.

## 5. Splunk Enterprise Installation

Splunk Enterprise is installed locally on the Windows host.

Installation directory:

`D:\Splunk\libfiles\packages`

Splunk version:

`10.4.0`

Splunk service:

`Splunkd`

Service account:

`NT SERVICE\Splunkd`

The Splunk Web interface is accessed locally through:

`http://127.0.0.1:8000`

### Network Exposure

Splunk Web was configured to listen on the IPv4 loopback interface.

Observed listening behavior:

`127.0.0.1:8000`

This restricts direct access to the Splunk Web interface through the machine's loopback interface rather than exposing it on the network.

## 6. Lab Architecture

The lab uses a single Windows host for both telemetry generation and SIEM analysis.

| Component | Responsibility |
|---|---|
| Windows 11 | Generates system activity |
| Sysmon | Records endpoint events |
| Windows Event Log | Stores Sysmon operational events |
| Splunk Enterprise | Collects and indexes telemetry |
| Splunk Search | Supports investigation and correlation |

## 7. Environment Validation

The following checks were performed during setup:

- Verified Sysmon executable installation.
- Verified Sysmon service status.
- Verified the Sysmon Operational event channel.
- Confirmed Sysmon event generation.
- Verified Splunk Enterprise installation.
- Checked Splunk service status.
- Accessed Splunk Web locally.
- Verified that Sysmon events were available for Splunk searches.

## 8. Environment Considerations

The lab runs on an 8 GB RAM system. Therefore, the project prioritizes lightweight, single-host monitoring instead of deploying multiple resource-intensive virtual machines.

Splunk Web access is restricted to localhost for local investigation.


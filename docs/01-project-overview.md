# SILENT BREACH — Project Overview

## 1. Introduction

SILENT BREACH is a hands-on Windows security monitoring and investigation project built using Sysmon and Splunk Enterprise.

The project focuses on collecting Windows endpoint telemetry, analyzing process execution activity, establishing normal system behavior, and investigating potentially suspicious activity through event correlation.

The objective is to develop practical Security Operations Center (SOC) investigation skills by working with real endpoint telemetry rather than relying exclusively on theoretical exercises.

## 2. Project Objectives

The primary objectives are:

- Build a Windows endpoint monitoring environment.
- Collect detailed process execution telemetry using Sysmon.
- Forward Windows Sysmon events into Splunk Enterprise.
- Understand Windows process creation and termination.
- Perform baseline analysis to identify normal system activity.
- Investigate parent-child process relationships.
- Correlate events using Process IDs and ProcessGUIDs.
- Analyze process execution timelines.
- Extend investigations to file activity and network connections.
- Develop practical SPL searches for security investigations.
- Document investigation methodology, evidence, and findings.

## 3. Project Architecture

The project uses a locally hosted Windows environment with Sysmon providing endpoint telemetry and Splunk Enterprise serving as the SIEM platform.

### Telemetry workflow

Windows 11 Endpoint  
↓  
Sysmon  
↓  
Windows Event Log  
↓  
Splunk Enterprise  
↓  
SPL-based Investigation  
↓  
Security Findings and Documentation

## 4. Technology Stack

| Technology | Purpose |
|---|---|
| Windows 11 | Endpoint environment |
| Sysmon | Endpoint activity monitoring |
| Windows Event Viewer | Inspect Sysmon operational events |
| Splunk Enterprise | Log collection, indexing and analysis |
| SPL | Search and investigation |
| GitHub | Project documentation and portfolio |

## 5. Investigation Scope

The project focuses on the following areas:

### Process Monitoring
- Sysmon Event ID 1 — Process Creation
- Sysmon Event ID 5 — Process Termination
- PID and ProcessGUID correlation
- Parent-child process relationships
- Process tree reconstruction

### File Activity
- Sysmon Event ID 11 — File Create
- Identification of relevant file creation activity
- Correlation with process execution

### Network Activity
- Sysmon Event ID 3 — Network Connection
- Identification of processes associated with network connections
- Process-to-network event correlation

Additional event categories may be incorporated as the investigation develops.

## 6. Investigation Methodology

The project follows a structured investigation workflow:

1. Configure the endpoint monitoring environment.
2. Collect Sysmon telemetry.
3. Verify event ingestion into Splunk.
4. Establish a baseline of normal system activity.
5. Extract and analyze relevant event fields.
6. Investigate process execution and relationships.
7. Correlate process, file, and network activity.
8. Document evidence and investigation findings.

## 7. Project Status

The following stages have been completed or initiated:

- Windows endpoint and Sysmon setup.
- Splunk Enterprise installation.
- Sysmon event ingestion.
- Dedicated index investigation.
- Baseline process and event analysis.
- Initial ProcessGUID correlation.

Process-tree reconstruction and cross-event investigation are ongoing.

## 8. Expected Outcomes

By completing this project, I aim to demonstrate practical skills in:

- Windows endpoint telemetry analysis.
- SIEM log investigation.
- SPL search development.
- Process execution analysis.
- Event correlation and timeline reconstruction.
- Evidence-based security investigation.
- Technical documentation.

## 9. Project Scope and Safety

This is a controlled home lab project using a Windows endpoint and locally collected telemetry.

The project emphasizes safe, observable system activity and evidence-based investigation. Normal administrative activity is not classified as malicious without supporting indicators.


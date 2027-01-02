# SILENT BREACH: Windows SOC Investigation Lab

A home lab where I generated safe, controlled activity on my Windows 11 machine, collected it with Sysmon, and detected and investigated it in Splunk.

> All simulations used synthetic data and stayed on localhost. No real malware or compromise was involved.

## Architecture
Windows 11 → Sysmon → Splunk Enterprise (`silent_breach` index) → SPL detections → alerts, dashboard and reports

| Component | Detail |
|---|---|
| Endpoint telemetry | Sysmon 10.0.26 with a hand-written config |
| SIEM | Splunk Enterprise 10.4.0, bound to localhost |
| Events used | 1 (process), 3 (network), 11 (file), 5 (process end) |

Event ID 3 is collected only for shells and script hosts, and Event ID 11 only for selected folders.

## Simulations
| # | Scenario | Detection | Note |
|---|---|---|---|
| 1 | Encoded PowerShell running `whoami` | `SB - Encoded PowerShell Execution` | Alert fired |
| 2 | PowerShell file download from localhost | `SB - PowerShell File Download` | Alert fired |
| 3 | Download, discovery, archive and local transfer between two processes | `SB - Multi-Stage PowerShell Activity` | Rule written after the run; found by historical search |

Investigation reports: [01](docs/06-investigation-report-01.md), [02](docs/07-investigation-report-02.md), [03](docs/08-investigation-report-03.md)

## Dashboard

**SILENT BREACH - SOC Investigation Dashboard** shows fired alerts, event counts and activity over time, an investigation timeline, and process, network and file details.

![Dashboard](evidence/dashboard/soc-dashboard.png)
[Dashboard notes](docs/09-soc-dashboard.md)

## Documentation
- [Project overview](docs/01-project-overview.md)
- [Lab environment](docs/02-lab-environment.md)
- [Telemetry collection](docs/03-telemetry-collection.md)
- [Baseline report](docs/04-baseline-report.md)
- [Process tree analysis](docs/05-process-tree-analysis.md)
- [SOC dashboard](docs/09-soc-dashboard.md)
- [Detection rules](detections-rules/)

## What I did
- Configured Sysmon and Splunk ingestion, and fixed field extraction problems.
- Restricted Splunk's web and management ports to localhost.
- Wrote SPL detections and saved them as alerts.
- Correlated parent and child processes using ProcessGuid.
- Verified transferred files with SHA256.

## Limitations
- Single host, localhost traffic only.
- No persistence technique was tested.
- Script Block Logging was not used in the investigations, so commands run inside a session are not fully visible.
- The detections have not been tuned against a large set of normal activity.

## Future work
- Test Registry Run key persistence safely.
- Enable PowerShell Script Block Logging (4104).
- Convert detections to Sigma and tune false positives.

**Author:** Taraka Divya Ketha

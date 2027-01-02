# SILENT BREACH — Project Overview

**Windows endpoint monitoring, investigation and detection lab (Sysmon + Splunk Enterprise)**

*Status as of 2027-01-01: three simulations, three investigation reports and a dashboard are complete. Documentation is being finalised.*

---

## 1. What is this project?

SILENT BREACH is a home lab where I act like a junior SOC (Security Operations Center) analyst on one Windows 11 computer.

I collect detailed activity logs from the computer, search them in Splunk, write a detection, run a **safe, harmless test** to trigger it, and then investigate the alert and write a report with evidence.

My goal is not just to install tools. It is to show how I **think** when an alert fires: what happened, who did it, what else was going on, and whether it is harmless or dangerous.

---

## 2. Quick summary

| | |
|---|---|
| **What I built** | Windows → Sysmon → Splunk → detections → alerts, dashboard and reports |
| **Machine** | One Windows 11 laptop (8 GB RAM), no extra virtual machines |
| **Tools** | Sysmon, Splunk Enterprise 10.4.0, SPL, PowerShell, Python, GitHub |
| **Detections** | Encoded PowerShell, PowerShell file download, multi-stage PowerShell activity |
| **Simulations** | Three, all harmless and on localhost |
| **Reports** | [01](06-investigation-report-01.md), [02](07-investigation-report-02.md), [03](08-investigation-report-03.md) |
| **Dashboard** | [SOC Investigation Dashboard](09-soc-dashboard.md) |

---

## 3. Words I had to learn (simple glossary)

| Term | What it means |
|---|---|
| **Telemetry** | The activity records a computer produces (which program started, what file was made, and so on) |
| **Sysmon** | A Windows tool that records detailed activity, such as every program that starts and who started it |
| **SIEM / Splunk** | Software that collects logs in one place so you can search them |
| **SPL** | Splunk's search language |
| **Process** | A running program |
| **Parent / child process** | The program that started another one, and the program it started |
| **PID** | A process number. Windows can **reuse** it later, so it is not always unique |
| **ProcessGuid** | A Sysmon ID that is unique to one process instance. I use it to follow a process safely |
| **Baseline** | What normal activity looks like, so unusual activity stands out |
| **Detection** | A search that looks for suspicious behaviour. It points to something worth checking, but it is not proof |
| **Triage** | Deciding whether an alert is benign, suspicious or inconclusive, using evidence |
| **False positive** | An alert that fires on harmless activity |

One idea I keep in mind: **collecting telemetry is not the same as detecting threats.** Sysmon collects. A detection is what I write to find something in it.

---

## 4. How it works

```mermaid
flowchart LR
    A[Windows 11 host<br/>SOC-LAB-W11] --> B[Sysmon<br/>custom config]
    B --> C[Windows Event Log<br/>Sysmon/Operational]
    C --> D[Splunk Enterprise<br/>index: silent_breach]
    D --> E[SPL searches<br/>and a scheduled alert]
    E --> F[Triage and<br/>investigation report]
```

1. **Windows** produces activity.
2. **Sysmon** records the activity I told it to record (see section 6).
3. The records go into the **Windows Event Log** channel `Microsoft-Windows-Sysmon/Operational`.
4. **Splunk** reads that channel into one index called `silent_breach`.
5. I **search** the data with SPL, and a **scheduled alert** runs a detection every 5 minutes.
6. When the alert fires, I **investigate** and write a report.

More detail: [Lab Environment](02-lab-environment.md) and [Telemetry Collection](03-telemetry-collection.md).

---

## 5. Safety rules I follow

- Everything runs on my own machine, and nothing is exposed to the internet.
- Splunk Web (port 8000) and Splunk's management port (8089) listen **only on 127.0.0.1** (localhost). I found 8089 listening on all interfaces at first and fixed it.
- I use **only safe, harmless test activity**, such as encoding the command `whoami`. No real malware, ever.
- I never call something malicious without evidence.

---

## 6. What my Sysmon setup collects

Sysmon runs with my own small configuration file: `silentbreach.xml` (schema 4.91).

| Sysmon Event ID | What it records | What I collect |
|---|---|---|
| 1 | Process created | Everything |
| 5 | Process terminated | Everything |
| 3 | Network connection | Only from `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe` |
| 11 | File created | Only in `\AppData\Local\Temp\`, `\Downloads\` and `\SilentBreach\sim3\` |

I chose these on purpose. Logging every network connection and every file on an 8 GB laptop would create a lot of noise and use a lot of disk. Other event types, such as DNS queries (Event ID 22), are **not collected yet**.

---

## 7. Detections

| Detection | Looks for | Detection Search |
|---|---|---|
| SB - Encoded PowerShell Execution | Encoded-command switch with Base64 text | [SB-Encoded-PowerShell-Execution.spl](../detections-rules/SB-Encoded-PowerShell-Execution.spl) |
| SB - PowerShell File Download | Download commands in a PowerShell command line | [SB-PowerShell-File-Download.spl](../detections-rules/SB-PowerShell-File-Download.spl) |
| SB - Multi-Stage PowerShell Activity | Two or more suspicious behaviours within 10 minutes | [SB-Multi-Stage-PowerShell-Activity.spl](../detections-rules/SB-Multi-Stage-PowerShell-Activity.spl) |

A detection is a reason to look, not proof of an attack. Each report lists its limits.

---

## 8. Simulations

| # | Activity | Alert | Verdict |
|---|---|---|---|
| 1 | Encoded `whoami`, run twice | Fired | Benign controlled simulation |
| 2 | File download from a localhost web server | Fired | True positive for the rule, benign activity |
| 3 | Download, discovery, archive and local transfer between two processes | Rule written after the run | Authorised simulation |

---

## 9. Problems I solved along the way

| Problem | What I did | What I learned |
|---|---|---|
| Sysmon events did not show up in Splunk at first | Checked the event channel and the Splunk input settings | Always check the data is arriving before trusting any search |
| Events were landing in two indexes | Traced where the data was going and made `silent_breach` the only destination | One source should go to one index, or counts get doubled |
| Splunk's management port listened on all network interfaces while the web page was localhost-only | Set `SPLUNK_BINDIP=127.0.0.1` (backup taken first) and confirmed with `netstat` | Web and the management port have separate settings |
| Some fields were blank on new event types | Replaced my hand-made extraction with one generic rule that turns every Sysmon `<Data Name='...'>` item into a field | A pattern built from one sample event can break on other event types. And a field can be blank simply because that event type does not have it |
| Counts split the same program into two rows | Noticed `C:\WINDOWS\...` and `C:\Windows\...` are the same file | Search results are case-sensitive when grouping. Use `lower()` |
| One rule creates a lot of noise | Found 64 PowerShell "policy test" file events across my data | Good detections need tuning. Planned for the refinement stage |

---

## 10. Skills this project shows (with proof)

| Skill | Where to see it |
|---|---|
| Writing a Sysmon configuration and explaining each rule | [Telemetry Collection](03-telemetry-collection.md) |
| Searching and correlating logs in Splunk | The searches in [Investigation Report 01](06-investigation-report-01.md) |
| Following processes with ProcessGuid, not just PID | [Process Tree Analysis](05-process-tree-analysis.md) |
| Building and testing a detection | Section 7 above |
| Triage with a clear verdict and limits | [Investigation Report 01](06-investigation-report-01.md) |
| Troubleshooting and hardening | Section 9 above |
| Clear documentation with evidence | Every file in `docs/` |

---

## 11. Roadmap

- [x] Lab setup, Sysmon configuration and Splunk ingestion
- [x] Three detections
- [x] Three simulations and investigation reports
- [x] SOC dashboard
- [ ] Detection tuning
- [ ] Longer baseline capture
- [ ] PowerShell Script Block Logging
- [ ] Safe persistence test

---

## 12. What I am *not* claiming

- This is a one-computer home lab, not a company network.
- It tests harmless simulations, not real attacks.
- The multi-stage rule did not detect simulation 3 in real time.
- I do not collect registry changes, most network activity or PowerShell script logging.

---

## 13. Repository guide

```
SILENT_BREACH_/
├── README.md
├── dashboards/          Dashboard source
├── detections-rules/    Three SPL detections
├── docs/                01 to 09
├── evidence/            report-01, report-02, report-03, dashboard
└── sysmon/              silentbreach.xml
```

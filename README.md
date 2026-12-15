# SILENT BREACH — Project Overview

**Windows endpoint monitoring, investigation and detection lab (Sysmon + Splunk Enterprise)**

*Status as of 2026-12-15: work in progress. Simulation 1 is finished and documented; more simulations, a dashboard and further reports are planned.*

---

## 1. What is this project?

SILENT BREACH is a home lab where I act like a junior SOC (Security Operations Center) analyst on one Windows 11 computer.

I collect detailed activity logs from the computer, search them in Splunk, write a detection, run a **safe, harmless test** to trigger it, and then investigate the alert and write a report with evidence.

My goal is not just to install tools. It is to show how I **think** when an alert fires: what happened, who did it, what else was going on, and whether it is harmless or dangerous.

---

## 2. Quick summary

| | |
|---|---|
| **What I built** | A working pipeline: Windows → Sysmon → Splunk → search → alert → investigation report |
| **Machine** | One Windows 11 laptop (8 GB RAM), no extra virtual machines |
| **Tools** | Sysmon, Splunk Enterprise 10.4.0, SPL (Splunk's search language), PowerShell, GitHub |
| **Detection built** | "SB - Encoded PowerShell Execution" |
| **Test done** | Simulation 1: a harmless encoded PowerShell command (`whoami`), run twice |
| **Result** | The alert fired about 2 minutes later. My investigation concluded: **benign, controlled lab simulation** |
| **Full write-up** | [Investigation Report 01](06-investigation-report-01.md) |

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
- Screenshots are cropped and personal identifiers are covered.

---

## 6. What my Sysmon setup collects

Sysmon runs with my own small configuration file: [`config/silentbreach.xml`](../config/silentbreach.xml).

| Sysmon Event ID | What it records | What I collect |
|---|---|---|
| 1 | Process created | Everything |
| 5 | Process terminated | Everything |
| 3 | Network connection | Only from `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe` |
| 11 | File created | Only in `\AppData\Local\Temp\` and `\Downloads\` |

I chose these on purpose. Logging every network connection and every file on an 8 GB laptop would create a lot of noise and use a lot of disk. Other event types, such as DNS queries (Event ID 22), are **not collected yet**.

---

## 7. The detection I built

**SB - Encoded PowerShell Execution**

- **Idea:** attackers often hide PowerShell commands as Base64 text (`-EncodedCommand`). Administrators sometimes do this too, so it is a reason to look, not proof of an attack.
- **How it works:** it looks at process-creation events for `powershell.exe` or `pwsh.exe` where the command line has an encoded-command switch followed by 16 or more Base64 characters.
- **Alert settings:** runs every 5 minutes over the last 15 minutes, severity Medium.
- **Search used:**

```spl
index=silent_breach EventID=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s-(e|ec|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"
| table _time host User ParentImage Image CommandLine ProcessGuid
```

**Known limits (I am not hiding these):**

- It can miss encoded content passed another way, such as through `-Command` with a Base64 decode inside.
- It matches the file path, so a renamed copy of `powershell.exe` could slip past. Checking Sysmon's `OriginalFileName` field is a planned improvement.
- It will not catch very short encoded strings.

---

## 8. Simulation 1 and what I found

I ran this harmless test twice, 8 seconds apart: an encoded command that decodes to `whoami`.

| Question | Answer from the evidence |
|---|---|
| Did the alert fire? | Yes, at 13:05:02, about 2 minutes after the runs |
| What was the command? | It decodes to `whoami`, which only prints the current user name |
| Who started it? | An interactive PowerShell window, which was opened from `explorer.exe` about a minute earlier |
| What else did it start? | Only `whoami.exe` |
| Any network activity? | No Event 3 for either run, and I proved Event 3 logging works for PowerShell |
| Anything else odd on the machine at that time? | I reviewed all 16 process starts in a 4-minute window. Nothing unexpected |
| **Verdict** | **Benign: controlled lab simulation** |

The report lists every piece of evidence (E0 to E10) with screenshots: [Investigation Report 01](06-investigation-report-01.md).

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
| Writing a Sysmon configuration and explaining each rule | [`config/silentbreach.xml`](../config/silentbreach.xml), [Telemetry Collection](03-telemetry-collection.md) |
| Searching and correlating logs in Splunk | The searches in [Investigation Report 01](06-investigation-report-01.md) |
| Following processes with ProcessGuid, not just PID | [Process Tree Analysis](05-process-tree-analysis.md) |
| Building and testing a detection | Section 7 above |
| Triage with a clear verdict and limits | [Investigation Report 01](06-investigation-report-01.md) |
| Troubleshooting and hardening | Section 9 above |
| Clear documentation with evidence | Every file in `docs/` |

---

## 11. Roadmap

- [x] Lab setup and Sysmon installation
- [x] Splunk ingestion into a single index (`silent_breach`)
- [x] Splunk locked to localhost
- [x] Custom Sysmon configuration (process, network and file events)
- [x] Generic field extraction for all Sysmon events
- [x] Detection 1 built, saved as an alert, and seen firing
- [x] Simulation 1 and Investigation Report 01
- [ ] Baseline report rebuilt from real data (in progress, see [Baseline Report](04-baseline-report.md))
- [ ] Simulation 2: a burst of reconnaissance commands (`whoami`, `ipconfig`, `systeminfo`, `net user`)
- [ ] Simulation 3: a harmless script launched from a user-writable folder
- [ ] Detection tuning to reduce noise
- [ ] SOC-style Splunk dashboard (only panels that help an investigation)
- [ ] Two more investigation reports
- [ ] Final README, architecture diagram and interview notes

---

## 12. What I am *not* claiming

- This is a **one-computer home lab**, not a company network.
- It tests **harmless simulations**, not real attacks, so it says nothing about how my detections handle real malware.
- My detection has gaps, and they are written down.
- I do not collect registry changes, most network activity, or PowerShell script logging yet, so I do not claim to see those.

---

## 13. Repository guide

```
SILENT_BREACH_/
├── config/
│   └── silentbreach.xml          Sysmon configuration
├── detections-rules/
│   └── encoded-powershell.spl    Detection 1 search
├── docs/
│   ├── 01-project-overview.md    (this file)
│   ├── 02-lab-environment.md
│   ├── 03-telemetry-collection.md
│   ├── 04-baseline-report.md
│   ├── 05-process-tree-analysis.md
│   └── 06-investigation-report-01.md
└── evidence/
    └── report-01/                Cropped screenshots (E0 to E10)
```

*Technical details change as the lab grows, so check each document's own status notes for the latest.*

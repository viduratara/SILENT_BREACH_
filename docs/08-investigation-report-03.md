# SILENT BREACH
## SOC Investigation Report 03 — End-to-End Activity Chain (Sender/Receiver Simulation)

- **Investigation date:** 30 December 2026
- **Environment:** Windows 11 | Sysmon 10.0.26 | Splunk Enterprise 10.4.0
- **Index:** `silent_breach`
- **Investigation type:** Controlled cybersecurity simulation
- **Analyst:** Taraka Divya Ketha

---

## 1. Executive Summary

This investigation examined a controlled, multi-stage activity chain executed on a local Windows 11 machine, building on the encoded-PowerShell execution investigated in Report 01 and the single-stage download investigated in Report 02.

Rather than relying on a Windows Scheduled Task for persistence — which was evaluated and deliberately rejected, see Section 3.1 — this simulation used two independently launched PowerShell processes acting as a sender and a receiver, communicating over `127.0.0.1`. This preserves the core investigative goal of correlating two separate actors across process, file and network telemetry, without introducing a live persistence mechanism on the analyst's primary machine.

The simulated activity included:

1. Downloading a second-stage PowerShell script (`stage2.ps1`) from a local HTTP listener.
2. Executing discovery-related commands (`whoami`, `hostname`, `ipconfig`, `net user`).
3. Creating synthetic reconnaissance and payroll files.
4. Packaging the synthetic files into a ZIP archive.
5. Sending the archive to the local HTTP receiver.
6. Verifying file integrity at each handoff using SHA256 hashes.

Sysmon generated endpoint telemetry, which was ingested into Splunk and investigated using SPL searches.

**Outcome:** The simulation completed successfully. The receiver saved the ZIP archive, and the SHA256 hashes of the sender and receiver archives matched. No external data transfer was intended or occurred; both endpoints communicated through `127.0.0.1`.

## 2. Investigation Scope and Environment

### 2.1 Lab environment

| Component | Configuration |
|---|---|
| Operating system | Windows 11 |
| Endpoint telemetry | Sysmon v10.0.26 |
| SIEM | Splunk Enterprise 10.4.0 |
| Splunk index | `silent_breach` |
| Sysmon log | Microsoft-Windows-Sysmon/Operational |
| Receiver address | `127.0.0.1:8081` |
| Sender working directory | `%TEMP%\SB3` |
| Receiver output | `D:\SilentBreach\sim3\received.zip` |

### 2.2 Simulation components

- `server.ps1` — local HTTP receiver (`HttpListener` on `127.0.0.1:8081`), serves `stage2.ps1` on GET and accepts the archive on POST `/upload`, with a 1 MB upload cap and explicit 413 rejection above it.
- `stage1.ps1` — downloads Stage 2 from the local receiver into `%TEMP%\SB3`.
- `stage2.ps1` — performs simulated discovery, creates synthetic files, archives them, and uploads the archive.

### 2.3 Safety boundaries

- All communication was restricted to localhost.
- Only synthetic files and data were used (`FAKE_payroll.csv`, `recon.txt` contents are placeholder values).
- No real credentials or confidential information were collected.
- No external upload destination was used.
- No scheduled-task persistence was used in this final run (see 3.1).
- No security controls were disabled.

## 3. Design Decisions

### 3.1 Why persistence (scheduled task) was dropped

The original design for Sim 3 used `schtasks /create` and `schtasks /run` to establish a daily scheduled task as a persistence mechanism (MITRE T1053.005), with the Task Scheduler service re-parenting the script execution to demonstrate a broken process chain.

This was deliberately replaced before the final run. Creating a live scheduled task on a primary-use laptop means a persistence artifact exists on the machine even after manual cleanup, and risks genuinely triggering AV/EDR persistence detections rather than a controlled, reviewable one. The sender/receiver model below reproduces the same investigative challenge — correlating two separate process actors across telemetry — without planting anything that would outlive the simulation.

**Documented limitation:** this means Sim 3, as submitted, does not demonstrate a persistence technique. See Section 9 and the Future Work note in Section 12.

### 3.2 Sender/receiver model

`server.ps1` is started first, as its own foreground PowerShell process, and acts purely as a passive listener. `stage1.ps1` and `stage2.ps1` run in a second, independent PowerShell process and perform all offensive-side actions (download, discovery, staging, upload). This gives the investigation two distinct `ProcessGuid` values to correlate — one sender, one receiver — which is what makes multi-actor correlation practice possible on a single host.

## 4. Investigation Methodology

The investigation used the following Sysmon event types:

| Event ID | Telemetry | Investigation purpose |
|---|---|---|
| 1 | Process creation | Identify process execution and parent-child relationships |
| 3 | Network connection | Identify network communication |
| 11 | File creation | Identify relevant files created during the simulation |

The investigation was conducted in Splunk using searches that filtered the `silent_breach` index, organized events chronologically, and correlated related activity through `ProcessGuid`, `ProcessId`, and file paths.

**Figure 16** (`sb3_16_splunk_eventid_count_summary.png`) shows the overall event volume captured during the investigation window: 86 EventID 1 (process creation), 2 EventID 3 (network connection), 269 EventID 5 (process termination), and 10 EventID 11 (file creation) events.

## 5. Process Analysis

Two separate PowerShell processes were identified.

### 5.1 Process A — Sender

| Field | Observed value |
|---|---|
| Image | `powershell.exe` |
| PID | `10508` |
| ProcessGuid | `{601125dd-d21a-6b34-f301-020000006600}` |
| Parent image | `WindowsTerminal.exe` |

This process was associated with the sender-side activity: Stage 2 download, discovery command execution, synthetic file creation, ZIP archive creation, and network communication with the receiver. **Figures 6 and 7** (`sb3_06_splunk_discovery_commands_table.png`, `sb3_07_splunk_discovery_parentguid_commandline.png`) show the four discovery child processes sharing this ProcessGuid as their parent.

### 5.2 Process B — Receiver

| Field | Observed value |
|---|---|
| Image | `powershell.exe` |
| PID | `7448` |
| ProcessGuid | `{601125dd-d2c6-6b34-8003-020000006600}` |
| Parent image | `WindowsTerminal.exe` |

This process hosted the local HTTP receiver and created `D:\SilentBreach\sim3\received.zip`. **Figures 12 and 13** (`sb3_12_splunk_receiver_process_creation.png`, `sb3_13_splunk_receiver_process_commandline.png`) show this process's creation record, launched directly from a terminal with a plain `CommandLine` of `powershell.exe` — i.e., launched interactively, not spawned by another script.

### 5.3 Parent-child process relationships

The sender PowerShell process launched the following child processes:

| Child process | PID | Observed activity |
|---|---:|---|
| `whoami.exe` | 1416 | User identity discovery |
| `HOSTNAME.EXE` | 23640 | Hostname discovery |
| `ipconfig.exe` | 9268 | Network configuration discovery |
| `net.exe user` | 27024 | Local account enumeration |

All four child processes were associated with the sender PowerShell process (ProcessGuid `{601125dd-d21a-6b34-f301-020000006600}`) as their parent.

**Finding:** The EventID 1 records establish a parent-child relationship between the sender PowerShell process and the four discovery-related processes. The records demonstrate command execution, but do not independently prove that the command outputs were collected or transmitted — in this simulation, the script deliberately discarded those outputs (`| Out-Null`).

## 6. Chronological Investigation Timeline

The following timeline combines the Splunk telemetry in **Figures 14 and 15** (`sb3_14_splunk_combined_timeline_page1.png`, `sb3_15_splunk_combined_timeline_page2.png`) with the local execution and verification evidence in **Figures 1–5**.

| Timestamp — 30 Dec 2026 | Event | Evidence and interpretation |
|---|---|---|
| 15:15:42.919 | Receiver process started | EventID 1 recorded the receiver PowerShell process, PID 7448 (Fig. 12). Console confirms "Local lab receiver listening on 127.0.0.1:8081" (Fig. 1). |
| 15:18:36.805 | Working directory created | EventID 11 recorded `%TEMP%\SB3` (Fig. 15). |
| 15:18:37.012 | Stage 2 created on disk | EventID 11 recorded `%TEMP%\SB3\stage2.ps1` (Fig. 15). Console confirms "Stage 2 downloaded successfully" (Fig. 2). |
| 15:18:38.125 | Initial network connection | EventID 3 recorded sender communication with `127.0.0.1:8081`, consistent with the Stage 2 download (Fig. 9, Fig. 11). |
| 15:21:14.224–15:21:14.327 | Discovery commands executed | EventID 1 recorded `whoami.exe`, `HOSTNAME.EXE`, `ipconfig.exe` and `net.exe` (Fig. 6, Fig. 7). |
| 15:21:14.391 | Reconnaissance file created | EventID 11 recorded `recon.txt` (Fig. 8, Fig. 14). |
| 15:21:14.393 | Synthetic payroll file created | EventID 11 recorded `FAKE_payroll.csv` (Fig. 8, Fig. 14). |
| 15:21:15.038 | ZIP archive created | EventID 11 recorded `sb3_data.zip` (Fig. 8, Fig. 14). |
| 15:21:18.234 | Receiver-side ZIP created | EventID 11 recorded `received.zip` under the project directory, associated with receiver PID 7448 (Fig. 10, Fig. 14). Console confirms "ZIP received and saved." (Fig. 3). |
| 15:21:19.962 | Sender network connection (upload) | EventID 3 recorded sender communication with `127.0.0.1:8081`, consistent with the upload operation (Fig. 9, Fig. 11). |

### 6.1 Timeline interpretation

The observed activity follows a coherent sequence:

**Stage 1 download → Discovery → Synthetic file creation → Archive creation → Local network communication → Receiver-side file creation.**

The receiver-side file creation timestamp (15:21:18.234) appears slightly earlier than the second sender EventID 3 timestamp (15:21:19.962). This should not be interpreted as proof that the receiver created the archive before the upload began. Sysmon EventID 3 is connection telemetry, not an HTTP transaction log — it does not record the exact HTTP request-body transfer or completion time. The successful receiver console output and matching SHA256 hashes (Fig. 3, Fig. 5) provide stronger confirmation of the completed transfer.

## 7. File Analysis

| File | Location | Purpose |
|---|---|---|
| `stage2.ps1` | `%TEMP%\SB3` | Downloaded second-stage script |
| `recon.txt` | `%TEMP%\SB3` | Synthetic reconnaissance data |
| `FAKE_payroll.csv` | `%TEMP%\SB3` | Synthetic payroll data |
| `sb3_data.zip` | `%TEMP%\SB3` | Sender-side archive |
| `received.zip` | `D:\SilentBreach\sim3` | Receiver-side archive |

### 7.1 File creation evidence

Sysmon EventID 11 was used to identify relevant file creation activity (**Figure 8**, `sb3_08_splunk_file_creation_eventid11.png`). The sender-side files were associated with the sender PowerShell process (PID 10508); the receiver-side archive was associated with the separate receiver PowerShell process (PID 7448, **Figure 10**).

### 7.2 Integrity verification

Two SHA256 comparisons were performed locally, outside Splunk:

1. Original `stage2.ps1` (as served) against the downloaded copy in `%TEMP%\SB3` — **Figure 4** (`sb3_04_stage2_hash_verification.png`): both hashes equal `0E56F2A4E8EB398DFB51DEF1FE0FD729A345B807FD03EEAB4A4F284A54B6F335`.
2. Sender-side `sb3_data.zip` against receiver-side `received.zip` — **Figure 5** (`sb3_05_archive_hash_comparison_sender_receiver.png`): both hashes equal `193D4EDE062F168C9C82182ECC87050395BBBEA5328B3C55ED4EE9BF1F97C05D`.

**Finding:** The downloaded script matched the original script, and the archive saved by the receiver matched the sender-side archive. A matching hash establishes file integrity between the compared copies; it does not independently establish that the files are benign or that their contents were safe — that assurance comes from this being a controlled simulation with known synthetic content.

## 8. Network Analysis

| Field | Observed value |
|---|---|
| Source IP | `127.0.0.1` |
| Destination IP | `127.0.0.1` |
| Destination port | `8081` |
| Initiated | `true` |
| Sender process | `powershell.exe`, PID `10508` |

Two connection events were observed (**Figure 9**, `sb3_09_splunk_network_connections_eventid3.png`): one consistent with the Stage 2 download, one consistent with the archive upload. An aggregated stats view (**Figure 11**, `sb3_11_splunk_network_connections_aggregated_stats.png`) confirms both connections share the sender's `ProcessGuid` and span from 15:18:38.125 to 15:21:19.962.

The receiver console reported "Stage 2 served." and "ZIP received and saved." (**Figures 1 and 3**).

**Finding:** The lab demonstrated local sender-to-receiver communication. EventID 3 alone does not prove the HTTP method, request contents, or successful transfer; the receiver console output and matching hashes provide that additional confirmation. No external destination was involved in the intended simulation.

## 9. Key Findings

| No. | Finding | Supporting evidence |
|---|---|---|
| 1 | Two separate PowerShell processes participated in the simulation. | EventID 1, distinct ProcessGuids (Fig. 6, 12) |
| 2 | The sender PowerShell process launched discovery-related child processes. | EventID 1 parent-child relationships (Fig. 6, 7) |
| 3 | A second-stage script was downloaded and its integrity confirmed. | EventID 11, SHA256 match (Fig. 2, 4) |
| 4 | Synthetic reconnaissance and payroll files were created. | EventID 11 (Fig. 8, 14) |
| 5 | The synthetic files were packaged into an archive. | EventID 11 (Fig. 8, 14) |
| 6 | The sender communicated with the local receiver twice. | EventID 3 (Fig. 9, 11) |
| 7 | The receiver created `received.zip`. | EventID 11 (Fig. 10, 14) |
| 8 | The sender and receiver archives matched, confirming transfer integrity. | SHA256 comparison (Fig. 5) |
| 9 | No persistence mechanism was established in the final run. | Design decision, Section 3.1 |

## 10. Detection and Investigation Limitations

1. **EventID 3 is not HTTP-level telemetry.** It establishes network connection activity but does not reveal the HTTP method, request body, or successful transfer by itself.
2. **EventID 11 does not reveal file contents.** File creation telemetry identifies paths and associated processes, not the actual contents of the files.
3. **Process creation does not prove command output collection.** The discovery commands executed, but their output was discarded by the simulation script.
4. **The simulation used localhost.** This demonstrates a controlled transfer between local processes, not communication with an external command-and-control server.
5. **No persistence technique was exercised.** Unlike a scheduled-task or registry-key approach, this chain leaves nothing that would survive a reboot, so it cannot be used to demonstrate persistence detection.
6. **The activity was intentionally generated.** It should not be classified as a real compromise.
7. **The investigation depends on configured telemetry.** Sysmon only records activity covered by its active configuration. Absence of an event is not automatically proof that an action did not occur.

## 11. Conclusion

The SILENT BREACH Simulation 3 investigation successfully demonstrated how endpoint and network telemetry can be correlated to reconstruct a multi-stage, multi-process activity chain. By using Sysmon EventID 1, EventID 3, and EventID 11, the investigation identified the sender and receiver PowerShell processes, the sender's discovery-related child processes, the creation of synthetic files and a ZIP archive, network communication with the local receiver, and receiver-side archive creation. SHA256 comparisons confirmed that the downloaded script matched its original copy and that the received archive matched the sender-side archive.

**Final assessment:** The controlled simulation completed successfully, and the available evidence supports the intended local activity sequence. No real compromise or external data exfiltration occurred. Persistence was deliberately out of scope for this run (Section 3.1); it remains the most valuable gap to close in future work.

## 12. Skills Demonstrated

- Sysmon telemetry analysis
- Splunk SPL searches and event filtering
- Windows process and parent-child relationship analysis
- ProcessGuid correlation across independent processes
- File creation investigation
- Network connection analysis
- Chronological event reconstruction
- SHA256 file integrity verification
- Evidence-based incident interpretation, including recognizing what telemetry does *not* prove
- Risk-aware simulation design (choosing not to implement a technique that would create an unmanaged artifact on a production machine)

## 13. Future Work

- **Persistence, done safely:** implement T1547.001 (Registry Run key) instead of a scheduled task — Sysmon logs the write as EventID 13, the finding and detection query can be captured, and the key is deleted immediately without ever needing the mechanism to actually fire on reboot.
- **PowerShell Script Block Logging (Event 4104):** captures full script content, not just command-line arguments, closing the gap this report notes in Section 10, item 2.
- **Sigma rules:** convert the detections built across Reports 01–03 into Sigma format for portability and for the GitHub repo.
- **Dashboard:** build the Splunk SOC-workspace dashboard using panels already proven out across the three reports — alert counts/timeline, encoded PowerShell, discovery bursts, network connections, file drops, and a ProcessGuid drilldown.
- **False-positive/tuning notes:** add a short tuning rationale to each saved detection.

## 14. Suggested Portfolio Description

**SILENT BREACH — End-to-End Windows SOC Investigation Lab**

Built a controlled Windows security investigation lab using Sysmon and Splunk Enterprise. Simulated a multi-stage, multi-process activity chain involving local script retrieval, discovery commands, synthetic file creation, archive generation, and localhost transfer between independent sender and receiver processes. Investigated process creation, file creation, and network connection telemetry using SPL, correlated sender and receiver activity through ProcessGuid, and verified file integrity at each handoff using SHA256 hashing.

**Tools:** Windows 11, PowerShell, Sysmon, Splunk Enterprise, SPL, SHA256.

**Project outcome:** Successfully reconstructed the simulated activity chain and documented findings, evidence, design trade-offs, and telemetry limitations in a SOC-style investigation report.

---

## Appendix A — Exhibit Index

| Figure | Filename | Contents |
|---|---|---|
| 1 | `sb3_01_receiver_server_start.png` | Receiver (`server.ps1`) started, listening on 127.0.0.1:8081 |
| 2 | `sb3_02_stage1_download_and_hash.png` | Stage 1 download confirmation + first SHA256 hash of stage2.ps1 |
| 3 | `sb3_03_receiver_console_served_and_received.png` | Receiver console: "Stage 2 served." / "ZIP received and saved." |
| 4 | `sb3_04_stage2_hash_verification.png` | SHA256 of stage2.ps1 (origin vs. downloaded copy) — match |
| 5 | `sb3_05_archive_hash_comparison_sender_receiver.png` | SHA256 of sb3_data.zip vs. received.zip — match |
| 6 | `sb3_06_splunk_discovery_commands_table.png` | Splunk: discovery child processes (whoami, hostname, ipconfig, net) |
| 7 | `sb3_07_splunk_discovery_parentguid_commandline.png` | Splunk: same events with ParentProcessGuid/CommandLine columns |
| 8 | `sb3_08_splunk_file_creation_eventid11.png` | Splunk: EventID 11 file creation across the sender/receiver chain |
| 9 | `sb3_09_splunk_network_connections_eventid3.png` | Splunk: EventID 3, two sender connections to 127.0.0.1:8081 |
| 10 | `sb3_10_splunk_receiver_received_zip_creation.png` | Splunk: EventID 11, receiver creates received.zip |
| 11 | `sb3_11_splunk_network_connections_aggregated_stats.png` | Splunk: aggregated connection stats (first/last connection, PIDs) |
| 12 | `sb3_12_splunk_receiver_process_creation.png` | Splunk: EventID 1, receiver process creation record |
| 13 | `sb3_13_splunk_receiver_process_commandline.png` | Splunk: same record, CommandLine column |
| 14 | `sb3_14_splunk_combined_timeline_page1.png` | Splunk: combined EventID 3 + 11 timeline, page 1 |
| 15 | `sb3_15_splunk_combined_timeline_page2.png` | Splunk: combined EventID 3 + 11 timeline, page 2 |
| 16 | `sb3_16_splunk_eventid_count_summary.png` | Splunk: EventID count summary for the investigation window |

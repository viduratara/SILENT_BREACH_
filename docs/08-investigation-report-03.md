# SILENT BREACH: SOC Investigation Report 03
## End-to-End Activity Chain (Sender/Receiver Simulation)

- **Investigation date:** 30 December 2026
- **Environment:** Windows 11 | Sysmon 10.0.26 | Splunk Enterprise 10.4.0
- **Host / user:** SOC-LAB-W11 / LabUser
- **Index:** `silent_breach`
- **Type:** Controlled simulation on my own machine
- **Analyst:** Taraka Divya Ketha

## 1. Executive Summary
This simulation builds on Report 01 (encoded PowerShell) and Report 02 (file download). Two independently launched PowerShell processes acted as sender and receiver over `127.0.0.1`. The sender downloaded `stage2.ps1`, ran discovery commands, created synthetic files, archived them and uploaded the archive. SHA256 comparisons matched for both the script and the archive. No real data or external host was involved.

**Verdict:** True positive (authorised simulation).

## 2. Alert Status
The rule `SB - Multi-Stage PowerShell Activity` was written after this run, so it did not detect it in real time. The activity was found by searching historical Sysmon events. The alert is recorded as firing at 20:40 IST; I have not verified that this trigger relates to this run.

## 3. Environment and Components
| Component | Configuration |
|---|---|
| Receiver address | `127.0.0.1:8081` |
| Sender directory | `%TEMP%\SB3` |
| Receiver output | `D:\SilentBreach\sim3\received.zip` |

- `server.ps1`: local HTTP listener; serves `stage2.ps1` (GET) and accepts the archive (POST `/upload`, 1 MB cap, 413 above it).
- `stage1.ps1`: downloads Stage 2.
- `stage2.ps1`: discovery, synthetic files, archive, upload.

**Safety:** localhost only, synthetic data only, no real credentials, no security controls disabled.

## 4. Design Decision: No Persistence
A scheduled task (MITRE T1053.005) was planned, then dropped: creating one on my primary laptop risked leaving an artifact and triggering security tools. This run therefore does not demonstrate persistence.

## 5. Methodology
Sysmon Event ID 1 (process creation), 3 (network connection) and 11 (file creation), correlated in Splunk by ProcessGuid, PID and file path. The investigation window contained 86 ID 1, 2 ID 3, 269 ID 5 and 10 ID 11 events (Fig. 16).

## 6. Process Analysis
| Role | PID | ProcessGuid | Parent |
|---|---|---|---|
| Sender | 10508 | `{601125dd-d21a-6b34-f301-020000006600}` | WindowsTerminal.exe |
| Receiver | 7448 | `{601125dd-d2c6-6b34-8003-020000006600}` | WindowsTerminal.exe |

The sender launched these children (Fig. 6, 7):

| Process | PID | Activity |
|---|---|---|
| whoami.exe | 1416 | User discovery |
| HOSTNAME.EXE | 23640 | Hostname discovery |
| ipconfig.exe | 9268 | Network configuration discovery |
| net.exe user | 27024 | Local account enumeration |

The receiver was launched interactively from a terminal (Fig. 12, 13).

## 7. Timeline (30 December 2026, IST)
| Time | ID | Event | Figures |
|---|---|---|---|
| 15:15:42.919 | 1 | Receiver process starts | 1, 12 |
| 15:18:36.805 | 11 | `%TEMP%\SB3` created | 15 |
| 15:18:37.012 | 11 | `stage2.ps1` created | 2, 15 |
| 15:18:38.125 | 3 | Sender connects to port 8081 (consistent with download) | 9, 11 |
| 15:21:14.224–.327 | 1 | Discovery commands run | 6, 7 |
| 15:21:14.391 | 11 | `recon.txt` created | 8, 14 |
| 15:21:14.393 | 11 | `FAKE_payroll.csv` created | 8, 14 |
| 15:21:15.038 | 11 | `sb3_data.zip` created | 8, 14 |
| 15:21:18.234 | 11 | Receiver creates `received.zip` | 3, 10, 14 |
| 15:21:19.962 | 3 | Sender connects to port 8081 (consistent with upload) | 9, 11 |

`received.zip` is timestamped before the second connection event. Event ID 3 is not an HTTP transaction log, so this order does not show when the upload started or finished. The receiver console output and matching hashes confirm the transfer.

## 8. Integrity Verification
| Comparison | SHA256 (both copies) | Figure |
|---|---|---|
| Served vs downloaded `stage2.ps1` | `0E56F2A4E8EB398DFB51DEF1FE0FD729A345B807FD03EEAB4A4F284A54B6F335` | 4 |
| `sb3_data.zip` vs `received.zip` | `193D4EDE062F168C9C82182ECC87050395BBBEA5328B3C55ED4EE9BF1F97C05D` | 5 |

Matching hashes show the copies are identical, not that the files are harmless.

## 9. Network Analysis
Two connections from the sender (PID 10508), `127.0.0.1` to `127.0.0.1:8081`, Initiated = true (Fig. 9, 11). The receiver console reported "Stage 2 served." and "ZIP received and saved." (Fig. 3).

## 10. Detection
`SB - Multi-Stage PowerShell Activity` flags two or more behaviours within the same 10 minutes.

```spl
index=silent_breach (EventID=1 OR EventID=3 OR EventID=11) (Image="*\\powershell.exe" OR Image="*\\cmd.exe" OR ParentImage="*\\powershell.exe")
| eval behavior=case(
    EventID=1 AND match(CommandLine,"(?i)\s-(e|ec|enc|encodedcommand)\s"), "encoded_command",
    EventID=1 AND match(CommandLine,"(?i)(invoke-webrequest|\biwr\b|downloadstring|downloadfile)"), "download",
    EventID=1 AND match(Image,"(?i)(schtasks|reg|whoami|hostname|ipconfig|net)\.exe$"), "discovery_or_persistence",
    EventID=3, "network_connection",
    EventID=11 AND NOT match(TargetFilename,"__PSScriptPolicyTest_"), "file_created")
| where isnotnull(behavior)
| bin _time span=10m
| stats dc(behavior) as behavior_count values(behavior) as behaviors values(CommandLine) as commands values(TargetFilename) as files by _time host
| where behavior_count>=2
```

It can miss a chain that crosses a 10-minute boundary, and normal admin scripts could match.

## 11. MITRE ATT&CK
| Technique | Name | In this simulation |
|---|---|---|
| T1059.001 | PowerShell | Script execution |
| T1105 | Ingress Tool Transfer | `stage2.ps1` download |
| T1033 | System Owner/User Discovery | `whoami` |
| T1082 | System Information Discovery | `hostname` |
| T1016 | System Network Configuration Discovery | `ipconfig` |
| T1087.001 | Local Account Discovery | `net user` |
| T1074.001 | Local Data Staging | Files in `%TEMP%\SB3` |
| T1560 | Archive Collected Data | `sb3_data.zip` |
| T1041 | Exfiltration Over C2 Channel | Simulated on localhost |

## 12. Response if this were unplanned
1. Isolate the host.
2. Preserve `stage2.ps1`, the archive and the logs, and hash them.
3. Identify and block the destination.
4. Check what data was archived and whether it left the host.
5. Check for persistence, other affected hosts and account misuse.

## 13. Limitations
1. **Event ID 3 is not HTTP telemetry.** It shows a connection, not the HTTP method, request body or success. The transfer is confirmed by the console output and hashes instead.
2. **Event ID 11 does not record file contents.**
3. **Discovery output was not collected.** Event ID 1 shows the commands ran; the script discarded their output (`Out-Null`).
4. **Localhost only.** This is not external command-and-control or exfiltration.
5. **No persistence was exercised.**
6. **Telemetry depends on the Sysmon configuration.** A missing event does not prove an action did not happen.

## 14. Conclusion
Event IDs 1, 3 and 11 reconstructed the chain across two processes: download, discovery, file staging, archiving, local transfer and receipt. No compromise or external transfer occurred.

## 15. Future Work
- Test persistence safely with a Registry Run key (T1547.001), capture Event ID 13 (needs adding to the Sysmon config), then delete the key.
- Enable PowerShell Script Block Logging (Event ID 4104) to see script content.
- Convert the detections from Reports 01–03 to Sigma and add false-positive tuning notes.
- Have alerts active before each test run.

## Appendix: Exhibits
| Fig. | File |
|---|---|
| 1 | [sb3_01_receiver_server_start.png](../evidence/report-03/sb3_01_receiver_server_start.png) |
| 2 | [sb3_02_stage1_download_and_hash.png](../evidence/report-03/sb3_02_stage1_download_and_hash.png) |
| 3 | [sb3_03_receiver_console_served_and_received.png](../evidence/report-03/sb3_03_receiver_console_served_and_received.png) |
| 4 | [sb3_04_stage2_hash_verification.png](../evidence/report-03/sb3_04_stage2_hash_verification.png) |
| 5 | [sb3_05_archive_hash_comparison_sender_receiver.png](../evidence/report-03/sb3_05_archive_hash_comparison_sender_receiver.png) |
| 6 | [sb3_06_splunk_discovery_commands_table.png](../evidence/report-03/sb3_06_splunk_discovery_commands_table.png) |
| 7 | [sb3_07_splunk_discovery_parentguid_commandline.png](../evidence/report-03/sb3_07_splunk_discovery_parentguid_commandline.png) |
| 8 | [sb3_08_splunk_file_creation_eventid11.png](../evidence/report-03/sb3_08_splunk_file_creation_eventid11.png) |
| 9 | [sb3_09_splunk_network_connections_eventid3.png](../evidence/report-03/sb3_09_splunk_network_connections_eventid3.png) |
| 10 | [sb3_10_splunk_receiver_received_zip_creation.png](../evidence/report-03/sb3_10_splunk_receiver_received_zip_creation.png) |
| 11 | [sb3_11_splunk_network_connections_aggregated_stats.png](../evidence/report-03/sb3_11_splunk_network_connections_aggregated_stats.png) |
| 12 | [sb3_12_splunk_receiver_process_creation.png](../evidence/report-03/sb3_12_splunk_receiver_process_creation.png) |
| 13 | [sb3_13_splunk_receiver_process_commandline.png](../evidence/report-03/sb3_13_splunk_receiver_process_commandline.png) |
| 14 | [sb3_14_splunk_combined_timeline_page1.png](../evidence/report-03/sb3_14_splunk_combined_timeline_page1.png) |
| 15 | [sb3_15_splunk_combined_timeline_page2.png](../evidence/report-03/sb3_15_splunk_combined_timeline_page2.png) |
| 16 | [sb3_16_splunk_eventid_count_summary.png](../evidence/report-03/sb3_16_splunk_eventid_count_summary.png) |

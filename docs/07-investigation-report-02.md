# Investigation Report 02: PowerShell File Download

- **Project:** Silent Breach (home SOC lab)
- **Date of activity:** 24 December 2026, times in IST
- **Host / user:** SOC-LAB-W11 / LabUser
- **Activity type:** Authorised, locally generated simulation
## 1. Summary
A child PowerShell process used `Invoke-WebRequest` to download `update.txt` from a web server on the same machine (127.0.0.1:8080) into the Downloads folder. The file was harmless text and was not executed. The scheduled alert fired.

## 2. Scenario
Stage 2 of the Silent Breach storyline: after running code, an intruder brings a file onto the machine. A Python `http.server` bound to localhost stood in for the attacker's server.

```
powershell.exe -NoProfile -Command "Invoke-WebRequest -Uri http://127.0.0.1:8080/update.txt -OutFile $env:USERPROFILE\Downloads\update.txt -UseBasicParsing; Start-Sleep -Seconds 15"
```

`Start-Sleep` keeps the process open briefly after the download.

## 3. Timeline
ProcessGuid: `{601125dd-3978-6b2d-2271-010000006600}`

| Time | Source | Detail |
|---|---|---|
| 20:55:44.941 | Sysmon ID 1 | powershell.exe created; parent powershell.exe |
| 20:55:45.028 | Sysmon ID 11 | `__PSScriptPolicyTest_*.ps1` created in Temp |
| 20:55:45.029 | Sysmon ID 11 | `__PSScriptPolicyTest_*.psm1` created in Temp |
| 20:55:45 | Web server log | `GET /update.txt` returned 200 |
| 20:55:45.447 | Sysmon ID 11 | `%USERPROFILE%\Downloads\update.txt` created |
| 20:55:46.884 | Sysmon ID 3 | Connection to 127.0.0.1:8080 |
| 20:56:00.501 | Sysmon ID 5 | powershell.exe ended |
| 21:05:01 | Splunk | Alert triggered (Medium) |

## 4. Analysis
- The command line shows the source URL and destination path.
- The server log, network event and file creation event all support the download.
- The network event is timestamped after the file creation. I rely on the server log for when the request was served.
- The parent is an interactive PowerShell window, matching how the test was launched.
- The `__PSScriptPolicyTest_` files are normally created by PowerShell's script policy check and are not the payload.
- In earlier runs without the pause, I found no Event ID 3 for the process I checked, although network logging was enabled for powershell.exe. The cause is not confirmed.

## 5. Investigation and detection
Search used to find download processes without knowing the file name:

```
index=silent_breach EventID=1 Image="*\\powershell.exe" CommandLine="*Invoke-WebRequest*"
| table _time Image CommandLine ParentImage ProcessGuid User
```

Alert **SB - PowerShell File Download**:

```
index=silent_breach EventID=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
(CommandLine="*Invoke-WebRequest*" OR CommandLine="*iwr *" OR CommandLine="*DownloadString*" OR CommandLine="*DownloadFile*" OR CommandLine="*Start-BitsTransfer*")
| table _time host User ParentImage CommandLine ProcessGuid
```

Schedule: cron `*/5 * * * *`, searching from 10 to 5 minutes ago; triggers when results are greater than 0; adds to Triggered Alerts.

| Test | Expected | Result |
|---|---|---|
| `Get-Date` (logged by Sysmon) | No match | No match |
| Download command | One match | One match |
| Scheduled alert | Fires | Fired at 21:05:01 |

## 6. MITRE ATT&CK
| Technique | Name | Note |
|---|---|---|
| T1059.001 | PowerShell | Command execution |
| T1105 | Ingress Tool Transfer | Simulated over localhost |

## 7. Verdict
**True positive for the detection, benign activity.** The rule matched the behaviour it was written for, and the activity was my own authorised test.

## 8. Response if this were unplanned
1. Confirm with the user whether they ran the command.
2. Isolate the host if they did not.
3. Hash and analyse the downloaded file without running it.
4. Block the source address or domain.
5. Check for execution of the file and the same URL on other hosts.

## 9. Limitations
- The rule matches command-line text only, so it can miss encoded commands, commands typed into an open PowerShell window, `curl.exe` and other tools.
- Legitimate admin scripts that download files will also match.
- Localhost traffic does not reproduce a real external connection (no DNS or IP reputation).

## 10. Evidence
![Lab check](../evidence/report-02/S2-01_lab_check.png)
![Server started](../evidence/report-02/S2-02_server_started.png)
![Benign command logged](../evidence/report-02/S2-04_benign_logged.png)
![Benign command not matched](../evidence/report-02/S2-05_benign_no_match.png)
![Download command](../evidence/report-02/S2-06_download_command.png)
![Server request log](../evidence/report-02/S2-07_server_request_log.png)
![Process creation](../evidence/report-02/S2-08_process_creation.png)
![Network event](../evidence/report-02/S2-09_network_event.png)
![Process timeline](../evidence/report-02/S2-10_timeline.png)
![Detection result](../evidence/report-02/S2-11_detection_results.png)
![Alert configuration](../evidence/report-02/S2-12_alert_config.png)
![Alert triggered](../evidence/report-02/S2-13_alert_triggered.png)

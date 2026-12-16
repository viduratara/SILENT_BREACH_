# SILENT BREACH – Process Tree Analysis

## 1. Objective

Reconstruct which process started which during Simulation 1, using Sysmon process events.

## 2. Method

- Event ID 1 (process created) gives Image, CommandLine, ProcessId, ProcessGuid and parent details.
- Event ID 5 (process terminated) is matched to Event ID 1 by ProcessGuid.
- ProcessGuid is preferred over PID because Windows can reuse PIDs.

```spl
index=silent_breach (ProcessGuid="{601125dd-ed25-6b20-9a53-000000006600}" OR ParentProcessGuid="{601125dd-ed25-6b20-9a53-000000006600}")
| sort 0 _time
| table _time EventID Image ProcessId ProcessGuid ParentImage ParentProcessId CommandLine TargetFilename
```

For Run 2, use `{601125dd-ed2d-6b20-ae53-000000006600}`.

## 3. Process Tree (2026-12-15, UTC+05:30)

```text
explorer.exe (PID 5144)
└─ powershell.exe (interactive console, PID 11492, 13:01:54.135)
   ├─ powershell.exe -NoProfile -EncodedCommand ... (Run 1, PID 2420, 13:02:53.171)
   │  └─ whoami.exe (PID 13156, 13:02:53.916)
   └─ powershell.exe -NoProfile -EncodedCommand ... (Run 2, PID 4592, 13:03:01.152)
      └─ whoami.exe (PID 15144, 13:03:01.551)
```

## 4. Lifecycle

| Run | PowerShell created | PowerShell terminated | Duration |
|---|---|---|---|
| 1 | 13:02:53.171 | 13:02:54.019 | 0.848 s |
| 2 | 13:03:01.152 | 13:03:01.596 | 0.444 s |

## 5. Findings

- Both encoded processes share one parent console (PID 11492).
- The command `dwBoAG8AYQBtAGkA` decodes to `whoami`.
- Each run had one child process, `whoami.exe`.
- A console opened from `explorer.exe` is consistent with a person typing commands.

**Assessment:** benign, controlled lab simulation. Full evidence is in [Investigation Report 01](06-investigation-report-01.md).

## 6. Limitations

- Ancestry above `explorer.exe` was not examined.
- Termination of `whoami.exe` is not shown because the search did not cover it.
- A process tree shows relationships, not intent or command output.

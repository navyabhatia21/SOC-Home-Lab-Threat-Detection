# Investigation 4: Sysmon on the Windows endpoint

| | |
|---|---|
| **Analyst** | Navya Bhatia |
| **Lab** | Wazuh 4.14 all-in-one (Ubuntu 24.04 VM), Windows 11 Home 26H2 (build 26300.10253) agent `navya21` (ID 001) |
| **Dates** | 27 to 29 Dec 2026 |
| **Data source** | Sysmon v15.31, log `Microsoft-Windows-Sysmon/Operational` |
| **MITRE ATT&CK** | T1105 Ingress Tool Transfer (Command and Control), as mapped by Wazuh's own Sysmon rules |
| **Result** | Sysmon installed, read by the Wazuh agent, and visible in the dashboard. Wazuh's built-in Sysmon rules raised a level 15 and a level 9 alert, which I traced to PowerShell creating a temporary script-policy test file. The comparison of Sysmon with Event 4688 is not finished. |

---

## 1. Objective

Investigation 3 used Windows Event 4688 for process creation. Sysmon (System Monitor) is a free Microsoft tool that records activity in much more detail: process creation, network connections, file creation, DNS queries and more. Many SOC teams use Sysmon or a commercial tool that works the same way. The goal was to install it, send its events to Wazuh, and look at what Wazuh does with them.

## 2. What Sysmon is

Sysmon is installed once as a Windows service with a driver. It writes its own event log, and the Wazuh agent can read that log. Event types I saw or expect to use:

| Sysmon event ID | Meaning |
|---|---|
| 1 | Process created |
| 3 | Network connection |
| 11 | File created |
| 22 | DNS query |

Without a configuration file Sysmon records very little. A configuration file tells it what to record and what to ignore.

## 3. Install

### Checks before installing

- `Get-Service -Name Sysmon*` printed nothing, so no Sysmon service existed. This matters because Windows 11 has had a built-in Sysmon feature since February 2026, and the built-in and standalone versions cannot run together.
- `winver` showed Windows 11 Home, version 26H2, build 26300.10253. The processor is 64-bit, so I used `Sysmon64.exe`.

### Download and verification

1. Downloaded Sysmon from Microsoft's page, `learn.microsoft.com/sysinternals/downloads/sysmon` (v15.31, about 4.6 MB), and extracted it into `C:\Sysmon`.
2. Downloaded a community configuration file, `sysmonconfig-export.xml` from SwiftOnSecurity's `sysmon-config` repository, into the same folder. I did not read the file line by line before installing it.
3. Checked the digital signature of `Sysmon64.exe`. The certificate path is Microsoft Root Certificate Authority 2010, then Windows Production PCA 2023, then Microsoft Windows Publisher, with the status "This certificate is OK." I did not read the separate "digital signature is OK" sentence on the General tab.

![Signature check](05-Screenshots/Investigation4/35-sysmon-signature-check.png)

### Install command

```
cd C:\Sysmon
.\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml
```

| Part | Meaning |
|---|---|
| `.\Sysmon64.exe` | The 64-bit program in the current folder |
| `-accepteula` | Accepts Microsoft's licence agreement |
| `-i` | Install as a service and load the driver |
| `.\sysmonconfig-export.xml` | The configuration file |

The output ended with "Sysmon service installed and started successfully" (service `sysmon64`, driver `SysmonDrv`). `Get-Service -Name Sysmon64` showed **Running**, and `Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3` listed three Event ID 22 (DNS query) events from the previous few seconds. The undo command is `.\Sysmon64.exe -u`.

![Sysmon installed](05-Screenshots/Investigation4/36-sysmon-installed.png)

## 4. Sending Sysmon events to Wazuh

The Wazuh agent only reads the Security log by default. I added a block to the agent's `ossec.conf` (opened in Notepad as Administrator, because the file is in `Program Files (x86)`):

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Before editing I made a backup, `ossec.conf.bak-20261227` (9300 bytes, same as the original). After saving, `ossec.conf` was 9445 bytes. I then restarted the agent with `Restart-Service -Name WazuhSvc`.

![ossec.conf with the Sysmon block](05-Screenshots/Investigation4/37-agent-config-sysmon-block.png)

A search for `data.win.system.providerName: "Microsoft-Windows-Sysmon"` returned **29 hits** in a burst at 11:40:24 on 28 Dec. One of them had a real event time of 11:31:51, about 8.5 minutes earlier. I did not confirm why, but the agent may have sent a backlog when it restarted.

![Sysmon events in Wazuh](05-Screenshots/Investigation4/38-wazuh-sysmon-events.png)

After a later agent restart on 29 Dec, the same search showed 32 hits between 11:04 and 11:34, with rows from 11:22 onwards, so Wazuh was still reading Sysmon.

![Sysmon events after a later restart](05-Screenshots/Investigation4/45-wazuh-sysmon-events-after-restart.png)

## 5. What Wazuh's built-in Sysmon rules did

Wazuh includes its own rules for Sysmon events (the `92xxx` numbers). Without any work from me they raised:

| Rule | Level | Description (as shown) | MITRE |
|---|---|---|---|
| 92213 | **15** | Executable file dropped in folder commonly used by malware | T1105 |
| 92205 | 9 | Powershell process created an executable file in Windows root folder | T1105 |
| 92031 | 3 | Discovery activity executed (`net user`) | not checked |
| 92021 | 3 | Powershell was used to delete... (text cut off) | not checked |
| 92066 | 4 | `C:\Windows\SysWOW64\Se...` (text cut off) | not checked |
| 92307 | 3 | Evidence of new service creat... (text cut off) | not checked |

Compared with Event 4688, Sysmon gives Wazuh more to match on, and it alerts on behaviour I had not written a rule for. My custom rules from Investigation 3 (100010 to 100012) work on the 4688 events and do not apply to these Sysmon alerts.

## 6. Investigating the level 15 alert

### The alert

| Field | Value |
|---|---|
| Rule | 92213, level 15, T1105 Ingress Tool Transfer |
| File created | `C:\Users\nbnav\AppData\Local\Temp\__PSScriptPolicyTest_yeyufj0r.qmo.ps1` |
| Created by | `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe` (64-bit) |
| Account | `NAVYA21\nbnav` (my own) |
| Sysmon event | 11 (file created) |
| Event time | 28 Dec 2026, 06:01:51 UTC (11:31:51 IST) |

![Level 15 detail, part 1](05-Screenshots/Investigation4/39a-wazuh-sysmon-level15-detail.png)
![Level 15 detail, part 2](05-Screenshots/Investigation4/39b-wazuh-sysmon-level15-detail.png)

The file name starts with `__PSScriptPolicyTest`. I believe PowerShell writes a test script like this to check its own script policy and then removes it, but I did not find that in Microsoft's documentation, so I treat it as likely, not confirmed.

### Does it repeat?

A search in Wazuh for that file name right after opening a normal PowerShell window found nothing, so I did not confirm that opening PowerShell triggers it. Reading the Sysmon log directly on Windows with `Get-WinEvent` (Event 11, text containing `PSScriptPolicyTest`) found **14 events in about 7 minutes** on 29 Dec (10:34:36 to 10:41:16), including 11 in 40 seconds. So it is not a one-off.

![Repeated events](05-Screenshots/Investigation4/41-sysmon-pstest-file-repeats.png)

### A second version: SYSTEM, 32-bit PowerShell

A level 9 alert (rule 92205, fired 21 times) was a different version of the same pattern:

| Field | Value |
|---|---|
| File created | `C:\Windows\SystemTemp\__PSScriptPolicyTest_klpnbkat.ghw.ps1` |
| Created by | `C:\WINDOWS\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` (32-bit) |
| Account | `NT AUTHORITY\SYSTEM` |
| Event time | 29 Dec 2026, 05:11:46 UTC (10:41:46 IST) |

I first read the screenshot of this alert as the level 15 alert. It was a level 9 one, and I corrected it after checking the rule level.

![Level 9, SYSTEM, 32-bit](05-Screenshots/Investigation4/42-wazuh-sysmon-level9-systemtemp.png)
![Rule 92205 fields](05-Screenshots/Investigation4/43-wazuh-sysmon-rule-92205.png)

### What starts the SYSTEM PowerShell?

Right after restarting the agent, I read Sysmon Event 1 (process created) for PowerShell with `Get-WinEvent`. Between 11:21:39 and 11:22:02 on 29 Dec, the log showed pairs every 2 to 4 seconds:

1. `powershell secedit /export /cfg $env:TEMP\secpol.cfg; Get-Content ... | Select-String "<setting>"; Remove-Item ...`, with parent **`C:\Program Files (x86)\ossec-agent\wazuh-agent.exe`**, as SYSTEM.
2. `SecEdit.exe /export /cfg C:\WINDOWS\TEMP\secpol.cfg`, with parent the 32-bit `powershell.exe`, as SYSTEM.

The setting changed each time (MaximumPasswordAge, MinimumPasswordAge, MinimumPasswordLength, LockoutDuration, LockoutBadCount). This is the same Security Configuration Assessment scan that triggered rule 100010 in Investigation 3.

![Agent starts PowerShell](05-Screenshots/Investigation4/44-sysmon-agent-powershell-parent.png)

### Conclusion on the alerts

- The SYSTEM, 32-bit version fits the agent's scan, which starts SYSTEM PowerShell processes. I captured the parent for the 11:21 run, not for the 10:41 alert itself, so the link for that alert is an inference from timing and pattern.
- The version that ran as my own user (11:31:51 on 28 Dec) is **not explained**. I do not know what started that PowerShell. I treat it as likely PowerShell housekeeping, not confirmed, and I did not call it a false positive.
- Both alerts show a Wazuh rule alerting on a file that PowerShell itself creates. In a real SOC, rule 92213 would need tuning, because a level 15 alert fires on routine activity.

## 7. Comparing Sysmon with Event 4688 (not finished)

I planned to run `net user` myself and compare the Sysmon event with the 4688 event from Investigation 3. I did not complete it.

- Wazuh recorded Sysmon versions of the agent's `net user` (rule 92031, level 3, command line `net user`, 28 and 29 Dec).
- A search for the exact phrase `net user` did not find a command I typed, because a typed command is recorded with the full path (`"C:\WINDOWS\system32\net.exe" user`). A wildcard search returned 2 hits, but I did not open them, so I do not know whether they were mine.

![Agent net user, Sysmon version](05-Screenshots/Investigation4/46-wazuh-sysmon-net-user.png)

Still to check on a Sysmon event 1: whether Wazuh shows the file hash, the parent command line, the integrity level, the original file name and the current directory. I did not confirm that those fields appear.

## 8. Limitations and next steps

- The comparison with 4688 is unfinished (Section 7).
- I have not tuned the level 15 and level 9 alerts. Wazuh's built-in rules cannot be edited, so the likely approach is a local exception rule (as in Investigation 3), tested with a backup, a syntax check and a restart.
- I did not read the meaning of rules 92021, 92066 and 92307 in full, and I did not investigate the "new service" alert (92307, 29 Dec 11:31).
- I did not measure how much disk space or how many events Sysmon adds. Wazuh stores each event, so I should check the VM disk as it fills.
- I used a community configuration file without reading it in full.
- The cause of the 8.5 minute delay on the 28 Dec events is unconfirmed.

## 9. Lab notes

- On 28 Dec a `Copy-Item ... -Force` command (the restore command for the settings backup) appeared in my PowerShell history. I checked afterwards: `ossec.conf` was **9437 bytes**, not the backup's 9300, and Sysmon events kept arriving, so the Sysmon block was still in the file. The 8-byte difference from the 9445 I saw earlier is unexplained.
- Screenshot tab bars sometimes showed private file names. I cropped them before uploading.

## 10. Commands used

```
# Windows (Administrator PowerShell)
Get-Service -Name Sysmon*
cd C:\Sysmon
.\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml
Get-Service -Name Sysmon64
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3
Copy-Item "C:\Program Files (x86)\ossec-agent\ossec.conf" "C:\Program Files (x86)\ossec-agent\ossec.conf.bak-20261227"
dir "C:\Program Files (x86)\ossec-agent\ossec.conf*"
Restart-Service -Name WazuhSvc
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=11; StartTime=(Get-Date).AddHours(-3)} | Where-Object { $_.Message -like '*PSScriptPolicyTest*' } | Select-Object TimeCreated
.\Sysmon64.exe -u        # uninstall (not run)
```

Wazuh searches (DQL):

```
data.win.system.providerName: "Microsoft-Windows-Sysmon"
data.win.eventdata.targetFilename: *__PSScriptPolicyTest*
data.win.system.providerName: "Microsoft-Windows-Sysmon" and data.win.eventdata.commandLine: *net.exe*
```

## 11. Not captured

The Wazuh version of my own `net user` (Section 7), the full text of the level 9 rule 92205 alert before I corrected my reading of it, and the Windows 11 built-in Sysmon check beyond the `Get-Service` result.

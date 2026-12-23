# Investigation 3: Suspicious Process Activity (Account Discovery with `net user`)

| | |
|---|---|
| **Analyst** | Navya Bhatia |
| **Lab** | Wazuh 4.14 all-in-one (Ubuntu 24.04 VM), Windows 11 agent `navya21` (ID 001) |
| **Test dates** | 20 Dec 2026 (data collection), 22 Dec 2026 (custom rule test) |
| **Data source** | Windows Security log, Event ID 4688 (A new process has been created) |
| **MITRE ATT&CK** | T1087.001 Account Discovery: Local Account (tactic: Discovery) |
| **Result** | Windows process creation reached Wazuh, but only as a generic level 3 event. A custom rule (100010) now raises a level 8 alert tagged T1087.001. |

---

## 1. Objective

Investigations 1 and 2 covered logons and files. This one covers **processes**: which programs ran on a host, who started them, and whether the SIEM treats suspicious ones differently from routine activity.

Attackers who gain access to a Windows machine often run built-in tools such as `whoami`, `hostname` and `net user` to learn who they are and which accounts exist. I ran these on my own lab laptop and checked what Wazuh does with them.

## 2. Method

1. Turn on process creation auditing and command-line logging in Windows.
2. Run three harmless discovery commands.
3. Confirm the events in Windows Event Viewer.
4. Find the same events in Wazuh and compare the fields.
5. Identify the detection gap and close it with a custom rule.
6. Re-run the command and verify the new alert.

## 3. Enabling the logging

By default Windows does not write 4688 events. I checked first, then enabled auditing and command-line capture.

```
auditpol /get /subcategory:"Process Creation"
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

- `auditpol` changed from **No Auditing** to **Success**.
- The registry value `ProcessCreationIncludeCmdLine_Enabled` is `0x1`. Without it, 4688 shows which program ran but not how it was run.

![Audit policy before](05-Screenshots/Investigation3/Investigation3/01-auditpol-before.png)
![Audit policy after](05-Screenshots/Investigation3/Investigation3/02-auditpol-after.png)
![Command-line logging enabled](05-Screenshots/Investigation3/Investigation3/03-cmdline-logging-enabled.png)

## 4. Test activity

On 20 Dec 2026 at about 11:38 (IST), in an Administrator PowerShell window, I ran:

```
whoami
hostname
net user
```

All three only read information.

**Host security tool reaction.** 360 Total Security (Hacker Defense) flagged `net.exe` as "login password has been changed" and closed the PowerShell window twice. This was a false positive, since `net user` with no arguments only lists accounts. After allowing it once, the command completed. No screenshot of the pop-up was captured. This is a useful example of an endpoint tool and a SIEM reacting to the same behaviour.

![Test commands](05-Screenshots/Investigation3/Investigation3/04-test-commands-output.png)

## 5. Evidence in Windows Event Viewer

Security log, filtered to Event ID 4688 (3,140 events in total, so most are background noise).

| Time | New process | Command line | Parent | Process IDs |
|---|---|---|---|---|
| 11:38:27 | `C:\Windows\System32\net.exe` | `"C:\WINDOWS\system32\net.exe" user` | `powershell.exe` | new `0x1120`, parent `0x5c1c` |
| 11:38:51 | `C:\Windows\System32\net1.exe` | `C:\WINDOWS\system32\net1 user` | `net.exe` | new `0x6428`, parent `0x1120` |

The process IDs link the events into one chain:

**powershell.exe (0x5c1c) → net.exe (0x1120) → net1.exe (0x6428)**

`net.exe` launches `net1.exe` behind the scenes, so one `net user` creates two process events. Both ran as `NAVYA21\nbnav` with Token Elevation Type Full and High Mandatory Level (Administrator PowerShell).

![net1.exe event](05-Screenshots/Investigation3/Investigation3/06-eventviewer-4688-net1.png)
![net.exe event with PowerShell parent](05-Screenshots/Investigation3/Investigation3/07-eventviewer-4688-net-parent.png)

## 6. Evidence in Wazuh (before the custom rule)

Searching `data.win.system.eventID: 4688` in Threat Hunting returned events for the agent, so the Security channel is already forwarded. No agent change was needed.

- For 11:30 to 12:00 there were **203** 4688 events, all level 3.
- The MITRE ATT&CK panel showed **No results found**.

![4688 events in the time window](05-Screenshots/Investigation3/Investigation3/08-wazuh-4688-window.png)
![net events search](05-Screenshots/Investigation3/Investigation3/10-wazuh-net-events.png)

The `net.exe` event matched Event Viewer field for field:

| Item | Event Viewer | Wazuh field |
|---|---|---|
| Command line | `"C:\WINDOWS\system32\net.exe" user` | `data.win.eventdata.commandLine` |
| New process | `net.exe`, `0x1120` | `newProcessName`, `newProcessId` |
| Parent | `powershell.exe` | `parentProcessName` |
| Parent process ID | `0x5c1c` | `data.win.eventdata.processId` |
| User and logon ID | `NAVYA21\nbnav`, `0x3AFF28B3` | `subjectUserName`, `subjectLogonId` |
| Time | 11:38:27 IST | `systemTime 2026-12-20T06:08:27Z` |

Wazuh's `processId` is the **parent's** ID, not the new process's. Wazuh also timestamps events about 2 seconds after Windows logs them. I observed this offset but did not find its cause.

**How Wazuh classified it:** rule **67027**, level **3**, "A process was created.", groups `windows, WEF`, decoder `windows_eventchannel`, **no MITRE tag**. The rule had fired 58 times by then, so it is background noise that no analyst would investigate.

![Event data fields](05-Screenshots/Investigation3/Investigation3/11a-wazuh-4688-net-eventdata.png)
![Rule 67027 fields](05-Screenshots/Investigation3/Investigation3/11b-wazuh-4688-net-rule.png)

### Matching a name is not enough: checking the parent process

Searching for `whoami` returned 3 hits and `hostname` returned 2, more than I ran in my test.

![hostname hits](05-Screenshots/Investigation3/Investigation3/12-wazuh-hostname-hits.png)
![whoami hits](05-Screenshots/Investigation3/Investigation3/13-wazuh-whoami-hits.png)

I opened the three `whoami` events. All had the same user (`nbnav`), the same logon ID (`0x3aff28b3`) and `powershell.exe` as parent, but three different parent process IDs (`0x5c1c`, `0x4bf0`, `0x804`), meaning three different PowerShell windows. The first matches the PowerShell session that launched `net.exe`.

My best explanation is that the other two are my earlier attempts, when 360 Total Security closed two PowerShell windows. This is supported by the timing but not proven.

**Lesson:** a process name or keyword match gives candidates. An analyst decides which are relevant using the parent process, the user and the logon ID.

![whoami event 1](05-Screenshots/Investigation3/Investigation3/14a-wazuh-whoami-event1.png)
![whoami event 2](05-Screenshots/Investigation3/Investigation3/14b-wazuh-whoami-event2.png)
![whoami event 3](05-Screenshots/Investigation3/Investigation3/14c-wazuh-whoami-event3.png)

## 7. Finding: a detection gap

The data is collected, parsed and searchable, but Wazuh does not flag `net user` as suspicious. It appears as the same level 3 "A process was created." as every other program, with no MITRE mapping. Someone reading alerts would never see it.

## 8. Fix: custom rule 100010

**Safety steps first.** I took VM snapshot `03-investigation3-data-collected` and backed up the rules file:

```
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak-20261222
```

![Snapshot list](05-Screenshots/Investigation3/Investigation3/15-snapshot-list.png)
![Rules file backup](05-Screenshots/Investigation3/Investigation3/16-local-rules-backup.png)

**The rule**, added to `/var/ossec/etc/rules/local_rules.xml`:

```xml
<group name="local,windows,discovery,">
  <rule id="100010" level="8">
    <if_sid>67027</if_sid>
    <field name="win.eventdata.newProcessName" type="pcre2">(?i)\\net1?\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)\buser\b</field>
    <description>Account discovery: net user executed on Windows host</description>
    <mitre>
      <id>T1087.001</id>
    </mitre>
  </rule>
</group>
```

| Line | Meaning |
|---|---|
| `id="100010"` | Custom rule IDs must be in the range 100000 to 120000. `100001` was already used by the default sample. |
| `level="8"` | Higher than the level 3 baseline so it stands out. This is my lab choice, not a Wazuh standard. |
| `if_sid 67027` | Only evaluates events that the generic "A process was created" rule already matched. |
| `newProcessName` | The program must be `net.exe` or `net1.exe`. `(?i)` ignores case. |
| `commandLine` | The command line must contain the word `user`. |
| `mitre T1087.001` | Tags the alert with Account Discovery: Local Account. |

**Validation:** `sudo /var/ossec/bin/wazuh-analysisd -t` (test only) printed only an `INFO` line and no errors. I then restarted the manager with `sudo systemctl restart wazuh-manager` and it came up `active`.

![Rule and syntax test](05-Screenshots/Investigation3/Investigation3/16b-local-rules-new-rule-and-syntax-test.png)

## 9. Verification

On 22 Dec 2026 at 15:56 (IST) I ran `net user` once in Administrator PowerShell.

![net user re-test](05-Screenshots/Investigation3/Investigation3/17-net-user-retest.png)

Searching `rule.id: 100010` returned **4 rows, all level 8**, in two pairs: two at 15:56:00.280 (`net.exe`) and two at 15:56:10.912 (`net1.exe`). The alert contents:

| Field | Value |
|---|---|
| `rule.id` / `rule.level` | 100010 / 8 |
| `rule.description` | Account discovery: net user executed on Windows host |
| `commandLine` | `"C:\WINDOWS\system32\net.exe" user` |
| `parentProcessName` | `powershell.exe` |
| `subjectUserName` | `nbnav` |
| `rule.mitre.id` | **T1087.001** |
| `rule.mitre.tactic` | Discovery |
| `rule.mitre.technique` | Local Account |

The same activity that was level 3 with no MITRE tag in Section 6 now alerts at level 8 with a technique attached.

![Rule 100010 alerts](05-Screenshots/Investigation3/Investigation3/18-wazuh-rule-100010-alerts.png)
![Alert event data](05-Screenshots/Investigation3/Investigation3/19a-wazuh-rule-100010-eventdata.png)
![Alert MITRE fields](05-Screenshots/Investigation3/Investigation3/19b-wazuh-rule-100010-mitre.png)

### Observations

- **Four rows for one command.** I expected two alerts (one for `net.exe`, one for `net1.exe`). The `net1` search returned two rows at 15:56:10.912 with the **same Windows record number (1633104)**, and `rule.firedtimes` read 1 on a `net.exe` alert and 2 on a `net1.exe` alert. This suggests the rule fired **twice** and each alert was stored **twice**. I did not compare the alert `id` of the second `net1.exe` row, so this is an inference. The cause of the duplication was not determined.
- **10-second gap** between `net.exe` (15:56:00) and `net1.exe` (15:56:10). On 20 Dec the gap was about 24 seconds, with the 360 Total Security pop-up appearing between the two. It is possible the host security tool delays `net1.exe`, but I did not test this.

![net1 alerts](05-Screenshots/Investigation3/Investigation3/20-wazuh-net1-alerts.png)
![firedtimes panel](05-Screenshots/Investigation3/Investigation3/21-wazuh-rule-100010-firedtimes.png)

## 10. Conclusion

- Windows process creation (4688) with command line reaches Wazuh and matches Event Viewer exactly.
- By default Wazuh treats `net user` as routine (rule 67027, level 3, no MITRE).
- A custom rule raises it to level 8 and tags T1087.001, so the activity now appears in the MITRE view.
- Parent process IDs and logon IDs let me tie separate events into one attack-style chain and separate my test runs from each other.

## 11. Limitations and future improvements

- **Too broad:** the rule also matches `net user hacker /add`, which is account creation (a different technique, T1136.001). A better rule would separate listing from creating accounts.
- **Easy to bypass:** it only watches `net.exe` and `net1.exe`. Equivalent commands such as `Get-LocalUser` in PowerShell are not covered.
- **No allow-list:** a real environment would exclude known admin tools to cut false positives.
- **Level 8 is arbitrary**, chosen for this lab.
- **Duplicate alerts** in the dashboard need a root cause. Counting `rule.firedtimes` is more reliable than counting rows.
- **Sysmon** is planned. It records process creation in more detail (hashes, parent command line) than 4688.

## 12. Lab notes (reliability)

- The Wazuh manager failed to start twice during this investigation (`Result: timeout`). On 22 Dec the cause was a leftover lock folder, `/var/ossec/var/start-script-lock`, holding a `pid` file (`874`) for a process that was no longer running. After confirming no Wazuh daemons were running, removing the folder let the manager start. Why the lock is left behind is still unknown.
- The first Dec 22 failure showed the journal stopping after `modulesd` loaded its modules, then systemd logging "start operation timed out" after about 47 seconds.

## 13. Commands used

```
# Windows (Administrator PowerShell)
auditpol /get /subcategory:"Process Creation"
auditpol /set /subcategory:"Process Creation" /success:enable
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Wazuh VM
sudo cat /var/ossec/etc/rules/local_rules.xml
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak-20261222
sudo nano /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

Wazuh searches used (DQL):

```
data.win.system.eventID: 4688
data.win.system.eventID: 4688 and data.win.eventdata.commandLine: *net*
rule.id: 100010
rule.id: 100010 and data.win.eventdata.commandLine: *net1*
```

## 14. Not captured

Screenshots that were not taken, and are described in words above: the 360 Total Security pop-up, the first Wazuh dashboard view (2,934 hits over 24 hours), and the manager failure output.

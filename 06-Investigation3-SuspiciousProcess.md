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

## 10. False positive: the Wazuh agent's own scan triggered the rule

On 24 Dec 2026, about 2 minutes after I started the VM, 360 Total Security showed a pop-up for `C:\Windows\SysWOW64\net1.exe`, started by `C:\Windows\SysWOW64\net.exe`. I had not typed any command. Checking Wazuh showed the same moment had also triggered my new rule.

### What the event showed

Searching `data.win.system.eventID: 4688 and (data.win.eventdata.newProcessName: *net.exe or data.win.eventdata.newProcessName: *net1.exe)` for 11:00 to 12:00 that day found a `net user` event that looked like my test but differed in every field that matters:

| Field | My test (22 Dec) | The unexpected event (24 Dec) |
|---|---|---|
| Program | `C:\Windows\System32\net.exe` | `C:\Windows\SysWOW64\net.exe` (32-bit) |
| Parent process | `powershell.exe` | `C:\Program Files (x86)\ossec-agent\wazuh-agent.exe` |
| Account | `nbnav` (my user) | `NAVYA21$` (the computer's SYSTEM account, logon ID `0x3e7`) |
| Token | Full, elevated | Default (type 1) |
| Windows time | 15:56 | 11:08:43 IST |

Rule 100010 fired on it at level 8 with T1087.001. The command was the same, but the context was different. This is a **false positive**, and it was caused by the SIEM's own agent.

I also noticed a delay: Windows logged the event at 11:08:43 IST but Wazuh timestamped it at 11:12:30, about 3 minutes 47 seconds later, where my earlier tests showed about 2 seconds. I did not investigate this. My guess is that events were queued while the manager and indexer were still starting after boot.

### How much is the agent doing?

Searching the last 7 days for process creations whose parent is `wazuh-agent.exe` (`data.win.eventdata.parentProcessName: *wazuh-agent.exe`) returned **520** events, in bursts on the days I started the VM (about 20, 21, 22 and 24 Dec). About **26** of them were `net user`. The other **494** were different commands, such as:

- `auditpol.exe /get /subcategory:"..."` run many times in under a second, one subcategory at a time (System Integrity, Security System Extension, Other System Events, IPsec Driver and others)
- `powershell secedit /export /cfg $env:TEMP\secpol.cfg; Get-Content ... | Select-String "MinimumPasswordAge"; Remove-Item ...`

All of these only read settings, all run as SYSTEM, and all are started by `wazuh-agent.exe`.

![Agent net user events: 26 hits, the 8 newest raised rule 100010](05-Screenshots/Investigation3/Investigation3/22-wazuh-agent-net-user-hits.png)
![Agent-started auditpol commands](05-Screenshots/Investigation3/Investigation3/23a-wazuh-agent-auditpol.png)
![auditpol event details](05-Screenshots/Investigation3/Investigation3/23b-wazuh-agent-auditpol-detail.png)
![secedit command from the agent](05-Screenshots/Investigation3/Investigation3/23c-wazuh-agent-secedit.png)
![Event record details](05-Screenshots/Investigation3/Investigation3/23d-wazuh-agent-event-record.png)

### Cause: Security Configuration Assessment (SCA)

The commands matched the checks in Wazuh's **Configuration Assessment** module. For agent `navya21`, the dashboard shows the policy **CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0** with 482 checks (125 passed, 347 failed, 10 not applicable, score 26%), and a scan that ended on 24 Dec at 11:10:57. Each check lists the command it runs, and the ones I saw use the same `secedit /export` pattern as the events above. A search for `rule.groups: sca` found 48 events in 7 days, including rows at 11:09 to 11:11 on 24 Dec, the same minutes as the burst.

I did not open each check to find the one that runs `net user`, so I cannot say which it is, only that the pattern fits. I also did not check how often the scan is scheduled.

![SCA dashboard](05-Screenshots/Investigation3/Investigation3/24-sca-dashboard.png)
![SCA events](05-Screenshots/Investigation3/Investigation3/25-sca-events.png)

A low score of 26% is normal for an unhardened laptop and is not a sign of compromise. It could be a future project.

### What this shows

- The same command can be harmless or malicious. The **parent process**, the **account** and the **timing** separate them.
- A detection rule that only looks at the command line will alert on legitimate tools, including the SIEM's own agent. This is why alert tuning matters.

### Fix

See Section 11.

## 11. Tuning: silencing the agent's scan

### Design

The agent's scan produces two events for each `net user`: `net.exe` started by `wazuh-agent.exe`, then `net1.exe` started by the 32-bit `net.exe`. A rule that checks only for the agent as parent would silence the first and still alert on the second. So I added two narrow exception rules, both at **level 0** (match the event, raise no alert), both only evaluated after rule 100010 has matched, and both requiring the SYSTEM logon session (`0x3e7`):

```xml
<group name="local,windows,tuning,">
  <rule id="100011" level="0">
    <if_sid>100010</if_sid>
    <field name="win.eventdata.parentProcessName" type="pcre2">(?i)ossec-agent\\+wazuh-agent\.exe$</field>
    <field name="win.eventdata.subjectLogonId" type="pcre2">(?i)^0x3e7$</field>
    <description>Ignored: net user run by the Wazuh agent (SCA scan) as SYSTEM</description>
  </rule>
  <rule id="100012" level="0">
    <if_sid>100010</if_sid>
    <field name="win.eventdata.newProcessName" type="pcre2">(?i)SysWOW64\\+net1\.exe$</field>
    <field name="win.eventdata.parentProcessName" type="pcre2">(?i)SysWOW64\\+net\.exe$</field>
    <field name="win.eventdata.subjectLogonId" type="pcre2">(?i)^0x3e7$</field>
    <description>Ignored: net1.exe started by the 32-bit net.exe as SYSTEM (follows 100011)</description>
  </rule>
</group>
```

My own `net user` runs as my user (`nbnav`) with parent `powershell.exe`, so neither exception should match it.

### Steps

1. Backed up the file: `sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak-20261226`. Both files were 912 bytes.
2. Added the two rules with `sudo nano`.
3. Checked the syntax: `sudo /var/ossec/bin/wazuh-analysisd -t` printed only an `INFO` line.
4. Restarted the manager with `sudo systemctl restart wazuh-manager`. Alerts arrived afterwards, so it was running.

![Tuning rules in nano](05-Screenshots/Investigation3/Investigation3/26-local-rules-tuning-rules.png)

### Test 1: my own `net user` must still alert

On 26 Dec at 10:56 I ran `net user` in Administrator PowerShell. Wazuh raised rule 100010 (level 8) for `net.exe` at 10:56:14 and for `net1.exe` at 10:56:17, both from the 64-bit `System32` folder. Each program produced one alert here, where earlier tests produced two copies of each. I did not find out why.

![Own net user still alerts](05-Screenshots/Investigation3/Investigation3/27-wazuh-own-net-user-still-alerts.png)

### Test 2: the agent's scan must stay quiet

I restarted the agent (`Restart-Service -Name WazuhSvc`) to start a scan. The Windows Security log (Event 4688, read with `Get-WinEvent`) shows the scan ran `net user` as expected:

| Time | Command | Parent |
|---|---|---|
| 11:00:57 | `net user` | `wazuh-agent.exe` |
| 11:01:03 | `net1 user` | 32-bit `net.exe` |
| 11:01:07 | `net user` | `wazuh-agent.exe` |
| 11:01:17 | `net1 user` | 32-bit `net.exe` |

In Wazuh, for the same minutes:

- The agent's other events **arrived**: 38 events started by `wazuh-agent.exe` between 11:00 and 11:02 (mostly `auditpol` checks, rule 67027, level 3).
- A scan was recorded: `rule.groups: sca` shows 3 events at 11:01:29 to 11:01:41.
- A search for the agent's `net user` in the last hour returned **no results**.
- There were **no new rule 100010 alerts** after my own test at 10:56.

For comparison, on 24 Dec the same scan produced **8** rule 100010 alerts at 11:12:30 to 11:12:31.

![SCA scan after tuning](05-Screenshots/Investigation3/Investigation3/28-wazuh-sca-scan-after-tuning.png)
![Windows log: agent net user events](05-Screenshots/Investigation3/Investigation3/29-windows-agent-net-events-after-tuning.png)
![rule 100010 in the last hour](05-Screenshots/Investigation3/Investigation3/30-wazuh-100010-last-hour.png)
![Windows events with command lines](05-Screenshots/Investigation3/Investigation3/31-windows-agent-net-user-events.png)
![Agent events after tuning](05-Screenshots/Investigation3/Investigation3/32-wazuh-agent-events-after-tuning.png)
![No agent net user events in Wazuh](05-Screenshots/Investigation3/Investigation3/33-wazuh-no-agent-net-user.png)
![Agent events 10:40 to 11:50](05-Screenshots/Investigation3/Investigation3/34-wazuh-agent-events-1040-1150.png)

### What this does and does not prove

- A level 0 rule leaves no alert, so the dashboard cannot show a silenced event. The evidence is indirect: Windows logged the agent's `net user`, Wazuh received the agent's other events from the same minutes, and no alert was raised. I did not run Wazuh's rule tester (`wazuh-logtest`) on a sample event, so I did not see rule 100011 or 100012 fire directly.
- Two earlier agent `net user` events at 10:43 never appeared in Wazuh at all, and no agent events from that time are there either. I do not know why. It meant that batch could not serve as a same-day "before", so the before evidence is 24 Dec.
- I also did not confirm which of the two exception rules matched which event.

### Limits of the fix

- Rule 100012 cannot see who started the 32-bit `net.exe`. Any SYSTEM-level process that runs the 32-bit `net.exe`, which then starts `net1.exe` with `user` in the command, would also be silenced.
- Both exceptions rely on the SYSTEM logon ID. Attacker activity running as SYSTEM through the same path would be hidden.
- The exceptions silence only events that rule 100010 already matched. Other commands are not affected.
- Level 0 hides the event completely. A better design might keep these events visible at a low level, as a baseline.

## 12. Conclusion

- Windows process creation (4688) with command line reaches Wazuh and matches Event Viewer exactly.
- By default Wazuh treats `net user` as routine (rule 67027, level 3, no MITRE).
- A custom rule raises it to level 8 and tags T1087.001, so the activity now appears in the MITRE view.
- Parent process IDs and logon IDs let me tie separate events into one attack-style chain and separate my test runs from each other.
- The new rule also alerted on the Wazuh agent's own Security Configuration Assessment scan. Two narrow exception rules (100011 and 100012) silenced it, while my own `net user` still alerts (Sections 10 and 11).

## 13. Limitations and future improvements

- **Too broad:** the rule also matches `net user hacker /add`, which is account creation (a different technique, T1136.001). A better rule would separate listing from creating accounts.
- **Easy to bypass:** it only watches `net.exe` and `net1.exe`. Equivalent commands such as `Get-LocalUser` in PowerShell are not covered.
- **Exceptions are narrow but not perfect:** rules 100011 and 100012 silence the agent's scan (Section 11), but 100012 cannot see who started the 32-bit `net.exe`, and level 0 events are invisible in the dashboard.
- **Level 8 is arbitrary**, chosen for this lab.
- **Duplicate alerts** in the dashboard need a root cause. Counting `rule.firedtimes` is more reliable than counting rows.
- **Sysmon** is planned. It records process creation in more detail (hashes, parent command line) than 4688.

## 14. Lab notes (reliability)

- The Wazuh manager failed to start twice during this investigation (`Result: timeout`). On 22 Dec the cause was a leftover lock folder, `/var/ossec/var/start-script-lock`, holding a `pid` file (`874`) for a process that was no longer running. After confirming no Wazuh daemons were running, removing the folder let the manager start. Why the lock is left behind is still unknown.
- The first Dec 22 failure showed the journal stopping after `modulesd` loaded its modules, then systemd logging "start operation timed out" after about 47 seconds.
- **Start timeout.** The service file sets `TimeoutSec=45`. On 24 Dec a good start took 39 seconds (systemd began at 05:36:36 and reported started at 05:37:15), so there was only about 6 seconds of margin. The indexer, which the manager does not wait for (`After=` does not list `wazuh-indexer.service`), took about 2 minutes to accept connections. On 24 Dec I added a systemd override, `/etc/systemd/system/wazuh-manager.service.d/override.conf`, with `TimeoutStartSec=300`. This is a hypothesis under test, not a confirmed fix. Since the change the manager has started `active` on three boots. It can be undone with `sudo systemctl revert wazuh-manager`.
- **Half-started state.** On 23 Dec the manager showed `failed` while `authd`, `db`, `execd` and `analysisd` were still running and the lock folder was new (created that morning), so I did not delete it. This is different from the earlier stale-lock case.
- **Disk use.** About 6 GB of the 20 GB used is one file under `/var/ossec/queue/vd_updater/tmp/contents`, the vulnerability detection feed, which Wazuh rewrites after each boot. It is not a leak and needs no cleanup.
- After a boot, the dashboard briefly showed "no API" until the Wazuh API finished starting. A refresh a few minutes later fixed it.

## 15. Commands used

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

## 16. Not captured

Screenshots that were not taken, and are described in words above: the 360 Total Security pop-up, the first Wazuh dashboard view (2,934 hits over 24 hours), the manager failure output, the 24 Dec 360 pop-up for `SysWOW64\net1.exe`, and the Wazuh event detail for the agent's `net user` (it was read in the dashboard but not saved as an image).

# Investigation 2: File Integrity Monitoring (FIM)

## Summary

I configured the Wazuh agent on my Windows laptop to watch a test folder in real time, then added, modified and deleted a file in it. Wazuh raised one alert for each change: rule **554** (file added, level 5), rule **550** (integrity checksum changed, level 7) and rule **553** (file deleted, level 7).

## Environment

| Component | Details |
|---|---|
| Monitored endpoint | Windows 11 laptop, hostname `navya21`, Wazuh agent installed |
| Wazuh server | Ubuntu Server 24.04 VM, `192.168.56.10` (all-in-one: manager, indexer, dashboard) |
| Wazuh version | 4.14 |
| Watched folder | `C:\FIM-Test` |

## Step 1: Create the test folder and back up the agent settings

I created the folder and made a copy of the agent's settings file before editing it, so I could undo a mistake. This was done in PowerShell opened as Administrator.

```powershell
mkdir C:\FIM-Test
Copy-Item "C:\Program Files (x86)\ossec-agent\ossec.conf" "C:\Program Files (x86)\ossec-agent\ossec.conf.bak"
dir "C:\Program Files (x86)\ossec-agent\ossec.conf*"
```

![Test folder created and settings backed up](05-Screenshots/Investigation2/fim-setup-folder-and-backup.png)

## Step 2: Tell the agent to watch the folder

In `ossec.conf`, inside the `<syscheck>` section (the File Integrity Monitoring block), I added one line:

```xml
<directories realtime="yes" check_all="yes" report_changes="yes">C:\FIM-Test</directories>
```

| Attribute | Meaning |
|---|---|
| `realtime="yes"` | Report changes immediately, not on the default 12-hour schedule |
| `check_all="yes"` | Track size, permissions, owner and file hashes |
| `report_changes="yes"` | Record what changed inside text files |

![The new line in ossec.conf](05-Screenshots/Investigation2/fim-config-line.png)

I checked the line was saved and restarted the agent so it would read the new setting:

```powershell
Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.conf" -Pattern "FIM-Test"
NET STOP Wazuh
NET START Wazuh
```

![Setting saved and agent restarted](05-Screenshots/Investigation2/fim-config-saved-and-restarted.png)

## Step 3: Make three changes to a file

I added, modified and deleted a file in the watched folder, with about 30 seconds between each step:

```powershell
Set-Content C:\FIM-Test\notes2.txt "first version"
Add-Content C:\FIM-Test\notes2.txt "this line was added later"
Remove-Item C:\FIM-Test\notes2.txt
```

![The three commands in PowerShell](05-Screenshots/Investigation2/fim-test-commands.png)

## Step 4: Find the alerts in Wazuh

In Wazuh Discover (last 24 hours) I searched for real-time file integrity alerts from my laptop:

```
rule.groups: syscheck and agent.name: navya21 and syscheck.mode: realtime
```

I added the columns `syscheck.path`, `rule.id`, `rule.level` and `rule.description`.

![Wazuh file integrity alerts](05-Screenshots/Investigation2/fim-alerts-table.png)

| Time (Dec 18) | File | Rule | Level | Description |
|---|---|---|---|---|
| 11:05:07 | `c:\fim-test\notes2.txt` | 554 | 5 | File added to the system |
| 11:05:13 | `c:\fim-test\notes2.txt` | 550 | 7 | Integrity checksum changed |
| 11:05:54 | `c:\fim-test\notes2.txt` | 553 | 7 | File deleted |

The paths are shown in lowercase, which is normal for Windows paths in Wazuh.

## Step 5: Look inside the modified-file alert

I opened the rule 550 alert to see what Wazuh recorded about the change.

![Details of the modified-file alert](05-Screenshots/Investigation2/fim-modified-details.png)

| Field | Value | Meaning |
|---|---|---|
| `syscheck.event` | modified | The type of change |
| `syscheck.mode` | realtime | Reported immediately |
| `syscheck.diff` | `> this line was added later` | The line I added, which Wazuh recorded because of `report_changes="yes"` |
| `syscheck.md5_before` | a74dd868996f68c9ddda35445f431669 | File fingerprint before the change |
| `syscheck.md5_after` | c51a18ad430e0d8703600ca9677112a9 | File fingerprint after the change |
| `syscheck.sha1_before` / `sha1_after` | different values | Same result with a second hash type |
| `syscheck.mtime_before` / `mtime_after` | 11:05:07 / 11:05:12 | Last-modified time before and after |
| `syscheck.size_after` | 42 | File size in bytes after the change |

The hash values before and after are different, so the file content changed. The `diff` field shows exactly what was added.

## MITRE ATT&CK

| Rule | Event | MITRE ID | Technique | Tactic |
|---|---|---|---|---|
| 554 | File added | none shown in my alert | none | none |
| 550 | File modified | T1565.001 | Stored Data Manipulation | Impact |
| 553 | File deleted | T1070.004, T1485 | File Deletion, Data Destruction | Defense Evasion, Impact |

![Rule 550 alert, MITRE fields](05-Screenshots/Investigation2/fim-rule-550-mitre.png)

![Rule 553 alert, MITRE fields](05-Screenshots/Investigation2/fim-rule-553-mitre.png)

![Rule 554 alert, no MITRE fields](05-Screenshots/Investigation2/fim-rule-554-details.png)

The file-added alert (rule 554) had no `rule.mitre` fields in my alert, so I am not assigning it a technique.

## Findings

- Wazuh detected all three changes (add, modify, delete) in real time, each as a separate alert.
- Adding a file was rated level 5, and modifying or deleting it was rated level 7.
- The modify and delete alerts map to MITRE ATT&CK techniques (T1565.001 Stored Data Manipulation, and T1070.004 File Deletion with T1485 Data Destruction). The add alert had no mapping.
- The agent also ran a **scheduled** scan of the Windows registry when it first connected, which produced 240 alerts with `syscheck.mode: scheduled`. This is different from the `realtime` alerts for my watched folder.
- An earlier test run on Dec 17 produced the same three event types, but the modified and deleted events each appeared **twice** with identical timestamps. I did not investigate why. The Dec 18 run, with one alert per change, is the clean evidence.

## Issues encountered

| Problem | What I saw | Resolution |
|---|---|---|
| Typo in a command | `FIM_Test` with an underscore instead of `FIM-Test` gave "Could not find a part of the path" | Corrected the folder name |
| Wazuh manager failed to start (Dec 16) | `Active: failed (Result: timeout)`, then "Another instance is locking this process" | A stale lock folder (`/var/ossec/var/start-script-lock`) was left behind. I confirmed no Wazuh process was running, removed it, and started the manager |
| Dashboard showed "API is down" / "No API available" (Dec 17) | The manager status showed `modulesd` not running, and the API log said "Some Wazuh daemons are not ready yet" | A clean VM shutdown and start fixed it. I did not find the root cause |

## Limitations

- One test machine, and I made the changes myself as an administrator. This is not a simulated attack.
- I did not check which user or process made each change.
- I only tested one file in one folder. I did not test changes to permissions or to existing system files.
- The duplicate alerts on Dec 17 and the manager start-up failures are unexplained.

## Next steps

1. Investigate suspicious process activity on the Windows endpoint.
2. Repeat the file tests on a sensitive location, such as a startup folder, and note how Wazuh rates it.
3. Find out why the manager's `modulesd` sometimes fails to start on this VM.

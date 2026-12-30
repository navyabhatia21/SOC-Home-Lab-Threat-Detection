# Lab Setup

Setup notes for the Wazuh SOC home lab: Ubuntu server, networking, Wazuh installation and the Windows agent.
# Command Reference: Wazuh SOC Home Lab (Phases 1-6)

Every command used so far, with the meaning of each part and why it was needed.
Place this file at `docs/command-reference.md` in the repository.

> Notation: `#` lines are comments. Commands starting with `PS>` run in Windows PowerShell. All others run on the Ubuntu VM (over SSH).

---

## 1. Key concepts

| Term | Meaning | Why it matters in this lab |
|---|---|---|
| **SIEM** | Security Information and Event Management. Collects logs from many systems, correlates them and raises alerts. | Wazuh is the SIEM. A SOC analyst works in one all day. |
| **Wazuh manager** | Server component that receives agent data and applies detection rules. | Generates the alerts. |
| **Wazuh indexer** | Database (OpenSearch-based) that stores and searches events. | Lets you search alerts over time. |
| **Wazuh dashboard** | Web interface to view alerts. | Where investigations happen. |
| **Wazuh agent** | Small program on a monitored machine that sends logs to the manager. | Installed on Windows 11 in Phase 5. |
| **NAT adapter** | VirtualBox gives the VM internet access through the host. The VM is not reachable from outside. | `enp0s3`, IP `10.0.2.15`. |
| **Host-Only adapter** | A private network between the host and VMs only. No internet. | `enp0s8`, IP `192.168.56.10`. Browser and agents use this. |
| **DHCP** | Protocol that hands out IP addresses automatically. Addresses may change. | Used by default on both adapters. |
| **Static IP** | A fixed address you set manually. | Needed so agents always find the manager. |
| **CIDR `/24`** | Shows the size of the network. `/24` = first 24 bits are the network = 255.255.255.0, 254 usable addresses. | `192.168.56.10/24` |
| **LVM** | Logical Volume Manager. Disk space is pooled (physical volume, volume group) and carved into resizable logical volumes. | Why the disk could be extended without repartitioning. |
| **Snapshot** | A saved point-in-time state of a VM you can restore. | Safety net before risky steps. |
| **Self-signed certificate** | A certificate the server made for itself, not issued by a public authority. | Why the browser shows "Your connection is not private". |
| **NTP** | Network Time Protocol. Keeps the clock accurate. | Logs from different machines must share the same time to correlate events. |
| **UTC** | Coordinated Universal Time. | SOC teams normally store and compare logs in UTC. |
| Event ID 4688 | Windows Security event "A new process has been created". | The data source for Investigation 3. |
| Audit policy | Windows setting that decides which actions are written to the Security log. | 4688 is off until it is enabled. |
| Parent process | The program that started another program. | Lets you build a chain such as powershell.exe, then net.exe, then net1.exe. |
| Process ID (PID) | A number Windows gives each running process. Shown in hex (0x1120). | Matching a child's parent ID to a parent's own ID links events together. |
| MITRE ATT&CK | A public catalogue of attacker tactics and techniques, each with an ID. | T1087.001 = Account Discovery: Local Account. |
| Detection gap | Activity that is logged but does not raise an alert. | Investigation 3 found one and fixed it with a custom rule. |
| False positive | A harmless action that a tool flags as malicious. | 360 Total Security blocked `net user`. |
| DQL | Dashboard Query Language, the search syntax in the Wazuh dashboard. | Used to search events, e.g. `rule.id: 100010`. |
| Rule level | Severity from 0 to 15 that Wazuh gives each rule. | Rule 67027 is level 3 (routine), custom rule 100010 is level 8. |
---

## 2. Networking and connectivity

### `ping -c 4 google.com`
| Part | Meaning |
|---|---|
| `ping` | Sends small test packets (ICMP echo) to check reachability and delay. |
| `-c 4` | Count: send exactly 4 packets, then stop. Without it, Linux pings forever. |
| `google.com` | Target. A successful reply also proves DNS works. |

**Use:** confirmed the VM has internet through the NAT adapter.

### `ip -br a`
| Part | Meaning |
|---|---|
| `ip` | Modern tool to view and configure networking. |
| `-br` | Brief: one short line per interface. |
| `a` | Short for `address`. Show IP addresses. |

**Reading the output:**
- `lo` = loopback (127.0.0.1), the machine talking to itself.
- `enp0s3`: `en` = Ethernet, `p0` = PCI bus 0, `s3` = slot 3. This is adapter 1 (NAT).
- `enp0s8` = slot 8, adapter 2 (Host-Only).
- `UP` = interface active.

### `ssh soc@192.168.56.10`
| Part | Meaning |
|---|---|
| `ssh` | Secure Shell. Encrypted remote terminal. |
| `soc` | Username on the VM. |
| `@` | Separator: "user at host". |
| `192.168.56.10` | The VM's Host-Only IP. |

**Use:** control the VM from Windows, with copy and paste. "Connection closed" right after the password prompt can happen when the VM is stalled.

### `Test-NetConnection 192.168.56.10 -Port 1514` (PowerShell, troubleshooting)
Checks whether a TCP port is open from Windows. Port **1514** is where Wazuh agents send events. Port **1515** is used for agent enrollment.

---

## 3. Static IP configuration (netplan)

### `ls /etc/netplan/`
`ls` lists files. `/etc/netplan/` is the folder where Ubuntu keeps network configuration files (YAML).

### `sudo cat /etc/netplan/50-cloud-init.yaml`
| Part | Meaning |
|---|---|
| `sudo` | Run as administrator (superuser do). |
| `cat` | Print a file's contents to the screen. |

### `sudo nano /etc/netplan/60-hostonly-static.yaml`
`nano` is a simple terminal text editor. Saving: **Ctrl+O**, **Enter**, then exit **Ctrl+X**. Files in netplan are applied in alphabetical order, so `60-` overrides `50-` for matching settings. A separate file was used because cloud-init can overwrite `50-cloud-init.yaml`.

### The YAML file
```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      addresses:
        - 192.168.56.10/24
```
| Key | Meaning |
|---|---|
| `network:` | Top-level block. |
| `version: 2` | Netplan configuration format version. |
| `ethernets:` | Settings for wired-type interfaces (VirtualBox adapters count). |
| `enp0s8:` | The interface being configured. |
| `dhcp4: false` | Turn off automatic IPv4 addressing. |
| `addresses:` | List of fixed addresses. |
| `- 192.168.56.10/24` | The static IP with its network size. |

YAML uses **spaces for indentation (never tabs)**. One wrong space breaks the file.

### `sudo chmod 600 /etc/netplan/60-hostonly-static.yaml`
| Part | Meaning |
|---|---|
| `chmod` | Change mode (file permissions). |
| `600` | Three digits for owner / group / others. `6` = read(4)+write(2). `0` = nothing. So only the owner can read and write. |

Netplan warns if config files are readable by other users.

### `sudo netplan try`
Applies the config for **120 seconds** and **rolls back automatically** unless you press Enter to accept. It protects you from locking yourself out with a bad network change.

---

## 4. System maintenance

| Command | Meaning |
|---|---|
| `sudo apt update` | Refresh the list of available package versions. Installs nothing. |
| `sudo apt upgrade -y` | Install available updates. `-y` answers "yes" automatically. |
| `sudo reboot` | Restart the machine. |
| `sudo poweroff` | Shut the machine down cleanly. |
| `timedatectl` | Show time, time zone and whether the clock is synchronised (`System clock synchronized: yes`, `NTP service: active`). |
| `df -h /` | `df` = disk free. `-h` = human-readable sizes (G, M). `/` = the root filesystem. |

`apt` is Ubuntu's package manager (Advanced Package Tool).

---

## 5. Extending the disk (LVM)

### `sudo lvextend -l +100%FREE -r /dev/ubuntu-vg/ubuntu-lv`
| Part | Meaning |
|---|---|
| `lvextend` | Grow a logical volume. |
| `-l` | Specify the size in extents (LVM allocation units) rather than GB. |
| `+100%FREE` | Add 100% of the remaining free space in the volume group. |
| `-r` | Also resize the filesystem (runs `resize2fs`) so the extra space is usable. |
| `/dev/ubuntu-vg/ubuntu-lv` | The logical volume. `ubuntu-vg` = volume group, `ubuntu-lv` = logical volume. |

**Result:** root volume grew from about 28 GB to 57 GB. The installer's default layout left half the disk unused.

---

## 6. Installing Wazuh

### `curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a`
| Part | Meaning |
|---|---|
| `curl` | Download from a URL. |
| `-s` | Silent: no progress bar. |
| `-O` | Save using the remote file name. |
| `https://packages.wazuh.com/4.14/...` | Official Wazuh server, release branch 4.14. |
| `&&` | Run the next command **only if** the first succeeded. |
| `sudo bash` | Run the script with the bash shell as administrator. |
| `./wazuh-install.sh` | The script in the **current** folder (`./` = here). |
| `-a` | All-in-one: installs manager, indexer and dashboard on one machine. |

**Source:** Wazuh official quickstart (documentation.wazuh.com/current/quickstart.html).

### Retrieve generated passwords
```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```
| Part | Meaning |
|---|---|
| `tar` | Archive tool. |
| `-O` | Write extracted content to the screen (standard output) instead of making a file. |
| `-x` | Extract. |
| `-v` | Verbose: show what is being processed. |
| `-f wazuh-install-files.tar` | The archive file to use. |
| `wazuh-install-files/wazuh-passwords.txt` | The one file to pull out. |

> **Security:** never commit passwords, and blur them in screenshots.

---

## 7. Windows agent (PowerShell as Administrator)

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi `
  -OutFile $env:tmp\wazuh-agent; `
msiexec.exe /i $env:tmp\wazuh-agent /q `
  WAZUH_MANAGER='192.168.56.10' WAZUH_AGENT_NAME='Win11-Host'
```
| Part | Meaning |
|---|---|
| `Invoke-WebRequest` | PowerShell's download command. |
| `-Uri` | Address to download from. |
| `-OutFile` | Where to save it. |
| `$env:tmp` | Windows temporary folder (an environment variable). |
| `;` | Separates commands in one line. |
| `msiexec.exe` | Windows Installer program. |
| `/i` | Install. |
| `/q` | Quiet mode, no windows. |
| `WAZUH_MANAGER=` | Installer property: where the agent reports (the Wazuh VM). |
| `WAZUH_AGENT_NAME=` | The name shown in the dashboard. |

```powershell
NET START WazuhSvc
```
`NET START` starts a Windows service. `WazuhSvc` is the Wazuh agent service name.

---

## 8. Git and GitHub

| Command | Meaning |
|---|---|
| `git clone <url>` | Copy a remote repository to your computer. |
| `git status` | Show changed, new and staged files. |
| `git add .` | Stage all changes (`.` = everything here). |
| `git commit -m "message"` | Save a snapshot of staged changes. `-m` = message. |
| `git push` | Upload commits to GitHub. |
| `git pull` | Download new commits from GitHub. |
| `git log --oneline` | Compact history of commits. |

**Commit message style:** short, present tense, specific. Example: `Add static IP configuration for Host-Only adapter`.

---

## 9. Troubleshooting log

| Problem | Cause | Fix |
|---|---|---|
| `chmod: cannot access ... .yml` | File was `.yaml`, typed `.yml`. | Use Tab to autocomplete filenames. |
| `chmod: missing operand` | No space between `600` and the path. | Add the space. |
| `timedatectl` not recognised in PowerShell | Ran a Linux command in Windows. | Check the prompt: `soc@soc:~$` = VM, `PS C:\>` = Windows. |
| Dashboard "Invalid username or password" | Mistyped long password. | Copy and paste it, click the eye icon to verify. |
| Browser "connection is not private" | Self-signed certificate. | Expected in a lab; proceed after confirming the IP. |
| Kernel `rcu`/`soft lockup` messages | VM briefly stalled (host sleep, snapshot, heavy load). | Keep laptop plugged in and awake. |
| PowerShell window closes when `net user` runs | 360 Total Security (Hacker Defense) flags `net.exe` as a false positive. | Click Allow once on its pop-up. Do not tick "Do not remind me again" and do not turn the product off. |
| `sudo is disabled on this machine` | A Linux command was typed in Windows PowerShell. | Check the prompt: `soc@soc:~$` is the VM, `PS C:\...>` is Windows. Reconnect with `ssh soc@192.168.56.10`. |
| `ls: cannot access '/var/ossec/...': Permission denied` | Wazuh folders are protected. | Put `sudo` in front. |
| `wazuh-manager.service: start operation timed out` | A stale lock folder `/var/ossec/var/start-script-lock` left from an earlier run blocks the start. | Confirm no Wazuh programs run (`ps`), read the `pid` file inside and check that process is gone, remove the folder with `sudo rm -r`, then `sudo systemctl start wazuh-manager`. Root cause of the leftover lock is not known. |
| `rmdir: failed to remove ... Directory not empty` | The lock folder holds a `pid` file. | Look inside with `sudo ls -la` first, then use `rm -r` only after checking. |
| Pasted command name looks cut off (e.g. file ends in `.bak-`) | The end of the line was lost in the paste. | Check with `ls -l` and rename with `mv`. |
| Each Wazuh alert appears twice in the dashboard | Not determined. The `firedtimes` counter and the Windows record number suggest one detection stored twice. | Count with `rule.firedtimes`. |
| Images do not show in a GitHub Markdown file | A folder was uploaded inside the target folder (`Investigation3/Investigation3`), or the relative path is wrong. | Open the folder on GitHub to see the real path, then match the link to it. Paths are case-sensitive. |
| Event Viewer shows only SYSTEM events | The selected row is background activity. | Look for rows where Account Name is your user, or use Find for the program name. |
## 10. Windows auditing (PowerShell as Administrator)

### `PS> auditpol /get /subcategory:"Process Creation"`
| Part | Meaning |
|---|---|
| `auditpol` | Built-in Windows tool for the audit policy. |
| `/get` | Only read the current setting. Changes nothing. |
| `/subcategory:"Process Creation"` | The one audit setting being asked about. Quotes are needed because of the space. |

Result: `No Auditing` means Windows is not writing 4688 events.

### `PS> auditpol /set /subcategory:"Process Creation" /success:enable`
| Part | Meaning |
|---|---|
| `/set` | Change a setting. |
| `/success:enable` | Log an event whenever a process starts successfully. |

Undo with `/success:disable`. Verify by running the `/get` command again; it should say `Success`.

### `PS> reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled`
| Part | Meaning |
|---|---|
| `reg` | Built-in tool for the Windows registry, the database of Windows settings. |
| `query` | Read a value only. |
| `HKLM` | HKEY_LOCAL_MACHINE: settings for the whole computer. |
| `/v ProcessCreationIncludeCmdLine_Enabled` | The single value to look at. |

"Unable to find the specified registry key or value" means the setting has never been turned on.

### `PS> reg add "HKLM\...\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`
| Part | Meaning |
|---|---|
| `add` | Create or change a registry value. This one changes something. |
| `/t REG_DWORD` | Value type: a plain number. |
| `/d 1` | Data: 1 = on. Use 0 to undo. |
| `/f` | Force: do not ask for confirmation. |

Why it was needed: without this, 4688 shows which program ran but not its command line, so `net user` and `net user hacker /add` look the same.

### Event Viewer (not a command)
Windows key, type `Event Viewer`, then Windows Logs, Security, Filter Current Log, type `4688`. Fields to read: Account Name (who), New Process Name (what), Process Command Line (how), Creator Process Name (parent).

---

## 11. Linux commands for checking and recovering services

### `for s in wazuh-manager wazuh-indexer wazuh-dashboard; do echo "$s: $(systemctl is-active $s)"; done`
| Part | Meaning |
|---|---|
| `for s in ...; do ...; done` | Repeat the commands inside for each name in the list; `s` stands for the current name. |
| `echo "..."` | Print text. |
| `$(systemctl is-active $s)` | Run the check and insert its one-word answer. |
| `systemctl is-active` | Prints `active`, `failed` or `inactive`. |

Use: one-line health check of all three Wazuh parts. Without the loop, the three words are unlabelled.

### `sudo systemctl start|restart|status wazuh-manager`
| Part | Meaning |
|---|---|
| `systemctl` | Tool that controls services. |
| `start` | Start a stopped service. |
| `restart` | Stop and start again. Needed after changing a rule file. |
| `status` | Show whether it is running and recent log lines. |

### `sudo journalctl -u wazuh-manager -b --no-pager | tail -n 25`
| Part | Meaning |
|---|---|
| `journalctl` | Reads the system journal that systemd keeps. |
| `-u wazuh-manager` | Only entries for that service. |
| `-b` | Only since the current boot. |
| `--no-pager` | Print everything at once, no scrolling view. |
| `\|` | Pipe (Shift + backslash): send output to the next command. |
| `tail -n 25` | Keep the last 25 lines. |

Use: shows why a service failed. "start operation timed out" means systemd gave up waiting for it to start.

### `uptime -s`
Prints the exact time the system booted (VM clock, UTC). Used to place log lines on a timeline.

### `ps -eo pid,etime,cmd | grep -E "[w]azuh-(analysisd|remoted|modulesd|db|execd|authd)"`
| Part | Meaning |
|---|---|
| `ps -eo pid,etime,cmd` | List every process with its ID, running time and command. |
| `grep -E "..."` | Keep only lines matching any of the names (extended pattern). |
| `[w]azuh` | The brackets stop grep from matching its own line. |

Prints nothing when no manager programs are running.

### `ps -p 874`
Asks whether a process with that ID is running. Only a header line means it is not.

### `sudo ls -ld /var/ossec/var/start-script-lock` and `sudo ls -la <folder>`
| Part | Meaning |
|---|---|
| `ls` | List files. |
| `-l` | Long format with permissions, owner, size and date. |
| `-d` | Show the folder itself, not its contents. |
| `-a` | Include hidden files. |
| `sudo` | Needed for Wazuh's protected folders; without it you get "Permission denied". |

### `sudo cat <file>`
Prints a file to the screen and changes nothing. Used on the lock file's `pid` and on `local_rules.xml`.

### `sudo rmdir <folder>` and `sudo rm -r <folder>`
| Command | Meaning |
|---|---|
| `rmdir` | Remove an empty folder only. It refuses if anything is inside, which makes it the safe first try. |
| `rm -r` | Remove a folder and everything in it. `-r` = recursive. There is no undo and no confirmation, so check the path and the contents first. |

### `sudo cp <source> <copy>` and `sudo mv <old> <new>`
`cp` copies a file (original first, copy second). `mv` moves or renames. Used for backups such as `local_rules.xml.bak-20261222`. Wazuh only loads `.xml` files, so the backup is not read as rules.

### `sudo nano <file>`
Terminal text editor. Ctrl+O then Enter saves. Ctrl+X exits. Ctrl+End jumps to the end of the file. The mouse does not work in nano. A `*` in the title bar means unsaved changes.

### `sudo du -xh / --max-depth=1 2>/dev/null | sort -h | tail -n 12`
| Part | Meaning |
|---|---|
| `du` | Disk usage: adds up folder sizes. |
| `-x` | Stay on one filesystem; skips virtual folders such as /proc. |
| `-h` | Human-readable sizes. |
| `/` | Where to start counting. |
| `--max-depth=1` | Only the folders directly under `/`. |
| `2>/dev/null` | Throw away error messages. |
| `sort -h` | Sort by size, smallest to largest. |
| `tail -n 12` | Keep the 12 biggest. |

Use: find what fills the disk. Repeat with `/var` instead of `/` to go one level deeper.
---

## 12. Wazuh commands

### `sudo /var/ossec/bin/agent_control -l`
| Part | Meaning |
|---|---|
| `/var/ossec/bin/agent_control` | Wazuh tool that manages agents. Full path needed because it is not in the normal command path. |
| `-l` | List all registered agents and their status (`Active`, `Disconnected`). |

### `sudo /var/ossec/bin/wazuh-analysisd -t`
| Part | Meaning |
|---|---|
| `wazuh-analysisd` | The Wazuh program that loads the rules and decides alerts. |
| `-t` | Test only: load the rules, report errors, exit. Runs nothing. |

Use: always run before restarting the manager after editing a rule. A line containing `ERROR` or `CRITICAL` means do not restart. An `INFO` line only is a pass.

### `sudo tail -n 30 /var/ossec/logs/ossec.log`
Shows the last 30 lines of Wazuh's main log, which records why a component stalled.

### Custom rule 100010 (in `/var/ossec/etc/rules/local_rules.xml`)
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
| Part | Meaning |
|---|---|
| `id="100010"` | Custom IDs must be in the range 100000 to 120000. |
| `level="8"` | Severity. 67027 is level 3, so 8 stands out. A lab choice. |
| `if_sid` | Only evaluate events already matched by that rule (67027 = "A process was created"). |
| `field ... type="pcre2"` | Match a field against a regular expression. `(?i)` ignores case. |
| `\\net1?\.exe$` | `net.exe` or `net1.exe` at the end of the path. |
| `\buser\b` | The whole word `user` in the command line. |
| `mitre` / `id` | Tags the alert with a MITRE ATT&CK technique. |

In rules, fields have no `data.` prefix. The dashboard shows `data.win.eventdata.commandLine` for what the rule calls `win.eventdata.commandLine`.

---

## 13. Wazuh dashboard searches (Threat Hunting, Events tab)

| Search | Finds |
|---|---|
| `data.win.system.eventID: 4688` | All process-creation events. |
| `data.win.system.eventID: 4688 and data.win.eventdata.commandLine: *net*` | Events whose command line contains

## 14. Sysmon and agent configuration (Windows, PowerShell as Administrator)

### `PS> Get-Service -Name Sysmon*`
| Part | Meaning |
|---|---|
| `Get-Service` | Lists Windows services (background programs). |
| `-Name` | The next word is the name to look for. |
| `Sysmon*` | The `*` is a wildcard for "anything after", so it matches `Sysmon` and `Sysmon64`. |

Prints nothing when no Sysmon service exists. Used before installing, because the built-in Sysmon in Windows 11 cannot run next to the standalone version.

### `PS> .\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml`
| Part | Meaning |
|---|---|
| `.\` | "In the current folder". PowerShell will not run a program from the folder you are in unless you say so. |
| `Sysmon64.exe` | The 64-bit Sysmon program. |
| `-accepteula` | Accepts Microsoft's licence agreement. |
| `-i` | Install as a service and load the driver. |
| `.\sysmonconfig-export.xml` | The configuration file that says what to record. |

Undo with `.\Sysmon64.exe -u` (`-u` = uninstall).

### `PS> Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3`
| Part | Meaning |
|---|---|
| `Get-WinEvent` | Reads Windows event logs. |
| `-LogName` | Which log to read: Sysmon's own. |
| `-MaxEvents 3` | Show only the newest 3 events. |

### `PS> Copy-Item "<original>" "<copy>"`
Copies a file (original first, copy second). Used to back up `ossec.conf` before editing it. Putting the backup over the original with `-Force` is the restore, and should only be done if the agent will not start.

### `PS> dir "C:\Program Files (x86)\ossec-agent\ossec.conf*"`
| Part | Meaning |
|---|---|
| `dir` | Lists files. |
| the quoted path | In quotes because it contains spaces. |
| `*` | Wildcard: matches `ossec.conf` and any backups. |

Comparing the `Length` column shows whether a file was changed.

### `PS> Restart-Service -Name WazuhSvc`
Stops a Windows service and starts it again, so the agent re-reads its settings. `WazuhSvc` is the agent's service name. It can also restart the agent's security scan.

### The agent setting that reads the Sysmon log
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
| Part | Meaning |
|---|---|
| `<localfile>` | "Read this log source". |
| `<location>` | Which log: Sysmon's. |
| `<log_format>eventchannel</log_format>` | It is a Windows event log, not a text file. |

Placed above `</ossec_config>` in `ossec.conf`, edited in Notepad opened as Administrator.

### Reading Sysmon events from PowerShell
```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=11; StartTime=(Get-Date).AddHours(-3)} | Where-Object { $_.Message -like '*PSScriptPolicyTest*' } | Select-Object TimeCreated
```
| Part | Meaning |
|---|---|
| `-FilterHashtable @{...}` | Filters as pairs of names and values. |
| `Id=11` | Sysmon event 11 (file created). Event 1 is process created and 22 is a DNS query. |
| `StartTime=(Get-Date).AddHours(-3)` | Only the last 3 hours. |
| `Where-Object { ... -like '*text*' }` | Keeps events whose text contains that word. |
| `Select-Object TimeCreated` | Shows only the time of each match. |

## 14. Sysmon and agent configuration (Windows, PowerShell as Administrator)

### `PS> Get-Service -Name Sysmon*`
| Part | Meaning |
|---|---|
| `Get-Service` | Lists Windows services (background programs). |
| `-Name` | The next word is the name to look for. |
| `Sysmon*` | The `*` is a wildcard for "anything after", so it matches `Sysmon` and `Sysmon64`. |

Prints nothing when no Sysmon service exists. Used before installing, because the built-in Sysmon in Windows 11 cannot run next to the standalone version.

### `PS> .\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml`
| Part | Meaning |
|---|---|
| `.\` | "In the current folder". PowerShell will not run a program from the folder you are in unless you say so. |
| `Sysmon64.exe` | The 64-bit Sysmon program. |
| `-accepteula` | Accepts Microsoft's licence agreement. |
| `-i` | Install as a service and load the driver. |
| `.\sysmonconfig-export.xml` | The configuration file that says what to record. |

Undo with `.\Sysmon64.exe -u` (`-u` = uninstall).

### `PS> Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3`
| Part | Meaning |
|---|---|
| `Get-WinEvent` | Reads Windows event logs. |
| `-LogName` | Which log to read: Sysmon's own. |
| `-MaxEvents 3` | Show only the newest 3 events. |

### `PS> Copy-Item "<original>" "<copy>"`
Copies a file (original first, copy second). Used to back up `ossec.conf` before editing it. Putting the backup over the original with `-Force` is the restore, and should only be done if the agent will not start.

### `PS> dir "C:\Program Files (x86)\ossec-agent\ossec.conf*"`
| Part | Meaning |
|---|---|
| `dir` | Lists files. |
| the quoted path | In quotes because it contains spaces. |
| `*` | Wildcard: matches `ossec.conf` and any backups. |

Comparing the `Length` column shows whether a file was changed.

### `PS> Restart-Service -Name WazuhSvc`
Stops a Windows service and starts it again, so the agent re-reads its settings. `WazuhSvc` is the agent's service name. It can also restart the agent's security scan.

### The agent setting that reads the Sysmon log
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
| Part | Meaning |
|---|---|
| `<localfile>` | "Read this log source". |
| `<location>` | Which log: Sysmon's. |
| `<log_format>eventchannel</log_format>` | It is a Windows event log, not a text file. |

Placed above `</ossec_config>` in `ossec.conf`, edited in Notepad opened as Administrator.

### Reading Sysmon events from PowerShell
```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=11; StartTime=(Get-Date).AddHours(-3)} | Where-Object { $_.Message -like '*PSScriptPolicyTest*' } | Select-Object TimeCreated
```
| Part | Meaning |
|---|---|
| `-FilterHashtable @{...}` | Filters as pairs of names and values. |
| `Id=11` | Sysmon event 11 (file created). Event 1 is process created and 22 is a DNS query. |
| `StartTime=(Get-Date).AddHours(-3)` | Only the last 3 hours. |
| `Where-Object { ... -like '*text*' }` | Keeps events whose text contains that word. |
| `Select-Object TimeCreated` | Shows only the time of each match. |

## 14. Sysmon and agent configuration (Windows, PowerShell as Administrator)

### `PS> Get-Service -Name Sysmon*`
| Part | Meaning |
|---|---|
| `Get-Service` | Lists Windows services (background programs). |
| `-Name` | The next word is the name to look for. |
| `Sysmon*` | The `*` is a wildcard for "anything after", so it matches `Sysmon` and `Sysmon64`. |

Prints nothing when no Sysmon service exists. Used before installing, because the built-in Sysmon in Windows 11 cannot run next to the standalone version.

### `PS> .\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml`
| Part | Meaning |
|---|---|
| `.\` | "In the current folder". PowerShell will not run a program from the folder you are in unless you say so. |
| `Sysmon64.exe` | The 64-bit Sysmon program. |
| `-accepteula` | Accepts Microsoft's licence agreement. |
| `-i` | Install as a service and load the driver. |
| `.\sysmonconfig-export.xml` | The configuration file that says what to record. |

Undo with `.\Sysmon64.exe -u` (`-u` = uninstall).

### `PS> Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3`
| Part | Meaning |
|---|---|
| `Get-WinEvent` | Reads Windows event logs. |
| `-LogName` | Which log to read: Sysmon's own. |
| `-MaxEvents 3` | Show only the newest 3 events. |

### `PS> Copy-Item "<original>" "<copy>"`
Copies a file (original first, copy second). Used to back up `ossec.conf` before editing it. Putting the backup over the original with `-Force` is the restore, and should only be done if the agent will not start.

### `PS> dir "C:\Program Files (x86)\ossec-agent\ossec.conf*"`
| Part | Meaning |
|---|---|
| `dir` | Lists files. |
| the quoted path | In quotes because it contains spaces. |
| `*` | Wildcard: matches `ossec.conf` and any backups. |

Comparing the `Length` column shows whether a file was changed.

### `PS> Restart-Service -Name WazuhSvc`
Stops a Windows service and starts it again, so the agent re-reads its settings. `WazuhSvc` is the agent's service name. It can also restart the agent's security scan.

### The agent setting that reads the Sysmon log
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
| Part | Meaning |
|---|---|
| `<localfile>` | "Read this log source". |
| `<location>` | Which log: Sysmon's. |
| `<log_format>eventchannel</log_format>` | It is a Windows event log, not a text file. |

Placed above `</ossec_config>` in `ossec.conf`, edited in Notepad opened as Administrator.

### Reading Sysmon events from PowerShell
```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=11; StartTime=(Get-Date).AddHours(-3)} | Where-Object { $_.Message -like '*PSScriptPolicyTest*' } | Select-Object TimeCreated
```
| Part | Meaning |
|---|---|
| `-FilterHashtable @{...}` | Filters as pairs of names and values. |
| `Id=11` | Sysmon event 11 (file created). Event 1 is process created and 22 is a DNS query. |
| `StartTime=(Get-Date).AddHours(-3)` | Only the last 3 hours. |
| `Where-Object { ... -like '*text*' }` | Keeps events whose text contains that word. |
| `Select-Object TimeCreated` | Shows only the time of each match. |

## 14. Sysmon and agent configuration (Windows, PowerShell as Administrator)

### `PS> Get-Service -Name Sysmon*`
| Part | Meaning |
|---|---|
| `Get-Service` | Lists Windows services (background programs). |
| `-Name` | The next word is the name to look for. |
| `Sysmon*` | The `*` is a wildcard for "anything after", so it matches `Sysmon` and `Sysmon64`. |

Prints nothing when no Sysmon service exists. Used before installing, because the built-in Sysmon in Windows 11 cannot run next to the standalone version.

### `PS> .\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml`
| Part | Meaning |
|---|---|
| `.\` | "In the current folder". PowerShell will not run a program from the folder you are in unless you say so. |
| `Sysmon64.exe` | The 64-bit Sysmon program. |
| `-accepteula` | Accepts Microsoft's licence agreement. |
| `-i` | Install as a service and load the driver. |
| `.\sysmonconfig-export.xml` | The configuration file that says what to record. |

Undo with `.\Sysmon64.exe -u` (`-u` = uninstall).

### `PS> Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3`
| Part | Meaning |
|---|---|
| `Get-WinEvent` | Reads Windows event logs. |
| `-LogName` | Which log to read: Sysmon's own. |
| `-MaxEvents 3` | Show only the newest 3 events. |

### `PS> Copy-Item "<original>" "<copy>"`
Copies a file (original first, copy second). Used to back up `ossec.conf` before editing it. Putting the backup over the original with `-Force` is the restore, and should only be done if the agent will not start.

### `PS> dir "C:\Program Files (x86)\ossec-agent\ossec.conf*"`
| Part | Meaning |
|---|---|
| `dir` | Lists files. |
| the quoted path | In quotes because it contains spaces. |
| `*` | Wildcard: matches `ossec.conf` and any backups. |

Comparing the `Length` column shows whether a file was changed.

### `PS> Restart-Service -Name WazuhSvc`
Stops a Windows service and starts it again, so the agent re-reads its settings. `WazuhSvc` is the agent's service name. It can also restart the agent's security scan.

### The agent setting that reads the Sysmon log
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
| Part | Meaning |
|---|---|
| `<localfile>` | "Read this log source". |
| `<location>` | Which log: Sysmon's. |
| `<log_format>eventchannel</log_format>` | It is a Windows event log, not a text file. |

Placed above `</ossec_config>` in `ossec.conf`, edited in Notepad opened as Administrator.

### Reading Sysmon events from PowerShell
```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=11; StartTime=(Get-Date).AddHours(-3)} | Where-Object { $_.Message -like '*PSScriptPolicyTest*' } | Select-Object TimeCreated
```
| Part | Meaning |
|---|---|
| `-FilterHashtable @{...}` | Filters as pairs of names and values. |
| `Id=11` | Sysmon event 11 (file created). Event 1 is process created and 22 is a DNS query. |
| `StartTime=(Get-Date).AddHours(-3)` | Only the last 3 hours. |
| `Where-Object { ... -like '*text*' }` | Keeps events whose text contains that word. |
| `Select-Object TimeCreated` | Shows only the time of each match. |

## 14. Sysmon and agent configuration (Windows, PowerShell as Administrator)

### `PS> Get-Service -Name Sysmon*`
| Part | Meaning |
|---|---|
| `Get-Service` | Lists Windows services (background programs). |
| `-Name` | The next word is the name to look for. |
| `Sysmon*` | The `*` is a wildcard for "anything after", so it matches `Sysmon` and `Sysmon64`. |

Prints nothing when no Sysmon service exists. Used before installing, because the built-in Sysmon in Windows 11 cannot run next to the standalone version.

### `PS> .\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml`
| Part | Meaning |
|---|---|
| `.\` | "In the current folder". PowerShell will not run a program from the folder you are in unless you say so. |
| `Sysmon64.exe` | The 64-bit Sysmon program. |
| `-accepteula` | Accepts Microsoft's licence agreement. |
| `-i` | Install as a service and load the driver. |
| `.\sysmonconfig-export.xml` | The configuration file that says what to record. |

Undo with `.\Sysmon64.exe -u` (`-u` = uninstall).

### `PS> Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3`
| Part | Meaning |
|---|---|
| `Get-WinEvent` | Reads Windows event logs. |
| `-LogName` | Which log to read: Sysmon's own. |
| `-MaxEvents 3` | Show only the newest 3 events. |

### `PS> Copy-Item "<original>" "<copy>"`
Copies a file (original first, copy second). Used to back up `ossec.conf` before editing it. Putting the backup over the original with `-Force` is the restore, and should only be done if the agent will not start.

### `PS> dir "C:\Program Files (x86)\ossec-agent\ossec.conf*"`
| Part | Meaning |
|---|---|
| `dir` | Lists files. |
| the quoted path | In quotes because it contains spaces. |
| `*` | Wildcard: matches `ossec.conf` and any backups. |

Comparing the `Length` column shows whether a file was changed.

### `PS> Restart-Service -Name WazuhSvc`
Stops a Windows service and starts it again, so the agent re-reads its settings. `WazuhSvc` is the agent's service name. It can also restart the agent's security scan.

### The agent setting that reads the Sysmon log
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
| Part | Meaning |
|---|---|
| `<localfile>` | "Read this log source". |
| `<location>` | Which log: Sysmon's. |
| `<log_format>eventchannel</log_format>` | It is a Windows event log, not a text file. |

Placed above `</ossec_config>` in `ossec.conf`, edited in Notepad opened as Administrator.

### Reading Sysmon events from PowerShell
```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=11; StartTime=(Get-Date).AddHours(-3)} | Where-Object { $_.Message -like '*PSScriptPolicyTest*' } | Select-Object TimeCreated
```
| Part | Meaning |
|---|---|
| `-FilterHashtable @{...}` | Filters as pairs of names and values. |
| `Id=11` | Sysmon event 11 (file created). Event 1 is process created and 22 is a DNS query. |
| `StartTime=(Get-Date).AddHours(-3)` | Only the last 3 hours. |
| `Where-Object { ... -like '*text*' }` | Keeps events whose text contains that word. |
| `Select-Object TimeCreated` | Shows only the time of each match. |

### Wazuh searches for Sysmon
| Search | Finds |
|---|---|
| `data.win.system.providerName: "Microsoft-Windows-Sysmon"` | All events written by Sysmon. |
| `data.win.eventdata.targetFilename: *__PSScriptPolicyTest*` | Events about a PowerShell script-policy test file. |

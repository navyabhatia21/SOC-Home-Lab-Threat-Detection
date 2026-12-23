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

# SOC Home Lab: Threat Detection with Wazuh

A hands-on SOC analyst home lab. I built a self-hosted Wazuh SIEM, connected a Windows 11 endpoint to it, generated test activity, and investigated the alerts. Each investigation is documented with the commands I ran, screenshots, the detection rules that fired and the MITRE ATT&CK mapping.

## Goal

Practise the daily work of a SOC analyst: collecting logs, reading alerts, understanding why a rule fired, mapping activity to attacker techniques, closing detection gaps with custom rules, and writing up findings.

## Lab architecture

```text
Windows 11 laptop (host)                   VirtualBox VM: Wazuh-SOCLab
------------------------                   ---------------------------------------
Wazuh agent (navya21)   --- port 1514 -->  Ubuntu Server 24.04
192.168.56.1                               Wazuh manager + indexer + dashboard
Browser                 --- HTTPS ------>  192.168.56.10 (Host-Only network)
                                           10.0.2.15 (NAT network, internet access)
```

## Tools

| Tool | Use |
|---|---|
| Wazuh 4.14 (all-in-one) | SIEM: manager, indexer, dashboard |
| Ubuntu Server 24.04 LTS | Wazuh server (VM) |
| VirtualBox 7.2 | Virtualisation, snapshots |
| Windows 11 + Wazuh agent | Monitored endpoint |
| PowerShell | Generating test activity |
| Windows Event Viewer | Checking events at the source |
| MITRE ATT&CK | Classifying detections |

## Investigations

| # | Topic | What fired | MITRE ATT&CK | Report |
|---|---|---|---|---|
| 1 | Failed logons and brute-force detection | Rule 60122 (level 5), then rule 60204 "Multiple Windows Logon Failures" (level 10) | T1110 Brute Force (Credential Access) | [Investigation 1](04-Investigation1-BruteForce.md) |
| 2 | File integrity monitoring | Rule 554 added (level 5), 550 modified (level 7), 553 deleted (level 7) | T1565.001, T1070.004, T1485 | [Investigation 2](05-Investigation2-FileIntegrityMonitoring.md) |
| 3 | Suspicious process activity (`net user`) | Rule 67027 (level 3, no MITRE tag) found as a detection gap, then custom rule 100010 (level 8) | T1087.001 Account Discovery: Local Account (Discovery) | [Investigation 3](06-Investigation3-SuspiciousProcess.md) |
| 4 | Sysmon on the Windows endpoint | Wazuh's built-in Sysmon rules 92213 (level 15) and 92205 (level 9) fired on a PowerShell script-policy test file. Traced to the Wazuh agent's own security scan running as SYSTEM | T1105 Ingress Tool Transfer (as mapped by Wazuh) | [Investigation 4](07-Investigation4-Sysmon.md) |

### Highlight: closing a detection gap (Investigation 3)

Windows process creation (Event ID 4688) reached Wazuh, but `net user` was treated as routine activity: level 3, no MITRE mapping. I wrote a custom rule (`100010`), checked its syntax with `wazuh-analysisd -t`, and re-ran the command. The same activity now raises a level 8 alert tagged T1087.001.

## Setup documentation

Setup steps, networking, the commands I used and what each part means are in [03-Lab-Setup](03-Lab-Setup), including a [command reference](03-Lab-Setup/README.md).

## Progress

- [x] Ubuntu Server VM with NAT and Host-Only networking, static IP
- [x] Disk extended with LVM, VM snapshots as restore points
- [x] Wazuh all-in-one installation and dashboard access
- [x] Windows 11 agent connected and Active
- [x] Investigation 1: failed logons, brute-force detection
- [x] Investigation 2: file integrity monitoring
- [x] Investigation 3: suspicious process activity and a custom detection rule
- [x] Windows Security event log monitoring (4625 logons, 4688 process creation)
- [x] Investigation 4: Sysmon installed and its events read by Wazuh, built-in Sysmon alerts traced to the agent's own scan
- [ ] Kali Linux attacker VM for a real source IP (planned)

## What I practised

- Reading Windows security events (4625 failed logons, 4688 process creation) and the fields inside a Wazuh alert
- Understanding how low-level rules combine into a higher-severity alert
- Configuring real-time file integrity monitoring on the Wazuh agent
- Enabling Windows process auditing and command-line logging, then checking that Wazuh matches Event Viewer field by field
- Following a process chain using parent process IDs and logon IDs (powershell.exe, net.exe, net1.exe)
- Writing and testing custom Wazuh rules with a MITRE mapping, with a backup and a snapshot first
- Tuning a rule after it alerted on the Wazuh agent's own scan, and being clear about what the evidence does and does not prove
- Installing Sysmon, checking its signature, and sending its log to Wazuh through the agent configuration
- Investigating alerts from Wazuh's built-in Sysmon rules by checking the account, the program and what started it
- Searching events in the dashboard with DQL and telling my own test activity apart from other matches
- Troubleshooting service failures with systemd and journal logs, and documenting what I did not manage to explain

## Known issues

| Issue | What I found | Status |
|---|---|---|
| Wazuh manager sometimes fails to start (`start operation timed out`) | systemd waited 45 seconds and a normal start took about 39 seconds, so there was little margin. The indexer takes about 2 minutes to become ready and the manager does not wait for it. A stale lock folder (`/var/ossec/var/start-script-lock`) also blocked a start once, and removing it fixed it. | Raised the limit to 5 minutes with a systemd override. Under test, not confirmed as the cause. |
| Fewer 4625 events in Windows than logon attempts when the same username was repeated | Not tested | Open |
| Each custom-rule alert sometimes appears twice in the dashboard | `rule.firedtimes` and the Windows record number suggest one detection stored twice | Cause not determined |
| About 6 GB of disk used by one file in `/var/ossec/queue/vd_updater/tmp` | Wazuh's vulnerability feed, rewritten after each boot. It is not a leak. | Understood, no action needed |
| 360 Total Security blocks or closes PowerShell on `net.exe` | False positive from the endpoint tool | Allowed once per case |
| Wazuh's Sysmon rules raise level 15 and level 9 alerts on a PowerShell script-policy test file | Traced to the Wazuh agent's own scan running as SYSTEM for the level 9 alerts. The level 15 alert that ran as my own account is not explained. | Not tuned yet |

# SOC Home Lab: Threat Detection with Wazuh

A hands-on SOC analyst home lab. I built a self-hosted Wazuh SIEM, connected a Windows 11 endpoint to it, generated test activity, and investigated the alerts. Each investigation is documented with the commands I ran, screenshots, the detection rules that fired and the MITRE ATT&CK mapping.

## Goal

Practise the daily work of a SOC analyst: collecting logs, reading alerts, understanding why a rule fired, mapping activity to attacker techniques, and writing up findings.

## Lab architecture

```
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
| MITRE ATT&CK | Classifying detections |

## Investigations

| # | Topic | What fired | MITRE ATT&CK | Report |
|---|---|---|---|---|
| 1 | Failed logons and brute-force detection | Rule 60122 (level 5), then rule 60204 "Multiple Windows Logon Failures" (level 10) | T1110 Brute Force (Credential Access) | [Investigation 1](04-Investigation1-BruteForce.md) |
| 2 | File integrity monitoring | Rule 554 added (level 5), 550 modified (level 7), 553 deleted (level 7) | T1565.001, T1070.004, T1485 | [Investigation 2](05-Investigation2-FileIntegrityMonitoring.md) |

## Setup documentation

Setup steps, networking, the commands I used and what each part means are in [03-Lab-Setup](03-Lab-Setup/), including a [command reference](03-Lab-Setup/command-reference.md).

## Progress

- [x] Ubuntu Server VM with NAT and Host-Only networking, static IP
- [x] Disk extended with LVM, VM snapshots as restore points
- [x] Wazuh all-in-one installation and dashboard access
- [x] Windows 11 agent connected and Active
- [x] Investigation 1: failed logons, brute-force detection
- [x] Investigation 2: file integrity monitoring
- [ ] Suspicious process activity on the endpoint
- [ ] Windows Event Log monitoring
- [ ] Sysmon on the Windows endpoint (planned)
- [ ] Kali Linux attacker VM for a real source IP (planned)

## What I practised

- Reading Windows security events (event ID 4625) and the fields inside a Wazuh alert
- Understanding how low-level rules combine into a higher-severity alert
- Configuring real-time file integrity monitoring on the Wazuh agent
- Checking that a SIEM is receiving logs by comparing Windows logs with Wazuh
- Troubleshooting service failures (a Wazuh manager lock file and an API start-up problem) and documenting what I did not manage to explain

## Notes

- All activity was simulated on my own test machines. No real accounts or systems were attacked.
- No passwords or credentials are stored in this repository.
- Limitations and unanswered questions are written in each report.

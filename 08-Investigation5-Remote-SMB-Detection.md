# Investigation 5: Remote SMB Authentication-Failure Detection (Kali → Windows)

| | |
|---|---|
| **Analyst** | Navya Bhatia |
| **Lab** | Wazuh 4.14 all-in-one (Ubuntu 24.04 VM), Windows 11 agent `navya21` (ID 001), Kali Linux VM (192.168.56.101) on the same VirtualBox Host-Only network |
| **Date** | 31 Dec 2026 |
| **Data source** | Windows Security log, Event ID 4625 (An account failed to log on) |
| **Attack tool** | `smbclient` (manual, single attempt), not an automated brute-force tool |
| **MITRE ATT&CK** | Wazuh's alert metadata showed T1531 (Account Access Removal), which does not match this activity. T1110 (Brute Force) is the broader relevant context, but this was one intentional wrong-password attempt, not a brute-force campaign |
| **Result** | A genuine, separate attacker IP (Kali, 192.168.56.101) generated a real SMB authentication failure against Windows, detected by Wazuh as rule 60122, level 5. Two findings are open: why the dashboard shows 3 fired events for 1 attempt, and why Wazuh's MITRE tag does not fit. |

---

## 1. Objective

Investigations 1 to 4 generated test activity from my own Windows laptop. This investigation introduces a **genuinely separate source**: a Kali Linux VM on its own IP address (192.168.56.101), attacking the Windows host (192.168.56.1) over the network, the same way a real attacker elsewhere on a network would appear to a SIEM. I did not run an automated brute-force tool. The goal was to confirm the whole chain works with a real external IP and to read what Wazuh does with it, including testing an open question from Investigation 1: whether Windows undercounts repeated failed-logon attempts against the same username.

**This investigation did not use Hydra, Crowbar, or any brute-force or password-list tool.** It is a controlled, single incorrect-password test using `smbclient`.

## 2. Lab setup

VirtualBox Host-Only networking was configured so Kali and the Windows host could reach each other as distinct machines:

| VM | Adapter 1 | IP |
|---|---|---|
| Kali Linux | Host-only Adapter (same vboxnet as the others) | 192.168.56.101 |
| Windows 11 (host) | Host-Only adapter in Windows | 192.168.56.1 |
| Wazuh-SOCLab | Adapter 2, Host-only | 192.168.56.10 |

All other adapters on Kali and the Windows-facing side were disabled, so there is no route from Kali to the internet or to anything outside this private network.

![VirtualBox VM states](../05-Screenshots/Investigation5/01-VirtualBox-VMs.png)
![Kali IP addresses](../05-Screenshots/Investigation5/02-Kali-IP-Addresses.png)
![Windows to Kali connectivity check](../05-Screenshots/Investigation5/03-windows-to-kali-connectivity.png)

### Network and SMB configuration on Windows

Windows SMB (file sharing) was already listening on TCP port 445. ICMP (ping) from Kali to Windows failed, which is normal: Windows Firewall blocks ping by default even when other services are reachable. To let the one test connection through, I added a narrow inbound Windows Firewall rule rather than disabling the firewall or opening the port broadly:

| Setting | Value |
|---|---|
| Rule name | `Investigation5-Allow-SMB-from-Kali` |
| Protocol | TCP |
| Local port | 445 |
| Local address | 192.168.56.1 |
| Remote address | 192.168.56.101 |
| Interface | Ethernet (Host-Only) |
| Action | Allow |

SMB1 was **not** enabled. SMB2 was already enabled on Windows. I checked the existing SMB configuration and firewall rules before adding the new one.

![Windows HostOnly adapter configuration](../05-Screenshots/Investigation5/06-Windows-HostOnly-Adapter-Configuration.png)
![Windows Host-Only configuration detail](../05-Screenshots/Investigation5/07-Windows-hostonly-configuration.png)
![Windows SMB configuration](../05-Screenshots/Investigation5/04-Windows-SMB-Configuration.png)
![PowerShell commands used for SMB and firewall configuration](../05-Screenshots/Investigation5/05-powershell-commands.png)

### Preparing the test account and auditing

A local Windows test account (`SOC-Lab-Test`) was created for this investigation rather than using a real account. Logon audit policy was confirmed enabled so failed logons would be recorded in the Security log.

![Windows local test accounts](../05-Screenshots/Investigation5/11-Windows-Local-Test-Accounts.png)
![Windows logon audit policy](../05-Screenshots/Investigation5/12-Windows-Logon-Audit-Policy.png)

### Confirming SMB was reachable before the test

Before the authentication test, I confirmed the SMB service itself was visible from Kali, and checked anonymous access was not possible (so the failure in Section 3 is a genuine authentication failure, not a configuration gap):

![SMB service identification from Kali](../05-Screenshots/Investigation5/09-SMB-Service-Identification.png)
![SMB anonymous access denied](../05-Screenshots/Investigation5/10-SMB-Anonymous-Access-Denied.png)

## 3. The test

**Window:** Kali Linux terminal

```
smbclient //192.168.56.1/IPC$ -U 'SOC-Lab-Test'
```

| Part | Meaning |
|---|---|
| `smbclient` | Linux tool for connecting to Windows SMB (file sharing) shares |
| `//192.168.56.1/IPC$` | The target: Windows host's IP, and `IPC$` is a built-in administrative share used for inter-process communication, commonly used to test SMB authentication without needing a real file share |
| `-U 'SOC-Lab-Test'` | Connect as this username; `smbclient` then prompts for a password |

At the password prompt I entered a deliberately incorrect password, once.

**Result:**
```
NT_STATUS_LOGON_FAILURE
```

No working password was found, and none was sought. This was a single controlled incorrect-password attempt, not a password-list attack and not a search for a valid credential.

![Kali to Windows SMB connection attempt](../05-Screenshots/Investigation5/08-Kali-to-Windows-SMB-Connection.png)
![Failed login attempt](../05-Screenshots/Investigation5/13-failed-login-attempt.png)

## 4. Evidence in Windows Event Viewer

Windows logged **Event ID 4625** ("An account failed to log on") for the attempt.

| Field | Value |
|---|---|
| Username | `SOC-Lab-Test` |
| Source Network Address | 192.168.56.101 (Kali) |
| Workstation Name | KALI |
| Logon Type | 3 (Network) |
| Status | 0xc000006d |
| Sub Status | 0xc000006a (incorrect password) |
| Authentication Package | NTLM |

Logon Type 3 confirms this was a network logon, consistent with the SMB connection attempt, and the source address confirms it came from Kali, not from the Windows machine itself.

![Event Viewer Security log](../05-Screenshots/Investigation5/14-eventvwr-securitylog.png)
![Windows SMB failed logon, Event 4625 detail](../05-Screenshots/Investigation5/15-Windows-SMB-Failed-Logon-4625.png)

### The repeated-username / undercounting question

Investigation 1 noted that Windows appeared to log fewer 4625 events than the number of logon attempts when the same username was repeated, and left this untested. **This investigation did not test that question.** I made one intentional incorrect-password attempt, not a repeated series against the same username, so I cannot confirm or rule out undercounting. This remains open.

## 5. Evidence in Wazuh

Wazuh detected the event and raised an alert:

| Field | Value |
|---|---|
| Rule ID | 60122 |
| Rule level | 5 |
| Description | "Logon Failure - Unknown user or bad password" |
| Agent | navya21 |
| `rule.firedtimes` shown | 3 |

![Wazuh hits for the logon failure](../05-Screenshots/Investigation5/16-Wazuh-Hits.png)
![Wazuh alert detail](../05-Screenshots/Investigation5/17-Wazuh-Details.png)
![Wazuh rule ID for the logon event](../05-Screenshots/Investigation5/18-Wazuh-Logon-RuleID.png)

### Discrepancy: one attempt, three fired events

I made **one** intentional incorrect-password attempt, but the dashboard showed `rule.firedtimes` as **3**. I have not established the cause. Two things from earlier investigations may be relevant, though neither is confirmed here:

- Investigation 3 and 4 both showed cases where a single real event was displayed more than once in the dashboard, with the cause never fully determined.
- `smbclient` connecting to `IPC$` may itself generate more than one authentication attempt behind the scenes (for example, retrying or negotiating a protocol) before failing, which would mean Windows genuinely logged 3 separate attempts for what looked like one command.

Both are plausible; neither is confirmed. This is recorded as an open question rather than an explained finding.

### MITRE mapping shown by Wazuh

Wazuh's alert metadata displayed **T1531 — Account Access Removal**. This technique is about an attacker disabling or removing access to accounts, and it does not describe what happened here (an authentication failure, not an account being removed or disabled). I am not reporting this as the correct mapping for this event; I am recording it as a **labelling discrepancy in Wazuh's own rule metadata** that I observed and did not resolve.

**T1110 — Brute Force** is the broader, more relevant ATT&CK category for failed-logon activity in general, but a single incorrect-password attempt is not itself a brute-force campaign (which implies many attempts, typically automated, often using a password list). I am not claiming T1110 applies to this specific one-attempt test either; I note it only as the category this kind of event sits under when it does occur at scale.

## 6. Conclusion

- A genuinely separate attacker machine (Kali, 192.168.56.101), on its own IP on the lab's Host-Only network, successfully reached Windows over SMB and generated a real authentication failure.
- Windows logged this correctly as Event 4625 with the correct source IP, workstation name, logon type and NTLM sub-status.
- Wazuh detected it as rule 60122, level 5, with the correct agent and a plausible (if unverified) link to the underlying event.
- Two things are not explained: why the dashboard shows 3 fired events for 1 attempt, and why Wazuh's own MITRE tag (T1531) does not describe this activity.
- The repeated-username undercounting question from Investigation 1 remains untested.

## 7. What this was not

To be explicit, since precision matters for an accurate record:

- This was **not** an automated brute-force attack. No tool such as Hydra or Crowbar was used, and no password list was tried.
- This was **not** a test of repeated attempts against one username, so it does not answer the open 4625-undercounting question.
- This was **not** a successful compromise. No valid credential was found or used.
- The MITRE tag shown by Wazuh (T1531) is **not** presented here as correct for this activity.

## 8. Limitations and next steps

- The cause of `rule.firedtimes: 3` for one attempt is unresolved.
- The mismatch between the observed activity and Wazuh's displayed MITRE technique (T1531) is unresolved; it would be worth checking which Wazuh rule or decoder assigns that tag and whether it is a known issue with rule 60122 specifically.
- The repeated-username question from Investigation 1 is still open and would need a dedicated test: multiple incorrect-password attempts against the same username from Kali, counting Windows Event Viewer entries against Wazuh alert counts.
- A genuine brute-force test (many attempts, a password list, from Kali) was intentionally not performed in this investigation and remains a possible future step, clearly distinguished from this controlled single-attempt test.
- Only SMB (port 445) was tested. Other services (RDP, for example) were not attempted from Kali in this investigation.

## 9. Commands used

```
# Kali Linux
smbclient //192.168.56.1/IPC$ -U 'SOC-Lab-Test'
```

```
# Windows (firewall rule, created via PowerShell or Windows Defender Firewall with Advanced Security)
# Rule: Investigation5-Allow-SMB-from-Kali
# Protocol: TCP, Local port: 445
# Local address: 192.168.56.1, Remote address: 192.168.56.101
# Interface: Ethernet (Host-Only), Action: Allow
```

## 10. Not captured

The exact PowerShell or GUI steps used to create the Windows Firewall rule were not recorded command-by-command beyond the summary in Section 2 and the screenshot of commands used. The underlying cause of the `firedtimes: 3` discrepancy and the T1531 mapping were not investigated further within this report.

# Investigation 5 — Remote SMB Authentication Failure Detection

## Objective
Simulate and investigate a remote SMB authentication failure from Kali Linux against a Windows 11 machine and verify its detection through Windows Security logs and Wazuh.

## Lab Environment

| Component | Details |
|---|---|
| SIEM | Wazuh |
| Attacker simulation | Kali Linux |
| Target | Windows 11 |
| Kali IP | 192.168.56.101 |
| Windows IP | 192.168.56.1 |
| Wazuh Manager | 192.168.56.10 |
| Protocol | SMB |
| Port | TCP 445 |
| Test account | SOC-Lab-Test |

## 1. SMB Service Discovery

Command:

```bash
nmap -sV -p 445 192.168.56.1
```

**Finding:** SMB port 445 was open on the Windows host.

Anonymous share enumeration:

```bash
smbclient -L //192.168.56.1 -N
```

**Finding:** Anonymous access was denied with `NT_STATUS_ACCESS_DENIED`.

## 2. Authentication Failure Simulation

A dedicated standard Windows account, `SOC-Lab-Test`, was created.

From Kali, an SMB authentication attempt was made using an intentionally incorrect password:

```bash
smbclient //192.168.56.1/IPC$ -U 'SOC-Lab-Test'
```

**Result:** `NT_STATUS_LOGON_FAILURE`

## 3. Windows Event Log Analysis

Windows Security Event ID 4625 was generated.

| Field | Observed value |
|---|---|
| Event ID | 4625 |
| Username | SOC-Lab-Test |
| Source IP | 192.168.56.101 |
| Workstation | KALI |
| Logon Type | 3 |
| Authentication | NTLM |
| Status | 0xc000006d |
| SubStatus | 0xc000006a |

Logon Type 3 represents a network logon. The source IP confirmed that the authentication request originated from Kali.

## 4. Wazuh Detection

The Windows Security event was successfully collected by Wazuh.

| Field | Observed value |
|---|---|
| Agent | navya21 |
| Rule ID | 60122 |
| Rule Level | 5 |
| Description | Logon Failure - Unknown user or bad password |
| Rule firedtimes | 3 |
| Username | SOC-Lab-Test |
| Source IP | 192.168.56.101 |
| Workstation | KALI |

Wazuh successfully identified the failed authentication event and displayed the associated Windows security details.

## 5. MITRE ATT&CK

Wazuh displayed T1531 (Account Access Removal) in the alert metadata. This does not accurately describe the activity performed.

T1110 (Brute Force) is relevant as broader authentication-attack context, but this lab demonstrated a controlled incorrect-password attempt rather than a full brute-force campaign.

## 6. Key Findings

- Windows SMB service was reachable from Kali.
- TCP port 445 was open.
- Anonymous SMB access was denied.
- Windows generated Security Event ID 4625.
- The event identified Kali's source IP.
- Wazuh collected the event and generated rule 60122 at level 5.
- Event data could be correlated across Kali, Windows Event Viewer and Wazuh.

## 7. Conclusion

This investigation demonstrated remote SMB authentication-failure monitoring in an isolated SOC home lab.

The activity provided practical experience with network service discovery, Windows authentication logs, event investigation, source-IP identification and SIEM-based detection using Wazuh.

## 8. Evidence

Screenshots documenting network configuration, SMB discovery, authentication testing, Windows Event Viewer and Wazuh alerts are maintained in the Investigation5 evidence folder.

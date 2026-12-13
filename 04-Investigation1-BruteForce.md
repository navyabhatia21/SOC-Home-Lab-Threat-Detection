# Investigation 01: Simulated Failed Login Attempts (Windows Event ID 4625)

## 1. Objective

The objective of this investigation was to simulate failed authentication attempts on a Windows 11 endpoint, collect the resulting security events using Wazuh SIEM, and analyse the available evidence.

This exercise demonstrates basic SOC monitoring, log collection, event analysis and security investigation.

## 2. Lab Environment

- **Endpoint:** Windows 11 laptop
- **Hostname:** navya21
- **SIEM:** Wazuh
- **Wazuh Server:** Ubuntu 24.04 VM
- **Wazuh Server IP:** 192.168.56.10
- **Wazuh Agent Status:** Active
- **Event Source:** Windows Security Logs

## 3. Attack Simulation

A controlled authentication test was performed using PowerShell.

The following command was executed five times:

```powershell
net use \\127.0.0.1\IPC$ /user:fakeuser WrongPass123
```

### Explanation

- `net use`: Windows command used to connect to or manage network resources.
- `127.0.0.1`: Loopback address referring to the local computer.
- `IPC$`: Windows administrative interprocess communication share.
- `fakeuser`: Non-existent test username.
- `WrongPass123`: Intentionally invalid password.

Each attempt returned:

`System error 1326`

This indicated that the username or password was incorrect.

The test used a non-existent username and did not involve compromising a real account.

## 4. Detection in Wazuh

After generating the failed authentication attempts, Wazuh Discover was opened.

The following query was used:

```text
data.win.system.eventID: 4625
```

Event ID 4625 represents a failed Windows logon.

### Observation

- Five authentication attempts were generated.
- Wazuh Discover displayed two matching events.
- Both displayed events were associated with the test username `fakeuser`.

The difference between the number of generated attempts and displayed events requires further investigation. The reason has not yet been established.

## 5. Event Analysis

| Attribute | Observation |
|---|---|
| Event ID | 4625 |
| Event Description | An account failed to log on |
| Test Username | fakeuser |
| Test Attempts | 5 |
| Events Visible in Wazuh | 2 |
| Source Address Used | 127.0.0.1 |
| Result | Authentication unsuccessful |

### Security Significance

Repeated failed authentication attempts can indicate:

- Incorrect credentials.
- Password guessing.
- Brute-force activity.
- Automated authentication attempts.

However, failed logins alone do not establish malicious activity. Their frequency, source, targeted account and surrounding events must be examined.

## 6. Investigation Findings

1. The Windows endpoint generated failed authentication attempts.
2. Windows security events were successfully collected by the Wazuh agent.
3. Wazuh Discover successfully displayed Event ID 4625.
4. Both displayed events identified the test username.
5. The number of events displayed was lower than the number of attempts generated.
6. Further validation is required to determine why all five attempts were not visible.

## 7. Preliminary Assessment

**Classification:** Controlled authentication failure simulation.

**Detection Status:** Successful.

**Severity:** Informational for this controlled lab exercise.

**Conclusion:** The Wazuh SIEM successfully collected and displayed failed Windows authentication events. The investigation demonstrates basic endpoint log monitoring and failed-login detection.

The available evidence does not establish a successful brute-force attack or account compromise.

## 8. Further Investigation

The following activities are planned:

- Compare Windows Event Viewer records with Wazuh Discover records.
- Investigate why five generated attempts resulted in two displayed events.
- Examine source IP, target username, logon type and authentication status.
- Check for repeated failures against the same account.
- Search for successful authentication events following failed attempts (Event ID 4624).
- Investigate whether Wazuh rules generate alerts for repeated failures.

## 9. Skills Demonstrated

- Wazuh SIEM
- Windows Event Viewer
- Windows Security Event Analysis
- PowerShell
- Authentication Monitoring
- Failed Login Detection
- Basic SOC Investigation
- Security Incident Documentation

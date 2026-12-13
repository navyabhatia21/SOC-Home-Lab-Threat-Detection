# Investigation 1: Failed Logons and Brute-Force Detection

## Summary

I generated failed Windows logins on my own test laptop and checked how Wazuh reported them. A few failed logins with the same username produced low-level alerts. A burst of 10 failed logins with different usernames triggered Wazuh rule **60204 "Multiple Windows Logon Failures" (level 10)**, which maps to MITRE ATT&CK **T1110 Brute Force** (tactic: Credential Access).

## Environment

| Component | Details |
|---|---|
| Monitored endpoint | Windows 11 laptop, hostname `navya21`, Wazuh agent installed |
| Wazuh server | Ubuntu Server 24.04 VM, `192.168.56.10` (all-in-one: manager, indexer, dashboard) |
| Wazuh version | 4.14 |
| Network | VirtualBox Host-Only network between the laptop and the VM |

The agent status was **Active** before starting.

![Wazuh agent shows Active](05-Screenshots/Investigation1/agent-active.png)

## Test A: same username repeated

I ran this command 5 times in PowerShell. The username does not exist, so no real account was affected.

```powershell
net use \\127.0.0.1\IPC$ /user:fakeuser WrongPass123
```

Each attempt returned `System error 1326` (the user name or password is incorrect).

![PowerShell: five failed logins](05-Screenshots/Investigation1/powershell-fake-login.png)

In Wazuh Discover I searched for failed logons over the last 15 minutes:

```
data.win.system.eventID: 4625
```

Event ID 4625 is the Windows event for "an account failed to log on". Wazuh showed **2 events** for the 5 attempts, both for the user `fakeuser` from agent `navya21`.

![Wazuh shows the Test A events](05-Screenshots/Investigation1/wazuh-test-events.png)

**Observation:** I repeated this test on different runs, and 5 attempts produced 2, 1 and 2 events. I have not tested why, so I am not claiming a cause.

**Check against the Windows log:** on one run I read the Security log directly in an Administrator PowerShell window:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 20 | Select-Object TimeCreated, Id | Format-Table -AutoSize
```

Windows recorded 2 events (10:55:45 and 10:59:33), and Wazuh showed the same 2 events about 3 seconds later. So Wazuh did not lose events. The difference is between the number of attempts and the number of events Windows wrote.

## Test B: burst of failures with different usernames

I ran 10 failed logins, each with a different nonexistent username (`attacker1` to `attacker10`):

```powershell
1..10 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:attacker$_ WrongPass123 }
```

Each attempt returned `System error 1326`.

![PowerShell: ten failed logins](05-Screenshots/Investigation1/powershell-test-burst-10times.png)

The same search in Wazuh Discover (`data.win.system.eventID: 4625`, last 15 minutes) showed **12 events**: the 2 from Test A plus the 10 from this test.

![Wazuh shows the Test B events](05-Screenshots/Investigation1/wazuh-test-10times.png)

## Detection: rule 60204

Searching `rule.id: 60204` over the last 15 minutes returned **1 alert**, "Multiple Windows Logon Failures".

![Wazuh alert for rule 60204](05-Screenshots/Investigation1/wazuh-rule-60204.png)

Details of the alert:

| Field | Value | Meaning |
|---|---|---|
| `rule.id` | 60204 | Rule number in Wazuh's ruleset |
| `rule.description` | Multiple Windows Logon Failures | Name of the alert |
| `rule.level` | 10 | Severity on a 0 to 15 scale |
| `rule.frequency` | 8 | Number of matching failures the rule counts |
| `rule.groups` | windows, windows_security, authentication_failures | Category tags |
| `rule.mitre.id` | T1110 | MITRE ATT&CK technique ID |
| `rule.mitre.technique` | Brute Force | Technique name |
| `rule.mitre.tactic` | Credential Access | The attacker's goal |

![Rule description fields](05-Screenshots/Investigation1/rule-description.png)

![Rule MITRE ATT&CK fields](05-Screenshots/Investigation1/rule-mitre.png)

## Findings

| Test | Attempts | Usernames | Events in Wazuh | Alert |
|---|---|---|---|---|
| A | 5 | same (`fakeuser`) | 2 | Rule 60122, level 5 (single logon failure) |
| B | 10 | different (`attacker1-10`) | 10 | Rule 60204, level 10 (multiple failures) |

- Wazuh detected both tests. Single failures raised a low-severity alert, and the burst raised a high-severity correlation alert.
- The burst maps to **T1110 Brute Force** under the **Credential Access** tactic.
- The rule's frequency is 8, and the alert fired during a burst of 10 failures. This is consistent with the rule firing once enough failures are counted. I did not read the rule definition, so I am not claiming its exact conditions.
- Dashboard times are shown in my local time (IST). The raw `systemTime` field in the event is UTC.

## Limitations

- One test machine, with activity simulated from the same host (`127.0.0.1`). There is no real remote source IP.
- Using the same username repeatedly produced fewer events than attempts. The cause is unconfirmed.
- Not tested: real attack tools, other usernames that do exist, or account lockout.

## Next steps

1. Read the rule 60204 definition on the Wazuh server to confirm how it counts failures.
2. Repeat the test from a Kali Linux machine to get a real source IP.
3. Investigate other alerts seen on the laptop, such as the "User account changed" events.

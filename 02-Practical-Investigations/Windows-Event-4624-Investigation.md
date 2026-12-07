# Practical Investigation 01 – Windows Event ID 4624

## 1. Objective

To investigate Windows Security logs using Event Viewer and understand how successful login activity is recorded.

## 2. Tool Used

- Windows Event Viewer
- Windows 11
- Windows Security Logs

## 3. Investigation Procedure

**Step 1: Open Event Viewer**

- Press `Windows + R`.
- Type `eventvwr.msc`.
- Press Enter.

**Step 2: Navigate to Security Logs**

- Expand Windows Logs.
- Select Security.

**Step 3: Filter the Event ID**

- Click Filter Current Log.
- Enter Event ID `4624`.
- Click OK.

**Step 4: Open the Event**

- Select an Event ID 4624 entry.
- Double-click to open Event Properties.
- Examine the General tab.

## 4. Observations

The investigated event contained the following information:

| Field | Observed value |
|---|---|
| Event ID | 4624 |
| Log Name | Security |
| Level | Information |
| Task Category | Logon |
| Keywords | Audit Success |
| Event Description | An account was successfully logged on |

The Subject section showed the SYSTEM security account.

## 5. Analysis

Event ID 4624 indicates that a Windows account successfully logged on.

The Information level indicates that this is an informational event.

The Audit Success keyword indicates that the audited logon operation succeeded.

Successful logon events are useful for monitoring authentication activity and identifying unusual login patterns.

However, a successful login does not automatically indicate malicious activity.

## 6. Conclusion

The investigation confirmed that Windows recorded a successful logon event.

Based on the available event information, this appears to be a normal successful logon record.

Further investigation would be required to determine whether the login was authorised or suspicious. Relevant details include the New Logon account, Logon Type, source network information and surrounding events.

No security incident can be confirmed from this event alone.

## 7. Skills Practised

- Windows Event Viewer navigation
- Security log analysis
- Event ID identification
- Authentication monitoring
- Basic security event investigation

## 8. Evidence

Screenshot: `05-Screenshots/SOC_Event_4624_redacted.png`
## 9. Screenshot Evidence

![Windows Event ID 4624 Investigation](../05-Screenshots/SOC_Event_4624_redacted.png)

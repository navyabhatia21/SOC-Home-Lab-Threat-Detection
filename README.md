# SOC-Home-Lab-Threat-Detection
Hands-on SOC Analyst home lab using Wazuh, Sysmon, Windows and Kali Linux.
# Wazuh SOC Home Lab | SIEM Implementation

## 1. Project Overview

This project focuses on building a practical Security Operations Center (SOC) home lab using Wazuh SIEM.

The objective is to understand how security monitoring works, how endpoints communicate with a SIEM platform, how logs are collected, and how security events can be investigated.

The lab uses Ubuntu as the Wazuh server and Windows 11 as the monitored endpoint.

## 2. Project Objectives

- Understand SOC operations and SIEM technology.
- Deploy and configure Wazuh.
- Connect a Windows endpoint to the Wazuh Manager.
- Monitor endpoint activity.
- Understand Windows Event Logs.
- Practise security event investigation.
- Learn basic threat detection and alert analysis.

## 3. Tools and Technologies Used

| Tool | Purpose |
|---|---|
| Wazuh | SIEM and security monitoring platform |
| Oracle VirtualBox | Virtual machine management |
| Ubuntu 24.04 LTS | Operating system hosting Wazuh |
| Windows 11 | Monitored endpoint |
| PowerShell | Command-line administration and troubleshooting |
| Google Chrome | Accessing the Wazuh Dashboard |

## 4. Lab Environment Configuration

### Host Machine
- Operating System: Windows 11 Home Single Language
- Processor: AMD Ryzen 5 5500U
- RAM: 16 GB
- Virtualization Software: VirtualBox 7.2.8

### Ubuntu Virtual Machine
- Operating System: Ubuntu 24.04 LTS
- RAM allocated: 8 GB
- CPUs allocated: 4
- Virtual disk: Approximately 25 GB
- VM Name: Wazuh-SOC-Lab-01

### Network Configuration

The lab uses a VirtualBox Host-only network.

| Device | IP Address |
|---|---|
| Ubuntu Wazuh Server | 192.168.56.10 |
| Windows Host | 192.168.56.1 |

Host-only networking allows the Windows host and Ubuntu virtual machine to communicate over a private virtual network.

## 5. Understanding Wazuh Architecture

Wazuh consists of several important components:

### Wazuh Agent
Installed on the monitored endpoint. It collects configured security information and sends it to the Wazuh Manager.

### Wazuh Manager
Receives and analyses information from agents. It applies detection rules and generates security alerts.

### Wazuh Indexer
Stores and indexes security data, making it searchable.

### Wazuh Dashboard
Provides a graphical interface where security analysts can monitor agents, view alerts, search logs and investigate suspicious activities.

## 6. Implementation Steps

### Step 1: Virtual Machine Creation

Created an Ubuntu 24.04 LTS virtual machine using Oracle VirtualBox.

Configured:
- 8 GB RAM
- 4 CPUs
- Approximately 25 GB virtual disk

### Step 2: Wazuh Dashboard Setup

Deployed the Wazuh environment and accessed its dashboard through Google Chrome.

Dashboard address:

`https://192.168.56.10`

### Step 3: Windows Agent Installation

Selected Windows from the Wazuh Dashboard's Deploy New Agent section.

Configured the Windows endpoint to communicate with the Wazuh Manager.

The Wazuh Agent version installed was 4.14.11.

### Step 4: Starting the Wazuh Service

Opened PowerShell as Administrator and executed:

```powershell
NET START Wazuh
```

The Wazuh service started successfully.

### Step 5: Verifying Agent Service

Executed:

```powershell
Get-Service WazuhSvc
```

The service status was confirmed as Running.

### Step 6: Network Connectivity Testing

Tested communication with the Wazuh Manager using:

```powershell
Test-NetConnection 192.168.56.10 -Port 1514
```

```powershell
Test-NetConnection 192.168.56.10 -Port 1515
```

Both commands returned:

`TcpTestSucceeded : True`

### Understanding the Ports

- TCP 1514: Used for Wazuh agent communication.
- TCP 1515: Used for Wazuh agent enrollment.

### Step 7: Agent Log Analysis

Inspected the Wazuh Agent log file using:

```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30
```

Initially, the logs displayed connection errors and warnings.

Later, successful messages appeared, including:

- Connected to the server.
- Server responded.
- Agent is now online.
- Process unlocked.

### Step 8: Agent Registration Verification

Refreshed the Wazuh Dashboard.

The Windows endpoint appeared successfully.

**Final observed agent details:**

| Parameter | Result |
|---|---|
| Agent ID | 001 |
| Agent Name | navya21 |
| Operating System | Windows 11 Home Single Language |
| Agent Version | 4.14.11 |
| Group | default |
| Status | Active |

## 7. Troubleshooting Performed

During the implementation, the agent initially appeared as Pending.

The following troubleshooting steps were performed:

1. Checked the Windows Wazuh service.
2. Verified connectivity to TCP port 1514.
3. Verified connectivity to TCP port 1515.
4. Inspected Wazuh Agent logs.
5. Identified connection interruptions.
6. Observed successful reconnection messages.
7. Refreshed the dashboard and verified Active status.

This helped develop practical understanding of endpoint connectivity and basic troubleshooting.

## 8. Important Cybersecurity Terminology

| Term | Explanation |
|---|---|
| SOC | Security Operations Center |
| SIEM | Security Information and Event Management |
| Endpoint | A device connected to a network |
| Agent | Software that monitors an endpoint |
| Server | A system providing services to other systems |
| Log | A recorded system or application activity |
| Event | An occurrence recorded by a system |
| Alert | A notification generated by a detection rule |
| Incident | A security event requiring investigation or response |
| Threat | A potential source of harm |
| Vulnerability | A weakness in a system |
| Exploit | A method of taking advantage of a vulnerability |
| Authentication | Verification of identity |
| Authorization | Determining access permissions |
| IP Address | A numerical network address |
| TCP | Transmission Control Protocol |
| Port | A communication endpoint |
| VM | Virtual Machine |
| CLI | Command-Line Interface |
| GUI | Graphical User Interface |
| FIM | File Integrity Monitoring |
| MITRE ATT&CK | A framework describing adversary tactics and techniques |
| False Positive | An alert incorrectly identifying harmless activity as suspicious |
| Triage | Initial assessment and prioritization of alerts |

## 9. Project Progress

### Completed
- [x] VirtualBox installation and configuration.
- [x] Ubuntu 24.04 LTS VM creation.
- [x] Wazuh Dashboard access.
- [x] Host-only network configuration.
- [x] Windows Wazuh Agent installation.
- [x] Wazuh service startup.
- [x] Connectivity testing.
- [x] Agent log inspection.
- [x] Successful agent registration.
- [x] Active agent status verification.

### Upcoming Tasks
- [ ] Verify Windows Security Event Log collection.
- [ ] Investigate Event ID 4624 (Successful Logon).
- [ ] Investigate Event ID 4625 (Failed Logon).
- [ ] Understand Wazuh detection rules.
- [ ] Analyse security alerts.
- [ ] Investigate suspicious login activities.
- [ ] Perform practical incident investigation.
- [ ] Document investigation findings.

## 10. Learning Outcomes

Through this project, I have gained practical exposure to:

- Virtual machine deployment and configuration.
- Linux server environments.
- SIEM architecture and components.
- Endpoint monitoring.
- Windows service management.
- PowerShell commands.
- TCP connectivity testing.
- Basic troubleshooting.
- Security monitoring concepts.

## 11. Future Scope

The project will be expanded by investigating Windows security events, analysing authentication failures, understanding detection rules, and performing practical security investigations using Wazuh.

**Project Status:** In Progress

**Learning Focus:** SOC Analyst | SIEM | Blue Team | Security Monitoring

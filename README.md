# RDP Brute-Force Attack Detection & Incident Triage with Splunk SIEM

## Project Overview
This project simulates a live Remote Desktop Protocol (RDP) password brute-force attack against a Windows 10 endpoint inside an isolated 3-VM home SOC lab, detects the intrusion attempt using Splunk Enterprise SPL queries, and documents a Tier-1 SOC investigation using the **5W1H** incident reporting framework.

- **MITRE ATT&CK Technique:** `T1110.001` — Brute Force: Password Guessing
- **Primary Telemetry:** Windows Security Event Logs (`EventCode=4625`, `EventCode=4624`) & Sysmon Operational Logs
- **Incident Outcome:** Contained / Unsuccessful Brute Force (**Severity: Medium**)

---

## Lab Architecture

```mermaid
flowchart LR
    A[Kali Linux<br/>Attacker VM<br/>192.168.56.120] -->|Hydra RDP Brute Force<br/>TCP/3389| B[Windows 10<br/>Victim Endpoint<br/>DESKTOP-3NNFN1R<br/>192.168.56.104]
    B -->|Splunk Universal Forwarder<br/>TCP/9997<br/>WinEventLog:Security + Sysmon| C[Ubuntu Server<br/>Splunk Enterprise SIEM<br/>192.168.56.110:8000]
```

![SOC Lab Network Architecture Diagram](screenshots/01-architecture-diagram.png)

| Role | Operating System | Hostname / Interface | IP Address (`192.168.56.0/24`) |
| :--- | :--- | :--- | :--- |
| **SIEM Server** | Ubuntu Server + Splunk Enterprise | Splunk Web (`:8000`) / Receiver (`:9997`) | `192.168.56.110` |
| **Victim Endpoint** | Windows 10 + Universal Forwarder + Sysmon | `DESKTOP-3NNFN1R` (RDP `:3389`) | `192.168.56.104` |
| **Attacker Machine** | Kali Linux (`2025.4`) | `eth1` (Host-Only Adapter) | `192.168.56.120` |

---

## Executive Summary (5W1H Incident Report)

| Dimension | Investigation Finding |
| :--- | :--- |
| **What** | Automated RDP password brute-force attack generating **10 failed logon events** (`EventCode=4625`) within 2 minutes, followed by **0 successful logons** (`EventCode=4624`). |
| **Who** | Internal lab threat source at **`192.168.56.120`** (Kali Linux) targeting local Windows user account **`testuser`**. |
| **When** | **November 30, 2026**, between `11:01:00 AM` and `11:02:13 AM` (3 attempts in minute 1; 7 attempts in minute 2). |
| **Where** | Victim Windows 10 host **`DESKTOP-3NNFN1R`** (`192.168.56.104`) on Remote Desktop service port **TCP/3389**. |
| **Why** | Credential guessing (`MITRE ATT&CK T1110.001`) aimed at gaining unauthorized remote interactive access to `DESKTOP-3NNFN1R`. |
| **How** | Executed via `hydra` (`hydra -l testuser -P passwords.txt rdp://192.168.56.104 -t 1 -V`) until Windows RDP session rate-limiting terminated subsequent connection attempts. |

---

## Step-by-Step Detection & Investigation Walkthrough

### 1. Log Ingestion & Pre-Attack Baseline Verification
Before launching the attack, telemetry ingestion from Windows 10 into Splunk was confirmed across both `windows` (`WinEventLog:Security`, `1,685` events) and `sysmon` (`5,490` events) indexes, and a baseline search confirmed `0` prior `EventCode=4625` events.

- **SPL Queries:**
  ```spl
  index=windows OR index=sysmon | stats count by index, sourcetype
  index=windows EventCode=4625
  ```
- **Evidence:**
  ![Verified Data Flow](screenshots/02-verified-data-flow.png)
  ![Pre-Attack Baseline](screenshots/03-baseline-search.png)

---

### 2. Attack Simulation (Hydra RDP Brute Force)
From Kali Linux (`192.168.56.120`), Hydra executed rapid password guesses against `testuser` on `192.168.56.104:3389`.

- **Command Executed:**
  ```bash
  hydra -l testuser -P passwords.txt rdp://192.168.56.104 -t 1 -V
  ```
- **Evidence:**
  ![Hydra Attack Running](screenshots/04-hydra-attack-running.png)

---

### 3. Failed Logon Detection & Source Attribution
Querying `EventCode=4625` surfaced all **10 failed authentication events** and isolated `192.168.56.120` as the sole attacking IP targeting `testuser`.

- **SPL Queries:**
  ```spl
  index=windows EventCode=4625
  index=windows EventCode=4625 | stats count by Source_Network_Address
  index=windows EventCode=4625 | stats count by Account_Name
  ```
- **Evidence:**
  ![Failed Logons in Splunk](screenshots/05-failed-logons-splunk.png)
  ![Stats by Source IP](screenshots/06-stats-by-source-ip.png)

---

### 4. Temporal Spike Analysis (`timechart`)
Aggregating failures into 1-minute buckets confirmed an automated burst pattern (`3` failures at `11:01 AM` and `7` failures at `11:02 AM`) rather than normal human typing errors.

- **SPL Query:**
  ```spl
  index=windows EventCode=4625 | timechart span=1m count
  ```
- **Evidence:**
  ![Timechart Spike](screenshots/07-timechart-spike.png)

---

### 5. Compromise Triage & Sysmon Endpoint Correlation
To determine whether the attacker breached the host, `EventCode=4624` (successful logons) was filtered for `192.168.56.120` (`0 events`), and `index=sysmon` was reviewed to verify no malicious child processes spawned during the window.

- **SPL Queries:**
  ```spl
  index=windows EventCode=4624 Source_Network_Address=192.168.56.120
  index=sysmon
  ```
- **Evidence:**
  ![Successful Logon Check](screenshots/08-successful-logon-check.png)
  ![Sysmon Correlation](screenshots/09-sysmon-correlation.png)

---

## Detection Engineering & Remediation Recommendations

### Splunk Scheduled Alert Rule
```spl
index=windows EventCode=4625 
| stats count by Source_Network_Address, Account_Name 
| where count >= 5
```
- **Trigger Condition:** `Number of Results > 0`

### Hardening & Containment Actions
1. **Enforce Account Lockout Policy:** Configure Windows Local Security Policy (`Account lockout threshold = 5 invalid logon attempts`, `Lockout duration = 15 minutes`).
2. **Enforce Network Level Authentication (NLA):** Require NLA (`UserAuthentication = 1`) on RDP (`TCP/3389`) to block unauthenticated session setup.
3. **Restrict RDP Exposure:** Block direct RDP access from untrusted subnets at the host firewall and require VPN or jump-host access for administrative sessions.
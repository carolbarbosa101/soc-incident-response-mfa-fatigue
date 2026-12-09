# 🛡️ Blue Team Incident Investigation: MFA Fatigue & Mailbox Exfiltration (NordTek AB)

![Role](https://img.shields.io/badge/Role-SOC_Analyst_L1%2FL2-blue)
![Framework](https://img.shields.io/badge/Framework-MITRE_ATT%26CK-red)
![Focus](https://img.shields.io/badge/Focus-Log_Analysis_%26_Incident_Response-green)
![Status](https://img.shields.io/badge/Verdict-True_Positive-critical)

## 📋 Executive Summary

This case study documents a simulated **Security Operations Center (SOC)** investigation for **NordTek AB**. By correlating telemetry across four log sources (**Microsoft 365 Entra ID**, **Perimeter Firewall**, **Windows Defender**, and **Exchange Online**), I identified and reconstructed a multi-stage account compromise.

An external threat actor leveraged previously compromised credentials to execute an **MFA Fatigue (Push Bombing)** attack against an employee (`anna@`), gained unauthorized access from Warsaw, Poland, attempted endpoint malware execution via PowerShell, and established persistent email exfiltration to an external ProtonMail address.

* **Incident Classification:** Account Takeover (ATO) & Data Exfiltration
* **Severity:** High / Critical (Confirmed True Positive)
* **Compromised Identity:** `anna@nordtek.se`
* **Affected Endpoint:** `LAPTOP-ANNA`
* **Attacker Infrastructure:** `185.22.91.33`, `91.218.114.10`, `ext-mail@proton.me`

---

## 🎯 Skills Demonstrated

* **Multi-Source Log Correlation:** Connecting authentication, network, endpoint, and email audit logs into a unified timeline.
* **Threat Detection & Triage:** Separating benign noise (false positives/PUAs) from active intrusion indicators.
* **Attack Chain Reconstruction:** Mapping attacker behavior to the **MITRE ATT&CK** framework.
* **Incident Response Planning:** Defining SLA-driven containment (10-minute) and eradication/recovery (24-hour) playbooks.
* **Security Hardening:** Recommending identity, email, and monitoring controls to prevent recurrence.

---

## ⏱️ Reconstructed Attack Timeline

| Time | Log Source | Event / Activity | Verdict |
| :--- | :--- | :--- | :--- |
| **02:41 – 02:42** | Firewall | External IP `185.22.91.33` performs 45 blocked brute-force/scan attempts on port `3389 (RDP)`. | ⚠️ Suspicious Recon |
| **02:43 – 02:44** | Microsoft 365 | Repeated failed login attempts for `anna@` from **Warsaw, Poland** (10-second interval). | 🚨 Credential Abuse |
| **02:45** | Microsoft 365 | Successful login for `anna@` from **Warsaw, Poland** (`MFA godkänd` / Push Approved). | 🚨 **Account Compromise** |
| **02:49** | Windows Defender | `Trojan:Win32/Agent.OA` (from Temp folder) and a suspicious **PowerShell** script blocked on `LAPTOP-ANNA`. | 🚨 Malware Execution (Blocked) |
| **03:01** | Firewall | External IP `91.218.114.10` attempts 18 blocked connections to port `445 (SMB)`. | ⚠️ Lateral Movement Probe |
| **03:12** | Exchange Online | Two malicious inbox rules created on `anna@`: `"Auto-archive all"` and `"Forward to ext-mail@proton.me"`. | 🚨 **Data Exfiltration** |

---

## 🔍 Key Analytical Findings

### 1. Initial Access via MFA Fatigue
The attacker already possessed Anna's valid password. After failing authentication twice at `02:43` and `02:44` from a new country (Poland), the attacker triggered repeated MFA push notifications in the middle of the night until Anna approved the prompt at `02:45`.

### 2. Endpoint Malware & Lateral Movement (Contained by Controls)
Four minutes after the cloud login (`02:49`), a Trojan and a PowerShell script executed on `LAPTOP-ANNA` but were successfully blocked by Windows Defender. At `03:01`, external SMB (`445`) probing from `91.218.114.10` was blocked at the perimeter firewall, preventing internal lateral movement.

### 3. Stealth Persistence & Email Exfiltration (Most Critical Log)
At `03:12`, the attacker created two Exchange Online inbox rules:
* **`Auto-archive all`:** Automatically moved incoming emails to the Archive folder so Anna would not notice suspicious activity.
* **`Forward to ext-mail@proton.me`:** Automatically copied and exfiltrated all incoming emails to an external attacker-controlled mailbox.

### 4. Baseline Noise Filtered Out (False Positives)
Other alerts in the dataset—such as `PUA:Win32/Toolbar` on `LAPTOP-TOMAS`, `Adware:JS/BrowserMod` on `DESKTOP-JONAS`, and a single typo login failure by `lisa@` from Gothenburg—were triaged and confirmed unrelated to the intrusion.

---

## 🗺️ MITRE ATT&CK® Mapping

| Tactic | Technique ID | Technique Name | Evidence in Logs |
| :--- | :--- | :--- | :--- |
| **Credential Access** | `T1110` | Brute Force | 45 blocked RDP (`3389`) attempts from `185.22.91.33` (`02:41`). |
| **Credential Access** | `T1621` | Multi-Factor Authentication Request Generation | Repeated login attempts triggering push approval at `02:45` (MFA Fatigue). |
| **Initial Access / Defense Evasion** | `T1078` | Valid Accounts | Successful authentication to `anna@` from Warsaw, Poland (`02:45`). |
| **Execution** | `T1059.001` | Command and Scripting Interpreter: PowerShell | Suspicious PowerShell script blocked on `LAPTOP-ANNA` (`02:49`). |
| **Collection / Exfiltration** | `T1114.003` | Email Collection: Email Forwarding Rule | Inbox rule forwarding all mail to `ext-mail@proton.me` (`03:12`). |

---

## 🚨 Indicators of Compromise (IOCs)

* **IP Addresses:** `185.22.91.33` (RDP brute-force), `91.218.114.10` (SMB scanning)
* **Email Address:** `ext-mail@proton.me` (Exfiltration destination)
* **Malware Signature:** `Trojan:Win32/Agent.OA`
* **Inbox Rule Names:** `"Auto-archive all"`, `"Forward to ext-mail@proton.me"`
* **Geographic Anomaly:** Warsaw, Poland (Unusual login location for NordTek AB staff)

---

## 🛠️ Incident Response Playbook

### ⚡ Immediate Containment (Within 10 Minutes)
1. **Disable Account & Revoke Tokens:** Immediately disable `anna@` in Microsoft Entra ID and revoke all active refresh/session tokens.
2. **Remove Malicious Rules:** Delete `"Forward to ext-mail@proton.me"` and `"Auto-archive all"` in Exchange Online.
3. **Network Isolation:** Isolate `LAPTOP-ANNA` from the corporate network via EDR/switch port disconnect.
4. **Perimeter Block:** Block `185.22.91.33` and `91.218.114.10` on the firewall.

### 🔄 Eradication & Recovery (Within 24 Hours)
1. **Credential & MFA Reset:** Reset Anna's password and force re-registration of her MFA methods.
2. **Endpoint Remediation:** Perform forensic acquisition and reimage `LAPTOP-ANNA` before returning it to production.
3. **Scope Assessment & Log Preservation:** Export and preserve M365 Unified Audit Logs, Exchange message trace logs, Defender logs, and Firewall logs to determine which emails were exfiltrated.
4. **Stakeholder & Compliance Notification:** Interview Anna, warn internal teams/clients of potential phishing from her account, and assess GDPR breach notification requirements.

---

## 🛡️ Long-Term Hardening & Missing Routines

| Identified Gap / Missing Routine | Recommended Remediation |
| :--- | :--- |
| **Weak Push-Based MFA** | Enforce **Number Matching** or phishing-resistant **FIDO2 / Passkeys** to eliminate MFA fatigue (`T1621`). |
| **Unrestricted External Forwarding** | Disable automatic external email forwarding globally via Exchange Online outbound spam/remote domain policies. |
| **No Geo-Location / Time Restrictions** | Implement **Conditional Access** policies blocking logins outside Sweden and flagging off-hours anomalies. |
| **Lack of 24/7 Alerting & Escalation** | Configure SIEM/SOAR high-severity alerts for impossible travel, MFA prompt bursts, and `New-InboxRule` external forwarding. |
| **Missing Incident Reporting Routine** | Establish a clear 1-click user reporting channel and train staff never to approve unexpected MFA prompts. |

---

## 📁 Repository Structure

```text
├── README.md                  # Full SOC investigation report & response playbook
├── logs/                      # Sanitized raw log extracts (M365, Firewall, Defender, Exchange)

```

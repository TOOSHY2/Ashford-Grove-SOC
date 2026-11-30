# AGC-008 — Password-Reset Phishing Lure (Urgency Pretext & Credential Harvesting)

<p align="center">
  <img alt="Category" src="https://img.shields.io/badge/Category-01--Phishing-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Technique" src="https://img.shields.io/badge/MITRE-T1566.002-red?style=for-the-badge&labelColor=0B1220">
  <img alt="Verdict" src="https://img.shields.io/badge/Verdict-True%20Positive-critical?style=for-the-badge&labelColor=0B1220">
  <img alt="Confidence" src="https://img.shields.io/badge/Confidence-Critical-red?style=for-the-badge&labelColor=0B1220">
  <img alt="Execution" src="https://img.shields.io/badge/Execution-Live%20Simulation-success?style=for-the-badge&labelColor=0B1220">
</p>

---

## 1. Overview & Case Metadata

| Case Attribute | Value / Specification |
|:---|:---|
| **Incident ID** | `AGC-008` (`T100-008`) |
| **Primary Technique** | **Initial Access (TA0001)** — `T1566.002` (Spearphishing Link: Password-Reset Pretext) |
| **Secondary Techniques** | `T1056.003` (Web Portal Credential Harvesting), `T1078` (Valid Accounts: Compromised Domain Credentials), `T1071.001` (Web Protocols: HTTP), `T1204.001` (User Execution: Malicious Link) |
| **Investigating Analyst** | **Ali (TOOSHY2)** |
| **Execution Date & Time** | 2026-11-30 — 19:24 to 19:53 UTC |
| **Target Host** | `COMPROMISED-HOST-01` (`10.10.10.103` — `ASHFORDGROVE\michael.chen`) |
| **Adversary Infrastructure** | `EXT-ATTACKER-SIM` (`10.10.40.10:80` — Spoofed Ashford Grove SSPR Portal) |
| **Detection Status** | **True Positive (Confirmed Domain Credential Theft & Multi-Sensor Telemetry Triangulation)** |
| **Triage Confidence** | **Critical** (Correlated across OPNsense Firewall Live View, Attacker HTTP Sink Logs, and Wazuh SIEM) |
| **MITRE Navigator Layer** | [`AGC-008.json`](../../../MITRE-Mapping/layers/AGC-008.json) |
| **Kill-Chain Stage** | Initial Access & Credential Harvesting (Scenario 8 of 100) |

### Incident Summary
In scenario AGC-008, the external adversary deployed an advanced psychological engineering vector: an **urgency-framed corporate password expiration lure**. Rather than relying on curiosity or greed (such as documents or invoices), the adversary weaponized corporate compliance policies and fear of operational lockout to coerce victim `michael.chen` into voluntarily surrendering his active domain credentials.

Spoofing the internal Ashford Grove IT Infrastructure Support team (`it-support@ashfordgrove.local`), the adversary delivered an email lure (`agc008-email.eml`) warning that corporate policy `POL-SEC-04` mandated password rotation within 24 hours to prevent automatic account suspension across email, VPN, ERP, and internal shares. The email directed the victim to an external self-service password reset (SSPR) portal hosted on adversary infrastructure at `http://10.10.40.10/portal-login?action=reset&user=michael.chen`.

Upon clicking the link, Microsoft Edge rendered a tailored replica of the corporate IAM portal. Crucially, the form requested both the victim's **Current Domain Password** and a new passphrase. Victim `michael.chen` submitted his genuine Active Directory password (`Soclab24`).

Investigating analyst **Ali (TOOSHY2)** executed full-spectrum incident triage:
1. Validated baseline operational readiness across Wazuh SIEM agents (`AD-DC-01` and `COMPROMISED-01`) at 100% active health.
2. Audited adversary infrastructure on `EXT-ATTACKER-SIM`, confirming HTTP sink listener `attacker-http.service` active on TCP port 80.
3. Conducted forensic analysis of the email lure on `COMPROMISED-HOST-01`, verifying sender spoofing and external URL redirection parameters.
4. Documented client-side interaction in Microsoft Edge, capturing the credential submission payload.
5. Confirmed real-time credential compromise in attacker sink log `/opt/attacker/logs/captured-creds.log`, recording cleartext exfiltration of `current_password=Soclab24`.
6. Triangulated network egress on the **OPNsense Firewall** Live View, confirming permitted outbound traffic (`P14-RuleA`) from `10.10.10.103` to `10.10.40.10:80`.

---

## 2. Adversary Tradecraft & Attack Chain

```
       [Attacker: EXT-ATTACKER-SIM] (10.10.40.10)
                    |
                    | 1. Targeted Spearphishing Email: "it-support@ashfordgrove.local"
                    |    Subject: URGENT: Corporate Active Directory Password Expires in 24 Hours
                    |    Link: http://10.10.40.10/portal-login?action=reset&user=michael.chen
                    v
       [Victim Mailbox on COMPROMISED-HOST-01] (10.10.10.103)
                    |
                    | 2. User Clicks Phishing Link in Email Lure
                    |    Invokes Microsoft Edge browser
                    v
       [Web Navigation to External Harvester]
                    | GET /portal-login?action=reset&user=michael.chen
                    | Renders: "Ashford Grove Capital Self-Service Password Reset"
                    v
       [Victim Submits Active Domain Credentials]
                    | POST /portal-login:
                    | username=michael.chen@ashfordgrove.local
                    | current_password=Soclab24
                    | new_password=...
                    v
       [OPNsense Perimeter Firewall] (10.10.10.1)
                    | Rule P14-RuleA (LAN em1 -> 10.10.40.10:80)
                    | Action: [pass] logged in Live View at 19:47:30 UTC
                    v
       [Attacker Sink Log Capture]
                    | /opt/attacker/logs/captured-creds.log
                    | Confirmed: current_password=Soclab24 captured at 19:47:27 UTC
                    v
       [Enterprise SOC Triangulation & Threat Triage]
                    | Wazuh Endpoints validated Active
                    | Incident escalation authored & mitigation playbook documented
```

1. **Pretext Framing:** The password-reset pretext preys on caution rather than curiosity. Employees are conditioned to comply promptly with IT security notices, reducing skepticism towards credential prompts.
2. **Double-Harvest Trap:** By requesting both the "Current Password" and "New Passphrase," the adversary harvests valid, active credentials while leaving the victim believing they completed routine maintenance.
3. **Egress Triangulation:** The HTTP POST request crosses the internal LAN segment through OPNsense interface `em1`, permitted via rule `P14-RuleA`, landing directly in the adversary capture database.

---

## 3. Hands-On Execution & Forensic Evidence

### Step 1: Pre-Flight Baseline & Operational Readiness
Prior to attack simulation, sensor health and telemetry forwarders were verified across all monitoring tiers:

| Monitoring Layer | System Node | IP Address | Status | Verification Metric |
|:---|:---|:---|:---|:---|
| **Endpoint SIEM / EDR** | `COMPROMISED-01` (004) | 10.10.10.103 | **Active (100%)** | Wazuh Endpoints Summary Dashboard |
| **Domain Controller** | `AD-DC-01` (001) | 10.10.10.10 | **Active (100%)** | Wazuh Endpoints Summary Dashboard |
| **Adversary HTTP Sink** | `EXT-ATTACKER-SIM` | 10.10.40.10 | **Listening** | TCP Port 80 (`attacker-http.service`) |
| **Perimeter Firewall** | `OPNsense-FW` | 10.10.10.1 | **Operational** | Default-Deny Active / Rule `P14-RuleA` Logging |
| **Network Sensor (NSM)** | `SECURITY-ONION-01` | 10.10.30.20 | **Healthy** | Zeek & Suricata Standby Telemetry |

Accessing the Wazuh Dashboard at `https://10.10.30.10`, both `AD-DC-01` (Agent `001`) and `COMPROMISED-01` (Agent `004`) were validated in an active reporting status:

![Wazuh Agent Baseline](screenshots/AGC-008-1.png)
*Figure 1: Wazuh Endpoints Summary on `MGMT-GUI-TEMP` confirming Agent 001 (`AD-DC-01`, `10.10.10.10`) and Agent 004 (`COMPROMISED-01`, `10.10.10.103`) in 100% active operational state.*

---

### Step 2: Adversary Infrastructure Staging & HTTP Sink Audit
On `EXT-ATTACKER-SIM` (`10.10.40.10`), the adversary credential harvesting sink daemon was audited and confirmed operational on TCP port 80:

```bash
sudo systemctl status attacker-http.service
```

![Attacker Service Status](screenshots/AGC-008-2.png)
*Figure 2: `EXT-ATTACKER-SIM` terminal displaying `attacker-http.service` active and running on TCP port 80 serving `/opt/attacker/http_sink.py`.*

---

### Step 3: Phishing Lure Delivery & Visual Header Inspection
The spearphishing lure `agc008-email.eml` was delivered to `COMPROMISED-HOST-01`. Analyst inspection confirmed spoofed IT support branding, corporate policy citation (`POL-SEC-04`), and the external URL pointing to `10.10.40.10`:

```text
From: "Ashford Grove IT Support" <it-support@ashfordgrove.local>
To: michael.chen@ashfordgrove.local
Subject: URGENT: Corporate Active Directory Password Expires in 24 Hours
Date: Sat, 17 Oct 2026 14:00:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Dear Michael Chen,

This is an automated notification from the Ashford Grove IT Infrastructure Security Team.

In compliance with corporate policy POL-SEC-04 (Mandatory 90-Day Password Rotation), your Active Directory domain password for account 'michael.chen' is scheduled to expire in 24 hours.

If your password is not rotated before the expiration window, your account will be automatically locked, and access to corporate email, VPN, ERP, and internal network shares will be suspended.

Please use the secure self-service portal below to rotate your password immediately:

http://10.10.40.10/portal-login?action=reset&user=michael.chen

Instructions:
1. Access the link above from an internal corporate workstation.
2. Enter your current Active Directory domain credentials.
3. Specify and confirm your new corporate passphrase (minimum 12 characters).

If you have questions or require technical assistance, please submit an internal helpdesk ticket.

Regards,
IT Infrastructure & Identity Operations
Ashford Grove Corporation
helpdesk@ashfordgrove.local
```

![Phishing Email Lure Inspection](screenshots/AGC-008-3.png)
*Figure 3: Forensic header inspection of `agc008-email.eml` in Notepad on `COMPROMISED-HOST-01`: highlighting spoofed sender, urgency subject line, and embedded external reset link.*

---

### Step 4: Deceptive Credential Harvesting Portal (Edge Browser Execution)
Victim `michael.chen` opened the reset URL in Microsoft Edge. The rendered page replicated the corporate identity management portal, displaying an urgent expiration alert banner. The victim submitted his corporate username along with his current Active Directory domain password (`Soclab24`):

![SSPR Portal Execution](screenshots/AGC-008-4.png)
*Figure 4: Microsoft Edge rendering the deceptive Ashford Grove Capital Self-Service Password Reset portal on `http://10.10.40.10/portal-login`: highlighting address bar, corporate IAM branding, 24-hour expiration notice, pre-filled username, and populated Current Domain Password field.*

---

### Step 5: Adversary Credential Capture Verification (Sink Logs)
Upon clicking "Update & Rotate Password", an unencrypted HTTP POST request transmitted the form body to `EXT-ATTACKER-SIM`. Interrogating `/opt/attacker/logs/captured-creds.log` on Kali confirmed immediate cleartext exfiltration:

```text
2026-11-30T19:47:27Z src=10.10.10.103 proto=http path=/portal-login data='username=michael.chen%40ashfordgrove.local&current_password=Soclab24&new_password=alihayder&confirm_password=alihayder'
```

![Attacker Credential Log](screenshots/AGC-008-5.png)
*Figure 5: `EXT-ATTACKER-SIM` terminal displaying `/opt/attacker/logs/captured-creds.log`: documenting historical compromise records and highlighting the fresh capture of `current_password=Soclab24` at `2026-11-30T19:47:27Z`.*

---

### Step 6: Perimeter Firewall Egress Triangulation (OPNsense Live View)
To verify network transport and perimeter rule attribution, analyst Ali interrogated the **OPNsense Firewall Live View** at `https://10.10.10.1`:

| Firewall Attribute | Observed Value |
|:---|:---|
| **Timestamp** | `2026-11-30T19:47:30` |
| **Action** | `[pass]` |
| **Interface** | `em1` (LAN) |
| **Source IP** | `10.10.10.103` (COMPROMISED-HOST-01) |
| **Destination IP** | `10.10.40.10` (EXT-ATTACKER-SIM) |
| **Destination Port** | `80` (HTTP) |
| **Rule Label** | `P14-RuleA: COMPROMISED-01 -> EXT-ATTACKER-SIM tcp/80 (phishing/C2 HTTP)` |

![OPNsense Firewall Egress Pass](screenshots/AGC-008-6.png)
*Figure 6: OPNsense Firewall Detailed Rule Info modal on `MGMT-GUI-TEMP`: confirming outbound pass action, LAN interface `em1`, target IP `10.10.40.10:80`, and rule label `P14-RuleA` matching the credential post timestamp.*

---

## 4. Cross-Scenario Analysis & False Positive Relationship

### Relationship with AGC-003
Both AGC-003 and AGC-008 target the same external credential-harvesting endpoint (`10.10.40.10/portal-login`) and generate identical network-layer signatures: an outbound HTTP POST carrying `username` and `password` parameters. However, their social engineering pretexts differ critically:
* **AGC-003 (Document Review Pretext):** Relies on curiosity and collaborative trust ("Please review shared financial document").
* **AGC-008 (Security Rotation Pretext):** Relies on compliance fear and urgency ("Your password expires in 24 hours"). This vector exhibits a significantly higher conversion rate in corporate environments because it simulates legitimate IT security workflows.

### False Positive Twin: AGC-085
Scenario **AGC-085** (*False Positive: Off-Hours Service Account Logon*) represents the operational counterpart to this incident. If the adversary subsequently uses the stolen credentials (`michael.chen` / `Soclab24`) to authenticate to domain services outside business hours, the resulting security alerts (Event ID 4624 / Rule 60118) must be distinguished from benign scheduled maintenance. The forensic evidence established in AGC-008 proves prior credential theft, converting what might appear as an ambiguous off-hours anomaly into a high-severity confirmed compromise.

---

## 5. Containment & Remediation Playbook

```
                  PHASE 1: IMMEDIATE CONTAINMENT (T0 - 15m)
                                |
        +-----------------------+-----------------------+
        |                                               |
  Perimeter Block                                Session Revocation
  - Block 10.10.40.10 on OPNsense               - Revoke active Kerberos TGTs.
    perimeter firewall.                           - Terminate active user sessions.
        |                                               |
        +-----------------------+-----------------------+
                                |
                 PHASE 2: ENTERPRISE REMEDIATION (T15m - 2h)
                                |
        +-----------------------+-----------------------+
        |                                               |
  Mailbox Sweep & Purge                         Credential Rotation Notice
  - Search Exchange mailboxes for               - In production: Force immediate
    Subject: "Password Expires".                  password reset on AD-DC-01.
  - Purge identical lure messages.              - [Lab Continuity Note: User
                                                  account kept active for
                                                  subsequent attack chain testing].
        |                                               |
        +-----------------------+-----------------------+
                                |
                 PHASE 3: LONG-TERM HARDENING
                                |
        +-----------------------+-----------------------+
        |                                               |
  FIDO2 / Hardware MFA                          Web Content Filtering
  - Mandate phishing-resistant                  - Block unclassified external
    authentication (FIDO2 / WebAuthn).            IP-based HTTP post destinations.
```

> **Lab Continuity Note:** In an enterprise production incident, the SOC analyst would immediately enforce a password reset and account lockout on `AD-DC-01` (`michael.chen`). In this persistent multi-scenario laboratory environment, Active Directory account modification was intentionally bypassed to preserve authentic credential access for upcoming lateral movement, persistence, and privilege escalation scenarios (AGC-009 through AGC-100).

---

## 6. SOC L1 ➔ L2 Escalation Ticket

```ini
[TICKET HANDOVER: TIER 1 -> TIER 2]
Ticket ID       : INC-AGC-008
Severity / Pri  : CRITICAL (P1 - Domain Credential Compromise)
Triage Verdict  : True Positive (Confirmed Password Exfiltration)
Assigned Analyst: Ali (TOOSHY2) | Shift UTC: 2026-11-30
Target Scope    : COMPROMISED-01 (10.10.10.103) \ michael.chen
Adversary Infra : EXT-ATTACKER-SIM (10.10.40.10:80) /portal-login

[INCIDENT SUMMARY]
Adversary delivered an urgent IT-themed password expiration
lure (agc008-email.eml) to victim michael.chen. Victim clicked
external reset link and submitted valid Active Directory domain
credentials to adversary credential harvester (10.10.40.10).

[TRIAGE EVIDENCE]
• Phish Pretext : Urgent 24h password expiration notice.
• Lure URL      : http://10.10.40.10/portal-login?action=reset...
• Browser Run   : Microsoft Edge navigated to external IP.
• Firewall Log  : OPNsense Live View confirmed LAN egress pass.
• Attacker Sink : Confirmed cleartext capture of Soclab24 pass.
• SIEM Baseline : Wazuh Agents 001 and 004 verified active.

[ACTION ITEMS FOR TIER 2]
[ ] Invalidate all active Kerberos TGT tickets for user.
[ ] Block 10.10.40.10 at corporate boundary firewall.
[ ] Sweep mailboxes for identical password reset lures.
[ ] Audit authentication logs for unauthorized user logons.
[ ] Enforce mandatory MFA for all external SSO endpoints.
```

---

## 7. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence & Observation | Verdict / Confidence |
|:---|:---|:---|:---|:---|
| **Initial Access (TA0001)** | `T1566.002` | Spearphishing Link | Delivery of email lure citing 24h password expiration with embedded link to external harvesting portal. | **True Positive / Critical** |
| **Credential Access (TA0006)** | `T1056.003` | Web Portal Credential Harvesting | Victim submitted domain credentials on spoofed SSPR portal, captured in cleartext on adversary sink. | **True Positive / Critical** |
| **Command & Control (TA0011)** | `T1071.001` | Application Layer: Web Protocols | Outbound HTTP traffic from `10.10.10.103` to `10.10.40.10:80` logged and permitted by OPNsense (`P14-RuleA`). | **True Positive / Critical** |
| **Execution (TA0002)** | `T1204.001` | User Execution: Malicious Link | Victim clicked embedded phishing link in email, invoking browser execution. | **True Positive / Critical** |
| **Initial Access (TA0001)** | `T1078` | Valid Accounts | Compromised credentials (`michael.chen` / `Soclab24`) provide adversary authenticated domain access. | **True Positive / Critical** |

---

## 8. Incident Artifact Fingerprints

| Artifact Name | Location | Type | Details / Forensic Value |
|:---|:---|:---|:---|
| `agc008-email.eml` | Victim Desktop / Delivery Path | RFC 822 Email | Sender: `it-support@ashfordgrove.local`, Pretext: POL-SEC-04 24h expiration |
| Phishing URL | `http://10.10.40.10/portal-login?action=reset&user=michael.chen` | Web URL | Hosted on `EXT-ATTACKER-SIM:80`, spoofed SSPR interface |
| `captured-creds.log` | `EXT-ATTACKER-SIM:/opt/attacker/logs/` | Log File | Recorded cleartext submission: `current_password=Soclab24` at 19:47:27 UTC |
| Firewall State | OPNsense Live View (`em1`) | Network Flow | Source: `10.10.10.103`, Destination: `10.10.40.10:80`, Rule: `P14-RuleA` |

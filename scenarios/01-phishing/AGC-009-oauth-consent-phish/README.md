# AGC-009 — OAuth-Consent Phishing (Illicit Consent Grant & Application Token Theft)

<p align="center">
  <img alt="Category" src="https://img.shields.io/badge/Category-01--Phishing-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Technique" src="https://img.shields.io/badge/MITRE-T1528-red?style=for-the-badge&labelColor=0B1220">
  <img alt="Verdict" src="https://img.shields.io/badge/Verdict-True%20Positive-critical?style=for-the-badge&labelColor=0B1220">
  <img alt="Confidence" src="https://img.shields.io/badge/Confidence-Critical-red?style=for-the-badge&labelColor=0B1220">
  <img alt="Execution" src="https://img.shields.io/badge/Execution-Live%20Simulation-success?style=for-the-badge&labelColor=0B1220">
</p>

---

## 1. Overview & Case Metadata

| Case Attribute | Value / Specification |
|:---|:---|
| **Incident ID** | `AGC-009` (`T100-009`) |
| **Primary Technique** | **Credential Access (TA0006)** — `T1528` (Steal Application Access Token: Illicit OAuth 2.0 Consent Grant) |
| **Secondary Techniques** | `T1566.002` (Spearphishing Link: Third-Party App Integration Pretext), `T1204.001` (User Execution: Malicious Link / Consent Grant), `T1071.001` (Application Layer Protocol: Web Protocols), `T1550.001` (Use Alternate Authentication Material: Application Access Token) |
| **Investigating Analyst** | **Ali (TOOSHY2)** |
| **Execution Date & Time** | 2026-12-01 — 04:07 to 04:30 UTC |
| **Target Host** | `COMPROMISED-HOST-01` (`10.10.10.103` — `ASHFORDGROVE\michael.chen`) |
| **Adversary Infrastructure** | `EXT-ATTACKER-SIM` (`10.10.40.10:80` — Spoofed Ashford Grove OAuth 2.0 Consent Gateway) |
| **Detection Status** | **True Positive (Confirmed Illicit OAuth Consent Grant & Multi-Sensor Telemetry Triangulation)** |
| **Triage Confidence** | **Critical** (Correlated across OPNsense Firewall Live View, Attacker HTTP Sink Logs, and Wazuh SIEM) |
| **MITRE Navigator Layer** | [`AGC-009.json`](../../../MITRE-Mapping/layers/AGC-009.json) |
| **Kill-Chain Stage** | Initial Access & Token-Based Credential Access (Scenario 9 of 100) |

### Incident Summary
Scenario **AGC-009** marks a strategic shift beyond traditional password harvesting (`AGC-003` and `AGC-008`) into modern cloud and identity-layer tradecraft: **Illicit Consent Grant / OAuth-Consent Phishing (`T1528`)**. Instead of asking the victim for a domain password — which can be thwarted by FIDO2/MFA or invalidated by a routine password reset — the adversary coerces the user into delegating persistent API permissions directly to an attacker-controlled third-party application.

Posing as **Enterprise App Integrations** (`integrations@ashfordgrove-apps.net`), the adversary delivered an onboarding invitation (`agc009-email.eml`) instructing `michael.chen` to connect the *"Ashford Grove AI Meeting & Document Assistant"* using his existing corporate Single Sign-On (SSO) identity — explicitly emphasizing that **no password is required**. The embedded authorization URL (`http://10.10.40.10/portal-login?app=ai-scheduler&scope=Mail.Read+Files.Read.All+Calendars.Read+offline_access`) directed Microsoft Edge to a deceptive OAuth 2.0 consent prompt hosted on adversary infrastructure (`10.10.40.10`).

The consent dialog requested four broad delegated scopes — including three high-risk permissions: `Mail.Read` (mailbox access), `Files.Read.All` (shared corporate documents), and `offline_access` (persistent background refresh token). When `michael.chen` clicked **Accept & Authorize**, the client transmitted the authorization grant (`action=allow`) for `client_id=ai-scheduler-assistant` across the perimeter without ever exposing a password.

Investigating analyst **Ali (TOOSHY2)** executed end-to-end forensic triage:
1. Verified baseline SIEM sensor health in **Wazuh Endpoints Summary**, confirming `AD-DC-01` (Agent `001`) and `COMPROMISED-01` (Agent `004`) active at 100% (`v4.14.7`).
2. Audited adversary infrastructure on `EXT-ATTACKER-SIM`, confirming `attacker-http.service` (PID `514`) listening on TCP port `80`.
3. Performed RFC 822 header and body inspection of `agc009-email.eml` on `COMPROMISED-HOST-01`, identifying the external lookalike domain (`ashfordgrove-apps.net`), `X-Originating-IP: [10.10.40.10]`, and OAuth scope query parameters.
4. Documented the live OAuth 2.0 consent interface in Microsoft Edge, capturing the requested high-risk API scopes and unverified publisher notice.
5. Confirmed authorization grant capture in `/opt/attacker/logs/captured-creds.log` at `2026-12-01T04:26:02Z`, recording `action=allow` with `Mail.Read`, `Files.Read.All`, `Calendars.Read`, and `offline_access`.
6. Triangulated outbound network egress in **OPNsense Firewall Live View** at `2026-12-01T04:26:04`, matching `LAN` interface `em1` pass rule `P14-RuleA` (`rulenr: 121`) from `10.10.10.103` to `10.10.40.10:80`.

---

## 2. Adversary Tradecraft & Attack Chain

```
       [Attacker: EXT-ATTACKER-SIM] (10.10.40.10)
                    |
                    | 1. Spearphishing Email: integrations@ashfordgrove-apps.net
                    |    Subject: Action Required: Connect Ashford Grove AI Meeting
                    |             & Document Assistant
                    |    Link: http://10.10.40.10/portal-login?app=ai-scheduler
                    |          &scope=Mail.Read+Files.Read.All+Calendars.Read+offline_access
                    v
       [Victim Workstation: COMPROMISED-HOST-01] (10.10.10.103)
                    |
                    | 2. User Opens Email Lure & Clicks Authorization Link
                    |    Microsoft Edge navigates to 10.10.40.10/portal-login
                    v
       [Deceptive OAuth 2.0 Consent Screen]
                    | Renders: "Ashford Grove Capital — Identity & Access Management"
                    | Pre-filled SSO Identity: michael.chen@ashfordgrove.local
                    | High-Risk Scopes: Mail.Read, Files.Read.All, offline_access
                    v
       [Victim Clicks "Accept & Authorize" (Zero Password Entered)]
                    | POST /portal-login
                    | user=michael.chen@ashfordgrove.local
                    | client_id=ai-scheduler-assistant
                    | scope=Mail.Read Files.Read.All Calendars.Read offline_access
                    | action=allow
                    v
       [OPNsense Perimeter Firewall] (10.10.10.1)
                    | Interface: em1 (LAN In) | Rule: P14-RuleA (rulenr 121)
                    | Action: [pass] 10.10.10.103 -> 10.10.40.10:80 (04:26:04)
                    v
       [Attacker Sink Log Capture]
                    | /opt/attacker/logs/captured-creds.log
                    | Confirmed: action=allow & scopes captured at 04:26:02Z
                    v
       [Enterprise SOC Triage & Identity-Layer Remediation]
                    | Password reset ALONE fails to revoke OAuth Refresh Tokens;
                    | Mandatory IdP grant revocation + Admin Consent governance.
```

### Why OAuth-Consent Phishing Breaks Traditional Defenses
1. **MFA Bypass by Design:** Because the victim approves the application inside an already-authenticated SSO session, multi-factor authentication (including FIDO2 security keys) does not block the delegated token grant.
2. **Persistence Survives Password Rotation:** Unlike stolen passwords (`AGC-008`), an issued OAuth 2.0 **Refresh Token** (`offline_access`) remains valid even after the user changes their domain/cloud password, until an administrator explicitly revokes the application grant and invalidates all refresh tokens in the Identity Provider (IdP).
3. **Low-Noise Data Exfiltration:** Subsequent adversary access to emails (`Mail.Read`) and documents (`Files.Read.All`) occurs over legitimate Graph/REST API endpoints, generating zero interactive sign-in anomalies or failed logon bursts.

---

## 3. Hands-On Execution & Forensic Evidence

### Step 1: Pre-Flight Baseline & Operational Readiness
Before launching the simulation, core monitoring and infrastructure nodes were verified operational:

| Monitoring Layer | System Node | IP Address | Status | Verification Metric |
|:---|:---|:---|:---|:---|
| **Endpoint SIEM / EDR** | `COMPROMISED-01` (Agent `004`) | `10.10.10.103` | **Active (100%)** | Wazuh Endpoints Summary (`v4.14.7`) |
| **Domain Controller** | `AD-DC-01` (Agent `001`) | `10.10.10.10` | **Active (100%)** | Wazuh Endpoints Summary (`v4.14.7`) |
| **Adversary HTTP Sink** | `EXT-ATTACKER-SIM` | `10.10.40.10` | **Listening** | TCP Port `80` (`attacker-http.service`, PID `514`) |
| **Perimeter Firewall** | `OPNsense-FW` | `10.10.10.1` | **Operational** | Default-Deny Active / Rule `P14-RuleA` Logging |
| **Analyst Workstation** | `MGMT-GUI-TEMP` | `10.10.10.20` | **Operational** | Firefox access to Wazuh & OPNsense consoles |

Accessing the Wazuh Dashboard (`http://10.10.30.10/app/endpoints-summary#/agents-preview/`) at `04:09 UTC` confirmed both `AD-DC-01` (`Windows Server 2022 10.0.20348.587`) and `COMPROMISED-01` (`Windows 11 Pro 10.0.26200.9974`) reporting in active status:

![Wazuh Agent Baseline](screenshots/AGC-009-1.png)
*Figure 1: Wazuh Endpoints Summary on `MGMT-GUI-TEMP` confirming Agent `001` (`AD-DC-01`, `10.10.10.10`) and Agent `004` (`COMPROMISED-01`, `10.10.10.103`) active (`v4.14.7`) prior to simulation.*

---

### Step 2: Adversary Infrastructure Audit (`EXT-ATTACKER-SIM`)
On `EXT-ATTACKER-SIM` (`10.10.40.10`), the adversary HTTP listener `attacker-http.service` was verified active and serving the OAuth consent gateway (`/opt/attacker/www/index.html`) on TCP port `80`:

```bash
sudo systemctl status attacker-http.service
```

![Attacker Service Status](screenshots/AGC-009-2.png)
*Figure 2: `EXT-ATTACKER-SIM` terminal confirming `attacker-http.service` loaded/enabled and `active (running)` since `2026-12-01 04:07:07 UTC` (Main PID `514`, `/usr/bin/python3 /opt/attacker/http_sink.py 80`).*

---

### Step 3: Phishing Lure Delivery & RFC 822 Header Inspection
The OAuth onboarding lure `agc009-email.eml` (`1,407 characters`, UTF-8) was staged on `COMPROMISED-HOST-01`. Forensic review in Notepad exposed an external lookalike sender domain (`ashfordgrove-apps.net`), originating IP `10.10.40.10`, and an authorization URL requesting high-privilege API scopes:

```text
From: Enterprise App Integrations <integrations@ashfordgrove-apps.net>
To: Michael Chen <michael.chen@ashfordgrove.local>
Subject: Action Required: Connect Ashford Grove AI Meeting & Document Assistant
Date: Tue, 01 Dec 2026 05:30:00 +0300
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"
Message-ID: <oauth-invite-20261201-9941@ashfordgrove-apps.net>
X-Originating-IP: [10.10.40.10]

Hello Michael,

IT Operations has rolled out the new "Ashford Grove AI Meeting & Document Assistant"
to automatically summarize executive meetings, sync action items to your calendar,
and index shared Q4 project documents.

Your department (Finance & Operations) has been enabled for early onboarding.
No password is required — simply authorize the application using your existing
Ashford Grove Single Sign-On (SSO) identity:

Authorize Application:
http://10.10.40.10/portal-login?app=ai-scheduler&scope=Mail.Read+Files.Read.All+Calendars.Read+offline_access

Requested Application Permissions:
- Read your email messages (Mail.Read)
- Access shared files and documents (Files.Read.All)
- Read your calendar events (Calendars.Read)
- Maintain background sync access (offline_access)

Please complete authorization before 17:00 UTC today to ensure your Q4 meeting
notes are synced automatically.
```

![Phishing Email Lure Inspection](screenshots/AGC-009-3.png)
*Figure 3: Forensic header inspection of `agc009-email.eml` in Notepad on `COMPROMISED-HOST-01`, highlighting the spoofed integration sender (`integrations@ashfordgrove-apps.net`), subject line, and OAuth scope authorization link.*

---

### Step 4: Deceptive OAuth 2.0 Consent Interface (Edge Execution)
Victim `michael.chen` opened the link in Microsoft Edge. The browser rendered a corporate-branded **Ashford Grove Capital — Identity & Access Management (OAuth 2.0)** consent dialog displaying the victim's active identity (`michael.chen@ashfordgrove.local`), an external publisher warning (`ashfordgrove-apps.net`), and four requested scopes — without prompting for a password:

![OAuth Consent Screen](screenshots/AGC-009-4.png)
*Figure 4: Microsoft Edge rendering the deceptive OAuth 2.0 consent prompt on `http://10.10.40.10/portal-login`, highlighting the raw external IP in the URL bar, active SSO identity, high-risk delegated scopes (`Mail.Read`, `Files.Read.All`, `offline_access`), and the `Accept & Authorize` button.*

---

### Step 5: Adversary Consent Grant Capture Verification (Sink Logs)
Upon clicking **Accept & Authorize**, Microsoft Edge transmitted an HTTP `POST` request to `/portal-login` granting delegated access. Auditing `/opt/attacker/logs/captured-creds.log` on `EXT-ATTACKER-SIM` confirmed capture at `2026-12-01T04:26:02Z`:

```text
2026-12-01T04:26:02Z src=10.10.10.103 proto=http path=/portal-login data='user=michael.chen%40ashfordgrove.local&client_id=ai-scheduler-assistant&scope=Mail.Read+Files.Read.All+Calendars.Read+offline_access&action=allow'
```

![Attacker Token Grant Capture](screenshots/AGC-009-5.png)
*Figure 5: `EXT-ATTACKER-SIM` terminal displaying `/opt/attacker/logs/captured-creds.log`, highlighting the captured OAuth authorization grant (`client_id=ai-scheduler-assistant`, `scope=Mail.Read+Files.Read.All+Calendars.Read+offline_access`, `action=allow`) from `10.10.10.103` at `2026-12-01T04:26:02Z`.*

---

### Step 6: Perimeter Firewall Egress Triangulation (OPNsense Live View)
To correlate network transport and firewall policy attribution, analyst Ali inspected the **OPNsense Firewall Live View** (`http://10.10.10.1/ui/diagnostics/firewall/log`), confirming the exact outbound flow two seconds within the sink timestamp:

| Firewall Attribute | Observed Value |
|:---|:---|
| **Timestamp** | `2026-12-01T04:26:04` |
| **Action / Direction** | `[pass]` / `[in]` |
| **Interface** | `em1` (LAN) |
| **Source IP** | `10.10.10.103` (`COMPROMISED-HOST-01`) |
| **Destination IP / Port** | `10.10.40.10` : `80` (`TCP` / `protonum 6`) |
| **Rule Number / RID** | `rulenr: 121` / `rid: 058eec2141611cad425560edfdfa2920` |
| **Rule Label** | `P14-RuleA: COMPROMISED-01 -> EXT-ATTACKER-SIM tcp/80 (phishing/C2 HTTP)` |

![OPNsense Firewall Egress Pass](screenshots/AGC-009-6.png)
*Figure 6: OPNsense Firewall Detailed Rule Info modal on `MGMT-GUI-TEMP`, confirming `action: [pass]`, `dir: [in]`, `interface: em1`, `dst: 10.10.40.10:80`, and rule `P14-RuleA` matching the `04:26` UTC OAuth grant event.*

---

## 4. Cross-Scenario Analysis & Cloud Telemetry Scope

### Evolution from AGC-008 to AGC-009
| Dimension | AGC-008 (Password-Reset Lure) | AGC-009 (OAuth-Consent Phishing) |
|:---|:---|:---|
| **Primary MITRE ID** | `T1566.002` + `T1056.003` | `T1528` (Steal Application Access Token) |
| **Secret Compromised** | Cleartext AD password (`Soclab24`) | Delegated OAuth Access & Refresh Tokens |
| **Defeated by FIDO2/MFA?** | Yes (blocks unauthorized sign-in) | **No** (user consents inside authenticated SSO) |
| **Fixed by Password Reset?** | Yes (invalidates stolen password) | **No** (refresh token persists past reset) |
| **Primary Remediation** | Reset password + revoke Kerberos TGT | Revoke OAuth grant + revoke refresh tokens + disable App |

### Enterprise IdP Telemetry & Lab Scope Note
In a cloud production tenant (Microsoft Entra ID / Google Workspace), an illicit consent grant also generates IdP audit events — specifically Entra ID **`Consent to application`** and **`Add OAuth2PermissionGrant`** (Operation `Add delegated permission grant`). Because this on-premises lab does not host a live cloud IdP tenant, the OAuth authorization workflow is faithfully simulated through the `EXT-ATTACKER-SIM` consent gateway, while enterprise IdP revocation commands and governance controls are documented in Section 5 below.

---

## 5. Containment & Remediation Playbook (Identity-Layer IR)

> **Critical SOC Lesson:** Changing `michael.chen`'s password alone **will NOT stop the adversary**. Because `offline_access` was granted, the adversary's refresh token continues minting valid API access tokens until the application permission grant is explicitly revoked in the Identity Provider.

```
            PHASE 1: IMMEDIATE APPLICATION REVOCATION (T0 - 15m)
                                     |
         +---------------------------+---------------------------+
         |                                                       |
   Revoke OAuth2 Permission Grant                        Invalidate Refresh Tokens
   - Remove delegated grant for user:                    - Revoke all active refresh
     Remove-MgUserOAuth2PermissionGrant                    tokens for michael.chen:
   - Disable/delete ServicePrincipal                       Revoke-MgUserAllRefreshToken
     for client_id: ai-scheduler-assistant.              - Terminate active API sessions.
         |                                                       |
         +---------------------------+---------------------------+
                                     |
             PHASE 2: PERIMETER BLOCKING & BLAST-RADIUS AUDIT (T15m - 1h)
                                     |
         +---------------------------+---------------------------+
         |                                                       |
   Firewall & Domain Shunning                            Tenant-Wide Consent Sweep
   - Block 10.10.40.10 on OPNsense.                      - Query IdP Audit Logs for any
   - Block lookalike domain:                               other users who consented to
     ashfordgrove-apps.net.                                ai-scheduler-assistant.
         |                                                       |
         +---------------------------+---------------------------+
                                     |
             PHASE 3: ENTERPRISE TENANT GOVERNANCE & HARDENING
                                     |
         +---------------------------+---------------------------+
         |                                                       |
   Enforce Admin Consent Workflow                        Conditional Access & App Policy
   - Set Entra ID / Workspace policy:                    - Require verified publishers
     "Do not allow user consent" for                       and IT Security approval for
     unverified third-party apps.                          Mail.Read / Files.Read.All.
```

### Production Microsoft Graph PowerShell Remediation Commands
```powershell
# 1. Identify delegated OAuth2 permission grants for the affected user
Get-MgUserOAuth2PermissionGrant -UserId "michael.chen@ashfordgrove.local"

# 2. Revoke the malicious OAuth2 permission grant by Grant ID
Remove-MgOAuth2PermissionGrant -OAuth2PermissionGrantId "<MALICIOUS_GRANT_ID>"

# 3. Invalidate all standing refresh tokens and active SSO sessions
Revoke-MgUserSignInSession -UserId "michael.chen@ashfordgrove.local"

# 4. Disable the malicious Enterprise Application (Service Principal) tenant-wide
Update-MgServicePrincipal -ServicePrincipalId "<SP_OBJECT_ID>" -AccountEnabled:$false
```

> **Lab Continuity Note:** In this persistent 100-scenario laboratory environment, `michael.chen`'s Active Directory account (`Soclab24`) was intentionally preserved unmodified — mirroring the real-world reality that OAuth token compromise does not require AD password alteration, while ensuring continuity for scenarios `AGC-010` through `AGC-100`.

---

## 6. SOC L1 ➔ L2 Escalation Ticket

```ini
[TICKET HANDOVER: TIER 1 -> TIER 2]
Ticket ID       : INC-AGC-009
Severity / Pri  : HIGH (P2 - Illicit OAuth Consent Grant)
Triage Verdict  : True Positive (Application Token Theft)
Assigned Analyst: Ali (TOOSHY2) | Shift UTC: 2026-12-01
Target Scope    : COMPROMISED-01 (10.10.10.103) \ michael.chen
Adversary Infra : EXT-ATTACKER-SIM (10.10.40.10:80)

[INCIDENT SUMMARY]
Adversary delivered an OAuth integration lure (agc009-email.eml)
to michael.chen from lookalike domain ashfordgrove-apps.net.
Victim opened deceptive OAuth 2.0 consent page on 10.10.40.10
and clicked Accept & Authorize, granting broad API scopes
(Mail.Read, Files.Read.All, Calendars.Read, offline_access)
to unverified app ai-scheduler-assistant (no password entered).

[TRIAGE EVIDENCE]
• Phish Pretext : AI Meeting Assistant SSO onboarding lure.
• Lure Sender   : integrations@ashfordgrove-apps.net.
• OAuth Scopes  : Mail.Read + Files.Read.All + offline_access.
• Sink Capture  : action=allow logged at 2026-12-01T04:26:02Z.
• Firewall Log  : OPNsense em1 P14-RuleA pass at 04:26:04 UTC.
• SIEM Baseline : Wazuh Agents 001 and 004 verified active.
• IR Critical   : Password reset alone will NOT revoke token.

[ACTION ITEMS FOR TIER 2]
[ ] Revoke OAuth2 permission grant for michael.chen in IdP.
[ ] Invalidate all standing refresh tokens and active sessions.
[ ] Disable ServicePrincipal for ai-scheduler-assistant app.
[ ] Sweep IdP audit logs for other users who granted consent.
[ ] Block 10.10.40.10 and ashfordgrove-apps.net at perimeter.
[ ] Enforce Admin Consent Workflow for unverified cloud apps.
```

---

## 7. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence & Observation | Verdict / Confidence |
|:---|:---|:---|:---|:---|
| **Credential Access (TA0006)** | `T1528` | Steal Application Access Token | Victim authorized malicious OAuth 2.0 app (`ai-scheduler-assistant`) with `Mail.Read`, `Files.Read.All`, `Calendars.Read`, and `offline_access` (`action=allow` captured at `04:26:02Z`). | **True Positive / Critical** |
| **Initial Access (TA0001)** | `T1566.002` | Spearphishing Link | Delivery of `agc009-email.eml` from lookalike domain `ashfordgrove-apps.net` containing OAuth authorization URL to `10.10.40.10`. | **True Positive / Critical** |
| **Execution (TA0002)** | `T1204.001` | User Execution: Malicious Link | Victim clicked embedded authorization link in email lure and approved delegated permissions in Microsoft Edge. | **True Positive / Critical** |
| **Command & Control (TA0011)** | `T1071.001` | Application Layer: Web Protocols | Outbound HTTP `POST` from `10.10.10.103` to `10.10.40.10:80` logged and permitted by OPNsense (`em1`, `P14-RuleA`, `rulenr 121`). | **True Positive / Critical** |
| **Defense Evasion / Lateral Movement** | `T1550.001` | Use Alternate Auth Material: Application Access Token | Standing `offline_access` refresh token enables MFA-bypassing API access to mail and files independent of user password rotation. | **True Positive / High** |

---

## 8. Incident Artifact Fingerprints

| Artifact Name | Location | Type | Details / Forensic Value |
|:---|:---|:---|:---|
| `agc009-email.eml` | Victim Desktop / `C:\PhishingDelivery\` | RFC 822 Email | Sender: `integrations@ashfordgrove-apps.net`, `Message-ID: <oauth-invite-20261201-9941@ashfordgrove-apps.net>`, `X-Originating-IP: [10.10.40.10]` |
| OAuth Lure URL | `http://10.10.40.10/portal-login?app=ai-scheduler&scope=Mail.Read+Files.Read.All+Calendars.Read+offline_access` | Web URL | Hosted on `EXT-ATTACKER-SIM:80` (`/opt/attacker/www/index.html`), spoofed Ashford Grove OAuth 2.0 IAM consent dialog |
| `captured-creds.log` | `EXT-ATTACKER-SIM:/opt/attacker/logs/` | Log File | Recorded OAuth grant `client_id=ai-scheduler-assistant` & `action=allow` at `2026-12-01T04:26:02Z` |
| Firewall State | OPNsense Live View (`em1`) | Network Flow | `10.10.10.103` ➔ `10.10.40.10:80` (`TCP`), `action=pass`, `rulenr=121`, `rid=058eec2141611cad425560edfdfa2920` (`P14-RuleA`) |

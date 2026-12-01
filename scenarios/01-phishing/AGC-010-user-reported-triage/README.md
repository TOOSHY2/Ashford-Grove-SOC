# AGC-010 — User-Reported Phishing Triage, Zero-Click Verification & Active Containment

<p align="center">
  <img alt="Category" src="https://img.shields.io/badge/Category-01--Phishing%20(10%2F10%20Complete)-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Workflow" src="https://img.shields.io/badge/Workflow-Phishing%20Triage%20%26%20Containment-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Verdict" src="https://img.shields.io/badge/Verdict-Triage%20Complete-success?style=for-the-badge&labelColor=0B1220">
  <img alt="Confidence" src="https://img.shields.io/badge/Confidence-High-yellow?style=for-the-badge&labelColor=0B1220">
  <img alt="Execution" src="https://img.shields.io/badge/Execution-Live%20Simulation-success?style=for-the-badge&labelColor=0B1220">
</p>

---

## 1. Overview & Case Metadata

| Case Attribute | Value / Specification |
|:---|:---|
| **Incident ID** | `AGC-010` (`T100-010` — **Category 01-Phishing Capstone: 10/10**) |
| **Workflow Type** | **User-Reported Phishing Triage & Active Containment** (Human Detection — No Prior SIEM Alert) |
| **Referenced Techniques** | `T1566.002` (Spearphishing Link: Lookalike Compliance Campaign), `T1566.001` (Spearphishing Attachment — Campaign Variant) |
| **Investigating Analyst** | **Ali (TOOSHY2)** |
| **Execution Date & Time** | 2026-12-01 — 18:10 to 18:36 UTC |
| **Reporting Host / User** | `COMPROMISED-HOST-01` (`10.10.10.103` — `ASHFORDGROVE\michael.chen`) |
| **Campaign Infrastructure** | Lookalike Domain `ashf0rdgrove[.]com` · External Harvester `10[.]10[.]40[.]10:80` |
| **Triage Verdict** | **Triage Complete — Confirmed Phishing / Zero-Click Verified & Safely Quarantined** |
| **Triage Confidence** | **High** (Correlated across Custom Offline EML Analyzer, Sysmon Negative Telemetry, OPNsense Firewall Live View, and SHA-256 Chain of Custody) |
| **MITRE Navigator Layer** | [`AGC-010.json`](../../../MITRE-Mapping/layers/AGC-010.json) |
| **Custom Blue Team Tools** | [`agc010_eml_triage.py`](tools/agc010_eml_triage.py) (Python) · [`Verify-ZeroClick.ps1`](tools/Verify-ZeroClick.ps1) (PowerShell) |
| **Kill-Chain Stage** | Initial Access Prevention & Phishing Track Closure (Scenario 10 of 100) |

### Incident Summary
Scenario **AGC-010** closes the ten-case **Phishing & Initial Access** track (`AGC-001` – `AGC-010`) by inverting the operational posture. Across `AGC-001` through `AGC-009`, the adversary succeeded in eliciting an initial click, macro run, credential submission, or OAuth consent grant. In **AGC-010**, security awareness training worked: employee `michael.chen` spotted a homoglyph lookalike domain (`compliance@ashf0rdgrove.com`, substituting the digit `0` for the letter `o`) and reported `agc010-reported-email.eml` directly to the SOC without clicking the embedded compliance link.

In enterprise SOC operations, however, an analyst **never takes a user's "I didn't click" statement on faith**. Investigating analyst **Ali (TOOSHY2)** executed a disciplined **"Trust, but Verify — Prove the Negative"** triage and active containment workflow:
1. Validated SIEM baseline health in **Wazuh Endpoints Summary** (`18:10 UTC`), confirming `AD-DC-01` (Agent `001`) and `COMPROMISED-01` (Agent `004`) active at 100% (`v4.14.7`).
2. Inspected raw RFC 822 headers of `agc010-reported-email.eml` (`1,677 bytes`) on `COMPROMISED-HOST-01` in Notepad without touching any link, confirming `SPF=fail`, `DKIM=none`, `DMARC=fail`, and the user's non-interaction note.
3. Ran custom offline Python forensic analyzer **[`agc010_eml_triage.py`](tools/agc010_eml_triage.py)** on `MGMT-GUI-TEMP` (`18:19 UTC`), generating SHA-256 (`98e61b6e0c374960ea654110b0a136040d13d866d0e116527f7673096186d4f3`), defanging IOCs (`ashf0rdgrove[.]com`, `10[.]10[.]40[.]10`), correlating the IP to the `AGC-001`–`AGC-009` campaign, scoring `100 / 100`, and exporting [`agc010-ioc-bundle.json`](agc010-ioc-bundle.json).
4. Executed custom Blue Team PowerShell verification and containment script **[`Verify-ZeroClick.ps1`](tools/Verify-ZeroClick.ps1) `-Quarantine`** on `COMPROMISED-HOST-01` (`18:25:09 UTC`), proving **0 Sysmon EID 3**, **0 Sysmon EID 22**, and **0 Sysmon EID 1** matches over the 60-minute lookback window, and safely quarantining the file to `C:\SOC-Quarantine\AGC-010\QUARANTINED_agc010-reported-email.eml` with identical SHA-256 chain of custody.
5. Corroborated negative endpoint telemetry in **OPNsense Firewall Live View** (`18:31 UTC`), confirming **zero new outbound `pass` flows** after email arrival (`18:12:27 UTC`), while distinguishing prior historical flows (`18:09:08` boot-time tab restore, `04:26:04` AGC-009, `19:47:30` AGC-008).
6. Finalized containment closure by reviewing the structured JSON IOC blocklist bundle and issuing the formal Tier-1 SOC user acknowledgement ([`agc010-soc-reply.txt`](agc010-soc-reply.txt)) reinforcing employee reporting behavior.

---

## 2. Blue Team Triage & Active Containment Workflow

```
       [Human Detection: michael.chen on COMPROMISED-HOST-01]
                    |
                    | 1. Employee Spots Homoglyph Domain (ashf0rdgrove.com)
                    |    Forwards agc010-reported-email.eml to SOC (Zero Clicks)
                    v
       [Stage 1: Offline Static EML Forensics (MGMT-GUI-TEMP)]
                    | Tool: python3 agc010_eml_triage.py --export-json
                    | -> SHA-256: 98e61b6e...96186d4f3 (Chain of Custody)
                    | -> Auth Failures: SPF=FAIL | DKIM=NONE | DMARC=FAIL
                    | -> Homoglyph Match: ashf0rdgrove.com -> ashfordgrove.com
                    | -> Campaign Link: 10[.]10[.]40[.]10 (AGC-001..AGC-009)
                    | -> Risk Score: 100 / 100 (CONFIRMED PHISHING)
                    v
       [Stage 2: Proving a Negative on Endpoint (COMPROMISED-01)]
                    | Tool: Verify-ZeroClick.ps1 -Quarantine (18:25:09 UTC)
                    | -> Sysmon EID  3 (TCP -> 10.10.40.10)    : 0 match(es)
                    | -> Sysmon EID 22 (DNS -> ashf0rdgrove)   : 0 match(es)
                    | -> Sysmon EID  1 (Process Args -> IOCs)  : 0 match(es)
                    | -> Verdict: ZERO-CLICK CONFIRMED
                    v
       [Stage 3: Perimeter Zero-Egress Corroboration (OPNsense-FW)]
                    | Live View Filter: 10.10.40.10 + action="pass" (18:31 UTC)
                    | -> Latest prior pass: 18:09:08 (pre-delivery VM boot)
                    | -> Post-delivery window (18:12 - 18:31): 0 new flows
                    v
       [Stage 4: Active Quarantine & Positive Reinforcement]
                    | -> File moved to C:\SOC-Quarantine\AGC-010\ (SHA-256 verified)
                    | -> agc010-ioc-bundle.json packaged for SEG / Firewall block
                    | -> agc010-soc-reply.txt sent thanking michael.chen
```

### Key Analytical Differentiators in AGC-010
1. **Proving a Negative Rigorously:** User assertions of *"I didn't click"* are treated as hypotheses until verified across both host telemetry (**Sysmon EID 3 / 22 / 1**) and perimeter flow logs (**OPNsense Live View**).
2. **Cross-Platform Chain of Custody:** Computing the exact same SHA-256 digest (`98e61b6e0c374960ea654110b0a136040d13d866d0e116527f7673096186d4f3`) independently on Ubuntu (`agc010_eml_triage.py`) and Windows (`Verify-ZeroClick.ps1`) guarantees evidence integrity from triage through quarantine.
3. **Human Sensor Reinforcement:** Recognizing and thanking the reporting employee directly strengthens organizational detection capability for emails that bypass gateway controls.

---

## 3. Hands-On Execution & Forensic Evidence

### Step 1: Pre-Flight Baseline & SIEM Sensor Readiness
Prior to processing the user report, core lab infrastructure and SIEM forwarders were validated operational:

| Monitoring Layer | System Node | IP Address | Status | Verification Metric |
|:---|:---|:---|:---|:---|
| **Endpoint SIEM / EDR** | `COMPROMISED-01` (Agent `004`) | `10.10.10.103` | **Active (100%)** | Wazuh Endpoints Summary (`v4.14.7`) |
| **Domain Controller** | `AD-DC-01` (Agent `001`) | `10.10.10.10` | **Active (100%)** | Wazuh Endpoints Summary (`v4.14.7`) |
| **Perimeter Firewall** | `OPNsense-FW` | `10.10.10.1` | **Operational** | Live View Logging Active (`em1` / `OPT3`) |
| **Analyst Workstation** | `MGMT-GUI-TEMP` | `10.10.10.20` | **Operational** | Python 3 Triage CLI + Wazuh / OPNsense UI |

Accessing the Wazuh Dashboard (`http://10.10.30.10/app/endpoints-summary#/agents-preview/`) at `18:10 UTC` confirmed both `AD-DC-01` (`Windows Server 2022 10.0.20348.587`) and `COMPROMISED-01` (`Windows 11 Pro 10.0.26200.9974`) active and reporting:

![Wazuh Agent Baseline](screenshots/AGC-010-1.png)
*Figure 1: Wazuh Endpoints Summary on `MGMT-GUI-TEMP` (`18:10 UTC`) confirming Agent `001` (`AD-DC-01`, `10.10.10.10`) and Agent `004` (`COMPROMISED-01`, `10.10.10.103`) active (`v4.14.7`).*

---

### Step 2: User-Reported Email Inspection (RFC 822 Headers)
The reported email `agc010-reported-email.eml` (`1,677 characters`, UTF-8) was inspected statically in Notepad on `COMPROMISED-HOST-01` without launching any browser or touching the embedded link:

```text
Return-Path: <bounce-q4-audit@ashf0rdgrove.com>
Delivered-To: michael.chen@ashfordgrove.local
Received: from mail-relay.ashf0rdgrove.com ([10.10.40.10])
        by mail.ashfordgrove.local with ESMTP id AGC010-88421
        for <michael.chen@ashfordgrove.local>; Tue, 01 Dec 2026 08:10:00 +0300
Authentication-Results: mail.ashfordgrove.local;
        spf=fail (...) smtp.mailfrom=bounce-q4-audit@ashf0rdgrove.com;
        dkim=none (message not signed);
        dmarc=fail (p=NONE dis=NONE) header.from=ashf0rdgrove.com
From: "Ashford Grove Compliance Office" <compliance@ashf0rdgrove.com>
Subject: Quarterly Compliance Review - Action Required
X-Originating-IP: [10.10.40.10]
X-User-Report-Note: Forwarded to SOC by michael.chen - "Suspicious domain spelling (0 instead of o). I did NOT click any link."
```

![User-Reported Email Header Inspection](screenshots/AGC-010-2.png)
*Figure 2: Static RFC 822 inspection of `agc010-reported-email.eml` in Notepad on `COMPROMISED-HOST-01`, highlighting `Delivered-To`, external relay `10.10.40.10`, `SPF/DKIM/DMARC` failures, employee non-click report note, and unclicked phishing URL.*

---

### Step 3: Automated Offline EML Forensic Triage (`agc010_eml_triage.py`)
On analyst workstation `MGMT-GUI-TEMP` (`18:19 UTC`), the custom zero-dependency Python triage tool **[`agc010_eml_triage.py`](tools/agc010_eml_triage.py)** analyzed the reported `.eml` offline (zero network fetches) and exported a structured JSON IOC containment bundle:

```bash
cd ~/AGC-010 && python3 agc010_eml_triage.py agc010-reported-email.eml --export-json agc010-ioc-bundle.json
```

| Triage Output Field | Extracted Value |
|:---|:---|
| **Evidence File & Size** | `agc010-reported-email.eml` (`1,677 bytes`) |
| **SHA-256 Digest** | `98e61b6e0c374960ea654110b0a136040d13d866d0e116527f7673096186d4f3` |
| **Defanged Sender Domain** | `ashf0rdgrove[.]com` (Homoglyph match against `ashfordgrove.com`) |
| **Defanged Infrastructure** | `10[.]10[.]40[.]10` · `hxxp://10[.]10[.]40[.]10/portal-login?ref=q4-compliance-audit&user=michael[.]chen` |
| **Campaign Correlation** | Matched active Ashford Grove threat actor IP (`AGC-001` – `AGC-009`) |
| **Risk Score & Verdict** | **`100 / 100`** — **`CONFIRMED PHISHING (HIGH RISK)`** |

![Offline EML Forensic Triage Output](screenshots/AGC-010-3.png)
*Figure 3: `MGMT-GUI-TEMP` terminal (`18:19 UTC`) displaying automated offline analysis via `agc010_eml_triage.py`: SHA-256 digest, defanged IOCs, 6 forensic findings, cross-campaign correlation, and `100 / 100 CONFIRMED PHISHING` verdict.*

---

### Step 4: Endpoint Zero-Click Verification & Active Quarantine (`Verify-ZeroClick.ps1`)
To forensically verify `michael.chen`'s statement and contain the file safely on `COMPROMISED-HOST-01`, analyst Ali ran **[`Verify-ZeroClick.ps1`](tools/Verify-ZeroClick.ps1) `-Quarantine`** in an elevated PowerShell console at `18:25:09 UTC`:

```powershell
powershell -ExecutionPolicy Bypass -File C:\SOC-Tools\Verify-ZeroClick.ps1 -Quarantine
```

| Telemetry / Action Check | Scope / Query | Result |
|:---|:---|:---|
| **Sysmon Event ID 3** | Outbound TCP connections to `10.10.40.10` (Last 60 min) | **`0 match(es)`** |
| **Sysmon Event ID 22** | DNS queries for `ashf0rdgrove.com` (Last 60 min) | **`0 match(es)`** |
| **Sysmon Event ID 1** | Process command-line arguments matching IOCs (Last 60 min) | **`0 match(es)`** |
| **Endpoint Verdict** | Correlated negative host telemetry | **`ZERO-CLICK CONFIRMED`** |
| **Active Quarantine** | Moved from Desktop ➔ `C:\SOC-Quarantine\AGC-010\QUARANTINED_agc010-reported-email.eml` | **SHA-256 Verified (`98E61B6E...86D4F3`)** |

![Zero-Click Endpoint Verification and Quarantine](screenshots/AGC-010-4.png)
*Figure 4: Elevated PowerShell on `COMPROMISED-HOST-01` (`18:25:09 UTC`) executing `Verify-ZeroClick.ps1 -Quarantine`: confirming `0 match(es)` across Sysmon EID 3, 22, and 1, printing `ZERO-CLICK CONFIRMED`, and quarantining the reported email with matching SHA-256 evidence hash.*

---

### Step 5: Perimeter Firewall Zero-Egress Corroboration (OPNsense Live View)
At `18:31 UTC`, analyst Ali inspected **OPNsense Firewall Live View** (`http://10.10.10.1/ui/diagnostics/firewall/log`) filtered on `10.10.40.10` and `action contains "pass"` to verify network-layer silence after email delivery (`18:12:27 UTC`):

| Observed OPNsense Timestamp | Context / Attribution | Significance for AGC-010 |
|:---|:---|:---|
| `2026-11-30T19:47:30` | Historical `AGC-008` (Password-Reset Lure) | Confirms persistent campaign infrastructure |
| `2026-12-01T04:26:04` | Historical `AGC-009` (OAuth-Consent Phish) | Confirms persistent campaign infrastructure |
| `2026-12-01T18:09:08` | Pre-delivery VM boot browser tab restore | Occurred **3m 19s BEFORE** `agc010-reported-email.eml` arrived (`18:12:27 UTC`) |
| **`18:12:27` – `18:31:00 UTC`** | **AGC-010 Active Triage Window (19 minutes)** | **`0` new `pass` flows** — network corroboration of Zero-Click verdict |

![OPNsense Firewall Zero-Egress Verification](screenshots/AGC-010-5.png)
*Figure 5: OPNsense Firewall Live View on `MGMT-GUI-TEMP` (`18:31 UTC`) filtered by `10.10.40.10` and `action contains "pass"`: demonstrating zero new outbound connections during the 19-minute window following `AGC-010` email delivery (`18:12:27 UTC`), while preserving clear visibility into prior campaign events.*

---

### Step 6: Containment Closure — IOC Blocklist Bundle & User Acknowledgement
To close the triage lifecycle, analyst Ali validated the exported JSON IOC bundle ([`agc010-ioc-bundle.json`](agc010-ioc-bundle.json)) ready for Secure Email Gateway (SEG) and OPNsense alias ingestion, and reviewed the official Tier-1 SOC acknowledgement message ([`agc010-soc-reply.txt`](agc010-soc-reply.txt)) sent to `michael.chen`:

![IOC Containment Bundle JSON](screenshots/AGC-010-6.png)
*Figure 6: `MGMT-GUI-TEMP` terminal (`18:35 UTC`) displaying the exported Threat Intelligence containment bundle `agc010-ioc-bundle.json` containing SHA-256 digest, parsed RFC 822 headers, defanged IOCs, 6 findings, and `risk_score: 100`.*

![SOC User Acknowledgement Reply](screenshots/AGC-010-7.png)
*Figure 7: `MGMT-GUI-TEMP` terminal (`18:36 UTC`) displaying the formal Tier-1 SOC acknowledgement (`agc010-soc-reply.txt`) thanking `michael.chen` for reporting the phishing email without clicking and confirming endpoint safety.*

---

## 4. Category 01-Phishing Campaign Correlation (`AGC-001` – `AGC-010` Complete)

Completing **AGC-010** marks **100% completion (10 / 10)** of the Phase-2 hand-executed **Phishing & Initial Access** track (`90` live forensic screenshots total). Cross-referencing `AGC-010` against the preceding nine incidents establishes a unified threat actor profile:

| Campaign Attribute | Observed Across `AGC-001` – `AGC-010` |
|:---|:---|
| **Consistent Infrastructure** | External harvester / C2 host `10.10.40.10` (`EXT-ATTACKER-SIM`, TCP/80 `/portal-login`) |
| **Recurring Lookalike Pattern** | Typosquatted / lookalike domains (`ashf0rdgrove.com`, `ashfordgrove-apps.net`) failing SPF/DKIM/DMARC |
| **Attack Progression** | Display-Name Spoof (`001`) ➔ Lookalike (`002`) ➔ Link Harvest (`003`) ➔ QR (`004`) ➔ Redirect (`005`) ➔ HTML Smuggling (`006`) ➔ Macro (`007`) ➔ SSPR Lure (`008`) ➔ OAuth Consent (`009`) ➔ **User Detection & Containment (`010`)** |
| **Primary Targeted Identity** | `ASHFORDGROVE\michael.chen` on `COMPROMISED-HOST-01` (`10.10.10.103`) |

---

## 5. Enterprise Containment & Remediation Playbook

```
            PHASE 1: IMMEDIATE VALIDATION & NEGATIVE PROOF (T0 - 5m)
                                     |
         +---------------------------+---------------------------+
         |                                                       |
   Offline Static EML Forensics                          Endpoint Zero-Click Proof
   - Run agc010_eml_triage.py (offline).                 - Run Verify-ZeroClick.ps1:
   - Confirm SPF/DKIM/DMARC fail &                         Sysmon EID 3 / 22 / 1 = 0 hits.
     homoglyph ashf0rdgrove.com.                         - OPNsense Live View = 0 new flows.
         |                                                       |
         +---------------------------+---------------------------+
                                     |
            PHASE 2: ACTIVE QUARANTINE & IOC BLOCKING (T5m - 15m)
                                     |
         +---------------------------+---------------------------+
         |                                                       |
   Local & Tenant Mailbox Purge                          Perimeter & Gateway Block
   - Quarantined on host in:                             - Block ashf0rdgrove.com on SEG.
     C:\SOC-Quarantine\AGC-010\                          - Enforce DMARC p=reject policy.
   - Sweep Exchange for matching Subject                 - Ingest agc010-ioc-bundle.json
     across sarah.jenkins & raj.patel.                     into firewall & SIEM blocklists.
         |                                                       |
         +---------------------------+---------------------------+
                                     |
            PHASE 3: POSITIVE REINFORCEMENT & TRACK CLOSURE
                                     |
         +---------------------------+---------------------------+
         |                                                       |
   User Acknowledgement                                  Category 01-Phishing Closure
   - Send agc010-soc-reply.txt to                        - Correlate AGC-001..010 IOCs.
     michael.chen reinforcing vigilance.                 - Transition to 02-Execution (AGC-011).
```

> **Lab Continuity Note:** Unlike a confirmed compromise requiring password rotation or account lockout, **AGC-010** verified zero interaction (`Zero-Click Confirmed`). Only the reported `.eml` artifact was safely quarantined to `C:\SOC-Quarantine\AGC-010\`, preserving `michael.chen`'s Active Directory account (`Soclab24`) intact for upcoming `02-execution` through `16-insider-threat` scenarios (`AGC-011` – `AGC-100`).

---

## 6. SOC L1 ➔ Tier 2 / Email Security Escalation Ticket

```ini
[TICKET HANDOVER: TIER 1 -> TIER 2 / EMAIL SECURITY]
Ticket ID       : INC-AGC-010
Severity / Pri  : MEDIUM (P3 - Contained Zero-Click Phish)
Triage Verdict  : Triage Complete (Zero-Click Confirmed)
Assigned Analyst: Ali (TOOSHY2) | Shift UTC: 2026-12-01
Reporting User  : COMPROMISED-01 (10.10.10.103) \ michael.chen
Campaign Infra  : ashf0rdgrove[.]com | 10[.]10[.]40[.]10

[TRIAGE SUMMARY]
User michael.chen reported suspicious compliance email
(agc010-reported-email.eml) without clicking the link.
Offline EML triage confirmed SPF/DKIM/DMARC failures,
homoglyph lookalike domain (ashf0rdgrove.com), and direct
link to the active AGC-001..009 threat actor IP.

[NEGATIVE-EVIDENCE & CONTAINMENT PROOF]
• Auth Headers  : SPF=FAIL, DKIM=NONE, DMARC=FAIL.
• EML SHA-256   : 98e61b6e0c374960ea654110b0a13604...86d4f3.
• Risk Verdict  : 100/100 CONFIRMED PHISHING (offline tool).
• Sysmon EID 3  : 0 outbound TCP connections to 10.10.40.10.
• Sysmon EID 22 : 0 DNS lookups for ashf0rdgrove.com.
• Sysmon EID 1  : 0 process args matching phishing IOCs.
• Firewall Check: 0 new OPNsense pass hits (18:12-18:31 UTC).
• Quarantine    : Moved to C:\SOC-Quarantine\AGC-010\.

[CONTAINMENT ACTIONS FOR TIER 2]
[ ] Block lookalike domain ashf0rdgrove.com at mail gateway.
[ ] Purge matching Subject emails across all enterprise users.
[ ] Import agc010-ioc-bundle.json into firewall/SIEM blocklist.
[ ] Enforce DMARC p=reject on corporate mail gateway.
[ ] Archive user acknowledgement email and close INC-AGC-010.
```

---

## 7. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence & Observation | Verdict / Confidence |
|:---|:---|:---|:---|:---|
| **Initial Access (TA0001)** *(Referenced)* | `T1566.002` | Spearphishing Link | Reported email (`agc010-reported-email.eml`) embedded link to `10[.]10[.]40[.]10/portal-login` from homoglyph domain `ashf0rdgrove[.]com` with `SPF/DKIM/DMARC` failures. Zero-click verified via Sysmon EID 3/22/1 and OPNsense Live View. | **Triage Complete / High** |
| **Initial Access (TA0001)** *(Referenced)* | `T1566.001` | Spearphishing Attachment | Referenced campaign variant across `AGC-001`–`AGC-010` (shared infrastructure `10.10.40.10`); negative endpoint telemetry confirmed neither link nor attachment execution occurred. | **Triage Complete / High** |

---

## 8. Incident Artifact & Tool Fingerprints

| Artifact Name | Location | Type | Details / Forensic Value |
|:---|:---|:---|:---|
| `agc010-reported-email.eml` | Quarantined: `C:\SOC-Quarantine\AGC-010\QUARANTINED_agc010-reported-email.eml` | RFC 822 Email | `1,677 bytes`, `SHA-256: 98e61b6e0c374960ea654110b0a136040d13d866d0e116527f7673096186d4f3` |
| [`agc010_eml_triage.py`](tools/agc010_eml_triage.py) | `MGMT-GUI-TEMP:~/AGC-010/` & Repo `tools/` | Python 3 CLI | Offline EML header/homoglyph analyzer, IOC defanger, Risk Score `100/100` |
| [`Verify-ZeroClick.ps1`](tools/Verify-ZeroClick.ps1) | `COMPROMISED-01:C:\SOC-Tools\` & Repo `tools/` | PowerShell | Sysmon EID `3`/`22`/`1` negative-evidence verifier & safe quarantine utility |
| [`agc010-ioc-bundle.json`](agc010-ioc-bundle.json) | `MGMT-GUI-TEMP:~/AGC-010/` & Repo | Threat Intel JSON | Defanged IOCs (`ashf0rdgrove[.]com`, `10[.]10[.]40[.]10`) + 6 forensic findings |
| [`agc010-soc-reply.txt`](agc010-soc-reply.txt) | `MGMT-GUI-TEMP:~/AGC-010/` & Repo | SOC Response | Official Tier-1 user acknowledgement thanking `michael.chen` |

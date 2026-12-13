# AGC-018 — EICAR Safe Detection Pipeline Validation (`Endpoint ➔ Defender 1116/1117 ➔ Wazuh Rule 100128` & Silent-RTP Gap Discovery)

<p align="center">
  <img alt="Category" src="https://img.shields.io/badge/Category-02--Execution%20(8%2F8%20Complete)-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Test Type" src="https://img.shields.io/badge/Control-EICAR%20Pipeline%20Validation-0284C7?style=for-the-badge&labelColor=0B1220">
  <img alt="Verdict" src="https://img.shields.io/badge/Verdict-Pipeline%20Pass%20(SIEM%20Closed)-success?style=for-the-badge&labelColor=0B1220">
  <img alt="Confidence" src="https://img.shields.io/badge/Confidence-Critical-red?style=for-the-badge&labelColor=0B1220">
  <img alt="SLA" src="https://img.shields.io/badge/Remediation%20SLA-22.91s%20PASS-0F766E?style=for-the-badge&labelColor=0B1220">
</p>

> **Role Attribution & Engineering Transparency:**  
> * **Live Red+Blue Pipeline Testing, SIEM Triage & Sensor Validation:** Executed end-to-end by **Ali Hayder Fawzi (TOOSHY2)** acting as **SOC Tier-1 / Tier-2 Analyst**.  
> * **Tier-3 SIEM Infrastructure & Defensive Scripting Assistance:** The custom **Wazuh SOC Operations Dashboard** ([`docs/05-wazuh-soc-dashboard-and-rules.md`](../../../docs/05-wazuh-soc-dashboard-and-rules.md)), Wazuh agent Defender EventChannel forwarding (`Microsoft-Windows-Windows Defender/Operational`), Tier-3 Rule `100128` (Level 12), and Blue Team validation scripts ([`Validate-DetectionPipeline.ps1`](tools/Validate-DetectionPipeline.ps1), [`Verify-PipelineCleanup.ps1`](tools/Verify-PipelineCleanup.ps1), and [`agc018-defender-eicar-pipeline.yml`](detections/agc018-defender-eicar-pipeline.yml)) were developed with **AI engineering assistance acting in a SOC Tier-3 / Detection Engineering role** under Ali's architectural direction, live testing, and review.

---

## 1. Executive Incident Brief & Case Metadata

| Case Attribute | Specification / Verified Value |
|:---|:---|
| **Incident ID** | `AGC-018` (`T100-018` — **Category `02-execution`, Final Case 8 of 8 — Category Complete!**) |
| **Control Type** | **Non-Adversarial Detection Pipeline Validation** (Standard 68-byte EICAR Anti-Malware Test File — not an ATT&CK technique) |
| **Investigating Analyst** | **Ali Hayder Fawzi (TOOSHY2)** |
| **Execution Window** | `2026-12-13` — `16:12` to `16:58 UTC` |
| **Target Endpoint** | `COMPROMISED-HOST-01` / `COMPROMISED-01` (`10.10.10.103` — Defender `4.18.26100.4`, Engine `1.1.26110.6`, Sig `1.465.72.0`, Wazuh Agent `004`) |
| **Delivery Server (Red)** | `EXT-ATTACKER-SIM` (`10.10.40.10:80` — serving 68-byte `/agc018-eicar.txt`) |
| **Perimeter Firewall** | `OPNsense-FW` (`10.10.10.1` — LAN `em1` rule `P14-RuleA`, `rulenr 121`, `id 21789`) |
| **SIEM & Custom Rule** | `WAZUH-SIEM-01` (`10.10.30.10`) — **Rule `100128` (Level 12 — Windows Defender `EID 1116` & `EID 1117`, promoted from built-in `62123`/`62124`)** |
| **Pipeline Verdict** | **Pipeline Pass** *(SIEM Ingestion, On-Demand AV Detection `EID 1116`, Quarantine Remediation `EID 1117` in `22.91s`, Sysmon64, WazuhSvc & OPNsense Verified PASS — **AND** Real-Time Protection Degraded Sensor Caught Live!)* |
| **Triage Confidence** | **Critical** (`100%` end-to-end 4-layer proof closing Phase-1's `"SIEM layer: UNTESTED"` gap, plus verified live detection of disabled RTP / `EID 5001` locked by Tamper Protection `EID 5013`) |
| **MITRE Navigator Layer** | [`AGC-018.json`](../../../MITRE-Mapping/layers/AGC-018.json) *(empty technique array by design — pipeline control)* |
| **Kill-Chain Context** | ◀ [`AGC-017`](../AGC-017-task-triggered-execution/README.md) (Task-Triggered Execution) · ▶ [`AGC-019`](../../03-persistence/AGC-019-registry-run-key/README.md) (Category `03-persistence` Opens!) |

### Executive Summary
In Phase 1, `AGC-018` validated Windows Defender locally but had to conclude **`SIEM layer: UNTESTED`** because Defender Operational logs were not forwarded to Wazuh. In Phase 2, we closed that gap completely — and **the EICAR validation test immediately paid for itself in the exact way it does in production enterprise SOCs**:

1. **Multi-Vector EICAR Delivery (`Local Disk + HTTP Across OPNsense`):** Dropped two local 68-byte EICAR files (`agc018-eicar.txt`, `agc018-eicar.com`) and pulled a third over HTTP from Kali (`http://10.10.40.10/agc018-eicar.txt` ➔ `agc018-http-eicar.com`, logged in **Kali `http.log`** at `16:15:08Z` and **OPNsense `P14-RuleA`** `srcport 50785`).
2. **Real-World Silent False-Negative Caught Live (`Why SOCs Run EICAR Tests!`):** When the 3 EICAR files touched disk at `16:19:08Z`, **zero alerts arrived in Wazuh**! Live sensor triage immediately exposed why: **`RealTimeProtectionEnabled: False`** (disabled earlier at `14:25:27Z`, Defender **`EID 5001`**) while **`IsTamperProtected: True`** blocked programmatic re-enablement (`Defender EID 5013: Tamper Protection Blocked a change`). Without running `AGC-018`, this silent sensor degradation would have left the endpoint blind to on-write malware!
3. **Full Endpoint ➔ Defender ➔ Wazuh SIEM Pipeline Verification (`22.91s` SLA PASS):** Triggering Microsoft Defender's official scanner (`Start-MpScan -ScanType CustomScan -ScanPath C:\Windows\Temp`) immediately detected all 3 files as **`Virus:DOS/EICAR_Test_File`** (`ThreatID: 2147519003`, **`EID 1116`** at `16:28:07.512Z`), quarantined all 3 files (`Action: Quarantine`, **`EID 1117`** at `16:28:30.451Z` — **`22.91 seconds` Detection-to-Remediation SLA PASS**), and propagated **both `1116` and `1117`** in real time into **Wazuh SIEM Rule `100128` (Level 12, Doc `uj4_cKIBQNVPGHOHys8l`)**!
4. **Honest Automated Validation (`No Rubber-Stamping`):** Running **`Validate-DetectionPipeline.ps1`** verified every layer (`AntivirusEnabled: True`, `Sig Age: 0 days`, `Sysmon64: Running`, `WazuhSvc: Running`, `Wazuh Defender Channel Forwarded: True`, `Delta: 22.91s SLA PASS`) yet **intentionally flagged `VERDICT: CHECK REQUIRED`** solely because `RealTimeProtectionEnabled` was still `False` — proving our health validator never masks degraded endpoint controls!

---

## 2. Four-Layer Detection Pipeline Validation Matrix & Architecture Flow

### End-to-End Pipeline Health Scorecard

| Pipeline Layer | Sensor / Control Tested | Observed Evidence | Layer Status |
|:---|:---|:---|:---:|
| **Layer 1 · Perimeter & Delivery** | `OPNsense-FW` (`P14-RuleA`) + `EXT-ATTACKER-SIM` | `10.10.10.103 -> 10.10.40.10:80` logged in OPNsense (`id 21789`, `srcport 50785`) & Kali `http.log` (`16:15:08Z`, `68 B` EICAR) | **PASS** |
| **Layer 2A · Endpoint On-Write AV (RTP)** | `Windows Defender Real-Time Protection` | `RealTimeProtectionEnabled: False` (`EID 5001`) + `IsTamperProtected: True` (`EID 5013`) — silent on-write gap caught live! | **DEGRADED (CAUGHT!)** |
| **Layer 2B · Endpoint AV Engine & Remediation** | `Windows Defender Scanner & Quarantine` | `EID 1116` (`16:28:07.512Z`) ➔ `EID 1117` (`16:28:30.451Z`, `Action: Quarantine`, `ThreatID 2147519003`, **`22.91s` delta**), all 3 files removed | **PASS (SLA PASS)** |
| **Layer 3 · Endpoint Telemetry Forwarding** | `Sysmon64` + `WazuhSvc` (`Agent 004`) | `Sysmon64: Running`, `WazuhSvc: Running`, `Windows Defender/Operational` channel forwarded in `ossec.conf` | **PASS** |
| **Layer 4 · SIEM Ingestion & Alerting** | `WAZUH-SIEM-01` (`Rule 100128` Lvl 12) | Both `EID 1116` (`16:32:15Z`) & `EID 1117` (`16:32:36Z`, Doc `uj4_cKIBQNVPGHOHys8l`) surfaced on Tier-1 Dashboard (**Phase-1 gap closed!**) | **PASS** |

### End-to-End EICAR Pipeline & Silent-Failure Diagnostic Flow

```mermaid
flowchart LR
    KALI["EXT-ATTACKER-SIM<br/>10.10.40.10:80<br/>/agc018-eicar.txt (68 B)"]
    FW["OPNsense-FW<br/>P14-RuleA (id 21789)<br/>srcport 50785 PASS"]
    HOST["COMPROMISED-HOST-01<br/>3 EICAR Files Dropped<br/>16:19:08Z"]
    GAP["Silent Gap Caught!<br/>RTP = False (EID 5001)<br/>Tamper Protected (5013)"]
    DEF["Defender Engine Scan<br/>EID 1116 (16:28:07Z)<br/>EID 1117 Quarantine (22.91s)"]
    AGT["Wazuh Agent 004<br/>Defender/Operational<br/>EventChannel Forwarder"]
    SIEM["WAZUH-SIEM-01<br/>Rule 100128 (Lvl 12)<br/>Doc uj4_cKIB... (PASS!)"]

    KALI -->|"HTTP/80"| FW
    FW -->|"10.10.10.103"| HOST
    HOST -->|"On-Write Check"| GAP
    GAP -->|"Start-MpScan"| DEF
    DEF -->|"EID 1116 & 1117"| AGT
    AGT -->|"TCP 1514"| SIEM

    classDef ok fill:#0B1F2A,stroke:#2DD4BF,color:#CCFBF1
    classDef warn fill:#3B0D18,stroke:#F43F5E,color:#FFE4E6
    classDef net fill:#2A1D0B,stroke:#F59E0B,color:#FEF3C7
    class KALI,FW net
    class GAP warn
    class HOST,DEF,AGT,SIEM ok
```

---

## 3. Hands-On Execution & Forensic Evidence (9 Live Captures)

### Step 1: Standard 68-Byte EICAR Test File Verified (`EXT-ATTACKER-SIM`)
On `EXT-ATTACKER-SIM` (`10.10.40.10`), `/opt/attacker/www/agc018-eicar.txt` was verified as the exact **68-byte** standard EICAR anti-malware test string (`SHA-256: 275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F`):

![Kali 68-Byte EICAR Test String Verification](screenshots/AGC-018-1.png)
*Figure 1: `EXT-ATTACKER-SIM` (`10.10.40.10`) verifying the exact 68-byte standard EICAR test file served over HTTP at `/agc018-eicar.txt`.*

---

### Step 2: Local + HTTP EICAR Drop & Live RTP-Disabled Discovery
On `COMPROMISED-HOST-01`, `Get-MpComputerStatus` immediately exposed **`RealTimeProtectionEnabled: False`** (despite `AntivirusEnabled: True` and `AntivirusSignatureVersion: 1.465.72.0`, `Age: 0 days`), while all 3 EICAR files (`agc018-eicar.txt`, `agc018-eicar.com`, and `agc018-http-eicar.com` pulled from Kali) wrote silently to `C:\Windows\Temp\` at `2026-12-13T16:19:08Z`:

![EICAR Local and HTTP Delivery Exposing Disabled Real-Time Protection](screenshots/AGC-018-2.png)
*Figure 2: Elevated PowerShell on `COMPROMISED-HOST-01` recording `Write Timestamp UTC: 2026-12-13T16:19:08Z` and surfacing the live silent-failure root cause (`RealTimeProtectionEnabled: False`, `AntivirusSignatureVersion: 1.465.72.0`).*

On `EXT-ATTACKER-SIM`, `/opt/attacker/logs/http.log` confirmed HTTP delivery of `/agc018-eicar.txt` to `10.10.10.103` at `16:15:08Z`:

![Kali HTTP Sink Log Confirming EICAR Delivery](screenshots/AGC-018-3.png)
*Figure 3: `EXT-ATTACKER-SIM` (`tail -n 10 /opt/attacker/logs/http.log`) logging `2026-12-13T16:15:08Z GET http src=10.10.10.103 path=/agc018-eicar.txt host=10.10.40.10` (`WindowsPowerShell/5.1.26100.9818`).*

---

### Step 3: Live Wazuh Dashboard Surge — Closing Phase-1's `"SIEM Layer: UNTESTED"` Gap!
After invoking Microsoft Defender's on-demand scan (`Start-MpScan -ScanType CustomScan -ScanPath C:\Windows\Temp`), Defender immediately detected and quarantined all 3 EICAR files, and **Wazuh Tier-1 Operations Dashboard** (`16:37`, `Last 15 minutes`) lit up with **Rule `100128` (Level 12 — `Windows Defender Event 1116 / 1117`)**, proving live Endpoint ➔ Wazuh Defender EventChannel forwarding end-to-end:

![Wazuh Tier-1 Dashboard Showing Rule 100128 Level 12](screenshots/AGC-018-4.png)
*Figure 4: Wazuh Tier-1 Operations Dashboard (`Last 15 minutes`) surfacing Rule `100128` (Level 12 — Windows Defender EID 1116/1117) isolated to `COMPROMISED-01`, permanently closing Phase-1's untested SIEM gap.*

---

### Step 4: Deep-Dive SIEM Triage — Wazuh Rule `100128` (Defender `EID 1117` Auto-Quarantine)
Inspecting Wazuh Discover document **`uj4_cKIBQNVPGHOHys8l`** (`wazuh-alerts-4.x-2026.12.13`, Alert ID `1797179556.7445545`) verified every Defender telemetry field arriving intact inside OpenSearch:

| Wazuh / Defender Field | Verified Forensic Value |
|:---|:---|
| **Document ID / Alert ID** | `uj4_cKIBQNVPGHOHys8l` · `1797179556.7445545` (`wazuh-alerts-4.x-2026.12.13`) |
| **Rule ID / Severity** | **`100128`** · **Level `12` (Critical)** · `firedtimes: 2` (`EID 1116` + `EID 1117`) |
| **Windows Channel / EID** | `Microsoft-Windows-Windows Defender/Operational` · **Event ID `1117`** (`EventRecordID: 1220`) |
| **Threat Classification** | **`Virus:DOS/EICAR_Test_File`** (`Threat ID: 2147519003`, `Severity: Severe`, `Category: Virus`) |
| **Detection ID / Engine** | `{26BFD937-6DF4-4244-BFBA-13977EF4F4F9}` · Defender `4.18.26100.4` · `AM: 1.1.26110.6` · `AV Sig: 1.465.72.0` |
| **Detection ➔ Remediation** | `16:28:07.512Z` (`EID 1116`) ➔ `16:28:30.451Z` (`EID 1117`) — **`22.91s` SLA PASS!** |
| **Action / Result** | **`Quarantine`** (`Error Code: 0x00000000`, `No additional actions required`, User: `NT AUTHORITY\SYSTEM`) |
| **Quarantined Paths (3/3)** | `file:_C:\Windows\Temp\agc018-eicar.com; file:_C:\Windows\Temp\agc018-eicar.txt; file:_C:\Windows\Temp\agc018-http-eicar.com` |

![Wazuh Discover Defender EventData Fields for Rule 100128](screenshots/AGC-018-5.png)
*Figure 5: Upper section of Discover document `uj4_cKIBQNVPGHOHys8l` (`agent.id: 004`, `COMPROMISED-01`) showing `action Name: Quarantine`, `detection ID`, `detection Time: 2026-12-13T16:28:07.512Z`, `Error Code: 0x00000000`, and all 3 EICAR file paths.*

![Wazuh Discover Rule 100128 Level 12 Metadata](screenshots/AGC-018-6.png)
*Figure 6: Lower section of Discover document `uj4_cKIBQNVPGHOHys8l` confirming `rule.id: 100128`, `rule.level: 12`, `firedtimes: 2`, `EventRecordID: 1220`, and full JSON `Virus:DOS/EICAR_Test_File` payload.*

> **Tier-3 Field-Mapping Observation:** Notice in Figure 6 that `rule.description` rendered `Threat []` because Microsoft Defender EventChannel XML names that field **`threat Name`** (with an embedded space) rather than `threatName`. In production `local_rules.xml`, referencing `$(win.eventdata.threat Name)` or reading the raw `full_log` message populates the alert summary cleanly.

---

### Step 5: Perimeter Firewall Flow Confirmation (`OPNsense-FW`)
Inspecting **OPNsense ➔ Firewall: Log Files: Live View** (`10.10.10.1`) confirmed the outbound HTTP EICAR transfer across **`P14-RuleA`** (`16:15:08` & `16:27:49`, `action: pass`, `dir: in`, `interface: em1`, `src: 10.10.10.103`, `srcport: 50785`, `dst: 10.10.40.10:80`, `id: 21789`, `rulenr: 121`):

![OPNsense Live View Detailed Rule Info Modal for AGC-018](screenshots/AGC-018-7.png)
*Figure 7: OPNsense Live View Detailed Rule Info modal confirming `action: pass`, `dir: in`, `src: 10.10.10.103`, `srcport: 50785`, `dst: 10.10.40.10:80`, and `label: P14-RuleA` (`id: 21789`).*

---

### Step 6: Automated Pipeline SLA Validation & Post-Test Category Closure
Executing **[`Validate-DetectionPipeline.ps1`](tools/Validate-DetectionPipeline.ps1)** (`16:54:01Z`) audited every sensor, computed the exact **`22.91 seconds` Detection ➔ Remediation Delta (`SLA PASS`)**, verified `Wazuh Defender Channel Forwarded: True`, and honestly surfaced `VERDICT: CHECK REQUIRED` because `RealTimeProtectionEnabled` was still `False` (locked by Tamper Protection until toggled in the local Windows Security UI):

![Validate-DetectionPipeline Automated Sensor and SLA Report](screenshots/AGC-018-8.png)
*Figure 8: `Validate-DetectionPipeline.ps1` (`16:54:01Z`) confirming `Sysmon64: Running`, `WazuhSvc: Running`, `Wazuh Defender Channel Forwarded: True`, `EID 1116 -> 1117 Delta: 22.91 seconds (SLA PASS)`, while accurately flagging `RealTimeProtectionEnabled: False`.*

Finally, executing **[`Verify-PipelineCleanup.ps1`](tools/Verify-PipelineCleanup.ps1)** (`16:55:11Z`) confirmed all 3 EICAR files `[OK] Auto-remediated / absent`, closing **Category `02-execution` (`8 / 8` — 100% Complete)** cleanly ahead of **Category `03-persistence` (`AGC-019`)**:

![Verify-PipelineCleanup Closing Category 02-Execution](screenshots/AGC-018-9.png)
*Figure 9: `Verify-PipelineCleanup.ps1` (`16:55:11Z`) verifying all 3 EICAR test files auto-quarantined/absent, `Sysmon64` & `WazuhSvc` running, and confirming `CATEGORY 02-EXECUTION COMPLETE — HOST VERIFIED CLEAN!`.*

---

## 4. Multi-SIEM Portable Pipeline Monitoring Engineering

### 4.1 Portable Sigma Rule (YAML)
Stored at [`detections/agc018-defender-eicar-pipeline.yml`](detections/agc018-defender-eicar-pipeline.yml) — monitors `Microsoft-Windows-Windows Defender/Operational` `EventID 1116` (Detection) and `1117` (Remediation) for continuous endpoint-to-SIEM heartbeat validation and real malware alerting.

### 4.2 Splunk SPL (Automated Detection ➔ Remediation SLA Calculator)
```spl
index=wineventlog source="Microsoft-Windows-Windows Defender/Operational" (EventCode=1116 OR EventCode=1117)
| stats min(_time) as first_detect max(_time) as remediated values(Threat_Name) as threat values(Path) as paths by host
| eval remediate_delta_sec = round(remediated - first_detect, 2)
| table host threat first_detect remediated remediate_delta_sec paths
```

### 4.3 Microsoft Sentinel / Log Analytics (KQL — Including Silent RTP-Disabled Alerting!)
```kql
Event
| where TimeGenerated > ago(24h)
| where EventLog == "Microsoft-Windows-Windows Defender/Operational"
| where EventID in (1116, 1117, 5001, 5013)
| extend PipelineEvent = case(
    EventID == 1116, "AV_Detected",
    EventID == 1117, "AV_Remediated",
    EventID == 5001, "ALERT_RTP_DISABLED",
    EventID == 5013, "Tamper_Protection_Blocked",
    "Other")
| project TimeGenerated, Computer, EventID, PipelineEvent, RenderedDescription
| order by TimeGenerated desc
```

---

## 5. NIST SP 800-61r2 Continuous Validation & Remediation Playbook

```
            PHASE 1: SCHEDULED PIPELINE TEST (EICAR)
                               |
     +-------------------------+-------------------------+
     |                                                   |
Multi-Vector Safe Delivery                       Sensor Health Audit
- Drop local EICAR (.txt / .com) &               - Run Validate-DetectionPipeline.ps1.
  pull /agc018-eicar.txt over HTTP.              - Verify Defender RTP, Sysmon64,
- Confirm OPNsense & Kali logs.                    WazuhSvc & Defender channel.
     |                                                   |
     +-------------------------+-------------------------+
                               |
            PHASE 2: DEGRADED-SENSOR TRIAGE & SLA CHECK
                               |
     +-------------------------+-------------------------+
     |                                                   |
Silent-Gap Remediation                           SIEM Propagation Verification
- EICAR test caught RTP = False                  - Confirm Wazuh Rule 100128 (Lvl 12)
  (EID 5001, locked by Tamper 5013).               fires for BOTH EID 1116 & EID 1117.
- Trigger Start-MpScan + schedule                - Measure SLA delta (22.91s PASS).
  local UI toggle to restore RTP ON.
     |                                                   |
     +-------------------------+-------------------------+
                               |
            PHASE 3: MONITORING HARDENING & CLOSURE
                               |
     +-------------------------+-------------------------+
     |                                                   |
Alert on Sensor Tampering                        Category 02-Execution Closure
- Promote Defender EID 5001 (Wazuh               - Run Verify-PipelineCleanup.ps1
  built-in 62152, Lvl 5 -> Lvl 12)                 confirming 0 EICAR artifacts left.
  so disabled RTP pages SOC L1!                  - Advance cleanly to AGC-019.
```

---

## 6. SOC L1 ➔ Tier 2 Pipeline Health & Remediation Ticket

```ini
[TICKET HANDOVER: TIER 1 -> TIER 2]
Ticket ID       : INC-AGC-018
Severity / Pri  : MEDIUM (Pipeline Validation + RTP Sensor Gap)
Triage Verdict  : Pipeline Pass (SIEM OK; RTP Toggle Needed)
Assigned Analyst: Ali (TOOSHY2) | Shift UTC: 2026-12-13
Target Endpoint : COMPROMISED-01 (10.10.10.103) / Agent 004
Delivery Source : EXT-ATTACKER-SIM (10.10.40.10:80)

[VALIDATION SUMMARY]
Scheduled 68-byte EICAR validation (local .txt/.com + HTTP
from Kali) confirmed end-to-end Endpoint -> Defender ->
Wazuh SIEM propagation (Rule 100128, Lvl 12) AND caught a
real silent sensor degradation: Defender RTP was OFF
(EID 5001) while Tamper Protection (EID 5013) was active.

[TELEMETRY & SLA EVIDENCE]
• SIEM Ingestion: Rule 100128 (Lvl 12) fired EID 1116 & 1117.
• Wazuh Doc ID  : uj4_cKIBQNVPGHOHys8l (Quarantine 0x00000000).
• SLA Delta     : 16:28:07Z -> 16:28:30Z = 22.91s (SLA PASS).
• Perimeter Log : OPNsense P14-RuleA (id 21789, srcport 50785).
• Sensor Finding: RealTimeProtectionEnabled=False (EID 5001).
• Host Cleanup  : All 3 EICAR files quarantined; 0 remaining.

[ACTION ITEMS FOR TIER 2]
[ ] Re-enable Defender Real-Time Protection in local UI.
[ ] Promote Wazuh built-in Rule 62152 (EID 5001) to Lvl 12.
[ ] Fix Wazuh Rule 100128 description field (threat Name).
[ ] Schedule weekly automated EICAR pipeline SLA checks.
```

---

## 7. Category `02-execution` Completion Summary (`8 / 8` Complete!)

With **`AGC-018`** closed, all eight scenarios in **Category `02-execution`** (`AGC-011` through `AGC-018`) are now hand-executed live against the 4-zone VirtualBox lab, backed by custom Tier-3 Wazuh rules (`100110`–`100128`), portable Sigma/SPL/KQL detections, automated PowerShell forensic & containment utilities, and re-merged into the repository's root [`attack-navigator-layer.json`](../../../attack-navigator-layer.json).

---

## 8. Artifact & SHA-256 Reference Table

| Artifact / Control File | Location | SHA-256 Digest / Purpose |
|:---|:---|:---|
| `agc018-eicar.txt` (68-byte EICAR Standard) | `EXT-ATTACKER-SIM:/opt/attacker/www/agc018-eicar.txt` | `275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F` |
| `agc018-eicar.txt` / `.com` / `http-eicar.com` | `COMPROMISED-01:C:\Windows\Temp\` ➔ Defender Quarantine | Auto-quarantined (`EID 1117`, `0x00000000`, `22.91s` SLA PASS) |
| `agc018-pipeline-validation.json` | `COMPROMISED-01:C:\SOC-Tools\AGC-018\` | Structured sensor health, EID `1116`/`1117` & SLA delta export |
| [`Validate-DetectionPipeline.ps1`](tools/Validate-DetectionPipeline.ps1) | `COMPROMISED-01:C:\SOC-Tools\AGC-018\` & Repo `tools/` | Blue Team 4-layer sensor stack, Defender channel & SLA validator |
| [`Verify-PipelineCleanup.ps1`](tools/Verify-PipelineCleanup.ps1) | `COMPROMISED-01:C:\SOC-Tools\AGC-018\` & Repo `tools/` | Blue Team post-test artifact cleanup & category closure verifier |
| [`agc018-defender-eicar-pipeline.yml`](detections/agc018-defender-eicar-pipeline.yml) | Repo `detections/` | Portable Sigma detection rule + Splunk SPL & Sentinel KQL queries |

# Wazuh SOC Operations Dashboard & Tier-3 Detection Engineering Pack

> **Role Attribution & Transparency Disclosure:**  
> This Wazuh SIEM dashboard (`ashford-grove-soc-dashboard.ndjson`) and custom detection rule pack (`local_rules.xml`, Rules `100110`–`100128`) were **engineered, deployed, and validated by the AI Engineering Assistant acting in a SOC Tier-3 / Detection Engineering role**, under the architectural direction and approval of **Ali (TOOSHY2)**.  
>  
> **Why this separation exists:** In real enterprise Security Operations Centers, **Tier-3 Detection Engineers** build and maintain SIEM dashboards, correlation rules, and alert pipelines, while **Tier-1 / Tier-2 SOC Analysts** operate those dashboards to triage live alerts, investigate root causes, and issue verdicts. This infrastructure equips Ali to perform authentic, hands-on Tier-1/Tier-2 investigations from **`AGC-011`** through **`AGC-100`**.

---

## 1. Overview & Operational Purpose

Beginning with **Category `02-execution` (`AGC-011` – `AGC-018`)** and continuing across all remaining lifecycle and judgment scenarios (`AGC-011` – `AGC-100`), investigations shift from perimeter/browser phishing telemetry into **host-level process execution, persistence, privilege escalation, credential access, and defense evasion**.

To support rapid, structured Tier-1/Tier-2 triage on **`WAZUH-SIEM-01` (`10.10.30.10`)**, this Tier-3 engineering package delivers two production-style components:

| Component | Artifact in Repository | Live Deployment Target | Purpose |
|:---|:---|:---|:---|
| **Custom Wazuh Detection Rules** | [`local_rules.xml`](wazuh-detection-engineering/local_rules.xml) | `WAZUH-SIEM-01:/var/ossec/etc/rules/local_rules.xml` | Elevates high-signal Sysmon (`EID 1, 11, 13`), TaskScheduler (`EID 106`), Defender (`EID 1116/1117`), and Security (`EID 1102`) telemetry into MITRE ATT&CK-tagged alerts (Levels `9–13`). |
| **SOC Operations Dashboard** | [`ashford-grove-soc-dashboard.ndjson`](wazuh-detection-engineering/ashford-grove-soc-dashboard.ndjson) | OpenSearch Dashboards `2.19.5` (`https://10.10.30.10/app/dashboards#/view/agc-soc-tier1-operations-dashboard`) | Unified 9-panel Tier-1/Tier-2 command center with 15-second auto-refresh for KPI tracking, severity timelines, MITRE breakdown, and live Sysmon triage. |

---

## 2. Custom Detection Rules Reference (`local_rules.xml`)

All pre-existing Phase-2 phishing rules (`100001`, `100022`, `100004`, `100005`) were preserved intact. Nineteen new Tier-3 detection rules (`100110`–`100128`) were authored under group `local,ashford_grove_soc,execution,sysmon,`, validated via `/var/ossec/bin/wazuh-analysisd -t` with zero syntax errors, and activated on `wazuh-manager`:

| Rule ID | Severity | Detection Logic | MITRE ATT&CK | Primary Scenarios |
|:---:|:---:|:---|:---|:---|
| **`100110`** | **12** (Critical) | Browser or browser-class LOLBin (`mshta`, `msedge`, `chrome`, `firefox`, `iexplore`, `brave`) spawns script interpreter (`cmd`, `powershell`, `pwsh`, `wscript`, `cscript`) via `sysmon_event1` | `T1218.005`, `T1059.003` | **`AGC-011`** |
| **`100111`** | **11** (High) | `mshta.exe` executing `.hta`, `vbscript:`, `javascript:`, or remote `http(s)://` payload via `sysmon_event1` | `T1218.005`, `T1059.005` | **`AGC-011`**, `AGC-015`, `AGC-056` |
| **`100121`** | **13** (Critical) | Masqueraded/renamed `mshta.exe` binary caught via PE `OriginalFileName: MSHTA.EXE` when `Image` does not end in `\mshta.exe` | `T1036.003`, `T1218.005` | **`AGC-011`** (Evasion Hardening) |
| **`100112`** | **12** (Critical) | Office / LibreOffice process (`winword`, `excel`, `powerpnt`, `outlook`, `soffice`) spawns script interpreter via `sysmon_event1` | `T1059.001`, `T1204.002` | **`AGC-012`** |
| **`100122`** | **13** (Critical) | Binary masquerading as Office executable (`WINWORD`/`EXCEL`/`POWERPNT`) caught via PE `OriginalFileName` mismatch | `T1036.005` | **`AGC-012`** (Masquerading Hardening) |
| **`100113`** | **12** (Critical) | Encoded or obfuscated PowerShell (`-enc`, `-encodedcommand`, `-ec`, `-e`, `FromBase64String`, `DownloadString`) via `sysmon_event1` | `T1059.001`, `T1027` | **`AGC-013`**, `AGC-071` |
| **`100123`** | **13** (Critical) | Abbreviated or slash-prefixed PowerShell `EncodedCommand` flag evasion (`-en`, `-enco`, `-encoded`, `/enc`, `/e`) via `sysmon_event1` | `T1059.001`, `T1027.010` | **`AGC-013`** (Evasion Hardening) |
| **`100114`** | **10** (High) | Suspicious executable or script (`.exe`, `.bat`, `.cmd`, `.vbs`, `.hta`, `.ps1`) launched from `\Temp\` or `\Users\Public\` | `T1204.002`, `T1059` | **`AGC-014`** |
| **`100124`** | **12** (Critical) | PE executable (`.exe`, `.dll`, `.scr`, `.com`) dropped in `\Temp\`, `\Users\Public\`, or `\ProgramData\` via Sysmon EID 11 (updater-noise tuned) | `T1105`, `T1204.002` | **`AGC-014`** (Staging Hardening) |
| **`100115`** | **11** (High) | Signed binary proxy execution (`rundll32`, `regsvr32`, `certutil`) with suspicious flags (`javascript:`, `mshtml`, `RunHTMLApplication`, `scrobj.dll`, `-urlcache`, `http://`) | `T1218.011`, `T1218.010`, `T1105` | **`AGC-015`** |
| **`100125`** | **13** (Critical) | Signed proxy binary (`rundll32.exe`, `regsvr32.exe`) spawns script interpreter (`cmd`, `powershell`, `mshta`, `wscript`) | `T1218.011`, `T1218.010`, `T1059` | **`AGC-015`** (LOLBin Hardening) |
| **`100116`** | **11** (High) | WMI provider (`wmiprvse.exe`) spawns script interpreter (`cmd`, `powershell`, `mshta`, `wscript`) | `T1047` | **`AGC-016`**, `AGC-046` |
| **`100126`** | **13** (Critical) | Caller invoking WMI/CIM `Win32_Process.Create` (`Invoke-WmiMethod`, `Invoke-CimMethod`, `wmic process call create`) | `T1047`, `T1059.001` | **`AGC-016`** (Attribution Hardening) |
| **`100117`** | **10** (High) | Scheduled task creation via `schtasks.exe /create` | `T1053.005` | **`AGC-017`**, `AGC-020` |
| **`100127`** | **12** (Critical) | Non-Microsoft Scheduled Task registered via TaskScheduler Operational EID `106` (catches both `schtasks` and COM `Register-ScheduledTask` bypasses) | `T1053.005` | **`AGC-017`** (COM Bypass Hardening) |
| **`100128`** | **12** (Critical) | Windows Defender Malware / EICAR Detection (EID `1116`) and Remediation (EID `1117`) forwarded from `Windows Defender/Operational` | Pipeline Validation | **`AGC-018`** (End-to-End Pipeline Pass) |
| **`100118`** | **9** (Medium-High) | Suspicious script or HTA file (`.hta`, `.vbs`, `.ps1`, `.bat`, `.js`) created inside `\Temp\` or `\Users\Public\` (`Sysmon EID 11` / Rule `61613`) | `T1218.005`, `T1105` | **`AGC-011`**, `AGC-014` |
| **`100119`** | **12** (Critical) | Registry Run / RunOnce key modification (`Sysmon EID 13` / Rule `61615`) | `T1547.001` | `AGC-019` |
| **`100120`** | **13** (Critical) | Windows Security Event Log cleared (`Event ID 1102`) | `T1070.001` | `AGC-067` |

---

## 3. Custom SOC Operations Dashboard Architecture

The dashboard **`Ashford Grove SOC — Tier-1 Execution & Alert Triage Operations`** (`id: agc-soc-tier1-operations-dashboard`) was imported via the OpenSearch Dashboards Saved Objects API (`POST /api/saved_objects/_import?overwrite=true`, `successCount: 10`) bound to index pattern `wazuh-alerts-*` with a **15-second live refresh interval**:

| Row | Panel Title | Visualization Type | Operational Value for Tier-1 Analyst |
|:---:|:---|:---|:---|
| **1** | `AGC — Actionable Alerts (Level >= 7)` | Metric KPI | Noise-tuned actionable alert count (filters routine Level 3–6 Windows logon/service noise). |
| **1** | `AGC — High & Critical Alerts (Level >= 10)` | Metric KPI | Immediate count of actionable high-severity detections. |
| **1** | `AGC — Custom Tier-3 Rules Triggered` | Metric KPI | Tracks hits on custom `ashford_grove_soc` rules (`100110`–`100128`). |
| **1** | `AGC — Execution Detections (AGC-011..018)` | Metric KPI | Real-time count of `agc_execution` detections across Category `02-execution`. |
| **2** | `AGC — Actionable Alert Volume Over Time` | Stacked Histogram | Spots sudden attack bursts (`Level >= 7`) and correlates timestamps across scenarios. |
| **2** | `AGC — MITRE ATT&CK Techniques Triggered` | Donut Chart | Instant breakdown of active ATT&CK technique IDs (`rule.mitre.id`). |
| **3** | `AGC — Top Fired Detection Rules` | Data Table | Ranks top `rule.id`, `rule.description`, and `rule.level` by hit count. |
| **3** | `AGC — Alerts by Monitored Endpoint (Agent)` | Horizontal Bar | Identifies which host (`COMPROMISED-01`, `AD-DC-01`) is generating alerts. |
| **4** | `AGC — Live Tier-1 Alert & Execution Triage Feed` | Saved Search Table | Full-width live table showing `agent.name`, `rule.id`, `rule.level`, `rule.description`, `rule.mitre.id`, `parentImage`, `image`, and `commandLine`. |

---

## 4. How to Access & Reproduce

1. **Direct Access in Lab (`MGMT-GUI-TEMP` Firefox):**
   * Log in to Wazuh Dashboard (`https://10.10.30.10`) using your lab analyst credentials (`admin` / `<LAB_DASHBOARD_PASSWORD>`).
   * Open the hamburger menu (`☰`) ➔ **Explore** ➔ **Dashboards** ➔ **`Ashford Grove SOC — Tier-1 Execution & Alert Triage Operations`**, or navigate directly to:
     `https://10.10.30.10/app/dashboards#/view/agc-soc-tier1-operations-dashboard`
2. **Re-importing on a Fresh Wazuh Instance:**
   ```bash
   # 1. Deploy custom rules and restart wazuh-manager
   sudo cp docs/wazuh-detection-engineering/local_rules.xml /var/ossec/etc/rules/local_rules.xml
   sudo chown root:wazuh /var/ossec/etc/rules/local_rules.xml && sudo chmod 660 /var/ossec/etc/rules/local_rules.xml
   sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager

   # 2. Import the 10 dashboard saved objects via OpenSearch Dashboards API
   curl -sk -u "admin:<PASSWORD>" -X POST \
     "https://127.0.0.1/api/saved_objects/_import?overwrite=true" \
     -H "osd-xsrf: true" \
     --form file=@docs/wazuh-detection-engineering/ashford-grove-soc-dashboard.ndjson
   ```

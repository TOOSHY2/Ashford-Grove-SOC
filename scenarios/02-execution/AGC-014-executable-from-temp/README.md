# AGC-014 — Executable Launched From a Temp Directory (Unsigned Dropper, `T1036.003` Masquerading & `EID 11 ➔ 1 ➔ 3` Kill Chain)

<p align="center">
  <img alt="Category" src="https://img.shields.io/badge/Category-02--Execution-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="MITRE" src="https://img.shields.io/badge/MITRE-T1204.002%20%C2%B7%20T1105%20%C2%B7%20T1036.003%20%C2%B7%20T1071.001-red?style=for-the-badge&labelColor=0B1220">
  <img alt="Verdict" src="https://img.shields.io/badge/Verdict-True%20Positive-critical?style=for-the-badge&labelColor=0B1220">
  <img alt="Confidence" src="https://img.shields.io/badge/Confidence-Critical-red?style=for-the-badge&labelColor=0B1220">
  <img alt="Methodology" src="https://img.shields.io/badge/Purple%20Team-Red%20%2B%20Blue%20Live-success?style=for-the-badge&labelColor=0B1220">
</p>

> **Role Attribution & Engineering Transparency:**  
> * **Live Red+Blue Execution, SIEM Triage & Incident Investigation:** Executed end-to-end by **Ali Hayder Fawzi (TOOSHY2)** acting as **SOC Tier-1 / Tier-2 Analyst**.  
> * **Tier-3 SIEM Infrastructure & Defensive Scripting Assistance:** The custom **Wazuh SOC Operations Dashboard** ([`docs/05-wazuh-soc-dashboard-and-rules.md`](../../../docs/05-wazuh-soc-dashboard-and-rules.md)), Tier-3 rules (`100114`, `100124`), and Blue Team automation helpers ([`Investigate-TempExec.ps1`](tools/Investigate-TempExec.ps1), [`Contain-AGC014.ps1`](tools/Contain-AGC014.ps1), and [`agc014-executable-from-temp.yml`](detections/agc014-executable-from-temp.yml)) were developed with **AI engineering assistance acting in a SOC Tier-3 / Detection Engineering role** under Ali's architectural direction, live testing, and review.

---

## 1. Executive Incident Brief & Case Metadata

| Case Attribute | Specification / Verified Value |
|:---|:---|
| **Incident ID** | `AGC-014` (`T100-014` — **Category `02-execution`, Case 4 of 8**) |
| **Primary Techniques** | `T1204.002` (User Execution: Malicious File) · `T1105` (Ingress Tool Transfer / Staging) · `T1036.003` (Rename System Utilities) |
| **Supporting Techniques** | `T1059` (Command & Scripting Interpreter) · `T1071.001` (Web Protocols: HTTP Beacon) |
| **Pyramid of Pain Level** | **Level 6 — TTPs (Tough!)** — Multi-stage `Drop (EID 11) ➔ Exec (EID 1) ➔ C2 Beacon (EID 3)` + Authenticode signature & PE `OriginalFileName` verification |
| **Investigating Analyst** | **Ali Hayder Fawzi (TOOSHY2)** |
| **Execution Window** | `2026-12-13` — `10:14` to `10:34 UTC` |
| **Target Endpoint** | `COMPROMISED-HOST-01` / `COMPROMISED-01` (`10.10.10.103` — `ASHFORDGROVE\Administrator`, Wazuh Agent `004`) |
| **Adversary Host (Red)** | `EXT-ATTACKER-SIM` (`10.10.40.10:80` — serving `/agc014-beacon`) |
| **Perimeter Firewall** | `OPNsense-FW` (`10.10.10.1` — LAN `em1` rule `P14-RuleA`, `rulenr 121`) |
| **SIEM & Custom Rules** | `WAZUH-SIEM-01` (`10.10.30.10`) — Rules **`100124` (Lvl 12 Staging Drop)** & **`100114` (Lvl 10 Temp Execution)** |
| **Triage Verdict** | **True Positive (Confirmed Unsigned Temp Dropper + C2 Beacon, Signed Renamed LOLBin & Live AppLocker/ASR Gaps)** |
| **Triage Confidence** | **Critical** (`100%` precision — `0` FP on benign `System32\whoami.exe` control, exact 5-tuple correlation across Sysmon EID 11/1/3, OPNsense `srcport 52743`, Wazuh, and Kali `http.log`) |
| **MITRE Navigator Layer** | [`AGC-014.json`](../../../MITRE-Mapping/layers/AGC-014.json) |
| **Kill-Chain Context** | ◀ [`AGC-013`](../AGC-013-encoded-powershell/README.md) (Encoded PowerShell) · ▶ [`AGC-015`](../AGC-015-signed-binary-proxy/README.md) (Signed Binary Proxy / LOLBins) |

### Executive Summary
Scenario **AGC-014** addresses one of the most frequent real-world SOC triage dilemmas: **separating malicious payloads staged in `%TEMP%` and `C:\Users\Public\` from legitimate software installers and updaters**. Upgrading the Phase-1 heuristic (`Medium`) into a full **Purple Team multi-stage kill-chain validation (`Critical`)**, this investigation proves every phase from staging drop to C2 egress and prevention gap auditing:

1. **Benign Precision Control (`0 False Positives`):** Executed `C:\Windows\System32\whoami.exe` directly from its native OS path — verified **zero alerts** from Rules `100114` and `100124`.
2. **Vector A — Unsigned C# PE Dropper in User `%TEMP%` + C2 Beacon (`T1204.002` + `T1105` + `T1071.001`):** Compiled a clean, harmless, **unsigned** .NET PE executable (`agc014_dropper.exe`, `FileVersion: 0.0.0.0`, `NotSigned`) into `C:\Users\michael.chen\AppData\Local\Temp\` via `csc.exe` (`PID 6816`, `10:16:59.933Z`), staged Mark-of-the-Web (`ZoneId=3`), and executed it (`PID 5616`, `10:17:03.353Z`).
   - **Pre-Execution Staging Alert:** **Tier-3 Hardening Rule `100124` (Level 12 — Sysmon EID 11 `RuleName: EXE`)** caught the PE drop (`10:17:01.808Z`, Doc `mj7nbqIBQNVPGHOH_MsQ`) **before the binary even executed**, while filtering common Microsoft updater noise.
   - **Execution Alert:** **Rule `100114` (Level 10 — Sysmon EID 1)** caught execution from `AppData\Local\Temp\` (`10:17:05.385Z`, Doc `nT7nbqIBQNVPGHOH_MsQ`).
   - **Exact 5-Tuple C2 Correlation (`srcport 52743`):** One second after launch (`10:17:04Z`), **Sysmon EID 3** logged `agc014_dropper.exe (PID 5616)` connecting from **`10.10.10.103:52743 -> 10.10.40.10:80`**, corroborated at `10:17:05` in **OPNsense `P14-RuleA`** (`srcport 52743`) and in **Kali `/opt/attacker/logs/http.log`** with custom User-Agent **`AGC014-TempDropper/1.0`**!
3. **Vector B — Signed-but-Renamed System Utility Contrast (`T1036.003`):** Copied Microsoft-signed `whoami.exe` into `C:\Users\Public\agc014_signed_renamed.exe` (`PID 8832`) to demonstrate **why Authenticode signature verification alone is insufficient**. Although `Get-AuthenticodeSignature` returned **`Valid (Microsoft Windows)`**, **`Investigate-TempExec.ps1`** flagged **`PE MASQUERADING (T1036.003)`** (`Disk Name 'agc014_signed_renamed.exe' != OriginalFileName 'whoami.exe'`), and Wazuh built-in rule `92207` (Level 12) caught the `\Users\Public\` drop.
4. **Live Prevention Gap Audit & Active Containment:** **`Investigate-TempExec.ps1`** proved both **Windows AppLocker (`AppIDSvc: Stopped`, `0` policy collections)** and **Defender ASR Rule `01443614-cd74-433a-b99e-2ecdc07bfc25` (`Block Untrusted Executables: False`)** are unconfigured on `COMPROMISED-01`. **`Contain-AGC014.ps1`** verified `0` active processes, `0` persistence entries across Run Keys / Scheduled Tasks / Startup, and quarantined all 3 artifacts with SHA-256 chain of custody.

---

## 2. Multi-Vector Contrasting Matrix & Full End-to-End Kill Chain

### Three-Vector Validation & Signature-Triage Matrix

| Test Vector | Staging Path & PID (`UTC`) | Authenticode Signature | PE `OriginalFileName` Check | Network Egress (`EID 3`) | Wazuh Detection & Verdict |
|:---|:---|:---|:---|:---|:---|
| **0. Control (`0 FP`)** | `C:\Windows\System32\whoami.exe` (`10:16 UTC`) | `Valid (Microsoft Windows)` | Match (`whoami.exe`) | None | **None (`0 FP`)** — Verified Precision |
| **A. Unsigned Dropper** | `...\AppData\Local\Temp\agc014_dropper.exe` (`PID 5616`, `10:17:03Z`) | **`NotSigned` (CRITICAL)** | `agc014_dropper.exe` (`0.0.0.0`) | **`10.10.10.103:52743 ➔ 10.10.40.10:80`** (`AGC014-TempDropper/1.0`) | **Rule `100124` (Lvl 12 Drop)** ➔ **Rule `100114` (Lvl 10 Exec)** ➔ **True Positive (Critical)** |
| **B. Signed Renamed LOLBin** | `C:\Users\Public\agc014_signed_renamed.exe` (`PID 8832`, `10:17:03Z`) | `Valid (Microsoft Windows)` | **MISMATCH (`whoami.exe` — `T1036.003`)** | None | **Wazuh `92207` (Lvl 12 Drop)** + **`Investigate-TempExec.ps1` Masquerade Flag** ➔ **True Positive (High)** |

### End-to-End `Drop ➔ Execute ➔ Beacon` Kill-Chain Correlation Graph

```mermaid
flowchart TB
    PS0["powershell.exe · PID 784<br/>ASHFORDGROVE\Administrator"]
    CSC["csc.exe · PID 6816 (10:16:59.933Z)<br/>Sysmon EID 11 (RuleName: EXE)<br/>Wazuh Rule 100124 (Lvl 12 · T1105, T1204.002)"]
    VA["AppData\Local\Temp\agc014_dropper.exe<br/>PID 5616 (10:17:03.353Z) · NotSigned!<br/>Wazuh Rule 100114 (Lvl 10 · T1204.002)"]
    VB["C:\Users\Public\agc014_signed_renamed.exe<br/>PID 8832 (10:17:03Z) · Valid MSFT<br/>OrigName: whoami.exe (T1036.003 Mismatch!)"]
    FW["OPNsense-FW · 10.10.10.1 (10:17:05)<br/>em1 IN PASS · 10.10.10.103:52743 -> 10.10.40.10:80<br/>P14-RuleA (rulenr 121)"]
    KALI["EXT-ATTACKER-SIM · 10.10.40.10:80 (10:17:05Z)<br/>GET /agc014-beacon<br/>UA: AGC014-TempDropper/1.0"]
    OUT["C:\Windows\Temp\agc014.txt<br/>All 3 Artifacts Quarantined w/ SHA-256"]

    PS0 -->|"Compile Unsigned PE"| CSC
    CSC -->|"EID 11 Drop"| VA
    PS0 -->|"Copy & Rename"| VB
    VA -->|"EID 3 · TCP :52743 (10:17:04Z)"| FW
    FW -->|"TCP/80"| KALI
    KALI -->|"Beacon Response"| OUT
    VB -->|"Append whoami"| OUT

    classDef parent fill:#0B1F2A,stroke:#2DD4BF,color:#CCFBF1
    classDef crit fill:#3B0D18,stroke:#F43F5E,color:#FFE4E6
    classDef net fill:#2A1D0B,stroke:#F59E0B,color:#FEF3C7
    class PS0 parent
    class CSC,VA,VB crit
    class FW,KALI,OUT net
```

---

## 3. Hands-On Execution & Forensic Evidence (11 Live Captures)

### Step 1: Adversary Infrastructure Readiness (`EXT-ATTACKER-SIM`)
Before endpoint execution, `EXT-ATTACKER-SIM` (`10.10.40.10`) was verified serving `AGC-014-temp-exe-c2-beacon-verified` via the upgraded `attacker-http.service` (`Main PID 805`, `active (running) since 09:48:03 UTC`):

![Kali Beacon Payload & HTTP Sink Active](screenshots/AGC-014-1.png)
*Figure 1: `EXT-ATTACKER-SIM` (`10.10.40.10`) verifying `AGC-014-temp-exe-c2-beacon-verified` and `attacker-http.service` active on TCP port 80.*

---

### Step 2: Three-Vector Staging & Execution + Kali C2 Beacon Proof
On `COMPROMISED-HOST-01` (`10:17 UTC`), all three paths executed sequentially: the benign `C:\Windows\System32\whoami.exe` precision control, compilation + Mark-of-the-Web (`ZoneId=3`) staging + execution of unsigned `agc014_dropper.exe` in `AppData\Local\Temp\`, and copy/rename execution of Microsoft-signed `agc014_signed_renamed.exe` in `C:\Users\Public\`:

![Three-Vector Execution on Victim Endpoint](screenshots/AGC-014-2.png)
*Figure 2: Elevated PowerShell on `COMPROMISED-HOST-01` (`10:17 UTC`) running the benign `System32\whoami.exe` control, compiling and running unsigned `agc014_dropper.exe` with `Zone.Identifier` MotW, executing renamed `agc014_signed_renamed.exe`, and verifying both marker lines in `C:\Windows\Temp\agc014.txt`.*

On `EXT-ATTACKER-SIM` (`10.10.40.10`), `/opt/attacker/logs/http.log` captured the inbound C2 beacon at **`2026-12-13T10:17:05Z`** bearing the unmistakable custom User-Agent **`AGC014-TempDropper/1.0`**:

![Kali HTTP Sink Log Showing Custom Dropper User-Agent](screenshots/AGC-014-3.png)
*Figure 3: `EXT-ATTACKER-SIM` (`tail -n 10 /opt/attacker/logs/http.log`) capturing `2026-12-13T10:17:05Z GET http src=10.10.10.103 path=/agc014-beacon host=10.10.40.10 ua=AGC014-TempDropper/1.0`.*

---

### Step 3: Live Wazuh SOC Tier-1 Operations Dashboard Alert Surge
Refreshing **Ashford Grove SOC — Tier-1 Execution & Alert Triage Operations** (`10:20 UTC`, `Last 15 minutes`) surfaced BOTH stages of the kill chain simultaneously — **Rule `100124` (Level 12 — PE Drop in Temp)**, **Rule `100114` (Level 10 — Temp Execution)**, and built-in **Rule `92207` (Level 12 — Executable dropped in `Users\Public`)** — all isolated to `COMPROMISED-01` with **`0` false positives** on the `System32\whoami.exe` control:

![Wazuh SOC Dashboard Live Surge](screenshots/AGC-014-4.png)
*Figure 4: Wazuh Tier-1 Operations Dashboard (`10:20 UTC`) showing `6` Actionable Alerts, `5` High/Critical, `4` Custom AGC Rules, `4` Execution Alerts, MITRE breakdown (`T1105`, `T1204.002`, `T1059`), and Top Fired Rules `100114` (Lvl 10), `100124` (Lvl 12), and `92207` (Lvl 12).*

---

### Step 4: Deep-Dive SIEM Triage — Rule `100114` (Level 10 Execution — Sysmon EID 1)
Inspecting Wazuh Discover document **`nT7nbqIBQNVPGHOH_MsQ`** (`wazuh-alerts-4.x-2026.12.13`) confirmed execution of the unsigned binary from `AppData\Local\Temp\`:

| Wazuh / Sysmon Field | Verified Forensic Value |
|:---|:---|
| **Document ID / Index** | `nT7nbqIBQNVPGHOH_MsQ` · `wazuh-alerts-4.x-2026.12.13` |
| **Agent / Source IP** | `004` (`COMPROMISED-01` — `10.10.10.103`) |
| **Rule ID / Level** | **`100114`** · **Level `10` (High)** · `firedtimes: 1` |
| **MITRE Mapping** | **`T1204.002`** (Malicious File) · **`T1059`** (Command & Scripting Interpreter) |
| **Executed Image** | `C:\Users\michael.chen\AppData\Local\Temp\agc014_dropper.exe` (`PID: 5616`, `FileVersion: 0.0.0.0`, `OrigName: agc014_dropper.exe`) |
| **Parent Process / User** | `powershell.exe` (`PID: 784`) · `ASHFORDGROVE\Administrator` (`IntegrityLevel: High`) |
| **Runtime SHA-256** | `E45470F35EDAA5E6F576B2C4372F5B74BD83139D78E82308567F3052230B3F34` (`IMPHASH: F34D5F2D4577ED6D9CEEC516C1F5A744`) |
| **Event UTC / RecordID** | `2026-12-13 10:17:03.353 UTC` (`EventRecordID: 52616`, Sysmon EID `1`) |

![Wazuh Discover Sysmon EID 1 Fields for Rule 100114](screenshots/AGC-014-5.png)
*Figure 5: Wazuh Discover (`nT7nbqIBQNVPGHOH_MsQ`) highlighting Agent `004` (`10.10.10.103`), `image: C:\Users\michael.chen\AppData\Local\Temp\agc014_dropper.exe`, `IntegrityLevel: High`, `FileVersion: 0.0.0.0`, and `OriginalFileName: agc014_dropper.exe`.*

![Wazuh Discover Rule 100114 Metadata](screenshots/AGC-014-6.png)
*Figure 6: Lower section of Discover document `nT7nbqIBQNVPGHOH_MsQ` confirming `rule.id: 100114`, `rule.level: 10`, and automatic MITRE enrichment (`T1204.002`, `T1059`).*

---

### Step 5: Deep-Dive SIEM Triage — Tier-3 Staging Rule `100124` (Level 12 Pre-Execution Drop — Sysmon EID 11)
Inspecting Wazuh Discover document **`mj7nbqIBQNVPGHOH_MsQ`** proved **Rule `100124` (Level 12)** caught `agc014_dropper.exe` landing on disk at **`10:16:59.933 UTC`** — **3.4 seconds BEFORE it executed**, while staying silent on OneDrive/Edge updater noise:

| Wazuh / Sysmon Field | Verified Forensic Value |
|:---|:---|
| **Document ID / Index** | `mj7nbqIBQNVPGHOH_MsQ` · `wazuh-alerts-4.x-2026.12.13` |
| **Rule ID / Level** | **`100124`** · **Level `12` (Critical)** · `firedtimes: 1` |
| **MITRE Mapping** | **`T1105`** (Ingress Tool Transfer) · **`T1204.002`** (Malicious File) |
| **Sysmon EID / RuleName** | **EID `11` (`FileCreate`)** · `RuleName: EXE` (`EventRecordID: 52605`) |
| **Dropper Process** | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` (`PID: 6816`) |
| **TargetFilename** | `C:\Users\michael.chen\AppData\Local\Temp\agc014_dropper.exe` (`10:16:59.933 UTC`) |

![Wazuh Discover Sysmon EID 11 Fields for Rule 100124](screenshots/AGC-014-7.png)
*Figure 7: Wazuh Discover (`mj7nbqIBQNVPGHOH_MsQ`) showing Sysmon EID 11 (`RuleName: EXE`) capturing `csc.exe (PID 6816)` dropping `C:\Users\michael.chen\AppData\Local\Temp\agc014_dropper.exe` at `10:16:59.933 UTC`.*

![Wazuh Discover Rule 100124 Level 12 Metadata](screenshots/AGC-014-8.png)
*Figure 8: Lower section of Discover document `mj7nbqIBQNVPGHOH_MsQ` highlighting `rule.id: 100124`, `rule.level: 12`, full Tier-3 alert description, and MITRE mapping (`T1105`, `T1204.002`).*

---

### Step 6: Exact 5-Tuple Perimeter Firewall Correlation (`OPNsense-FW`)
Drilling into **OPNsense ➔ Firewall: Log Files: Live View** (`10.10.10.1`) proved exact 5-tuple correlation to the **ephemeral TCP source port `52743`** used by `agc014_dropper.exe` (`PID 5616`):

- **Timestamp:** `2026-12-13T10:17:05` | **Action:** `pass` (`dir: in`, `interface: em1`, `id: 21723`)
- **5-Tuple:** `TCP 10.10.10.103:52743 ➔ 10.10.40.10:80`
- **Firewall Policy:** `P14-RuleA: COMPROMISED-01 -> EXT-ATTACKER-SIM tcp/80 (phishing/C2 HTTP)` (`rulenr: 121`, `rid: 058eec2141611cad425560edfdfa2920`)

![OPNsense Live View Detailed Rule Info Modal](screenshots/AGC-014-9.png)
*Figure 9: OPNsense Live View Detailed Rule Info modal confirming `action: pass`, `src: 10.10.10.103`, `srcport: 52743`, `dst: 10.10.40.10:80`, and `label: P14-RuleA` at `2026-12-13T10:17:05`.*

---

### Step 7: Deep Binary Triage (Signature vs. Masquerading), EID 3 Correlation & AppLocker/ASR Gap Audit
Executing **[`Investigate-TempExec.ps1`](tools/Investigate-TempExec.ps1)** (`10:33:20 UTC`) reconstructed the full EID 11 ➔ EID 1 ➔ EID 3 kill chain, contrasted the two binaries side-by-side (`NotSigned` vs. `Valid + T1036.003 Masquerading`), correlated `PID 5616` ephemeral port `52743`, and audited live AppLocker & Defender ASR prevention gaps:

![Automated Binary Triage, Masquerade Detection and AppLocker Gap Audit](screenshots/AGC-014-10.png)
*Figure 10: `Investigate-TempExec.ps1` (`10:33:20 UTC`) flagging `PE MASQUERADING (T1036.003)` on `agc014_signed_renamed.exe`, `NotSigned (CRITICAL)` on `agc014_dropper.exe`, Sysmon EID 3 (`10.10.10.103:52743 -> 10.10.40.10:80`), and live gaps (`AppIDSvc: Stopped`, `Policy RuleCollections: 0`, `Defender ASR 01443614-...: False`).*

> **Forensic Note on Build SHA-256 & MotW Stream:** During initial execution (`10:17:03Z`, Figure 2), `agc014_dropper.exe` carried runtime SHA-256 `E45470F3...3F34` and was stamped with `Zone.Identifier` (`ZoneId=3`). A subsequent recompilation at `10:32:50Z` (`csc.exe PID 8964`, visible in `[1/5]` of Figure 10) overwrote the binary with a fresh PE timestamp/MVID (`SHA-256: 8E584D3C...B8713`) prior to running `Investigate-TempExec.ps1` (`10:33:20Z`), explaining the updated quarantine digest and cleared ADS stream on the overwritten copy.

---

### Step 8: Active Containment, 3-Point Persistence Sweep & SHA-256 Chain of Custody
Executing **[`Contain-AGC014.ps1`](tools/Contain-AGC014.ps1)** (`10:34:11 UTC`) confirmed `0` active staging processes, `0` persistence entries across Registry Run Keys / Scheduled Tasks / User Startup folder, quarantined all 3 artifacts into `C:\SOC-Quarantine\AGC-014\` with SHA-256 digests, and verified clean staging paths:

![Active Containment, Persistence Sweep and SHA-256 Quarantine](screenshots/AGC-014-11.png)
*Figure 11: `Contain-AGC014.ps1` (`10:34:11 UTC`) confirming `[OK]` across all 3 persistence checks, SHA-256 quarantine of all 3 artifacts, `Staging paths clean (Temp & Public): True`, and copy-ready AppLocker + Defender ASR hardening commands.*

---

## 4. Why Signature Verification Alone Is Not Enough (SOC Triage Decision Framework)

| Triage Indicator | Benign Software Installer (`FP`) | Vector B — Signed Renamed LOLBin (`T1036.003`) | Vector A — Unsigned Temp Dropper (`Critical TP`) |
|:---|:---|:---|:---|
| **Authenticode Signature** | `Valid` (Trusted Vendor) | `Valid` (`Microsoft Windows`) | **`NotSigned` / Unknown Publisher** |
| **PE `OriginalFileName`** | Matches installer name on disk | **MISMATCH (`whoami.exe` ≠ `agc014_signed_renamed.exe`)** | Custom / `FileVersion: 0.0.0.0` |
| **Dropper / Parent (`EID 11/1`)** | Trusted updater (`msiexec`, `EdgeUpdate`) | Interactive shell (`powershell.exe`) copying from `System32` | On-host compile (`csc.exe`) or browser/macro drop |
| **Outbound Egress (`EID 3`)** | Official vendor CDN (HTTPS) | Local recon (`whoami`) | **Unrecognized IP `10.10.40.10:80` + custom UA** |
| **SOC Verdict** | **Close as Benign / Tune** | **True Positive — High (`T1036.003`)** | **True Positive — Critical (Isolate & Escalate P1)** |

---

## 5. Live Endpoint Prevention Gap Audit (`COMPROMISED-01`)

Exported directly by `Investigate-TempExec.ps1` (`agc014-forensic-timeline.json`, `2026-12-13T10:33:23Z`):

| Prevention Control | Live State on `COMPROMISED-01` | Production Remediation |
|:---|:---|:---|
| **Windows AppLocker (`AppIDSvc`)** | **`Stopped` (`0` Policy Collections)** — **GAP** | Enable `AppIDSvc` (`Automatic`) and deploy default AppLocker Executable rules restricting execution to `Program Files` and `Windows`, blocking `%TEMP%` and `C:\Users\Public\`. |
| **Defender ASR (`01443614-cd74-433a-b99e-2ecdc07bfc25`)** | **`False`** (*Block executable files unless meeting prevalence, age, or trusted list*) — **GAP** | Enforce via GPO/Intune (`Add-MpPreference -AttackSurfaceReductionRules_Ids 01443614-cd74-433a-b99e-2ecdc07bfc25 -AttackSurfaceReductionRules_Actions Enabled`). |

---

## 6. Multi-SIEM Portable Detection Engineering

### 6.1 Portable Sigma Rule (YAML)
Stored at [`detections/agc014-executable-from-temp.yml`](detections/agc014-executable-from-temp.yml) (detects `.exe`/`.scr`/`.com` execution from `\Temp\`, `\Users\Public\`, and `\ProgramData\` while filtering common Microsoft updater noise).

### 6.2 Splunk SPL (`Drop ➔ Execute ➔ Egress` Multi-EID Correlation)
```spl
index=sysmon (EventCode=11 OR EventCode=1 OR EventCode=3)
| eval target=coalesce(TargetFilename, Image)
| where match(target, "(?i)(\\\\Temp\\\\|\\\\Users\\\\Public\\\\|\\\\ProgramData\\\\).*\\.(exe|dll|scr)$")
| where NOT match(target, "(?i)(OneDriveSetup|MicrosoftEdgeUpdate|OfficeClickToRun)\\.exe$")
| stats values(EventCode) as eids values(OriginalFileName) as orig_name values(DestinationIp) as dst_ips by host User target
| sort - eids
```

### 6.3 Microsoft Sentinel / Defender for Endpoint (KQL with Certificate Join)
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FolderPath matches regex @"(?i)(\\Temp\\|\\Users\\Public\\|\\ProgramData\\).*\.exe$"
| where FileName !in~ ("OneDriveSetup.exe", "MicrosoftEdgeUpdate.exe", "OfficeClickToRun.exe")
| join kind=leftouter (
    DeviceFileCertificateInfo | project SHA1, IsSigned, IsTrusted, Signer
) on SHA1
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessVersionInfoOriginalFileName, IsSigned, Signer, InitiatingProcessFileName
| order by Timestamp desc
```

---

## 7. NIST SP 800-61r2 Incident Response & Enterprise Hardening

```
            PHASE 1: DETECTION & ANALYSIS (T0 - 5m)
                               |
     +-------------------------+-------------------------+
     |                                                   |
Two-Stage SIEM Triage                            Static & 5-Tuple Proof
- Confirm Rule 100124 (EID 11 Drop)              - Run Investigate-TempExec.ps1.
  & Rule 100114 (EID 1 Exec) on Wazuh.           - Contrast NotSigned vs Valid+Masq.
- Validate 0 FP on System32\whoami.exe.          - Match EID 3 :52743 -> OPNsense.
     |                                                   |
     +-------------------------+-------------------------+
                               |
            PHASE 2: CONTAINMENT & ERADICATION (T5m - 15m)
                               |
     +-------------------------+-------------------------+
     |                                                   |
Active Endpoint Containment                      Network & Scope Sweep
- Run Contain-AGC014.ps1:                        - Block 10.10.40.10:80 on OPNsense.
  * 0 active Temp/Public processes.              - Hunt proxy logs for custom UA
  * 0 Run / Task / Startup entries.                AGC014-TempDropper/1.0.
  * Quarantine 3 files w/ SHA-256.
     |                                                   |
     +-------------------------+-------------------------+
                               |
            PHASE 3: RECOVERY & PREVENTION HARDENING
                               |
     +-------------------------+-------------------------+
     |                                                   |
Close Live AppLocker & ASR Gaps                  Updater Noise Tuning
- Enable AppIDSvc & block unsigned EXEs          - Retain Rule 100124 updater
  running from %TEMP% & Users\Public\.             exclusions (OneDrive/Edge/Office)
- Enforce Defender ASR 01443614-...                for high-precision staging alerts.
```

> **Lab Continuity Note:** Containment safely quarantined all 3 `AGC-014` artifacts while leaving `AppIDSvc` and Defender ASR unchanged so upcoming `02-execution` (`AGC-015` – `AGC-018`) scenarios execute cleanly without lab disruption.

---

## 8. SOC L1 ➔ Tier 2 Escalation Ticket

```ini
[TICKET HANDOVER: TIER 1 -> TIER 2]
Ticket ID       : INC-AGC-014
Severity / Pri  : CRITICAL (P1 - Unsigned Temp EXE + C2)
Triage Verdict  : True Positive (Drop + Exec + Masq + C2)
Assigned Analyst: Ali (TOOSHY2) | Shift UTC: 2026-12-13
Affected Host   : COMPROMISED-01 (10.10.10.103) \ Administrator
Adversary Infra : EXT-ATTACKER-SIM (10.10.40.10:80)

[INCIDENT SUMMARY]
Unsigned PE binary agc014_dropper.exe was dropped into
AppData\Local\Temp\ (csc.exe PID 6816), executed (PID 5616),
and beaconed to 10.10.40.10:80 (/agc014-beacon). A renamed
signed copy of whoami.exe also ran from C:\Users\Public\
(PID 8832, T1036.003 masquerading).

[TRIAGE & FORENSIC EVIDENCE]
• Wazuh Alerts  : Rule 100124 (Lvl 12 Drop) & 100114 (Lvl 10).
• Precision Test: System32\whoami.exe control gave 0 FP hits.
• Static Triage : agc014_dropper.exe NotSigned; renamed T1036.
• 5-Tuple Proof : EID 3 :52743 -> OPNsense -> Kali http.log.
• Custom UA     : AGC014-TempDropper/1.0 at 10:17:05Z.
• Prevent Gaps  : AppIDSvc Stopped (0 rules); ASR 014436 False.
• Containment   : 3 artifacts quarantined w/ SHA-256 digests.

[ACTION ITEMS FOR TIER 2]
[ ] Block 10.10.40.10:80 at OPNsense perimeter firewall.
[ ] Hunt proxy/SIEM for User-Agent AGC014-TempDropper/1.0.
[ ] Enable AppLocker (AppIDSvc) blocking %TEMP% & Public EXEs.
[ ] Enforce Defender ASR 01443614-cd74-433a-b99e-... via GPO.
[ ] Hunt fleet for unsigned or renamed EXEs in staging paths.
```

---

## 9. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Verified Evidence & Observation | Verdict / Confidence |
|:---|:---|:---|:---|:---|
| **Execution (`TA0002`)** | `T1204.002` | User Execution: Malicious File | Unsigned PE `agc014_dropper.exe` (`PID 5616`) launched from `AppData\Local\Temp\` — caught by Wazuh Rule `100114` (Lvl 10, Doc `nT7nbqIBQNVPGHOH_MsQ`). | **True Positive / Critical** |
| **Command & Control (`TA0011`)** | `T1105` | Ingress Tool Transfer | PE executable staged into `AppData\Local\Temp\` (`Sysmon EID 11 RuleName: EXE`, `PID 6816`) caught pre-execution by Wazuh Rule `100124` (Lvl 12, Doc `mj7nbqIBQNVPGHOH_MsQ`). | **True Positive / Critical** |
| **Defense Evasion (`TA0005`)** | `T1036.003` | Masquerading: Rename System Utilities | Microsoft-signed `whoami.exe` copied and executed as `C:\Users\Public\agc014_signed_renamed.exe` (`PID 8832`) — flagged by `Investigate-TempExec.ps1` (`OrigName != DiskName`) & Wazuh `92207`. | **True Positive / High** |
| **Command & Control (`TA0011`)** | `T1071.001` | Application Layer: Web Protocols | `agc014_dropper.exe` (`PID 5616`) sent HTTP GET `/agc014-beacon` (`10.10.10.103:52743 ➔ 10.10.40.10:80`) with `AGC014-TempDropper/1.0` UA across OPNsense `P14-RuleA` & Kali `http.log`. | **True Positive / Critical** |

---

## 10. Artifact & SHA-256 Chain of Custody

| Artifact / Binary | Path / Quarantine Location | SHA-256 Digest / Purpose |
|:---|:---|:---|
| `agc014_dropper.exe` (Runtime Build) | `AppData\Local\Temp\agc014_dropper.exe` (`PID 5616` — `10:17:03Z`) | `E45470F35EDAA5E6F576B2C4372F5B74BD83139D78E82308567F3052230B3F34` |
| `agc014_dropper.exe` (Quarantined) | `C:\SOC-Quarantine\AGC-014\agc014_dropper.exe.quarantined` (`10:34:13Z`) | `8E584D3C216FB7DCBC3228D16CBF3B34C10473C8C2642A133859DA3D889B8713` |
| `agc014_signed_renamed.exe` (Quarantined) | `C:\SOC-Quarantine\AGC-014\agc014_signed_renamed.exe.quarantined` (`OrigName: whoami.exe`) | `23240EF9F8B0A9A324110B1C2331DE31DC1B0E08F5359CB707E51A939AF56CD3` |
| `agc014.txt` (Quarantined) | `C:\SOC-Quarantine\AGC-014\agc014.txt.quarantined` | `AE36E3079FD6C675381F936EAE881B99988368E674B77E5FC3ADC9C5C466D0AC` |
| [`Investigate-TempExec.ps1`](tools/Investigate-TempExec.ps1) | `COMPROMISED-01:C:\SOC-Tools\AGC-014\` & Repo `tools/` | Blue Team signature, `OriginalFileName`, MotW, EID 11/1/3 & AppLocker/ASR auditor |
| [`Contain-AGC014.ps1`](tools/Contain-AGC014.ps1) | `COMPROMISED-01:C:\SOC-Tools\AGC-014\` & Repo `tools/` | Blue Team 3-point persistence sweep + SHA-256 quarantine utility |
| [`agc014-executable-from-temp.yml`](detections/agc014-executable-from-temp.yml) | Repo `detections/` | Portable Sigma detection rule + Splunk SPL & Sentinel KQL queries |

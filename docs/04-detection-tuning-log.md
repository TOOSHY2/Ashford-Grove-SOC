# Detection Tuning Log

A running, auditable record of **SIEM rule, dashboard, and hunt-query tuning decisions** made in response to real false positives, alert noise, rule shadowing, or field-mapping discoveries encountered during live lab execution. Every row ties back to the exact scenario and telemetry artifact that motivated the change.

---

## Phase-2 Live Detection Engineering & Noise-Tuning History (`AGC-011` – `AGC-018`)

| Date (UTC) | Rule / Component | Triggering Scenario | Tuning Change / Finding | Rationale & Impact |
|:---|:---|:---|:---|:---|
| `2026-12-10` | **Wazuh Tier-1 Dashboard** (`agc-soc-tier1-operations-dashboard`) | [`AGC-011`](../scenarios/02-execution/AGC-011-browser-spawns-script/README.md) | Filtered main KPI and histogram panels to **`rule.level >= 7`** (`Actionable Alerts`) instead of unfiltered total volume (`Level 3–6`). | Eliminated 230+ routine Windows logon/logoff (`60106`, `60137`) and Software Protection (`60642`) background alerts so Tier-1 sees 100% actionable signal. |
| `2026-12-11` | **Rule `100124`** (`local_rules.xml`, Sysmon EID 11 PE drop) | [`AGC-014`](../scenarios/02-execution/AGC-014-executable-from-temp/README.md) | Attached to built-in SIDs `61613, 92213, 92214` and added explicit `negate="yes"` exclusion for `OneDriveSetup`, `MicrosoftEdgeUpdate`, `OfficeClickToRun`, `TiWorker`, `msiexec`, `setup`, `Update`. | Prevented chronic false positives from legitimate software updaters dropping `.exe`/`.dll` installers into `\Temp\` while catching custom unsigned droppers pre-execution. |
| `2026-12-13` | **`Contain-AGC015.ps1` Task Sweep** | [`AGC-015`](../scenarios/02-execution/AGC-015-signed-binary-proxy/README.md) | Documented baseline exclusion requirement for `\Microsoft\Windows\*` tasks when hunting `rundll32.exe` persistence. | Broad regex matched 11 native Windows maintenance tasks (`PcaPatchDbTask`, `StartupAppTask`, etc.); filtering on anomalous flags (`javascript:`, `scrobj.dll`, `http://`) restores zero-noise hunting. |
| `2026-12-13` | **Rule `100116`** vs. Built-in **`92070`** (`WmiPrvSE.exe` child) | [`AGC-016`](../scenarios/02-execution/AGC-016-wmi-process-creation/README.md) | Audited `alerts.json` shadowing: built-in Wazuh rule `92070` (Level 6) preempted custom `100116` (`<if_group>sysmon_event1</if_group>`). Documented production chaining fix `<if_sid>92070, 61603</if_sid>`. | Dual-layer Caller Rule `100126` (Level 13) prevented a Tier-1 dashboard blind spot locally; chaining `100116` to `92070` ensures remote DCOM/WMI lateral movement (`AGC-046`) surfaces at Level 11+. |
| `2026-12-13` | **Rule `100127`** (`TaskScheduler/Operational EID 106`) | [`AGC-017`](../scenarios/02-execution/AGC-017-task-triggered-execution/README.md) | Identified double-escaped JSON backslash (`\\Microsoft\\GroupPolicy`) and `\OneDrive Standalone Update Task-*` updater noise in `alerts.json`; documented tightened regex `^(?i)(\\{1,2}Microsoft\\|\{1,2}OneDrive Standalone Update Task)`. | Preserves 100% coverage of COM API `Register-ScheduledTask` bypasses (`\AGC017_COM_Bypass`) while eliminating routine GPO and OneDrive task churn across enterprise fleets. |
| `2026-12-13` | **Rule `100128`** & Built-in **`62152`** (`Defender Operational`) | [`AGC-018`](../scenarios/02-execution/AGC-018-eicar-detection-test/README.md) | Identified space-delimited XML field name `win.eventdata.threat Name` (causing blank `Threat []` token in description) and recommended promoting built-in `62152` (`EID 5001` RTP disabled, Level 5) to **Level 12**. | Ensures silent Real-Time Protection disablement immediately pages SOC Tier-1 instead of staying below the `Level >= 7` dashboard filter. |

---

## False-Positive Track Entries (`14-false-positive/` · `AGC-081` – `AGC-088`)

Additional tuning entries derived from Phase-2 re-execution of the 8 dedicated False Positive Triage scenarios (`AGC-081` – `AGC-088`) will be appended below as each case is completed:

| Date (UTC) | Rule / Component | Triggering Scenario | Tuning Change | Rationale |
|:---|:---|:---|:---|:---|
| *Pending Phase-2* | — | `AGC-081` – `AGC-088` | *Logged upon Phase-2 hands-on execution* | Tied strictly to live lab verification evidence. |

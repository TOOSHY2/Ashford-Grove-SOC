<#
.SYNOPSIS
    Ashford Grove SOC - AGC-017 Scheduled Task Execution & COM-Bypass Forensic Investigator.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 forensic triage script for Scenario AGC-017
    (Task-Triggered Suspicious Execution — MITRE T1053.005, T1059.001, T1105).
    1. Queries Sysmon EID 1 for schtasks.exe (/create, /run) AND task-engine spawned children.
    2. Queries Microsoft-Windows-TaskScheduler/Operational (EID 106 Registered, 110 Triggered,
       200 Action Started, 201 Action Completed) — catches COM Register-ScheduledTask bypasses too!
    3. Audits non-Microsoft tasks on disk (C:\Windows\System32\Tasks\) and dumps AGC017 XML definitions.
    4. Correlates Sysmon EID 3 network egress (10.10.40.10:80).
    5. Audits live Windows Security Audit Policy for Event ID 4698 ("Other Object Access Events").
    6. Exports structured JSON timeline to agc017-forensic-timeline.json.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-017 — Task-Triggered Suspicious Execution
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [int]$LookbackMinutes = 60,
    [string]$OutputPath = "C:\SOC-Tools\AGC-017\agc017-forensic-timeline.json"
)

$ErrorActionPreference = "SilentlyContinue"
$StartTime = (Get-Date).AddMinutes(-$LookbackMinutes)

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-017 SCHEDULED TASK FORENSIC TRIAGE     " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host       : $env:COMPUTERNAME"
Write-Host "[*] Analyst    : $env:USERDOMAIN\$env:USERNAME"
Write-Host "[*] Lookback   : Last $LookbackMinutes minutes (since $($StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))"
Write-Host ""

# ------------------------------------------------------------------
# 1. SYSMON EID 1 - SCHTASKS.EXE + SVCHOST SCHEDULED CHILDREN
# ------------------------------------------------------------------
Write-Host "[1/5] Scanning Sysmon EID 1 for schtasks.exe & Task-Triggered Children..." -ForegroundColor Yellow
$eid1Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $StartTime
}

$schtasksFindings = @()
$taskChildren = @()

foreach ($evt in $eid1Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }

    if ($d['Image'] -match '(?i)\\schtasks\.exe$' -and $d['CommandLine'] -match '(?i)(/create|/run|AGC017)') {
        $obj = [PSCustomObject]@{
            TimestampUtc = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID          = $d['ProcessId']
            User         = $d['User']
            CommandLine  = $d['CommandLine']
        }
        $schtasksFindings += $obj
        Write-Host "  [!] SCHTASKS   | $($obj.TimestampUtc) | PID $($obj.PID) | $($obj.CommandLine)" -ForegroundColor Red
    }

    if ($d['ParentImage'] -match '(?i)\\(svchost|taskeng|taskhostw)\.exe$' -and
        $d['CommandLine'] -match '(?i)(agc017|10\.10\.40\.10)') {
        $cObj = [PSCustomObject]@{
            TimestampUtc = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID          = $d['ProcessId']
            ParentImage  = $d['ParentImage']
            Image        = $d['Image']
            User         = $d['User']
            CommandLine  = $d['CommandLine']
        }
        $taskChildren += $cObj
        Write-Host "  [!] TASK CHILD | $($cObj.TimestampUtc) | $(Split-Path $cObj.ParentImage -Leaf) -> $(Split-Path $cObj.Image -Leaf) (PID $($cObj.PID))" -ForegroundColor Magenta
        Write-Host "      CommandLine: $($cObj.CommandLine)" -ForegroundColor Yellow
    }
}
if ($schtasksFindings.Count -eq 0 -and $taskChildren.Count -eq 0) {
    Write-Host "  [-] No AGC017 schtasks or task-engine children found in Sysmon EID 1." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 2. TASK SCHEDULER OPERATIONAL LOG (EID 106, 110, 200, 201)
# ------------------------------------------------------------------
Write-Host "[2/5] Correlating TaskScheduler/Operational (EID 106/110/200/201 — Catches COM Bypass!)..." -ForegroundColor Yellow
$tsEvents = @()
$rawTs = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-TaskScheduler/Operational'
    Id        = @(106, 110, 200, 201)
    StartTime = $StartTime
} | Where-Object { $_.Message -match '(?i)AGC017' } | Select-Object -First 15

foreach ($te in $rawTs) {
    $line = ($te.Message -replace '\r?\n', ' ').Trim()
    if ($line.Length -gt 140) { $line = $line.Substring(0, 140) + "..." }
    $tObj = [PSCustomObject]@{
        TimestampUtc = $te.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        EventID      = $te.Id
        Summary      = $line
    }
    $tsEvents += $tObj
    Write-Host "  [*] TaskSched EID $($te.Id) | $($tObj.TimestampUtc) | $line" -ForegroundColor Cyan
}
if ($tsEvents.Count -eq 0) { Write-Host "  [-] No TaskScheduler operational events matching AGC017 in lookback window." -ForegroundColor DarkGray }
Write-Host ""

# ------------------------------------------------------------------
# 3. NON-MICROSOFT SCHEDULED TASK INVENTORY BASELINE DIFF
# ------------------------------------------------------------------
Write-Host "[3/5] Auditing Non-Microsoft Scheduled Tasks (Baseline Diff)..." -ForegroundColor Yellow
$nonMsTasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.TaskName -match '(?i)AGC017' })
$taskDefs = @()
foreach ($t in $nonMsTasks) {
    $act = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "
    $dObj = [PSCustomObject]@{
        TaskName  = $t.TaskName
        TaskPath  = $t.TaskPath
        State     = $t.State.ToString()
        Author    = $t.Author
        RunAsUser = $t.Principal.UserId
        Action    = $act
    }
    $taskDefs += $dObj
    Write-Host "  [!] UNDOCUMENTED TASK: $($dObj.TaskPath)$($dObj.TaskName) | State: $($dObj.State) | RunAs: $($dObj.RunAsUser)" -ForegroundColor Red
    Write-Host "      Action           : $($dObj.Action)" -ForegroundColor Yellow
}
if ($taskDefs.Count -eq 0) { Write-Host "  [-] No active AGC017 tasks currently registered." -ForegroundColor DarkGray }
Write-Host ""

# ------------------------------------------------------------------
# 4. SYSMON EID 3 - NETWORK EGRESS CORRELATION
# ------------------------------------------------------------------
Write-Host "[4/5] Correlating Sysmon EID 3 (Network Egress to 10.10.40.10:80)..." -ForegroundColor Yellow
$eid3Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 3
    StartTime = $StartTime
}
$netFindings = @()
foreach ($evt in $eid3Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($d['DestinationIp'] -eq '10.10.40.10' -and $d['Image'] -match '(?i)\\(powershell|cmd)\.exe$') {
        $nObj = [PSCustomObject]@{
            TimestampUtc    = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID             = $d['ProcessId']
            Image           = $d['Image']
            SourceIp        = $d['SourceIp']
            SourcePort      = $d['SourcePort']
            DestinationIp   = $d['DestinationIp']
            DestinationPort = $d['DestinationPort']
        }
        $netFindings += $nObj
        Write-Host "  [!] EID 3 EGRESS | $($nObj.TimestampUtc) | PID $($nObj.PID) | $($nObj.SourceIp):$($nObj.SourcePort) -> $($nObj.DestinationIp):$($nObj.DestinationPort)" -ForegroundColor Red
    }
}
if ($netFindings.Count -eq 0) { Write-Host "  [-] No recent EID 3 connections to 10.10.40.10." -ForegroundColor DarkGray }
Write-Host ""

# ------------------------------------------------------------------
# 5. LIVE AUDIT POLICY VISIBILITY GAP CHECK (SECURITY EID 4698)
# ------------------------------------------------------------------
Write-Host "[5/5] Live Security Audit Policy Check (Event ID 4698 - Task Creation)..." -ForegroundColor Yellow
$auditLine = (auditpol /get /subcategory:"Other Object Access Events" | Select-String -Pattern "Other Object Access Events").Line
$auditEnabled = ($auditLine -match "Success")
Write-Host "  [*] Audit Policy (Other Object Access / EID 4698): $($auditLine.Trim())" -ForegroundColor $(if ($auditEnabled) { "Green" } else { "Red" })
if (-not $auditEnabled) {
    Write-Host "      [GAP] Security EID 4698 is NOT logged! Detection relies on TaskScheduler/Operational EID 106 (Wazuh Rule 100127)." -ForegroundColor Yellow
}
Write-Host ""

$outDir = Split-Path -Path $OutputPath -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$report = [PSCustomObject]@{
    Scenario           = "AGC-017"
    GeneratedUtc       = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Host               = $env:COMPUTERNAME
    SchtasksCount      = $schtasksFindings.Count
    TaskChildCount     = $taskChildren.Count
    TaskSchedLogCount  = $tsEvents.Count
    ActiveAgc017Tasks  = $taskDefs.Count
    AuditEID4698Status = $auditLine.Trim()
    SchtasksEvents     = $schtasksFindings
    TaskEngineChildren = $taskChildren
    TaskSchedulerLogs  = $tsEvents
    TaskDefinitions    = $taskDefs
    NetworkEgress      = $netFindings
}
$report | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] Forensic timeline exported: $OutputPath" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Cyan

<#
.SYNOPSIS
    AGC-011 Blue Team Endpoint Process-Genealogy & ASR Gap Auditor
.NOTES
    Disclosure: Developed with AI engineering assistance under the direction,
    testing, and review of Ali Hayder Fawzi (TOOSHY2) for Ashford Grove SOC.
.DESCRIPTION
    Reconstructs the complete Sysmon Event ID 1 (Process Create) parent-child
    genealogy for mshta.exe / browser-spawned script interpreters and correlates
    Sysmon Event ID 11 (FileCreate) drops. Also audits live Windows Defender
    Attack Surface Reduction (ASR) enforcement posture on the endpoint and
    exports a structured JSON timeline for Tier-2 escalation.
#>
[CmdletBinding()]
param(
    [int]$LookbackMinutes = 30,
    [string]$ExportJson = "C:\SOC-Tools\agc011-forensic-timeline.json"
)

$startTime = (Get-Date).AddMinutes(-$LookbackMinutes)
$nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")

function Parse-SysmonFields {
    param([string]$Message)
    $map = @{}
    foreach ($line in ($Message -split "`r?`n")) {
        if ($line -match '^\s*([A-Za-z0-9]+):\s*(.*)$') {
            $map[$matches[1].Trim()] = $matches[2].Trim()
        }
    }
    return $map
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC — PROCESS GENEALOGY & ASR GAP AUDIT (AGC-011)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  Host             : $env:COMPUTERNAME"
Write-Host "  Audit Timestamp  : $nowUtc"
Write-Host "  Lookback Window  : Last $LookbackMinutes minutes"
Write-Host "------------------------------------------------------------------------"

# 1. Query Sysmon Event ID 1 (Process Creation)
$eid1Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $startTime
} -ErrorAction SilentlyContinue

$procEvents = @()
foreach ($ev in $eid1Raw) {
    $f = Parse-SysmonFields -Message $ev.Message
    $img = $f['Image']
    $pimg = $f['ParentImage']
    $cmd = $f['CommandLine']
    $orig = $f['OriginalFileName']

    if (($img -match 'mshta\.exe') -or ($pimg -match 'mshta\.exe|msedge\.exe|chrome\.exe|firefox\.exe') -or ($cmd -match 'agc011|vbscript:') -or ($orig -eq 'MSHTA.EXE')) {
        $procEvents += [PSCustomObject]@{
            UtcTime          = $f['UtcTime']
            EventID          = 1
            PID              = $f['ProcessId']
            ParentPID        = $f['ParentProcessId']
            ProcessGuid      = $f['ProcessGuid']
            ParentImage      = $pimg
            Image            = $img
            OriginalFileName = $orig
            User             = $f['User']
            CommandLine      = $cmd
            Hashes           = $f['Hashes']
        }
    }
}

$procEvents = $procEvents | Sort-Object UtcTime

Write-Host "  [1] RECONSTRUCTED PROCESS GENEALOGY (Sysmon EID 1)" -ForegroundColor Yellow
if ($procEvents.Count -eq 0) {
    Write-Host "      No matching browser/mshta execution events in last $LookbackMinutes min." -ForegroundColor DarkGray
} else {
    foreach ($p in $procEvents) {
        $pLeaf = Split-Path $p.ParentImage -Leaf
        $cLeaf = Split-Path $p.Image -Leaf
        $isAlert = ($pLeaf -match 'mshta|msedge|chrome|firefox') -and ($cLeaf -match 'cmd|powershell|wscript|cscript')
        $col = if ($isAlert) { "Red" } else { "White" }
        Write-Host ("  [{0}] {1} (PID:{2}) --> {3} (PID:{4})" -f $p.UtcTime, $pLeaf, $p.ParentPID, $cLeaf, $p.PID) -ForegroundColor $col
        Write-Host ("      User       : {0} | OrigName: {1}" -f $p.User, $p.OriginalFileName) -ForegroundColor Gray
        Write-Host ("      Guid       : {0}" -f $p.ProcessGuid) -ForegroundColor DarkGray
        Write-Host ("      CommandLine: {0}" -f $p.CommandLine) -ForegroundColor Cyan
        if ($p.Hashes) {
            $sha = ($p.Hashes -split ',' | Where-Object { $_ -like 'SHA256=*' }) -join ''
            if ($sha) { Write-Host ("      Hash       : {0}" -f $sha) -ForegroundColor DarkGray }
        }
    }
}

# 2. Query Sysmon Event ID 11 (FileCreate) for AGC-011 / HTA / Temp drops
$eid11Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 11
    StartTime = $startTime
} -ErrorAction SilentlyContinue

$fileEvents = @()
foreach ($ev in $eid11Raw) {
    $f = Parse-SysmonFields -Message $ev.Message
    if ($f['TargetFilename'] -match 'agc011|\.hta$') {
        $fileEvents += [PSCustomObject]@{
            UtcTime        = $f['UtcTime']
            EventID        = 11
            Image          = $f['Image']
            TargetFilename = $f['TargetFilename']
        }
    }
}
$fileEvents = $fileEvents | Sort-Object UtcTime

Write-Host "------------------------------------------------------------------------"
Write-Host "  [2] DISK ARTIFACT CORRELATION (Sysmon EID 11 — Disk vs. Fileless)" -ForegroundColor Yellow
if ($fileEvents.Count -eq 0) {
    Write-Host "      0 matching HTA/agc011 file drops recorded in Sysmon EID 11." -ForegroundColor DarkGray
} else {
    foreach ($fe in $fileEvents) {
        Write-Host ("  [{0}] {1} CREATED {2}" -f $fe.UtcTime, (Split-Path $fe.Image -Leaf), $fe.TargetFilename) -ForegroundColor Magenta
    }
}

# 3. Live Prevention Gap Audit — Windows Defender ASR Rules
Write-Host "------------------------------------------------------------------------"
Write-Host "  [3] PREVENTION POSTURE AUDIT (Windows Defender ASR Gap Check)" -ForegroundColor Yellow
$asrTargetGuid = "D4F940AB-401B-4EFC-AADC-AD5F3C50688A" # Block all Office/script child processes
$asrJsVbsGuid  = "D3E037E1-3EB8-44C8-A917-57927947596D" # Block JavaScript or VBScript from launching downloaded executables
$asrStatus = "UNKNOWN"
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $ids = @($mp.AttackSurfaceReductionRules_Ids)
    if ($ids.Count -eq 0) {
        $asrStatus = "GAP DETECTED — 0 ASR rules configured (MSHTA/VBScript child spawn unblocked)"
        Write-Host "  [GAP] $asrStatus" -ForegroundColor Red
    } else {
        $hasJs = $ids -contains $asrJsVbsGuid
        $asrStatus = "Configured ASR rules: $($ids.Count) | Block JS/VBS Launch ($asrJsVbsGuid): $hasJs"
        Write-Host "  [INFO] $asrStatus" -ForegroundColor Green
    }
} catch {
    $asrStatus = "Unable to query Get-MpPreference: $($_.Exception.Message)"
    Write-Host "  [WARN] $asrStatus" -ForegroundColor DarkYellow
}

# 4. Export Forensic Timeline JSON
$report = [PSCustomObject]@{
    Scenario        = "AGC-011"
    Host            = $env:COMPUTERNAME
    AuditUtc        = $nowUtc
    ProcessEvents   = $procEvents
    FileDropEvents  = $fileEvents
    AsrPostureAudit = $asrStatus
}
$report | ConvertTo-Json -Depth 5 | Set-Content -Path $ExportJson -Encoding UTF8

Write-Host "------------------------------------------------------------------------"
Write-Host "  [+] Forensic timeline exported: $ExportJson" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Cyan

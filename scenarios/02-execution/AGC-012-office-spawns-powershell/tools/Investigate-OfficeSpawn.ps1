<#
.SYNOPSIS
    AGC-012 Blue Team Office-to-PowerShell Genealogy, Egress & ASR Gap Auditor
.NOTES
    Disclosure: Developed with AI engineering assistance under the direction,
    testing, and review of Ali Hayder Fawzi (TOOSHY2) for Ashford Grove SOC.
.DESCRIPTION
    Reconstructs Sysmon Event ID 1 (Office -> PowerShell) chains, flags PE
    OriginalFileName masquerading (T1036.005), correlates Sysmon Event ID 3
    outbound PowerShell network connections (10.10.40.10), audits Windows
    Defender ASR Rule D4F940AB-401B-4EFC-AADC-AD5F3C50688A (Block all Office
    applications from creating child processes), and exports a JSON timeline.
#>
[CmdletBinding()]
param(
    [int]$LookbackMinutes = 30,
    [string]$TargetIp = "10.10.40.10",
    [string]$ExportJson = "C:\SOC-Tools\agc012-forensic-timeline.json"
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
Write-Host "  ASHFORD GROVE SOC — OFFICE->POWERSHELL & ASR GAP AUDIT (AGC-012)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  Host             : $env:COMPUTERNAME"
Write-Host "  Audit Timestamp  : $nowUtc"
Write-Host "  Lookback Window  : Last $LookbackMinutes minutes"
Write-Host "------------------------------------------------------------------------"

# 1. Sysmon EID 1 — Office -> PowerShell & Masquerading Check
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

    if (($img -match 'winword|excel|powerpnt|soffice') -or ($pimg -match 'winword|excel|powerpnt|soffice') -or ($cmd -match 'agc012')) {
        $procEvents += [PSCustomObject]@{
            UtcTime          = $f['UtcTime']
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
foreach ($p in $procEvents) {
    $pLeaf = Split-Path $p.ParentImage -Leaf
    $cLeaf = Split-Path $p.Image -Leaf
    $isOfficeSpawn = ($pLeaf -match 'winword|excel|powerpnt|soffice') -and ($cLeaf -match 'powershell|pwsh|cmd')
    $isMasq = ($cLeaf -match '^(winword|excel|powerpnt)\.exe$') -and ($p.OriginalFileName -notmatch '^(winword|excel|powerpnt)\.exe$')
    $col = if ($isOfficeSpawn) { "Red" } elseif ($isMasq) { "Yellow" } else { "White" }
    Write-Host ("  [{0}] {1} (PID:{2}) --> {3} (PID:{4})" -f $p.UtcTime, $pLeaf, $p.ParentPID, $cLeaf, $p.PID) -ForegroundColor $col
    if ($isMasq) {
        Write-Host ("      [!] MASQUERADING (T1036.005): Image={0} != OriginalFileName={1}" -f $cLeaf, $p.OriginalFileName) -ForegroundColor Yellow
    }
    Write-Host ("      User       : {0} | OrigName: {1}" -f $p.User, $p.OriginalFileName) -ForegroundColor Gray
    Write-Host ("      Guid       : {0}" -f $p.ProcessGuid) -ForegroundColor DarkGray
    Write-Host ("      CommandLine: {0}" -f $p.CommandLine) -ForegroundColor Cyan
    if ($p.Hashes) {
        $sha = ($p.Hashes -split ',' | Where-Object { $_ -like 'SHA256=*' }) -join ''
        if ($sha) { Write-Host ("      Hash       : {0}" -f $sha) -ForegroundColor DarkGray }
    }
}

# 2. Sysmon EID 3 — PowerShell Outbound Egress to Adversary IP
$eid3Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 3
    StartTime = $startTime
} -ErrorAction SilentlyContinue

$netEvents = @()
foreach ($ev in $eid3Raw) {
    $f = Parse-SysmonFields -Message $ev.Message
    if ($f['DestinationIp'] -eq $TargetIp) {
        $netEvents += [PSCustomObject]@{
            UtcTime         = $f['UtcTime']
            Image           = $f['Image']
            PID             = $f['ProcessId']
            SourceIp        = $f['SourceIp']
            DestinationIp   = $f['DestinationIp']
            DestinationPort = $f['DestinationPort']
        }
    }
}
$netEvents = $netEvents | Sort-Object UtcTime

Write-Host "------------------------------------------------------------------------"
Write-Host "  [2] STAGE-2 EGRESS CORRELATION (Sysmon EID 3 -> $TargetIp)" -ForegroundColor Yellow
if ($netEvents.Count -eq 0) {
    Write-Host "      No Sysmon EID 3 matches to $TargetIp in last $LookbackMinutes min." -ForegroundColor DarkGray
} else {
    foreach ($ne in $netEvents) {
        Write-Host ("  [{0}] {1} (PID:{2}) --> {3}:{4}" -f $ne.UtcTime, (Split-Path $ne.Image -Leaf), $ne.PID, $ne.DestinationIp, $ne.DestinationPort) -ForegroundColor Magenta
    }
}

# 3. Live Prevention Posture Audit — Office Child-Process ASR Rule
Write-Host "------------------------------------------------------------------------"
Write-Host "  [3] PREVENTION POSTURE AUDIT (Defender ASR — Block Office Child Procs)" -ForegroundColor Yellow
$asrOfficeChildGuid = "D4F940AB-401B-4EFC-AADC-AD5F3C50688A"
$asrStatus = "UNKNOWN"
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $ids = @($mp.AttackSurfaceReductionRules_Ids)
    $hasOfficeBlock = $ids -contains $asrOfficeChildGuid
    $asrStatus = "Configured ASR rules: $($ids.Count) | Block Office Child Procs ($asrOfficeChildGuid): $hasOfficeBlock"
    Write-Host ("  [{0}] {1}" -f ($(if ($hasOfficeBlock) { "OK" } else { "GAP" }), $asrStatus)) -ForegroundColor ($(if ($hasOfficeBlock) { "Green" } else { "Red" }))
} catch {
    $asrStatus = "Unable to query Get-MpPreference: $($_.Exception.Message)"
    Write-Host "  [WARN] $asrStatus" -ForegroundColor DarkYellow
}

$report = [PSCustomObject]@{
    Scenario        = "AGC-012"
    Host            = $env:COMPUTERNAME
    AuditUtc        = $nowUtc
    ProcessEvents   = $procEvents
    NetworkEvents   = $netEvents
    AsrPostureAudit = $asrStatus
}
$report | ConvertTo-Json -Depth 5 | Set-Content -Path $ExportJson -Encoding UTF8

Write-Host "------------------------------------------------------------------------"
Write-Host "  [+] Forensic timeline exported: $ExportJson" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Cyan

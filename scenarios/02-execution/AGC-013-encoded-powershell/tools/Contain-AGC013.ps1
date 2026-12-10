<#
.SYNOPSIS
    Ashford Grove SOC - AGC-013 Active Containment, Persistence Sweep & SHA-256 Quarantine.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 containment script for Scenario AGC-013
    (Encoded PowerShell Command — MITRE T1059.001, T1027, T1027.010, T1105).
    1. Checks for lingering encoded/hidden PowerShell processes.
    2. Performs a 4-point persistence sweep (Registry Run keys, PowerShell $PROFILE
       backdoors, Scheduled Tasks with encoded flags, WMI Event Consumers).
    3. Quarantines AGC-013 artifacts to C:\SOC-Quarantine\AGC-013\ with SHA-256
       Chain-of-Custody manifest.
    4. Prints production GPO/Registry hardening commands for Script Block Logging
       (EID 4104) without permanently breaking future lab scenarios.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-013 — Encoded PowerShell Command
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [string]$QuarantineDir = "C:\SOC-Quarantine\AGC-013"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-013 CONTAINMENT & PERSISTENCE SWEEP    " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host      : $env:COMPUTERNAME"
Write-Host "[*] Timestamp : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host ""

# ------------------------------------------------------------------
# 1. ACTIVE PROCESS CHECK
# ------------------------------------------------------------------
Write-Host "[1/4] Checking for lingering encoded PowerShell processes..." -ForegroundColor Yellow
$suspProcs = Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" |
    Where-Object { $_.CommandLine -match '(?i)(-[e]|/e|FromBase64String|agc013)' -and $_.ProcessId -ne $PID }

if ($suspProcs) {
    foreach ($p in $suspProcs) {
        Write-Host "  [!] Active suspicious PS PID $($p.ProcessId): $($p.CommandLine)" -ForegroundColor Red
    }
} else {
    Write-Host "  [OK] Zero lingering encoded PowerShell processes running." -ForegroundColor Green
}
Write-Host ""

# ------------------------------------------------------------------
# 2. 4-POINT PERSISTENCE SWEEP (RUN KEYS, $PROFILE, TASKS, WMI)
# ------------------------------------------------------------------
Write-Host "[2/4] Running 4-Point Persistence Sweep..." -ForegroundColor Yellow

# 2a. Registry Run Keys
$runPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
)
$runHits = 0
foreach ($rp in $runPaths) {
    if (Test-Path $rp) {
        $props = (Get-ItemProperty -Path $rp).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }
        foreach ($prop in $props) {
            if ($prop.Value -match '(?i)(powershell|enc|base64|agc013|10\.10\.40\.10)') {
                Write-Host "  [!] Suspicious Run Key: $rp\$($prop.Name) = $($prop.Value)" -ForegroundColor Red
                $runHits++
            }
        }
    }
}
if ($runHits -eq 0) { Write-Host "  [OK] Registry Run Keys clean (0 suspicious entries)." -ForegroundColor Green }

# 2b. PowerShell $PROFILE Backdoor Check
$profilePaths = @(
    $PROFILE.AllUsersAllHosts,
    $PROFILE.AllUsersCurrentHost,
    $PROFILE.CurrentUserAllHosts,
    $PROFILE.CurrentUserCurrentHost
) | Select-Object -Unique
$profHits = 0
foreach ($pp in $profilePaths) {
    if ($pp -and (Test-Path $pp)) {
        Write-Host "  [!] PowerShell Profile Exists: $pp (inspect contents!)" -ForegroundColor Yellow
        $profHits++
    }
}
if ($profHits -eq 0) { Write-Host "  [OK] PowerShell `$PROFILE persistence paths clean (0 profile scripts)." -ForegroundColor Green }

# 2c. Scheduled Tasks Check
$taskHits = @(Get-ScheduledTask | Where-Object {
    ($_.Actions.Execute + " " + $_.Actions.Arguments) -match '(?i)(agc013|10\.10\.40\.10|-enc|-enco|FromBase64String)'
})
if ($taskHits.Count -eq 0) {
    Write-Host "  [OK] Scheduled Tasks clean (0 encoded PowerShell tasks)." -ForegroundColor Green
} else {
    foreach ($t in $taskHits) { Write-Host "  [!] Suspicious Task: $($t.TaskName)" -ForegroundColor Red }
}

# 2d. WMI Permanent Event Consumers
$wmiHits = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer |
    Where-Object { $_.CommandLineTemplate -match '(?i)(powershell|agc013|enc|base64)' })
if ($wmiHits.Count -eq 0) {
    Write-Host "  [OK] WMI Event Consumers clean (0 suspicious subscriptions)." -ForegroundColor Green
} else {
    foreach ($w in $wmiHits) { Write-Host "  [!] Suspicious WMI Consumer: $($w.Name)" -ForegroundColor Red }
}
Write-Host ""

# ------------------------------------------------------------------
# 3. SHA-256 QUARANTINE OF DROPPED ARTIFACTS
# ------------------------------------------------------------------
Write-Host "[3/4] Quarantining AGC-013 Artifacts with SHA-256 Chain-of-Custody..." -ForegroundColor Yellow
if (-not (Test-Path $QuarantineDir)) {
    New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
}

$targets = @(
    "C:\Windows\Temp\agc013.txt"
)
$manifest = @()

foreach ($t in $targets) {
    if (Test-Path $t) {
        $hash = (Get-FileHash -Path $t -Algorithm SHA256).Hash
        $leaf = Split-Path -Path $t -Leaf
        $dest = Join-Path $QuarantineDir "$leaf.quarantined"
        Move-Item -Path $t -Destination $dest -Force

        $entry = [PSCustomObject]@{
            OriginalPath   = $t
            QuarantinedTo  = $dest
            SHA256         = $hash
            QuarantinedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        }
        $manifest += $entry
        Write-Host "  [+] Quarantined : $t" -ForegroundColor Green
        Write-Host "      Destination : $dest" -ForegroundColor Gray
        Write-Host "      SHA-256     : $hash" -ForegroundColor Cyan
    } else {
        Write-Host "  [-] Not present : $t" -ForegroundColor DarkGray
    }
}

$manifestPath = Join-Path $QuarantineDir "quarantine-manifest.json"
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8
Write-Host "  [+] Chain-of-Custody manifest saved: $manifestPath" -ForegroundColor Green
Write-Host ""

# ------------------------------------------------------------------
# 4. POST-CONTAINMENT VERIFICATION & HARDENING PLAYBOOK
# ------------------------------------------------------------------
Write-Host "[4/4] Post-Containment Verification & Production Hardening..." -ForegroundColor Yellow
$cleanCheck = -not (Test-Path "C:\Windows\Temp\agc013.txt")
Write-Host "  [OK] Original Temp path clean: $cleanCheck" -ForegroundColor $(if ($cleanCheck) { "Green" } else { "Red" })
Write-Host ""
Write-Host "  [RECOMMENDED PRODUCTION GPO HARDENING (Not applied to preserve lab continuity)]:" -ForegroundColor Cyan
Write-Host "    # 1. Enable PowerShell Script Block Logging (Event ID 4104):" -ForegroundColor Gray
Write-Host '    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null' -ForegroundColor White
Write-Host '    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1' -ForegroundColor White
Write-Host "    # 2. Enforce Constrained Language Mode via WDAC / AppLocker policy." -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor Cyan

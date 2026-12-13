<#
.SYNOPSIS
    Ashford Grove SOC - AGC-014 Active Containment, Persistence Sweep & SHA-256 Quarantine.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 containment script for Scenario AGC-014
    (Executable Launched From a Temp Directory — MITRE T1204.002, T1105, T1036.003).
    1. Checks for lingering processes launched from Temp or Public directories.
    2. Performs a 3-point persistence sweep (Run Keys, Scheduled Tasks, Startup folder).
    3. Quarantines all AGC-014 staged executables and marker artifacts to
       C:\SOC-Quarantine\AGC-014\ with SHA-256 Chain-of-Custody manifest.
    4. Verifies clean staging paths and outputs production AppLocker + Defender ASR
       hardening commands without breaking future lab scenarios.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-014 — Executable Launched From a Temp Directory
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [string]$QuarantineDir = "C:\SOC-Quarantine\AGC-014"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-014 CONTAINMENT & PERSISTENCE SWEEP    " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host      : $env:COMPUTERNAME"
Write-Host "[*] Timestamp : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host ""

# ------------------------------------------------------------------
# 1. ACTIVE PROCESS CHECK (TEMP / PUBLIC BINARIES)
# ------------------------------------------------------------------
Write-Host "[1/4] Checking for lingering processes launched from Temp / Public..." -ForegroundColor Yellow
$suspProcs = Get-CimInstance Win32_Process | Where-Object {
    $_.ExecutablePath -match '(?i)(\\Temp\\|\\Users\\Public\\).*agc014'
}
if ($suspProcs) {
    foreach ($p in $suspProcs) {
        Write-Host "  [!] Active Staging Process PID $($p.ProcessId): $($p.ExecutablePath)" -ForegroundColor Red
    }
} else {
    Write-Host "  [OK] Zero lingering AGC-014 staging processes running." -ForegroundColor Green
}
Write-Host ""

# ------------------------------------------------------------------
# 2. 3-POINT PERSISTENCE SWEEP (RUN KEYS, TASKS, STARTUP)
# ------------------------------------------------------------------
Write-Host "[2/4] Running 3-Point Persistence Sweep..." -ForegroundColor Yellow

$runPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
)
$runHits = 0
foreach ($rp in $runPaths) {
    if (Test-Path $rp) {
        $props = (Get-ItemProperty -Path $rp).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }
        foreach ($prop in $props) {
            if ($prop.Value -match '(?i)(agc014|\\Temp\\|\\Users\\Public\\|10\.10\.40\.10)') {
                Write-Host "  [!] Suspicious Run Key: $rp\$($prop.Name) = $($prop.Value)" -ForegroundColor Red
                $runHits++
            }
        }
    }
}
if ($runHits -eq 0) { Write-Host "  [OK] Registry Run Keys clean (0 suspicious entries)." -ForegroundColor Green }

$taskHits = @(Get-ScheduledTask | Where-Object {
    ($_.Actions.Execute + " " + $_.Actions.Arguments) -match '(?i)(agc014|\\Users\\Public\\|AppData\\Local\\Temp)'
})
if ($taskHits.Count -eq 0) {
    Write-Host "  [OK] Scheduled Tasks clean (0 Temp/Public executable tasks)." -ForegroundColor Green
} else {
    foreach ($t in $taskHits) { Write-Host "  [!] Suspicious Task: $($t.TaskName)" -ForegroundColor Red }
}

$startupDir = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
$startupHits = @(Get-ChildItem -Path $startupDir -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)(agc014|\.exe$)' })
if ($startupHits.Count -eq 0) {
    Write-Host "  [OK] User Startup folder clean (0 suspicious files)." -ForegroundColor Green
} else {
    foreach ($s in $startupHits) { Write-Host "  [!] Suspicious Startup file: $($s.FullName)" -ForegroundColor Red }
}
Write-Host ""

# ------------------------------------------------------------------
# 3. SHA-256 QUARANTINE OF STAGED BINARIES & MARKER ARTIFACTS
# ------------------------------------------------------------------
Write-Host "[3/4] Quarantining AGC-014 Artifacts with SHA-256 Chain-of-Custody..." -ForegroundColor Yellow
if (-not (Test-Path $QuarantineDir)) {
    New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
}

$targets = @(
    "C:\Users\michael.chen\AppData\Local\Temp\agc014_dropper.exe",
    "C:\Users\Public\agc014_signed_renamed.exe",
    "C:\Windows\Temp\agc014.txt"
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
$allClean = (-not (Test-Path $targets[0])) -and (-not (Test-Path $targets[1])) -and (-not (Test-Path $targets[2]))
Write-Host "  [OK] Staging paths clean (Temp & Public): $allClean" -ForegroundColor $(if ($allClean) { "Green" } else { "Red" })
Write-Host ""
Write-Host "  [RECOMMENDED PRODUCTION HARDENING (Not applied to preserve lab continuity)]:" -ForegroundColor Cyan
Write-Host "    # 1. Enable Windows AppLocker (AppIDSvc) and block execution from %TEMP% & C:\Users\Public\:" -ForegroundColor Gray
Write-Host '    Set-Service -Name AppIDSvc -StartupType Automatic; Start-Service -Name AppIDSvc' -ForegroundColor White
Write-Host "    # 2. Enforce Defender ASR (Block executable files unless meeting prevalence/age/trusted list):" -ForegroundColor Gray
Write-Host '    Add-MpPreference -AttackSurfaceReductionRules_Ids 01443614-cd74-433a-b99e-2ecdc07bfc25 -AttackSurfaceReductionRules_Actions Enabled' -ForegroundColor White
Write-Host "=================================================================" -ForegroundColor Cyan

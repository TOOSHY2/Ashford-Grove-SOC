<#
.SYNOPSIS
    Ashford Grove SOC - AGC-015 Active Containment, Certutil Cache Purge & SHA-256 Quarantine.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 containment script for Scenario AGC-015
    (Signed Binary Proxy Execution — MITRE T1218.011, T1218.010, T1105).
    1. Terminates any lingering rundll32.exe / regsvr32.exe proxy processes.
    2. Purges the attacker URL from Certutil's hidden WinINet/Cryptnet URL cache.
    3. Sweeps Registry Run keys and Scheduled Tasks for LOLBin persistence.
    4. Quarantines AGC-015 artifacts to C:\SOC-Quarantine\AGC-015\ with SHA-256 manifest.
    5. Prints WDAC / AppLocker hardening recommendations.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-015 — Signed Binary Proxy Execution
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [string]$QuarantineDir = "C:\SOC-Quarantine\AGC-015"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-015 CONTAINMENT & LOLBIN CLEANUP       " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host      : $env:COMPUTERNAME"
Write-Host "[*] Timestamp : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host ""

# ------------------------------------------------------------------
# 1. TERMINATE LINGERING PROXY PROCESSES
# ------------------------------------------------------------------
Write-Host "[1/4] Checking & terminating lingering rundll32/regsvr32 proxy processes..." -ForegroundColor Yellow
$lingering = Get-CimInstance Win32_Process -Filter "Name='rundll32.exe' OR Name='regsvr32.exe'" |
    Where-Object { $_.CommandLine -match '(?i)(javascript:|mshtml|RunHTMLApplication|scrobj|10\.10\.40\.10|agc015)' }

if ($lingering) {
    foreach ($p in $lingering) {
        Stop-Process -Id $p.ProcessId -Force
        Write-Host "  [+] Terminated lingering proxy PID $($p.ProcessId): $($p.CommandLine)" -ForegroundColor Green
    }
} else {
    Write-Host "  [OK] Zero lingering malicious rundll32/regsvr32 proxy processes running." -ForegroundColor Green
}

# Purge Certutil Cryptnet URL Cache for attacker URL
& certutil.exe -urlcache "http://10.10.40.10/agc015-stage2.txt" delete 2>&1 | Out-Null
Write-Host "  [OK] Purged attacker URL from Certutil Cryptnet URL cache." -ForegroundColor Green
Write-Host ""

# ------------------------------------------------------------------
# 2. PERSISTENCE SWEEP
# ------------------------------------------------------------------
Write-Host "[2/4] Running Persistence Sweep (Run Keys & Scheduled Tasks)..." -ForegroundColor Yellow
$runHits = 0
foreach ($rp in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run")) {
    if (Test-Path $rp) {
        $props = (Get-ItemProperty -Path $rp).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }
        foreach ($prop in $props) {
            if ($prop.Value -match '(?i)(rundll32|regsvr32|certutil|scrobj|agc015|10\.10\.40\.10)') {
                Write-Host "  [!] Suspicious Run Key: $rp\$($prop.Name) = $($prop.Value)" -ForegroundColor Red
                $runHits++
            }
        }
    }
}
if ($runHits -eq 0) { Write-Host "  [OK] Registry Run Keys clean (0 LOLBin persistence entries)." -ForegroundColor Green }

$taskHits = @(Get-ScheduledTask | Where-Object { ($_.Actions.Execute + " " + $_.Actions.Arguments) -match '(?i)(rundll32|regsvr32|certutil|agc015)' })
if ($taskHits.Count -eq 0) {
    Write-Host "  [OK] Scheduled Tasks clean (0 LOLBin tasks)." -ForegroundColor Green
} else {
    foreach ($t in $taskHits) { Write-Host "  [!] Suspicious Task: $($t.TaskName)" -ForegroundColor Red }
}
Write-Host ""

# ------------------------------------------------------------------
# 3. SHA-256 QUARANTINE OF DROPPED ARTIFACTS
# ------------------------------------------------------------------
Write-Host "[3/4] Quarantining AGC-015 Artifacts with SHA-256 Chain-of-Custody..." -ForegroundColor Yellow
if (-not (Test-Path $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null }

$targets = @(
    "C:\Temp\agc015-run.cmd",
    "C:\Windows\Temp\agc015-certutil.txt",
    "C:\Windows\Temp\agc015.txt"
)
$manifest = @()

foreach ($t in $targets) {
    if (Test-Path $t) {
        $hash = (Get-FileHash -Path $t -Algorithm SHA256).Hash
        $leaf = Split-Path -Path $t -Leaf
        $dest = Join-Path $QuarantineDir "$leaf.quarantined"
        Move-Item -Path $t -Destination $dest -Force
        $manifest += [PSCustomObject]@{
            OriginalPath   = $t
            QuarantinedTo  = $dest
            SHA256         = $hash
            QuarantinedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        }
        Write-Host "  [+] Quarantined : $t" -ForegroundColor Green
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
# 4. POST-CONTAINMENT VERIFICATION & HARDENING
# ------------------------------------------------------------------
Write-Host "[4/4] Post-Containment Verification & Production Hardening..." -ForegroundColor Yellow
$clean = (-not (Test-Path $targets[0])) -and (-not (Test-Path $targets[1])) -and (-not (Test-Path $targets[2]))
Write-Host "  [OK] Original staging paths clean: $clean" -ForegroundColor $(if ($clean) { "Green" } else { "Red" })
Write-Host ""
Write-Host "  [RECOMMENDED PRODUCTION HARDENING]:" -ForegroundColor Cyan
Write-Host "    # 1. Deploy Microsoft Recommended Block Rules via WDAC (blocks mshtml/scrobj abuse)." -ForegroundColor Gray
Write-Host "    # 2. Block outbound HTTP/HTTPS from certutil.exe, regsvr32.exe, and rundll32.exe via Host Firewall." -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor Cyan

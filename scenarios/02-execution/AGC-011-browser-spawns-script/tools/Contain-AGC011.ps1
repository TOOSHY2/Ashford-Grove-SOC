<#
.SYNOPSIS
    AGC-011 Blue Team Active Containment, Persistence Sweep & Clean-State Verifier
.NOTES
    Disclosure: Developed with AI engineering assistance under the direction,
    testing, and review of Ali Hayder Fawzi (TOOSHY2) for Ashford Grove SOC.
.DESCRIPTION
    Performs safe, non-destructive containment for AGC-011:
      1. Terminates any lingering mshta.exe processes.
      2. Sweeps HKCU/HKLM Run keys and Scheduled Tasks for unauthorized persistence.
      3. Quarantines C:\Temp\agc011.hta and C:\Windows\Temp\agc011.txt to
         C:\SOC-Quarantine\AGC-011\ with SHA-256 chain of custody.
      4. Prints enterprise Windows Defender ASR hardening commands.
#>
[CmdletBinding()]
param(
    [string[]]$Artifacts = @(
        "C:\Temp\agc011.hta",
        "C:\Windows\Temp\agc011.txt"
    ),
    [string]$QuarantineDir = "C:\SOC-Quarantine\AGC-011"
)

$nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC — CONTAINMENT & ERADICATION (AGC-011)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  Host             : $env:COMPUTERNAME"
Write-Host "  Containment UTC  : $nowUtc"
Write-Host "------------------------------------------------------------------------"

# 1. Check and terminate lingering mshta.exe processes
$mshtaProcs = Get-Process -Name "mshta" -ErrorAction SilentlyContinue
if ($mshtaProcs) {
    foreach ($p in $mshtaProcs) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Write-Host "  [CONTAINED] Terminated active mshta.exe (PID: $($p.Id))" -ForegroundColor Yellow
    }
} else {
    Write-Host "  [OK] Active mshta.exe processes               : 0 running" -ForegroundColor Green
}

# 2. Persistence Sweep (Registry Run keys + Scheduled Tasks matching agc011 / mshta)
$persistHits = 0
$runKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($rk in $runKeys) {
    if (Test-Path $rk) {
        $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Value -match 'agc011|mshta|vbscript:') {
                Write-Host "  [ALERT] Persistence hit in $rk -> $($prop.Name)=$($prop.Value)" -ForegroundColor Red
                $persistHits++
            }
        }
    }
}
$suspTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    $_.TaskName -match 'agc011|mshta' -or ($_.Actions | Out-String) -match 'agc011|mshta'
}
if ($suspTasks) { $persistHits += @($suspTasks).Count }

if ($persistHits -eq 0) {
    Write-Host "  [OK] Persistence sweep (Run keys & Tasks)     : 0 artifacts found" -ForegroundColor Green
}

# 3. Quarantine simulation artifacts with SHA-256 Chain of Custody
Write-Host "------------------------------------------------------------------------"
Write-Host "  [ARTIFACT QUARANTINE & SHA-256 CHAIN OF CUSTODY]" -ForegroundColor Yellow
New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
$quarantinedCount = 0
foreach ($art in $Artifacts) {
    if (Test-Path $art) {
        $hash = (Get-FileHash -Path $art -Algorithm SHA256).Hash
        $leaf = Split-Path $art -Leaf
        $dest = Join-Path $QuarantineDir ("QUARANTINED_" + $leaf)
        Move-Item -Path $art -Destination $dest -Force
        Write-Host "  [+] Quarantined : $dest" -ForegroundColor Green
        Write-Host "      SHA-256     : $hash" -ForegroundColor Gray
        $quarantinedCount++
    } else {
        Write-Host "  [-] Not present : $art (already removed or fileless)" -ForegroundColor DarkGray
    }
}

# 4. Verify Clean State
$stillPresent = @($Artifacts | Where-Object { Test-Path $_ })
Write-Host "------------------------------------------------------------------------"
if ($stillPresent.Count -eq 0 -and $persistHits -eq 0) {
    Write-Host "  CONTAINMENT VERDICT : HOST CLEAN STATE VERIFIED ($quarantinedCount artifact(s) quarantined)" -ForegroundColor Green
} else {
    Write-Host "  CONTAINMENT VERDICT : REMEDIATION INCOMPLETE — MANUAL REVIEW REQUIRED" -ForegroundColor Red
}
Write-Host "------------------------------------------------------------------------"
Write-Host "  [ENTERPRISE HARDENING RECOMMENDATION — DEFENDER ASR]" -ForegroundColor Cyan
Write-Host "  Add-MpPreference -AttackSurfaceReductionRules_Ids D3E037E1-3EB8-44C8-A917-57927947596D -AttackSurfaceReductionRules_Actions Enabled"
Write-Host "========================================================================" -ForegroundColor Cyan

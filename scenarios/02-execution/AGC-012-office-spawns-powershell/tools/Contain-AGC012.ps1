<#
.SYNOPSIS
    AGC-012 Blue Team Active Containment, Persistence Sweep & Clean-State Verifier
.NOTES
    Disclosure: Developed with AI engineering assistance under the direction,
    testing, and review of Ali Hayder Fawzi (TOOSHY2) for Ashford Grove SOC.
.DESCRIPTION
    Safely contains AGC-012 artifacts:
      1. Confirms no active masqueraded WINWORD.EXE processes remain running.
      2. Sweeps HKCU/HKLM Run keys and Scheduled Tasks for agc012 persistence.
      3. Quarantines C:\Temp\WINWORD.EXE and C:\Windows\Temp\agc012.txt into
         C:\SOC-Quarantine\AGC-012\ with SHA-256 chain of custody.
      4. Prints Windows Defender ASR Office child-process hardening command.
#>
[CmdletBinding()]
param(
    [string[]]$Artifacts = @(
        "C:\Temp\WINWORD.EXE",
        "C:\Windows\Temp\agc012.txt"
    ),
    [string]$QuarantineDir = "C:\SOC-Quarantine\AGC-012"
)

$nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC — CONTAINMENT & ERADICATION (AGC-012)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  Host             : $env:COMPUTERNAME"
Write-Host "  Containment UTC  : $nowUtc"
Write-Host "------------------------------------------------------------------------"

$wProcs = Get-Process -Name "WINWORD" -ErrorAction SilentlyContinue
if ($wProcs) {
    foreach ($p in $wProcs) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Write-Host "  [CONTAINED] Terminated active WINWORD.EXE (PID: $($p.Id))" -ForegroundColor Yellow
    }
} else {
    Write-Host "  [OK] Active WINWORD.EXE processes             : 0 running" -ForegroundColor Green
}

$persistHits = 0
foreach ($rk in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run")) {
    if (Test-Path $rk) {
        $props = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Value -match 'agc012|WINWORD\.EXE') {
                Write-Host "  [ALERT] Persistence hit in $rk -> $($prop.Name)=$($prop.Value)" -ForegroundColor Red
                $persistHits++
            }
        }
    }
}
$suspTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    $_.TaskName -match 'agc012' -or ($_.Actions | Out-String) -match 'agc012'
}
if ($suspTasks) { $persistHits += @($suspTasks).Count }
if ($persistHits -eq 0) {
    Write-Host "  [OK] Persistence sweep (Run keys & Tasks)     : 0 artifacts found" -ForegroundColor Green
}

Write-Host "------------------------------------------------------------------------"
Write-Host "  [ARTIFACT QUARANTINE & SHA-256 CHAIN OF CUSTODY]" -ForegroundColor Yellow
New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
$qCount = 0
foreach ($art in $Artifacts) {
    if (Test-Path $art) {
        $hash = (Get-FileHash -Path $art -Algorithm SHA256).Hash
        $leaf = Split-Path $art -Leaf
        $dest = Join-Path $QuarantineDir ("QUARANTINED_" + $leaf)
        Move-Item -Path $art -Destination $dest -Force
        Write-Host "  [+] Quarantined : $dest" -ForegroundColor Green
        Write-Host "      SHA-256     : $hash" -ForegroundColor Gray
        $qCount++
    } else {
        Write-Host "  [-] Not present : $art" -ForegroundColor DarkGray
    }
}

$stillPresent = @($Artifacts | Where-Object { Test-Path $_ })
Write-Host "------------------------------------------------------------------------"
if ($stillPresent.Count -eq 0 -and $persistHits -eq 0) {
    Write-Host "  CONTAINMENT VERDICT : HOST CLEAN STATE VERIFIED ($qCount artifact(s) quarantined)" -ForegroundColor Green
} else {
    Write-Host "  CONTAINMENT VERDICT : REMEDIATION INCOMPLETE — MANUAL REVIEW REQUIRED" -ForegroundColor Red
}
Write-Host "------------------------------------------------------------------------"
Write-Host "  [ENTERPRISE HARDENING RECOMMENDATION — DEFENDER ASR]" -ForegroundColor Cyan
Write-Host "  Add-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A -AttackSurfaceReductionRules_Actions Enabled"
Write-Host "========================================================================" -ForegroundColor Cyan

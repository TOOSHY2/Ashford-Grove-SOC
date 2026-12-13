<#
.SYNOPSIS
    Ashford Grove SOC - AGC-017 Scheduled Task Containment, XML Preservation & SHA-256 Quarantine.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 containment script for Scenario AGC-017
    (Task-Triggered Suspicious Execution — MITRE T1053.005).
    1. Exports forensic XML definitions of AGC017_ExecTask and AGC017_COM_Bypass
       into C:\SOC-Quarantine\AGC-017\ BEFORE removing them (preserves evidence!).
    2. Disables and unregisters both malicious tasks.
    3. Quarantines C:\Windows\Temp\agc017.txt and preserved task XMLs with SHA-256 manifest.
    4. Verifies zero AGC017 tasks remain and prints EID 4698 auditpol hardening command.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-017 — Task-Triggered Suspicious Execution
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [string]$QuarantineDir = "C:\SOC-Quarantine\AGC-017"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-017 TASK CONTAINMENT & QUARANTINE      " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host      : $env:COMPUTERNAME"
Write-Host "[*] Timestamp : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host ""

if (-not (Test-Path $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null }
$manifest = @()

# ------------------------------------------------------------------
# 1. PRESERVE XML DEFINITIONS, DISABLE & REMOVE MALICIOUS TASKS
# ------------------------------------------------------------------
Write-Host "[1/3] Preserving XML evidence, disabling & removing AGC017 tasks..." -ForegroundColor Yellow
$taskNames = @("AGC017_ExecTask", "AGC017_COM_Bypass")

foreach ($tn in $taskNames) {
    $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
    if ($t) {
        $xmlOut = Join-Path $QuarantineDir "$tn.xml.quarantined"
        Export-ScheduledTask -TaskName $tn | Set-Content -Path $xmlOut -Encoding UTF8
        $xmlHash = (Get-FileHash -Path $xmlOut -Algorithm SHA256).Hash

        Disable-ScheduledTask -TaskName $tn | Out-Null
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false

        $manifest += [PSCustomObject]@{
            OriginalPath   = "ScheduledTask:\$tn"
            QuarantinedTo  = $xmlOut
            SHA256         = $xmlHash
            QuarantinedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        }
        Write-Host "  [+] Preserved XML & Removed Task : \$tn" -ForegroundColor Green
        Write-Host "      XML SHA-256                  : $xmlHash" -ForegroundColor Cyan
    } else {
        Write-Host "  [-] Task not present             : \$tn" -ForegroundColor DarkGray
    }
}
Write-Host ""

# ------------------------------------------------------------------
# 2. QUARANTINE MARKER FILE WITH SHA-256
# ------------------------------------------------------------------
Write-Host "[2/3] Quarantining AGC-017 Marker File with SHA-256..." -ForegroundColor Yellow
$marker = "C:\Windows\Temp\agc017.txt"
if (Test-Path $marker) {
    $hash = (Get-FileHash -Path $marker -Algorithm SHA256).Hash
    $dest = Join-Path $QuarantineDir "agc017.txt.quarantined"
    Move-Item -Path $marker -Destination $dest -Force
    $manifest += [PSCustomObject]@{
        OriginalPath   = $marker
        QuarantinedTo  = $dest
        SHA256         = $hash
        QuarantinedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    Write-Host "  [+] Quarantined : $marker" -ForegroundColor Green
    Write-Host "      SHA-256     : $hash" -ForegroundColor Cyan
} else {
    Write-Host "  [-] Not present : $marker" -ForegroundColor DarkGray
}

$manifestPath = Join-Path $QuarantineDir "quarantine-manifest.json"
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8
Write-Host "  [+] Chain-of-Custody manifest saved: $manifestPath" -ForegroundColor Green
Write-Host ""

# ------------------------------------------------------------------
# 3. VERIFICATION & AUDITPOL HARDENING COMMAND
# ------------------------------------------------------------------
Write-Host "[3/3] Post-Containment Verification & Production Hardening..." -ForegroundColor Yellow
$remTasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -match '(?i)AGC017' }).Count
Write-Host "  [OK] Remaining AGC017 tasks : $remTasks" -ForegroundColor $(if ($remTasks -eq 0) { "Green" } else { "Red" })
Write-Host "  [OK] Temp marker path clean : $(-not (Test-Path $marker))" -ForegroundColor Green
Write-Host ""
Write-Host "  [RECOMMENDED PRODUCTION HARDENING]:" -ForegroundColor Cyan
Write-Host "    # Enable Windows Security EID 4698 (Scheduled Task Created) via GPO / auditpol:" -ForegroundColor Gray
Write-Host '    auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable' -ForegroundColor White
Write-Host "=================================================================" -ForegroundColor Cyan

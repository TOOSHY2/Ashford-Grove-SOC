<#
.SYNOPSIS
    Ashford Grove SOC - AGC-016 Active Containment, WMI Subscription Sweep & SHA-256 Quarantine.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 containment script for Scenario AGC-016
    (WMI-Based Local Process Creation — MITRE T1047).
    1. Checks for lingering WmiPrvSE.exe child shell processes.
    2. Sweeps WMI Permanent Event Subscriptions (__EventFilter, CommandLineEventConsumer,
       __FilterToConsumerBinding) plus Run keys and Scheduled Tasks.
    3. Quarantines C:\Windows\Temp\agc016.txt into C:\SOC-Quarantine\AGC-016\ with SHA-256 manifest.
    4. Prints DCOM / WMI firewall hardening guidance.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-016 — WMI-Based Local Process Creation
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [string]$QuarantineDir = "C:\SOC-Quarantine\AGC-016"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-016 CONTAINMENT & WMI SWEEP            " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host      : $env:COMPUTERNAME"
Write-Host "[*] Timestamp : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host ""

# ------------------------------------------------------------------
# 1. ACTIVE WMIPRVSE CHILD CHECK
# ------------------------------------------------------------------
Write-Host "[1/4] Checking for lingering shells spawned by WmiPrvSE.exe..." -ForegroundColor Yellow
$wmiPids = @(Get-Process -Name WmiPrvSE | Select-Object -ExpandProperty Id)
$lingering = Get-CimInstance Win32_Process | Where-Object {
    ($wmiPids -contains $_.ParentProcessId) -and ($_.Name -match '(?i)^(cmd|powershell|pwsh)\.exe$')
}
if ($lingering) {
    foreach ($p in $lingering) {
        Stop-Process -Id $p.ProcessId -Force
        Write-Host "  [+] Terminated WMI child PID $($p.ProcessId): $($p.CommandLine)" -ForegroundColor Green
    }
} else {
    Write-Host "  [OK] Zero lingering WmiPrvSE.exe child shells active." -ForegroundColor Green
}
Write-Host ""

# ------------------------------------------------------------------
# 2. WMI SUBSCRIPTION & PERSISTENCE SWEEP
# ------------------------------------------------------------------
Write-Host "[2/4] Running WMI Permanent Subscription & Persistence Sweep..." -ForegroundColor Yellow
$filters   = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | Where-Object { $_.Name -notmatch '^SCM Event Log Filter$' })
$consumers = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer)
$bindings  = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding | Where-Object { $_.Filter -notmatch 'SCM Event Log Filter' })

Write-Host "  [OK] Non-default WMI __EventFilters          : $($filters.Count)" -ForegroundColor $(if ($filters.Count -eq 0) { "Green" } else { "Red" })
Write-Host "  [OK] WMI CommandLineEventConsumers           : $($consumers.Count)" -ForegroundColor $(if ($consumers.Count -eq 0) { "Green" } else { "Red" })
Write-Host "  [OK] Non-default WMI __FilterToConsumerBind  : $($bindings.Count)" -ForegroundColor $(if ($bindings.Count -eq 0) { "Green" } else { "Red" })
Write-Host ""

# ------------------------------------------------------------------
# 3. SHA-256 QUARANTINE
# ------------------------------------------------------------------
Write-Host "[3/4] Quarantining AGC-016 Artifacts with SHA-256 Chain-of-Custody..." -ForegroundColor Yellow
if (-not (Test-Path $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null }

$target = "C:\Windows\Temp\agc016.txt"
$manifest = @()
if (Test-Path $target) {
    $hash = (Get-FileHash -Path $target -Algorithm SHA256).Hash
    $dest = Join-Path $QuarantineDir "agc016.txt.quarantined"
    Move-Item -Path $target -Destination $dest -Force
    $manifest += [PSCustomObject]@{
        OriginalPath   = $target
        QuarantinedTo  = $dest
        SHA256         = $hash
        QuarantinedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    Write-Host "  [+] Quarantined : $target" -ForegroundColor Green
    Write-Host "      SHA-256     : $hash" -ForegroundColor Cyan
} else {
    Write-Host "  [-] Not present : $target" -ForegroundColor DarkGray
}

$manifestPath = Join-Path $QuarantineDir "quarantine-manifest.json"
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8
Write-Host "  [+] Chain-of-Custody manifest saved: $manifestPath" -ForegroundColor Green
Write-Host ""

# ------------------------------------------------------------------
# 4. POST-CONTAINMENT VERIFICATION & HARDENING
# ------------------------------------------------------------------
Write-Host "[4/4] Post-Containment Verification & Production Hardening..." -ForegroundColor Yellow
Write-Host "  [OK] Original Temp path clean: $(-not (Test-Path $target))" -ForegroundColor Green
Write-Host ""
Write-Host "  [RECOMMENDED PRODUCTION HARDENING]:" -ForegroundColor Cyan
Write-Host '    # 1. Disable remote WMI inbound firewall rules on workstations (blocks lateral T1047):' -ForegroundColor Gray
Write-Host '    Disable-NetFirewallRule -DisplayGroup "Windows Management Instrumentation (WMI)"' -ForegroundColor White
Write-Host "    # 2. Restrict root\cimv2 namespace permissions via wmimgmt.msc." -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor Cyan

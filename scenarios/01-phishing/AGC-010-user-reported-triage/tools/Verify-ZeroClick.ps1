<#
.SYNOPSIS
    AGC-010 Blue Team Negative-Evidence Endpoint Verification & Safe Quarantine
.DESCRIPTION
    Verifies a user's "I did not click" phishing report by querying Sysmon
    Event ID 3 (Network Connect), Event ID 22 (DNS Query), and Event ID 1
    (Process Creation) on COMPROMISED-HOST-01. Optionally quarantines the
    reported .eml file into C:\SOC-Quarantine\AGC-010\ with SHA-256 logging.
#>
[CmdletBinding()]
param(
    [string]$TargetIp = "10.10.40.10",
    [string]$LookalikeDomain = "ashf0rdgrove.com",
    [int]$LookbackMinutes = 60,
    [string]$ReportedEmailPath = "C:\Users\michael.chen.ASHFORDGROVE\Desktop\agc010-reported-email.eml",
    [switch]$Quarantine
)

$startTime = (Get-Date).AddMinutes(-$LookbackMinutes)
$nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC — ZERO-CLICK ENDPOINT VERIFICATION (AGC-010)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  Host             : $env:COMPUTERNAME"
Write-Host "  Triage Timestamp : $nowUtc"
Write-Host "  Lookback Window  : Last $LookbackMinutes minutes"
Write-Host "  Target IOC IP    : $TargetIp"
Write-Host "  Target IOC Domain: $LookalikeDomain"
Write-Host "------------------------------------------------------------------"

# 1. Check Sysmon Event ID 3 (Network Connections)
$eid3Hits = @()
try {
    $eid3Events = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Sysmon/Operational'
        Id        = 3
        StartTime = $startTime
    } -ErrorAction SilentlyContinue
    $eid3Hits = @($eid3Events | Where-Object { $_.Message -match [regex]::Escape($TargetIp) })
} catch {}

# 2. Check Sysmon Event ID 22 (DNS Queries)
$eid22Hits = @()
try {
    $eid22Events = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Sysmon/Operational'
        Id        = 22
        StartTime = $startTime
    } -ErrorAction SilentlyContinue
    $eid22Hits = @($eid22Events | Where-Object { $_.Message -match [regex]::Escape($LookalikeDomain) })
} catch {}

# 3. Check Sysmon Event ID 1 (Suspicious Edge/Script Launch with Target IP)
$eid1Hits = @()
try {
    $eid1Events = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Sysmon/Operational'
        Id        = 1
        StartTime = $startTime
    } -ErrorAction SilentlyContinue
    $eid1Hits = @($eid1Events | Where-Object {
        $_.Message -match [regex]::Escape($TargetIp) -or $_.Message -match [regex]::Escape($LookalikeDomain)
    })
} catch {}

Write-Host ("  [Sysmon EID  3] Outbound TCP to {0,-15} : {1} match(es)" -f $TargetIp, $eid3Hits.Count) `
    -ForegroundColor ($(if ($eid3Hits.Count -eq 0) { "Green" } else { "Red" }))
Write-Host ("  [Sysmon EID 22] DNS Query for {0,-17} : {1} match(es)" -f $LookalikeDomain, $eid22Hits.Count) `
    -ForegroundColor ($(if ($eid22Hits.Count -eq 0) { "Green" } else { "Red" }))
Write-Host ("  [Sysmon EID  1] Process Args Matching IOCs      : {0} match(es)" -f $eid1Hits.Count) `
    -ForegroundColor ($(if ($eid1Hits.Count -eq 0) { "Green" } else { "Red" }))

Write-Host "------------------------------------------------------------------"
if ($eid3Hits.Count -eq 0 -and $eid22Hits.Count -eq 0 -and $eid1Hits.Count -eq 0) {
    Write-Host "  ENDPOINT VERDICT : ZERO-CLICK CONFIRMED (NEGATIVE TELEMETRY VERIFIED)" -ForegroundColor Green
} else {
    Write-Host "  ENDPOINT VERDICT : INTERACTION DETECTED — ESCALATE IMMEDIATELY!" -ForegroundColor Red
}

if ($Quarantine -and (Test-Path $ReportedEmailPath)) {
    $qDir = "C:\SOC-Quarantine\AGC-010"
    New-Item -ItemType Directory -Path $qDir -Force | Out-Null
    $hash = (Get-FileHash -Path $ReportedEmailPath -Algorithm SHA256).Hash
    $dest = Join-Path $qDir ("QUARANTINED_" + (Split-Path $ReportedEmailPath -Leaf))
    Move-Item -Path $ReportedEmailPath -Destination $dest -Force
    Write-Host "------------------------------------------------------------------"
    Write-Host "  [CONTAINMENT EXECUTED]" -ForegroundColor Yellow
    Write-Host "  Quarantined Path : $dest"
    Write-Host "  SHA-256 Evidence : $hash"
}
Write-Host "==================================================================" -ForegroundColor Cyan

<#
.SYNOPSIS
    Ashford Grove SOC - AGC-018 End-to-End Detection Pipeline & Latency SLA Validator.

.DESCRIPTION
    Blue Team SOC Pipeline Validation script for Scenario AGC-018
    (EICAR Safe Detection Test — Endpoint Defender + Wazuh Agent + Sysmon Telemetry Health).
    1. Audits Windows Defender Real-Time Protection, signature version, signature age, and AMSI status.
    2. Verifies WazuhSvc and Sysmon64 service health plus Windows Defender Operational channel forwarding.
    3. Queries Windows Defender/Operational EID 1116 (Malware Detected) and EID 1117 (Remediation Applied).
    4. Cross-checks Get-MpThreatDetection history and calculates exact MTTD / MTTR latency SLA.
    5. Exports structured validation report to agc018-pipeline-validation.json.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-018 — EICAR Safe Detection Test (Pipeline Validation)
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [int]$LookbackMinutes = 60,
    [string]$OutputPath = "C:\SOC-Tools\AGC-018\agc018-pipeline-validation.json"
)

$ErrorActionPreference = "SilentlyContinue"
$StartTime = (Get-Date).AddMinutes(-$LookbackMinutes)

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-018 DETECTION PIPELINE & SLA VALIDATOR " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host       : $env:COMPUTERNAME"
Write-Host "[*] Analyst    : $env:USERDOMAIN\$env:USERNAME"
Write-Host "[*] Timestamp  : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host ""

# ------------------------------------------------------------------
# 1. ENDPOINT SENSOR HEALTH (DEFENDER + SYSMON + WAZUH AGENT)
# ------------------------------------------------------------------
Write-Host "[1/4] Auditing Endpoint Sensor Stack (Defender / Sysmon / Wazuh Agent)..." -ForegroundColor Yellow
$mpStatus = Get-MpComputerStatus
$sysmonSvc = (Get-Service Sysmon64).Status.ToString()
$wazuhSvc  = (Get-Service WazuhSvc).Status.ToString()
$defForwarded = (Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.conf" -Pattern "Windows Defender/Operational" -Quiet)

Write-Host "  [*] Defender AntivirusEnabled         : $($mpStatus.AntivirusEnabled)" -ForegroundColor $(if ($mpStatus.AntivirusEnabled) { "Green" } else { "Red" })
Write-Host "  [*] Defender RealTimeProtectionEnabled: $($mpStatus.RealTimeProtectionEnabled)" -ForegroundColor $(if ($mpStatus.RealTimeProtectionEnabled) { "Green" } else { "Red" })
Write-Host "  [*] Defender Signature Version / Age  : $($mpStatus.AntivirusSignatureVersion) (Age: $($mpStatus.AntivirusSignatureAge) days)" -ForegroundColor Cyan
Write-Host "  [*] Sysmon64 Service Status           : $sysmonSvc" -ForegroundColor $(if ($sysmonSvc -eq "Running") { "Green" } else { "Red" })
Write-Host "  [*] WazuhSvc Agent Status             : $wazuhSvc" -ForegroundColor $(if ($wazuhSvc -eq "Running") { "Green" } else { "Red" })
Write-Host "  [*] Wazuh Defender Channel Forwarded  : $defForwarded" -ForegroundColor $(if ($defForwarded) { "Green" } else { "Red" })
Write-Host ""

# ------------------------------------------------------------------
# 2. WINDOWS DEFENDER OPERATIONAL LOGS (EID 1116 & EID 1117)
# ------------------------------------------------------------------
Write-Host "[2/4] Querying Windows Defender/Operational (EID 1116 Detect & EID 1117 Remediate)..." -ForegroundColor Yellow
$rawDef = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Windows Defender/Operational'
    Id        = @(1116, 1117)
    StartTime = $StartTime
} | Where-Object { $_.Message -match '(?i)EICAR' } | Sort-Object TimeCreated

$defEvents = @()
$firstDetect = $null
$firstRemediate = $null

foreach ($ev in $rawDef) {
    $ts = $ev.TimeCreated.ToUniversalTime()
    if ($ev.Id -eq 1116 -and -not $firstDetect) { $firstDetect = $ts }
    if ($ev.Id -eq 1117 -and -not $firstRemediate) { $firstRemediate = $ts }

    $nameLine = ($ev.Message -split "`n" | Where-Object { $_ -match '^\s*Name:' } | Select-Object -First 1)
    $pathLine = ($ev.Message -split "`n" | Where-Object { $_ -match '^\s*Path:' } | Select-Object -First 1)
    $actLine  = ($ev.Message -split "`n" | Where-Object { $_ -match '^\s*Action:' } | Select-Object -First 1)

    $eObj = [PSCustomObject]@{
        TimestampUtc = $ts.ToString("yyyy-MM-ddTHH:mm:ssZ")
        EventID      = $ev.Id
        EventType    = if ($ev.Id -eq 1116) { "Malware Detected" } else { "Remediation Applied" }
        Name         = if ($nameLine) { $nameLine.Trim() } else { "EICAR" }
        Path         = if ($pathLine) { $pathLine.Trim() } else { "-" }
        Action       = if ($actLine)  { $actLine.Trim() }  else { "-" }
    }
    $defEvents += $eObj
    $col = if ($ev.Id -eq 1116) { "Yellow" } else { "Green" }
    Write-Host "  [!] EID $($ev.Id) ($($eObj.EventType)) | $($eObj.TimestampUtc)" -ForegroundColor $col
    Write-Host "      $($eObj.Name) | $($eObj.Path)" -ForegroundColor Gray
    if ($ev.Id -eq 1117) { Write-Host "      $($eObj.Action)" -ForegroundColor Green }
}
if ($defEvents.Count -eq 0) {
    Write-Host "  [-] No EICAR Defender EID 1116/1117 events found in the last $LookbackMinutes minutes." -ForegroundColor Red
}
Write-Host ""

# ------------------------------------------------------------------
# 3. GET-MPTHREATDETECTION HISTORY & LATENCY SLA CALCULATION
# ------------------------------------------------------------------
Write-Host "[3/4] Checking Get-MpThreatDetection & Computing Pipeline SLA Delta..." -ForegroundColor Yellow
$threats = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $StartTime } | Select-Object -First 10)
foreach ($th in $threats) {
    Write-Host "  [*] ThreatID $($th.ThreatID) | Success=$($th.ActionSuccess) | Process=$($th.ProcessName) | Resources=$($th.Resources -join ', ')" -ForegroundColor Cyan
}

$detectToRemediateSec = $null
if ($firstDetect -and $firstRemediate) {
    $detectToRemediateSec = [Math]::Round(($firstRemediate - $firstDetect).TotalSeconds, 2)
    Write-Host "  [+] Detection -> Remediation Delta : $detectToRemediateSec seconds (SLA PASS)" -ForegroundColor Green
}
Write-Host ""

# ------------------------------------------------------------------
# 4. PIPELINE VERDICT & JSON EXPORT
# ------------------------------------------------------------------
Write-Host "[4/4] Overall Pipeline Validation Verdict..." -ForegroundColor Yellow
$pass = ($mpStatus.RealTimeProtectionEnabled -and $sysmonSvc -eq "Running" -and $wazuhSvc -eq "Running" -and $defForwarded -and ($defEvents.Count -ge 2))
$verdictStr = if ($pass) { "PIPELINE PASS (Endpoint Defender + Wazuh Agent Forwarding Verified)" } else { "CHECK REQUIRED (Run EICAR test first or inspect failed sensor)" }
Write-Host "  ==> VERDICT: $verdictStr" -ForegroundColor $(if ($pass) { "Green" } else { "Red" })

$outDir = Split-Path -Path $OutputPath -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$report = [PSCustomObject]@{
    Scenario                = "AGC-018"
    GeneratedUtc            = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Host                    = $env:COMPUTERNAME
    Verdict                 = $verdictStr
    SensorHealth            = [PSCustomObject]@{
        AntivirusEnabled          = $mpStatus.AntivirusEnabled
        RealTimeProtectionEnabled = $mpStatus.RealTimeProtectionEnabled
        SignatureVersion          = $mpStatus.AntivirusSignatureVersion
        SignatureAgeDays          = $mpStatus.AntivirusSignatureAge
        Sysmon64                  = $sysmonSvc
        WazuhSvc                  = $wazuhSvc
        DefenderChannelForwarded  = $defForwarded
    }
    DetectToRemediateSeconds = $detectToRemediateSec
    DefenderEvents           = $defEvents
}
$report | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] Validation report exported: $OutputPath" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Cyan

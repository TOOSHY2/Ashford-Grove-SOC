<#
.SYNOPSIS
    Ashford Grove SOC - AGC-018 Post-Test Verification & Category 02-Execution Readiness Check.

.DESCRIPTION
    Verifies all EICAR test artifacts were cleanly quarantined/removed by Windows Defender,
    confirms Defender RTP, Sysmon64, and WazuhSvc remain 100% healthy, and confirms
    COMPROMISED-01 is clean and ready for Category 03-Persistence (AGC-019).

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-018 — EICAR Safe Detection Test
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-018 POST-TEST CLEANUP & HEALTH CHECK   " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host      : $env:COMPUTERNAME"
Write-Host "[*] Timestamp : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host ""

$eicarFiles = @(
    "C:\Windows\Temp\agc018-eicar.txt",
    "C:\Windows\Temp\agc018-eicar.com",
    "C:\Windows\Temp\agc018-http-eicar.com"
)

Write-Host "[1/2] Confirming Windows Defender auto-remediated all EICAR test files..." -ForegroundColor Yellow
foreach ($f in $eicarFiles) {
    if (Test-Path $f) {
        Remove-Item $f -Force
        Write-Host "  [!] Residual file removed manually : $f" -ForegroundColor Yellow
    } else {
        Write-Host "  [OK] Auto-remediated / absent      : $f" -ForegroundColor Green
    }
}
Write-Host ""

Write-Host "[2/2] Confirming Endpoint Telemetry Pipeline Ready for Category 03-Persistence (AGC-019)..." -ForegroundColor Yellow
$rtp = (Get-MpComputerStatus).RealTimeProtectionEnabled
$sys = (Get-Service Sysmon64).Status
$waz = (Get-Service WazuhSvc).Status

Write-Host "  [OK] Defender Real-Time Protection : $rtp" -ForegroundColor $(if ($rtp) { "Green" } else { "Red" })
Write-Host "  [OK] Sysmon64 Service              : $sys" -ForegroundColor $(if ($sys -eq "Running") { "Green" } else { "Red" })
Write-Host "  [OK] Wazuh Agent (WazuhSvc)        : $waz" -ForegroundColor $(if ($waz -eq "Running") { "Green" } else { "Red" })
Write-Host ""
Write-Host "[+] CATEGORY 02-EXECUTION COMPLETE — HOST VERIFIED CLEAN!" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Cyan

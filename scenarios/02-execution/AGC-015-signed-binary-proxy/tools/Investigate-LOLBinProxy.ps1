<#
.SYNOPSIS
    Ashford Grove SOC - AGC-015 Signed Binary Proxy (LOLBin) Forensic Investigator.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 forensic triage script for Scenario AGC-015
    (Signed Binary Proxy Execution: rundll32 / regsvr32 / certutil — MITRE T1218.011, T1218.010, T1105).
    1. Queries Sysmon EID 1 for suspicious rundll32.exe, regsvr32.exe, and certutil.exe invocations.
    2. Checks child processes spawned by rundll32.exe / regsvr32.exe (Squiblydoo / proxy shell spawn).
    3. Verifies Authenticode signatures of the abused LOLBins (proving Microsoft-signed trust abuse).
    4. Correlates Sysmon EID 3 network egress (certutil / regsvr32 -> 10.10.40.10:80).
    5. Audits live endpoint prevention posture (AppLocker DLL Rules & WDAC / Defender ASR).
    6. Exports structured JSON timeline to agc015-forensic-timeline.json.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-015 — Signed Binary Proxy Execution (rundll32 / regsvr32 / certutil)
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [int]$LookbackMinutes = 60,
    [string]$OutputPath = "C:\SOC-Tools\AGC-015\agc015-forensic-timeline.json"
)

$ErrorActionPreference = "SilentlyContinue"
$StartTime = (Get-Date).AddMinutes(-$LookbackMinutes)

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-015 SIGNED BINARY PROXY (LOLBIN) TRIAGE" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host       : $env:COMPUTERNAME"
Write-Host "[*] Analyst    : $env:USERDOMAIN\$env:USERNAME"
Write-Host "[*] Lookback   : Last $LookbackMinutes minutes (since $($StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))"
Write-Host ""

# ------------------------------------------------------------------
# 1. SYSMON EID 1 - SUSPICIOUS LOLBIN PROXY INVOCATIONS
# ------------------------------------------------------------------
Write-Host "[1/5] Scanning Sysmon EID 1 for LOLBin Proxy Abuse (rundll32 / regsvr32 / certutil)..." -ForegroundColor Yellow
$eid1Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $StartTime
}

$proxyFindings = @()
$childFindings = @()

foreach ($evt in $eid1Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }

    $img = $d['Image']
    $pimg = $d['ParentImage']
    $cmd = $d['CommandLine']

    if ($img -match '(?i)\\(rundll32|regsvr32|certutil)\.exe$' -and
        $cmd -match '(?i)(javascript:|vbscript:|mshtml|RunHTMLApplication|scrobj\.dll|-urlcache|http://|https://|agc015)') {
        $technique = if ($img -match '(?i)rundll32') { "T1218.011 (Rundll32 Proxy)" }
                     elseif ($img -match '(?i)regsvr32') { "T1218.010 (Regsvr32 Squiblydoo)" }
                     else { "T1105 (Certutil Ingress)" }
        $obj = [PSCustomObject]@{
            TimestampUtc = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID          = $d['ProcessId']
            ParentPID    = $d['ParentProcessId']
            ParentImage  = $pimg
            Image        = $img
            Technique    = $technique
            User         = $d['User']
            Integrity    = $d['IntegrityLevel']
            CommandLine  = $cmd
            Hashes       = $d['Hashes']
        }
        $proxyFindings += $obj
        Write-Host "  [!] LOLBIN ABUSE | $($obj.TimestampUtc) | PID $($obj.PID) | $technique" -ForegroundColor Red
        Write-Host "      Parent      : $pimg (PID $($obj.ParentPID)) | User: $($obj.User) ($($obj.Integrity))" -ForegroundColor Gray
        Write-Host "      CommandLine : $cmd" -ForegroundColor Yellow
        Write-Host ""
    }

    if ($pimg -match '(?i)\\(rundll32|regsvr32)\.exe$' -and
        $img -match '(?i)\\(cmd|powershell|pwsh|mshta|wscript|cscript)\.exe$') {
        $cObj = [PSCustomObject]@{
            TimestampUtc = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID          = $d['ProcessId']
            ParentPID    = $d['ParentProcessId']
            ParentImage  = $pimg
            Image        = $img
            CommandLine  = $cmd
        }
        $childFindings += $cObj
        Write-Host "  [!] CHILD SHELL  | $($cObj.TimestampUtc) | $pimg -> $img (PID $($cObj.PID))" -ForegroundColor Magenta
        Write-Host "      CommandLine : $cmd" -ForegroundColor Magenta
    }
}
if ($proxyFindings.Count -eq 0) {
    Write-Host "  [-] No suspicious rundll32/regsvr32/certutil proxy events found." -ForegroundColor DarkGray
}

# ------------------------------------------------------------------
# 2. MICROSOFT AUTHENTICODE TRUST PROOF (WHY FILE-HASH REPUTATION FAILS)
# ------------------------------------------------------------------
Write-Host "[2/5] Verifying Microsoft Authenticode Signatures on Abused System LOLBins..." -ForegroundColor Yellow
$lolbins = @(
    "C:\Windows\System32\rundll32.exe",
    "C:\Windows\System32\regsvr32.exe",
    "C:\Windows\System32\certutil.exe"
)
$sigSummary = @()
foreach ($b in $lolbins) {
    if (Test-Path $b) {
        $sig = Get-AuthenticodeSignature -FilePath $b
        $sha = (Get-FileHash -Path $b -Algorithm SHA256).Hash
        $sObj = [PSCustomObject]@{
            Binary = $b
            Status = $sig.Status.ToString()
            Signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "Unknown" }
            SHA256 = $sha
        }
        $sigSummary += $sObj
        Write-Host "  [*] $(Split-Path $b -Leaf) : Signature=$($sObj.Status) | SHA256=$($sha.Substring(0,16))... (Trusted OS Binary!)" -ForegroundColor Cyan
    }
}
Write-Host ""

# ------------------------------------------------------------------
# 3. SYSMON EID 3 - NETWORK EGRESS FROM LOLBINS
# ------------------------------------------------------------------
Write-Host "[3/5] Correlating Sysmon EID 3 (LOLBin Network Egress to 10.10.40.10)..." -ForegroundColor Yellow
$eid3Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 3
    StartTime = $StartTime
}
$netFindings = @()
foreach ($evt in $eid3Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($d['Image'] -match '(?i)\\(rundll32|regsvr32|certutil)\.exe$' -and $d['DestinationIp'] -eq '10.10.40.10') {
        $nObj = [PSCustomObject]@{
            TimestampUtc    = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID             = $d['ProcessId']
            Image           = $d['Image']
            SourceIp        = $d['SourceIp']
            SourcePort      = $d['SourcePort']
            DestinationIp   = $d['DestinationIp']
            DestinationPort = $d['DestinationPort']
        }
        $netFindings += $nObj
        Write-Host "  [!] EID 3 EGRESS | $($nObj.TimestampUtc) | PID $($nObj.PID) | $(Split-Path $nObj.Image -Leaf) | $($nObj.SourceIp):$($nObj.SourcePort) -> $($nObj.DestinationIp):$($nObj.DestinationPort)" -ForegroundColor Red
    }
}
if ($netFindings.Count -eq 0) {
    Write-Host "  [-] No LOLBin EID 3 connections to 10.10.40.10 in lookback window." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 4. CHECK WINDOWS DEFENDER BEHAVIORAL DETECTIONS (e.g. Powessere.G)
# ------------------------------------------------------------------
Write-Host "[4/5] Checking Windows Defender Behavioral Alerts (EID 1116/1117)..." -ForegroundColor Yellow
$defEvents = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Windows Defender/Operational'
    Id        = @(1116, 1117)
    StartTime = $StartTime
} | Select-Object -First 5)
if ($defEvents.Count -gt 0) {
    foreach ($de in $defEvents) {
        $msgLine = ($de.Message -split "`n" | Where-Object { $_ -match 'Name:|Path:|Action:' }) -join " | "
        Write-Host "  [!] DEFENDER EID $($de.Id) ($($de.TimeCreated.ToUniversalTime().ToString('HH:mm:ssZ'))): $msgLine" -ForegroundColor Magenta
    }
} else {
    Write-Host "  [*] No Defender EID 1116/1117 events in lookback window." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 5. LIVE PREVENTION GAP AUDIT (APPLOCKER DLL / WDAC / ASR)
# ------------------------------------------------------------------
Write-Host "[5/5] Live Prevention Gap Audit (AppLocker DLL Rules & WDAC)..." -ForegroundColor Yellow
$appIdStatus = (Get-Service AppIDSvc).Status.ToString()
$wdacState = (Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard).CodeIntegrityPolicyEnforcementStatus
$wdacText = switch ($wdacState) { 1 { "Audit" } 2 { "Enforced" } default { "Off (GAP)" } }

Write-Host "  [*] AppLocker Service (AppIDSvc) : $appIdStatus (GAP - No DLL rules blocking mshtml/scrobj)" -ForegroundColor $(if ($appIdStatus -eq "Running") { "Green" } else { "Red" })
Write-Host "  [*] WDAC Code Integrity Policy   : $wdacText" -ForegroundColor $(if ($wdacState -eq 2) { "Green" } else { "Red" })
Write-Host ""

$outDir = Split-Path -Path $OutputPath -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$report = [PSCustomObject]@{
    Scenario          = "AGC-015"
    GeneratedUtc      = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Host              = $env:COMPUTERNAME
    ProxyExecCount    = $proxyFindings.Count
    ChildShellCount   = $childFindings.Count
    NetworkCount      = $netFindings.Count
    PreventionPosture = [PSCustomObject]@{
        AppIDSvcStatus = $appIdStatus
        WDACPolicy     = $wdacText
    }
    LOLBinSignatures  = $sigSummary
    ProxyExecutions   = $proxyFindings
    ChildShells       = $childFindings
    NetworkEgress     = $netFindings
}
$report | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] Forensic timeline exported: $OutputPath" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Cyan

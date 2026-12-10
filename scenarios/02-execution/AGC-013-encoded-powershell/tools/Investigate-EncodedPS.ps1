<#
.SYNOPSIS
    Ashford Grove SOC - AGC-013 Encoded PowerShell Auto-Decoder & Telemetry Gap Auditor.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 forensic investigation script for Scenario AGC-013
    (Encoded PowerShell Command — MITRE T1059.001, T1027, T1027.010, T1105).
    1. Queries Sysmon Event ID 1 for powershell.exe / pwsh.exe encoded or obfuscated invocations.
    2. Automatically extracts and Base64-decodes UTF-16LE (-EncodedCommand / -enco / -e)
       and inline [Convert]::FromBase64String(...) payloads into cleartext.
    3. Extracts embedded IOCs (URLs, IPv4 addresses, Temp paths, download cradles).
    4. Correlates Sysmon Event ID 3 (network egress) and Event ID 11 (file creation).
    5. Audits live PowerShell visibility & prevention posture (Script Block Logging EID 4104,
       Module Logging EID 4103, Transcription, Constrained Language Mode).
    6. Exports structured JSON timeline to agc013-forensic-timeline.json.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-013 — Encoded PowerShell Command
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [int]$LookbackMinutes = 60,
    [string]$OutputPath = "C:\SOC-Tools\AGC-013\agc013-forensic-timeline.json"
)

$ErrorActionPreference = "SilentlyContinue"
$StartTime = (Get-Date).AddMinutes(-$LookbackMinutes)

function Decode-Base64Smart {
    param([string]$Blob)
    $clean = $Blob.Trim().Trim('"', "'", ")", ";")
    # Fix missing padding if truncated/unpadded
    $mod = $clean.Length % 4
    if ($mod -gt 0) { $clean += "=" * (4 - $mod) }
    try {
        $bytes = [System.Convert]::FromBase64String($clean)
        # Heuristic: UTF-16LE has null bytes in odd positions for ASCII text
        $nullCount = 0
        for ($i = 1; $i -lt $bytes.Length; $i += 2) {
            if ($bytes[$i] -eq 0) { $nullCount++ }
        }
        if ($bytes.Length -ge 4 -and ($nullCount / ($bytes.Length / 2)) -gt 0.5) {
            return @{ Encoding = "UTF-16LE"; Plaintext = [System.Text.Encoding]::Unicode.GetString($bytes) }
        } else {
            return @{ Encoding = "UTF-8"; Plaintext = [System.Text.Encoding]::UTF8.GetString($bytes) }
        }
    } catch {
        return @{ Encoding = "ERROR"; Plaintext = "<decode-failed: $($_.Exception.Message)>" }
    }
}

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-013 ENCODED POWERSHELL FORENSIC TRIAGE " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host       : $env:COMPUTERNAME"
Write-Host "[*] Analyst    : $env:USERDOMAIN\$env:USERNAME"
Write-Host "[*] Lookback   : Last $LookbackMinutes minutes (since $($StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))"
Write-Host ""

# ------------------------------------------------------------------
# 1. SYSMON EID 1 - ENCODED / OBFUSCATED POWERSHELL + AUTO-DECODING
# ------------------------------------------------------------------
Write-Host "[1/4] Scanning Sysmon EID 1 for Encoded / Obfuscated PowerShell..." -ForegroundColor Yellow

$eid1Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $StartTime
}

$encodedFindings = @()
$flagPattern = '(?i)(?:\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand))\s+["'']?([A-Za-z0-9+/=]{16,})["'']?'
$dotnetPattern = '(?i)FromBase64String\s*\(\s*["'']([A-Za-z0-9+/=]{16,})["'']\s*\)'

foreach ($evt in $eid1Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }

    if ($d['Image'] -match '(?i)\\(powershell|pwsh)\.exe$') {
        $cmd = $d['CommandLine']
        $matchType = $null
        $b64Blob = $null

        if ($cmd -match $flagPattern) {
            $matchType = "EncodedCommand-Flag"
            $b64Blob = $Matches[1]
        } elseif ($cmd -match $dotnetPattern) {
            $matchType = "DotNet-FromBase64String"
            $b64Blob = $Matches[1]
        }

        if ($matchType) {
            $decoded = Decode-Base64Smart -Blob $b64Blob
            $pt = $decoded.Plaintext

            # Extract IOCs from decoded cleartext
            $urls = ([regex]::Matches($pt, 'https?://[^\s"''`)]+') | ForEach-Object { $_.Value }) | Select-Object -Unique
            $ips  = ([regex]::Matches($pt, '\b(?:\d{1,3}\.){3}\d{1,3}\b') | ForEach-Object { $_.Value }) | Select-Object -Unique
            $paths = ([regex]::Matches($pt, '[A-Za-z]:\\[^\s"''`)]+') | ForEach-Object { $_.Value }) | Select-Object -Unique

            $obj = [PSCustomObject]@{
                TimestampUtc    = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
                PID             = $d['ProcessId']
                ParentPID       = $d['ParentProcessId']
                ParentImage     = $d['ParentImage']
                User            = $d['User']
                DetectionType   = $matchType
                Base64Length    = $b64Blob.Length
                Encoding        = $decoded.Encoding
                DecodedCommand  = $pt
                ExtractedURLs   = @($urls)
                ExtractedIPs    = @($ips)
                ExtractedPaths  = @($paths)
                RawCommandLine  = $cmd
            }
            $encodedFindings += $obj

            Write-Host "  [!] MATCH ($matchType) | UTC: $($obj.TimestampUtc) | PID: $($obj.PID) | Parent: $($obj.ParentImage)" -ForegroundColor Red
            Write-Host "      User       : $($obj.User)" -ForegroundColor Gray
            Write-Host "      Base64 Len : $($obj.Base64Length) chars ($($obj.Encoding))" -ForegroundColor Gray
            Write-Host "      DECODED    : $($obj.DecodedCommand)" -ForegroundColor Green
            if ($urls)  { Write-Host "      IOC URLs   : $($urls -join ', ')" -ForegroundColor Magenta }
            if ($paths) { Write-Host "      IOC Paths  : $($paths -join ', ')" -ForegroundColor Magenta }
            Write-Host ""
        }
    }
}

if ($encodedFindings.Count -eq 0) {
    Write-Host "  [-] No encoded PowerShell executions found in the last $LookbackMinutes minutes." -ForegroundColor DarkGray
}

# ------------------------------------------------------------------
# 2. SYSMON EID 3 - NETWORK EGRESS FROM POWERSHELL
# ------------------------------------------------------------------
Write-Host "[2/4] Correlating Sysmon EID 3 (PowerShell Network Egress)..." -ForegroundColor Yellow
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
    if ($d['Image'] -match '(?i)\\(powershell|pwsh)\.exe$' -and $d['DestinationIp'] -eq '10.10.40.10') {
        $nObj = [PSCustomObject]@{
            TimestampUtc  = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID           = $d['ProcessId']
            Image         = $d['Image']
            SourceIp      = $d['SourceIp']
            SourcePort    = $d['SourcePort']
            DestinationIp = $d['DestinationIp']
            DestinationPort = $d['DestinationPort']
        }
        $netFindings += $nObj
        Write-Host "  [!] EGRESS | $($nObj.TimestampUtc) | PID $($nObj.PID) | $($nObj.SourceIp):$($nObj.SourcePort) -> $($nObj.DestinationIp):$($nObj.DestinationPort)" -ForegroundColor Red
    }
}
if ($netFindings.Count -eq 0) {
    Write-Host "  [-] No PowerShell EID 3 connections to 10.10.40.10 in lookback window." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 3. SYSMON EID 11 - FILE CREATION IN TEMP
# ------------------------------------------------------------------
Write-Host "[3/4] Correlating Sysmon EID 11 (Dropped Marker Artifacts)..." -ForegroundColor Yellow
$eid11Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 11
    StartTime = $StartTime
}
$fileFindings = @()
foreach ($evt in $eid11Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($d['TargetFilename'] -match '(?i)agc013') {
        $fObj = [PSCustomObject]@{
            TimestampUtc   = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID            = $d['ProcessId']
            Image          = $d['Image']
            TargetFilename = $d['TargetFilename']
        }
        $fileFindings += $fObj
        Write-Host "  [!] FILE DROP | $($fObj.TimestampUtc) | PID $($fObj.PID) | $($fObj.TargetFilename)" -ForegroundColor Yellow
    }
}
if ($fileFindings.Count -eq 0) {
    Write-Host "  [-] No agc013 file creation events in Sysmon EID 11." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 4. LIVE VISIBILITY & PREVENTION GAP AUDIT (EID 4104 / CLM / AMSI)
# ------------------------------------------------------------------
Write-Host "[4/4] Live PowerShell Visibility & Prevention Gap Audit..." -ForegroundColor Yellow

$sblKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
$modKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
$trnKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"

$sblVal = (Get-ItemProperty -Path $sblKey -Name EnableScriptBlockLogging).EnableScriptBlockLogging
$modVal = (Get-ItemProperty -Path $modKey -Name EnableModuleLogging).EnableModuleLogging
$trnVal = (Get-ItemProperty -Path $trnKey -Name EnableTranscripting).EnableTranscripting
$langMode = $ExecutionContext.SessionState.LanguageMode.ToString()

$eid4104Count = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-PowerShell/Operational'
    Id        = 4104
    StartTime = $StartTime
}).Count

$sblStatus = if ($sblVal -eq 1) { "ENABLED" } else { "DISABLED (GAP - Only suspicious auto-logged blocks captured)" }
$modStatus = if ($modVal -eq 1) { "ENABLED" } else { "DISABLED (GAP)" }
$trnStatus = if ($trnVal -eq 1) { "ENABLED" } else { "DISABLED (GAP)" }
$clmStatus = if ($langMode -eq "ConstrainedLanguage") { "HARDENED (ConstrainedLanguage)" } else { "GAP ($langMode - unrestricted .NET API access)" }

Write-Host "  [*] Script Block Logging (EID 4104) : $sblStatus | Recent 4104 events: $eid4104Count" -ForegroundColor $(if ($sblVal -eq 1) { "Green" } else { "Red" })
Write-Host "  [*] Module Logging (EID 4103)       : $modStatus" -ForegroundColor $(if ($modVal -eq 1) { "Green" } else { "Red" })
Write-Host "  [*] PowerShell Transcription        : $trnStatus" -ForegroundColor $(if ($trnVal -eq 1) { "Green" } else { "Yellow" })
Write-Host "  [*] PowerShell Language Mode        : $clmStatus" -ForegroundColor $(if ($langMode -eq "ConstrainedLanguage") { "Green" } else { "Red" })
Write-Host ""

# ------------------------------------------------------------------
# EXPORT STRUCTURED FORENSIC TIMELINE JSON
# ------------------------------------------------------------------
$outDir = Split-Path -Path $OutputPath -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$report = [PSCustomObject]@{
    Scenario         = "AGC-013"
    GeneratedUtc     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Host             = $env:COMPUTERNAME
    EncodedExecCount = $encodedFindings.Count
    NetworkEgressCount = $netFindings.Count
    FileDropCount    = $fileFindings.Count
    TelemetryPosture = [PSCustomObject]@{
        ScriptBlockLoggingPolicy = $sblStatus
        RecentEID4104Count       = $eid4104Count
        ModuleLoggingPolicy      = $modStatus
        TranscriptionPolicy      = $trnStatus
        LanguageMode             = $langMode
    }
    EncodedExecutions = $encodedFindings
    NetworkEgress     = $netFindings
    FileDrops         = $fileFindings
}

$report | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] Forensic timeline exported: $OutputPath" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Cyan

<#
.SYNOPSIS
    Ashford Grove SOC - AGC-014 Temp-Executable Triage, Signature, MotW & AppLocker/ASR Auditor.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 forensic investigation script for Scenario AGC-014
    (Executable Launched From a Temp Directory — MITRE T1204.002, T1105, T1036.003, T1071.001).
    1. Queries Sysmon EID 11 (File Create) for PE executables dropped in Temp/Public paths.
    2. Queries Sysmon EID 1 (Process Create) for executables launched from Temp/Public paths.
    3. Performs deep static binary triage on each artifact:
       - SHA-256 Digest
       - Authenticode Digital Signature (NotSigned vs Valid Microsoft)
       - PE OriginalFileName Mismatch Check (T1036.003 Masquerading)
       - NTFS Mark-of-the-Web (Zone.Identifier ADS — ZoneId & HostUrl)
    4. Correlates Sysmon EID 3 (Network Egress from Temp/Public binaries).
    5. Audits live endpoint prevention gaps: AppLocker (AppIDSvc + policy) and
       Windows Defender ASR Rule 01443614-cd74-433a-b99e-2ecdc07bfc25.
    6. Exports structured JSON timeline to agc014-forensic-timeline.json.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-014 — Executable Launched From a Temp Directory
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [int]$LookbackMinutes = 60,
    [string]$OutputPath = "C:\SOC-Tools\AGC-014\agc014-forensic-timeline.json"
)

$ErrorActionPreference = "SilentlyContinue"
$StartTime = (Get-Date).AddMinutes(-$LookbackMinutes)

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-014 TEMP EXECUTABLE FORENSIC TRIAGE    " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host       : $env:COMPUTERNAME"
Write-Host "[*] Analyst    : $env:USERDOMAIN\$env:USERNAME"
Write-Host "[*] Lookback   : Last $LookbackMinutes minutes (since $($StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))"
Write-Host ""

# ------------------------------------------------------------------
# 1. SYSMON EID 11 - PE EXECUTABLE DROPPED IN TEMP / PUBLIC
# ------------------------------------------------------------------
Write-Host "[1/5] Scanning Sysmon EID 11 (PE Drops in Temp / Public)..." -ForegroundColor Yellow
$eid11Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 11
    StartTime = $StartTime
}
$dropFindings = @()
foreach ($evt in $eid11Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($d['TargetFilename'] -match '(?i)(\\Temp\\|\\Users\\Public\\).*agc014.*\.(exe|dll|scr)$') {
        $obj = [PSCustomObject]@{
            TimestampUtc   = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID            = $d['ProcessId']
            DropperImage   = $d['Image']
            TargetFilename = $d['TargetFilename']
            RuleName       = $d['RuleName']
        }
        $dropFindings += $obj
        Write-Host "  [!] EID 11 DROP | $($obj.TimestampUtc) | RuleName: $($obj.RuleName) | $($obj.TargetFilename)" -ForegroundColor Yellow
        Write-Host "      Dropper    : $($obj.DropperImage) (PID $($obj.PID))" -ForegroundColor Gray
    }
}
if ($dropFindings.Count -eq 0) {
    Write-Host "  [-] No agc014 PE drops found in Sysmon EID 11." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 2. SYSMON EID 1 - EXECUTABLE LAUNCHED FROM TEMP / PUBLIC
# ------------------------------------------------------------------
Write-Host "[2/5] Scanning Sysmon EID 1 (Temp / Public Execution)..." -ForegroundColor Yellow
$eid1Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $StartTime
}
$execFindings = @()
foreach ($evt in $eid1Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($d['Image'] -match '(?i)(\\Temp\\|\\Users\\Public\\).*agc014.*\.exe$') {
        $leaf = Split-Path -Path $d['Image'] -Leaf
        $orig = $d['OriginalFileName']
        $masq = ($orig -and ($orig -ne '-') -and ($orig.ToLower() -ne $leaf.ToLower()))
        $obj = [PSCustomObject]@{
            TimestampUtc     = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            PID              = $d['ProcessId']
            ParentPID        = $d['ParentProcessId']
            ParentImage      = $d['ParentImage']
            Image            = $d['Image']
            OriginalFileName = $orig
            Masquerading     = $masq
            User             = $d['User']
            Hashes           = $d['Hashes']
        }
        $execFindings += $obj
        Write-Host "  [!] EID 1 EXEC  | $($obj.TimestampUtc) | PID $($obj.PID) | $($obj.Image)" -ForegroundColor Red
        Write-Host "      Parent     : $($obj.ParentImage) (PID $($obj.ParentPID)) | User: $($obj.User)" -ForegroundColor Gray
        if ($masq) {
            Write-Host "      ALERT      : PE MASQUERADING (T1036.003) - Disk Name '$leaf' != OriginalFileName '$orig'" -ForegroundColor Magenta
        }
    }
}
if ($execFindings.Count -eq 0) {
    Write-Host "  [-] No agc014 executions found in Sysmon EID 1." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 3. STATIC BINARY TRIAGE: AUTHENTICODE SIGNATURE, PE NAME & MOTW ADS
# ------------------------------------------------------------------
Write-Host "[3/5] Deep Binary Triage (Signature, PE Metadata & Mark-of-the-Web ADS)..." -ForegroundColor Yellow
$candidatePaths = @(
    "C:\Users\michael.chen\AppData\Local\Temp\agc014_dropper.exe",
    "C:\Users\Public\agc014_signed_renamed.exe"
)
$binaryTriage = @()

foreach ($fp in $candidatePaths) {
    if (Test-Path $fp) {
        $sha = (Get-FileHash -Path $fp -Algorithm SHA256).Hash
        $sig = Get-AuthenticodeSignature -FilePath $fp
        $ver = (Get-Item $fp).VersionInfo
        $leaf = Split-Path -Path $fp -Leaf
        $origName = $ver.OriginalFilename
        $isMasq = ($origName -and ($origName.ToLower() -ne $leaf.ToLower()))

        $motwRaw = Get-Content -Path $fp -Stream Zone.Identifier -ErrorAction SilentlyContinue
        $motwText = if ($motwRaw) { ($motwRaw -join " | ") } else { "None" }

        $verdict = if ($sig.Status -ne "Valid") {
            "CRITICAL - UNSIGNED BINARY IN STAGING PATH"
        } elseif ($isMasq) {
            "HIGH - SIGNED MICROSOFT BINARY RENAMED/RELOCATED (T1036.003)"
        } else {
            "MEDIUM - VALID SIGNED BINARY (VERIFY INSTALLER CONTEXT)"
        }

        $bObj = [PSCustomObject]@{
            FilePath         = $fp
            SHA256           = $sha
            SignatureStatus  = $sig.Status.ToString()
            SignerSubject    = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "NONE (Unsigned)" }
            OriginalFileName = if ($origName) { $origName } else { "<empty>" }
            MasqueradeFlag   = $isMasq
            MarkOfTheWeb     = $motwText
            TriageVerdict    = $verdict
        }
        $binaryTriage += $bObj

        $vColor = if ($sig.Status -ne "Valid") { "Red" } elseif ($isMasq) { "Magenta" } else { "Green" }
        Write-Host "  [*] Artifact   : $fp" -ForegroundColor Cyan
        Write-Host "      SHA-256    : $sha" -ForegroundColor Gray
        Write-Host "      Signature  : $($bObj.SignatureStatus) | Signer: $($bObj.SignerSubject)" -ForegroundColor $vColor
        Write-Host "      PE OrigName: $($bObj.OriginalFileName) (Masquerade: $isMasq)" -ForegroundColor $(if ($isMasq) { "Magenta" } else { "Gray" })
        Write-Host "      MotW (ADS) : $motwText" -ForegroundColor $(if ($motwRaw) { "Yellow" } else { "DarkGray" })
        Write-Host "      VERDICT    : $verdict" -ForegroundColor $vColor
        Write-Host ""
    } else {
        Write-Host "  [-] Artifact not currently on disk: $fp" -ForegroundColor DarkGray
    }
}

# ------------------------------------------------------------------
# 4. SYSMON EID 3 - NETWORK EGRESS FROM TEMP EXECUTABLE
# ------------------------------------------------------------------
Write-Host "[4/5] Correlating Sysmon EID 3 (Network Egress from Temp/Public Binary)..." -ForegroundColor Yellow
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
    if ($d['Image'] -match '(?i)(\\Temp\\|\\Users\\Public\\).*agc014.*\.exe$' -or
        ($d['DestinationIp'] -eq '10.10.40.10' -and $d['Image'] -match '(?i)agc014')) {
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
        Write-Host "  [!] EID 3 C2   | $($nObj.TimestampUtc) | PID $($nObj.PID) | $($nObj.Image)" -ForegroundColor Red
        Write-Host "      5-Tuple    : $($nObj.SourceIp):$($nObj.SourcePort) -> $($nObj.DestinationIp):$($nObj.DestinationPort)" -ForegroundColor Red
    }
}
if ($netFindings.Count -eq 0) {
    Write-Host "  [-] No EID 3 network egress from agc014 executables in lookback window." -ForegroundColor DarkGray
}
Write-Host ""

# ------------------------------------------------------------------
# 5. LIVE PREVENTION GAP AUDIT (APPLOCKER + DEFENDER ASR)
# ------------------------------------------------------------------
Write-Host "[5/5] Live Endpoint Prevention Gap Audit (AppLocker & Defender ASR)..." -ForegroundColor Yellow

$appIdSvc = (Get-Service -Name AppIDSvc).Status.ToString()
$appLockerRules = 0
try {
    $pol = Get-AppLockerPolicy -Effective -ErrorAction Stop
    $appLockerRules = ($pol.RuleCollections | Measure-Object).Count
} catch { $appLockerRules = 0 }

$asrGuid = "01443614-cd74-433a-b99e-2ecdc07bfc25" # Block untrusted/low-prevalence executables
$asrEnabled = $false
try {
    $mp = Get-MpPreference -ErrorAction Stop
    if ($mp.AttackSurfaceReductionRules_Ids -contains $asrGuid) {
        $idx = [Array]::IndexOf($mp.AttackSurfaceReductionRules_Ids, $asrGuid)
        if ($mp.AttackSurfaceReductionRules_Actions[$idx] -eq 1) { $asrEnabled = $true }
    }
} catch {}

Write-Host "  [*] AppLocker Service (AppIDSvc)    : $appIdSvc | Policy RuleCollections: $appLockerRules" -ForegroundColor $(if ($appIdSvc -eq "Running" -and $appLockerRules -gt 0) { "Green" } else { "Red" })
Write-Host "  [*] Defender ASR (01443614-...)     : Block Untrusted Executables = $asrEnabled" -ForegroundColor $(if ($asrEnabled) { "Green" } else { "Red" })
Write-Host ""

# ------------------------------------------------------------------
# EXPORT STRUCTURED FORENSIC TIMELINE JSON
# ------------------------------------------------------------------
$outDir = Split-Path -Path $OutputPath -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$report = [PSCustomObject]@{
    Scenario         = "AGC-014"
    GeneratedUtc     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Host             = $env:COMPUTERNAME
    FileDropCount    = $dropFindings.Count
    ExecutionCount   = $execFindings.Count
    NetworkCount     = $netFindings.Count
    PreventionPosture = [PSCustomObject]@{
        AppIDSvcStatus          = $appIdSvc
        AppLockerCollections    = $appLockerRules
        DefenderASR_UntrustedExe = $asrEnabled
    }
    BinaryTriage     = $binaryTriage
    SysmonDrops      = $dropFindings
    SysmonExecutions = $execFindings
    NetworkEgress    = $netFindings
}

$report | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] Forensic timeline exported: $OutputPath" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Cyan

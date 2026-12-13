<#
.SYNOPSIS
    Ashford Grove SOC - AGC-016 WMI/CIM Process Creation Forensic Investigator.

.DESCRIPTION
    Blue Team Tier-1/Tier-2 forensic triage script for Scenario AGC-016
    (WMI-Based Local Process Creation — MITRE T1047, T1059.001, T1105).
    1. Queries Sysmon EID 1 for decoupled children spawned by WmiPrvSE.exe.
    2. Queries Sysmon EID 1 for callers invoking Win32_Process.Create / Invoke-WmiMethod / Invoke-CimMethod.
    3. Correlates Microsoft-Windows-WMI-Activity/Operational (EID 5857 CIMWin32 provider load & EID 5861).
    4. Correlates Sysmon EID 3 network egress from WMI-spawned children to 10.10.40.10:80.
    5. Audits live remote WMI / DCOM (TCP 135) & WinRM (TCP 5985) lateral movement exposure (bridge to AGC-046).
    6. Exports structured JSON timeline to agc016-forensic-timeline.json.

.NOTES
    Project:      Ashford Grove SOC (https://github.com/TOOSHY2/Ashford-Grove-SOC)
    Scenario:     AGC-016 — WMI-Based Local Process Creation
    Attribution:  Authored with AI engineering assistance under the direction,
                  testing, and review of Ali Hayder Fawzi (TOOSHY2).
#>

[CmdletBinding()]
param(
    [int]$LookbackMinutes = 60,
    [string]$OutputPath = "C:\SOC-Tools\AGC-016\agc016-forensic-timeline.json"
)

$ErrorActionPreference = "SilentlyContinue"
$StartTime = (Get-Date).AddMinutes(-$LookbackMinutes)

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ASHFORD GROVE SOC - AGC-016 WMI / CIM EXECUTION FORENSICS      " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "[*] Host       : $env:COMPUTERNAME"
Write-Host "[*] Analyst    : $env:USERDOMAIN\$env:USERNAME"
Write-Host "[*] Lookback   : Last $LookbackMinutes minutes (since $($StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))"
Write-Host ""

# ------------------------------------------------------------------
# 1. SYSMON EID 1 - WMIPRVSE.EXE DECOUPLED CHILDREN + CALLERS
# ------------------------------------------------------------------
Write-Host "[1/5] Scanning Sysmon EID 1 for WmiPrvSE.exe Children & WMI Callers..." -ForegroundColor Yellow
$eid1Raw = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $StartTime
}

$wmiChildren = @()
$wmiCallers = @()

foreach ($evt in $eid1Raw) {
    $xml = [xml]$evt.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }

    if ($d['ParentImage'] -match '(?i)\\wmiprvse\.exe$' -and
        $d['Image'] -match '(?i)\\(cmd|powershell|pwsh|mshta|wscript|cscript)\.exe$') {
        $obj = [PSCustomObject]@{
            TimestampUtc = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            ChildPID     = $d['ProcessId']
            WmiPrvSePID  = $d['ParentProcessId']
            ParentImage  = $d['ParentImage']
            Image        = $d['Image']
            User         = $d['User']
            CommandLine  = $d['CommandLine']
        }
        $wmiChildren += $obj
        Write-Host "  [!] WMI CHILD  | $($obj.TimestampUtc) | WmiPrvSE (PID $($obj.WmiPrvSePID)) -> $(Split-Path $obj.Image -Leaf) (PID $($obj.ChildPID))" -ForegroundColor Red
        Write-Host "      User       : $($obj.User)" -ForegroundColor Gray
        Write-Host "      CommandLine: $($obj.CommandLine)" -ForegroundColor Yellow
        Write-Host ""
    }

    if ($d['CommandLine'] -match '(?i)(Win32_Process.*Create|Invoke-WmiMethod.*Win32_Process|Invoke-CimMethod.*Win32_Process)') {
        $cObj = [PSCustomObject]@{
            TimestampUtc = $evt.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            CallerPID    = $d['ProcessId']
            Image        = $d['Image']
            User         = $d['User']
            CommandLine  = $d['CommandLine']
        }
        $wmiCallers += $cObj
        Write-Host "  [!] WMI CALLER | $($cObj.TimestampUtc) | PID $($cObj.CallerPID) | $($cObj.User)" -ForegroundColor Magenta
        Write-Host "      CommandLine: $($cObj.CommandLine)" -ForegroundColor Magenta
        Write-Host ""
    }
}
if ($wmiChildren.Count -eq 0) { Write-Host "  [-] No WmiPrvSE.exe child shell events found." -ForegroundColor DarkGray }

# ------------------------------------------------------------------
# 2. WMI-ACTIVITY OPERATIONAL LOG (EID 5857 CIMWin32 & EID 5861)
# ------------------------------------------------------------------
Write-Host "[2/5] Correlating Microsoft-Windows-WMI-Activity/Operational (EID 5857 / 5861)..." -ForegroundColor Yellow
$wmiOps = @()
$rawWmi = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-WMI-Activity/Operational'
    Id        = @(5857, 5861)
    StartTime = $StartTime
} | Where-Object { $_.Message -match '(?i)(cimwin32|wmiprvse|Consumer)' } | Select-Object -First 8

foreach ($we in $rawWmi) {
    $line = ($we.Message -replace '\r?\n', ' ').Trim()
    if ($line.Length -gt 140) { $line = $line.Substring(0, 140) + "..." }
    $wObj = [PSCustomObject]@{
        TimestampUtc = $we.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        EventID      = $we.Id
        Summary      = $line
    }
    $wmiOps += $wObj
    Write-Host "  [*] WMI EID $($we.Id) | $($wObj.TimestampUtc) | $line" -ForegroundColor Cyan
}
if ($wmiOps.Count -eq 0) { Write-Host "  [-] No CIMWin32 (5857) or Permanent Consumer (5861) events in window." -ForegroundColor DarkGray }
Write-Host ""

# ------------------------------------------------------------------
# 3. SYSMON EID 3 - NETWORK EGRESS FROM WMI-SPAWNED SHELLS
# ------------------------------------------------------------------
Write-Host "[3/5] Correlating Sysmon EID 3 (Network Egress from WMI Child PIDs)..." -ForegroundColor Yellow
$childPids = @($wmiChildren | ForEach-Object { $_.ChildPID })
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
    if (($childPids -contains $d['ProcessId']) -or
        ($d['DestinationIp'] -eq '10.10.40.10' -and $d['Image'] -match '(?i)\\(powershell|cmd)\.exe$')) {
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
        Write-Host "  [!] EID 3 EGRESS | $($nObj.TimestampUtc) | PID $($nObj.PID) | $($nObj.SourceIp):$($nObj.SourcePort) -> $($nObj.DestinationIp):$($nObj.DestinationPort)" -ForegroundColor Red
    }
}
if ($netFindings.Count -eq 0) { Write-Host "  [-] No EID 3 egress correlated with WMI child PIDs." -ForegroundColor DarkGray }
Write-Host ""

# ------------------------------------------------------------------
# 4. CHECK WMI PERMANENT EVENT SUBSCRIPTIONS (PERSISTENCE CHECK)
# ------------------------------------------------------------------
Write-Host "[4/5] Checking WMI root\subscription Permanent Event Consumers..." -ForegroundColor Yellow
$consumers = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer)
if ($consumers.Count -eq 0) {
    Write-Host "  [OK] 0 CommandLineEventConsumer persistence entries found." -ForegroundColor Green
} else {
    foreach ($c in $consumers) { Write-Host "  [!] WMI Consumer: $($c.Name) -> $($c.CommandLineTemplate)" -ForegroundColor Red }
}
Write-Host ""

# ------------------------------------------------------------------
# 5. REMOTE WMI / DCOM & WINRM LATERAL MOVEMENT EXPOSURE AUDIT (AGC-046 BRIDGE)
# ------------------------------------------------------------------
Write-Host "[5/5] Live Lateral Movement Exposure Audit (WMI DCOM TCP/135 & WinRM TCP/5985)..." -ForegroundColor Yellow
$wmiFwEnabled = @(Get-NetFirewallRule -DisplayGroup "Windows Management Instrumentation (WMI)" | Where-Object { $_.Enabled -eq "True" }).Count
$winrmSvc = (Get-Service WinRM).Status.ToString()
$tcp135 = @(Get-NetTCPConnection -LocalPort 135 -State Listen).Count -gt 0

Write-Host "  [*] RPC/DCOM Port 135 Listening    : $tcp135" -ForegroundColor Yellow
Write-Host "  [*] Firewall WMI Inbound Rules On  : $wmiFwEnabled rules enabled" -ForegroundColor $(if ($wmiFwEnabled -gt 0) { "Red" } else { "Green" })
Write-Host "  [*] WinRM Service Status           : $winrmSvc" -ForegroundColor $(if ($winrmSvc -eq "Running") { "Yellow" } else { "Green" })
Write-Host ""

$outDir = Split-Path -Path $OutputPath -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$report = [PSCustomObject]@{
    Scenario         = "AGC-016"
    GeneratedUtc     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Host             = $env:COMPUTERNAME
    WmiChildCount    = $wmiChildren.Count
    WmiCallerCount   = $wmiCallers.Count
    WmiOpsCount      = $wmiOps.Count
    NetworkCount     = $netFindings.Count
    ExposureAudit    = [PSCustomObject]@{
        DcomPort135Listening = $tcp135
        WmiFirewallRulesOpen = $wmiFwEnabled
        WinRMServiceStatus   = $winrmSvc
    }
    WmiChildren      = $wmiChildren
    WmiCallers       = $wmiCallers
    WmiActivityLogs  = $wmiOps
    NetworkEgress    = $netFindings
}
$report | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] Forensic timeline exported: $OutputPath" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Cyan

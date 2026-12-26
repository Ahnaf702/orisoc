<#
.SYNOPSIS
  Sends Windows event logs and WMI data to OriSOC over HTTPS.

.DESCRIPTION
  For servers where no forwarder such as Winlogbeat, NXLog or Fluent Bit may be installed, and for
  a Windows Event Collector, whose log "ForwardedEvents" holds the events of many computers.

  The script only reads. It opens no port, and it needs no module that Windows does not have.
  It remembers the last event of each log, so a restart neither loses nor repeats events.

.EXAMPLE
  # Try it once, in a window with administrator rights
  .\orisoc-agent.ps1 -Url https://soc.example.com -Key ori_default.abc -Once

.EXAMPLE
  # Install it as a scheduled task that starts with Windows, on an event collector
  .\orisoc-agent.ps1 -Url https://soc.example.com -Key ori_default.abc -LogName ForwardedEvents -Install

.EXAMPLE
  # Also ask WMI for services and updates, here and on two more servers
  .\orisoc-agent.ps1 -Url https://soc.example.com -Key ori_default.abc -Wmi Win32_Service,Win32_QuickFixEngineering -ComputerName .,srv-01,srv-02 -Once
#>
[CmdletBinding()]
param(
    [string]$Url,
    [string]$Key,
    [string[]]$LogName = @('Security', 'System', 'Application',
        'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-Windows Defender/Operational'),
    [string[]]$Wmi = @(),
    [string[]]$ComputerName = @('.'),
    [int]$IntervalSeconds = 30,
    [int]$WmiMinutes = 60,
    [int]$Batch = 500,
    [string]$StateDir = (Join-Path $env:ProgramData 'OriSOC'),
    [switch]$Once,
    [switch]$Install,
    [switch]$Uninstall
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$TaskName = 'OriSOC agent'
$StateFile = Join-Path $StateDir 'state.json'
$KeyFile = Join-Path $StateDir 'key.txt'

function Write-Note([string]$Text) {
    $line = '{0:u} {1}' -f (Get-Date).ToUniversalTime(), $Text
    Write-Output $line
    $log = Join-Path $StateDir 'agent.log'
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 5MB) { Move-Item $log "$log.old" -Force }
    Add-Content -Path $log -Value $line -Encoding UTF8
}

function Read-State {
    $state = @{}
    if (Test-Path $StateFile) {
        (Get-Content $StateFile -Raw | ConvertFrom-Json).PSObject.Properties |
            ForEach-Object { $state[$_.Name] = [long]$_.Value }
    }
    return $state
}

function Save-State([hashtable]$State) {
    # First beside the file, then in its place: a power cut leaves the old one.
    $State | ConvertTo-Json | Set-Content "$StateFile.new" -Encoding UTF8
    Move-Item "$StateFile.new" $StateFile -Force
}

function Send-Records([string]$Body, [string]$Type, [string]$Id) {
    # The same id again changes nothing, so a repeated request is safe.
    $headers = @{ 'X-OriSOC-Key' = $script:Key; 'Idempotency-Key' = $Id }
    $bytes = [Text.Encoding]::UTF8.GetBytes($Body)
    for ($try = 1; ; $try++) {
        try {
            return Invoke-RestMethod -Method Post -Uri "$($script:Url)/api/v1/logs" -Headers $headers `
                -ContentType $Type -Body $bytes -TimeoutSec 60
        } catch {
            if ($try -ge 3) { throw }
            Start-Sleep -Seconds (5 * $try)
        }
    }
}

function Send-NewEvents([hashtable]$State) {
    $sent = 0
    foreach ($log in $LogName) {
        try {
            if (-not $State.ContainsKey($log)) {
                # Start with the newest event, not with years of history.
                $newest = Get-WinEvent -LogName $log -MaxEvents 1
                $State[$log] = [long]$newest.RecordId - 1
            }
            while ($true) {
                $after = $State[$log]
                $events = @(Get-WinEvent -LogName $log -Oldest -MaxEvents $Batch `
                        -FilterXPath "*[System[EventRecordID > $after]]")
                if ($events.Count -eq 0) { break }
                $body = ($events | ForEach-Object { $_.ToXml() -replace '\r?\n', ' ' }) -join "`n"
                $last = [long]$events[-1].RecordId
                $id = "$env:COMPUTERNAME/$log/$after/$last"
                [void](Send-Records $body 'application/xml' $id)
                $State[$log] = $last
                Save-State $State
                $sent += $events.Count
                if ($events.Count -lt $Batch) { break }
            }
        } catch {
            # "No events were found" is normal. A log that does not exist is not.
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                Write-Note "$log`: $($_.Exception.Message)"
            }
        }
    }
    return $sent
}

function Send-Wmi {
    foreach ($class in $Wmi) {
        foreach ($computer in $ComputerName) {
            try {
                $where = @{ ClassName = $class }
                if ($computer -ne '.') { $where['ComputerName'] = $computer }
                $name = if ($computer -eq '.') { $env:COMPUTERNAME } else { $computer }
                $now = (Get-Date).ToUniversalTime().ToString('o')
                $lines = @(Get-CimInstance @where | ForEach-Object {
                        $row = [ordered]@{ wmi_class = $class; computer = $name; timestamp = $now }
                        foreach ($p in $_.CimInstanceProperties) {
                            if ($null -ne $p.Value) { $row[$p.Name] = "$($p.Value)" }
                        }
                        $row | ConvertTo-Json -Compress
                    })
                if ($lines.Count) {
                    [void](Send-Records ($lines -join "`n") 'application/x-ndjson' "$name/$class/$now")
                }
            } catch { Write-Note "WMI $class on $computer`: $($_.Exception.Message)" }
        }
    }
}

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Output "Removed the task. The folder $StateDir is still there."
    return
}

if (-not (Test-Path $StateDir)) { [void](New-Item -ItemType Directory $StateDir) }
if ($Install -and $env:OS -eq 'Windows_NT') {
    # Only administrators and the system may read the key.
    & icacls.exe $StateDir /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
}
if ($Key -and $Install) { Set-Content $KeyFile $Key -Encoding ASCII }
if (-not $Key -and (Test-Path $KeyFile)) { $Key = (Get-Content $KeyFile -Raw).Trim() }
if (-not $Url -or -not $Key) { throw 'Please give -Url and -Key. See Get-Help .\orisoc-agent.ps1' }
$Url = $Url.TrimEnd('/')
if ($Url -notlike 'https://*') { Write-Warning 'Without https, everybody on the way can read the events and the key.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ($Install) {
    $target = Join-Path $StateDir 'orisoc-agent.ps1'
    if ($PSCommandPath -ne $target) { Copy-Item $PSCommandPath $target -Force }
    $quote = { param($list) ($list | ForEach-Object { "'$($_ -replace "'", "''")'" }) -join ',' }
    $command = "& '$target' -Url '$Url' -LogName $(& $quote $LogName) -IntervalSeconds $IntervalSeconds"
    if ($Wmi) { $command += " -Wmi $(& $quote $Wmi) -ComputerName $(& $quote $ComputerName)" }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
    $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
    [void](Register-ScheduledTask -TaskName $TaskName -Action $action -Settings $settings -Force `
            -Trigger (New-ScheduledTaskTrigger -AtStartup) -User 'SYSTEM' -RunLevel Highest)
    Start-ScheduledTask -TaskName $TaskName
    Write-Note "Installed the task '$TaskName'."
    return
}

$state = Read-State
$nextWmi = Get-Date
while ($true) {
    $count = Send-NewEvents $state
    if ($Wmi -and (Get-Date) -ge $nextWmi) {
        Send-Wmi
        $nextWmi = (Get-Date).AddMinutes($WmiMinutes)
    }
    if ($Once) { Write-Note "Sent $count events."; break }
    Start-Sleep -Seconds $IntervalSeconds
}

<#
  Tests orisoc-agent.ps1 without Windows: the commands that read Windows are replaced by functions
  that answer like them, and the web request by one that keeps what was sent.

  pwsh agents/windows/test-agent.ps1        needs PowerShell 7 on any system
#>
$ErrorActionPreference = 'Stop'
$env:COMPUTERNAME = 'WS-017'
$folder = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
$env:ProgramData = $folder
$global:Sent = [Collections.Generic.List[object]]::new()
$global:Failures = 0
$global:Records = 101..107

function global:Get-WinEvent {
    param($LogName, $MaxEvents, [switch]$Oldest, $FilterXPath)
    if ($LogName -eq 'Missing') { throw "There is not an event log on the computer that matches Missing." }
    $found = $global:Records
    if ($FilterXPath -match 'EventRecordID > (\d+)') { $after = [long]$Matches[1]; $found = @($found | Where-Object { $_ -gt $after }) }
    if (-not $Oldest) { $found = @($found | Sort-Object -Descending) }
    if (-not $found) { Write-Error 'No events were found that match the specified selection criteria.' -ErrorId NoMatchingEventsFound; return }
    foreach ($id in ($found | Select-Object -First $MaxEvents)) {
        $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>`r`n<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-12-25T10:15:00.0000000Z'/><EventRecordID>$id</EventRecordID><Channel>Security</Channel><Computer>WS-017.corp.example</Computer></System><EventData><Data Name='TargetUserName'>alice</Data><Data Name='IpAddress'>203.0.113.45</Data></EventData></Event>"
        $event = [pscustomobject]@{ RecordId = $id; Xml = $xml }
        $event | Add-Member ScriptMethod ToXml { $this.Xml } -PassThru
    }
}
function global:Get-CimInstance {
    param($ClassName, $ComputerName)
    [pscustomobject]@{ CimInstanceProperties = @(
            [pscustomobject]@{ Name = 'Name'; Value = 'Spooler' }, [pscustomobject]@{ Name = 'State'; Value = 'Running' },
            [pscustomobject]@{ Name = 'Nothing'; Value = $null }) }
}
function global:Invoke-RestMethod {
    param($Method, $Uri, $Headers, $ContentType, $Body, $TimeoutSec)
    if ($global:Failures -gt 0) { $global:Failures--; throw 'The remote server returned an error: (503)' }
    $global:Sent.Add(@{ Uri = $Uri; Headers = $Headers; Type = $ContentType; Body = [Text.Encoding]::UTF8.GetString($Body) })
}
function global:Start-Sleep { param($Seconds) }

function Check([bool]$Good, [string]$What) {
    if (-not $Good) { throw "Failed: $What" }
    Write-Output "ok: $What"
}

$agent = Join-Path $PSScriptRoot 'orisoc-agent.ps1'
$common = @{ Url = 'https://soc.example.com/'; Key = 'ori_default.test'; Once = $true; Batch = 3 }
[void](& $agent @common -LogName Security, Missing)
Check ($Sent.Count -eq 1) 'the first start sends only the newest event'
Check ($Sent[0].Uri -eq 'https://soc.example.com/api/v1/logs') 'the address is right'
Check ($Sent[0].Headers['X-OriSOC-Key'] -eq 'ori_default.test') 'the key is in the header'

$global:Records = 101..115; $Sent.Clear(); $global:Failures = 2
[void](& $agent @common -LogName Security, Missing)
Check ($Sent.Count -eq 3) 'eight new events arrive in three batches, after two failures'
$lines = ($Sent | ForEach-Object { $_.Body }) -join "`n" -split "`n"
Check ($lines.Count -eq 8) 'every event is one line'
Check (($lines | ForEach-Object { ([xml]$_).Event.System.EventRecordID }) -join ',' -eq '108,109,110,111,112,113,114,115') 'none is missing or repeated'
Check (($Sent | ForEach-Object { $_.Headers['Idempotency-Key'] } | Sort-Object -Unique).Count -eq 3) 'every batch has an id of its own'
Check ((Get-Content (Join-Path $folder 'OriSOC/agent.log') -Raw) -match 'Missing') 'a missing log is noted'

$Sent.Clear()
[void](& $agent @common -LogName Security -Wmi Win32_Service -ComputerName ., srv-01)
Check ($Sent.Count -eq 2) 'WMI is asked on both computers'
$row = $Sent[1].Body | ConvertFrom-Json
Check ($row.wmi_class -eq 'Win32_Service' -and $row.computer -eq 'srv-01' -and $row.State -eq 'Running') 'the values are in the record'
if ($args -contains '-Keep') { $lines | Set-Content (Join-Path $args[1] 'events.xml'); $Sent[1].Body | Set-Content (Join-Path $args[1] 'wmi.json') }
Remove-Item $folder -Recurse -Force
Write-Output 'All checks passed.'

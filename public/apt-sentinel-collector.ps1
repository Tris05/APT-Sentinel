<#
.SYNOPSIS
  Sends this computer's Windows and Sysmon events to APT Sentinel.

.DESCRIPTION
  Reads new events from the logs below and posts them to the ingest API. It only
  reads logs, and remembers its place, so nothing is sent twice or skipped when
  the server is offline for a while. Press Ctrl+C to stop.

  Sysmon, PowerShell, System and Defender logs work with a normal account. The
  Security log (sign-ins, process creation) needs an administrator window.

.EXAMPLE
  $env:APT_SENTINEL_TOKEN = 'aptc_...'
  powershell -ExecutionPolicy Bypass -File .\apt-sentinel-collector.ps1 -Server http://localhost:3000
#>
[CmdletBinding()]
param(
  # Address of the APT Sentinel server.
  [string]$Server = 'http://localhost:3000',
  # Collector token. Prefer the APT_SENTINEL_TOKEN variable, which stays out of the process list.
  [string]$Token = $env:APT_SENTINEL_TOKEN,
  [ValidateRange(5, 3600)][int]$IntervalSeconds = 15,
  # On the first run, also send events from this many minutes ago.
  [ValidateRange(0, 10080)][int]$BackfillMinutes = 0,
  # Where to remember the last event sent from each log.
  [string]$StateFile = (Join-Path $env:LOCALAPPDATA 'APT-Sentinel\collector-state.json'),
  # Send what is new, then stop.
  [switch]$Once
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$BatchSize = 200
$ReadLimit = 1000
$HeartbeatSeconds = 300
$MaxValueLength = 16000

# Log name and the event IDs worth sending. An empty list sends everything.
$Channels = @(
  @{ Name = 'Microsoft-Windows-Sysmon/Operational'; Ids = @() }
  @{ Name = 'Security'; Ids = @(1102, 4624, 4625, 4648, 4657, 4688, 4697, 4698, 4702, 4720, 4728, 4732, 4756) }
  @{ Name = 'System'; Ids = @(104, 7045) }
  @{ Name = 'Microsoft-Windows-PowerShell/Operational'; Ids = @(4104) }
  @{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(1006, 1007, 1116, 1117, 5001, 5007) }
)

$Server = $Server.TrimEnd('/')
if ($Server -notmatch '^https?://') { throw 'Server must start with http:// or https://.' }
if (-not $Token) { throw 'Set APT_SENTINEL_TOKEN to the token shown when you added this collector.' }
$isLocal = $Server -match '^http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$'
if ($Server -like 'http://*' -and -not $isLocal) {
  Write-Warning 'This server address is not encrypted, so logs and the token can be read on the network. Use https if you can.'
}

function Write-Status([string]$Text) {
  Write-Host ('{0:HH:mm:ss}  {1}' -f (Get-Date), $Text)
}

function Read-State {
  $state = @{}
  if (Test-Path -LiteralPath $StateFile) {
    try {
      $saved = Get-Content -LiteralPath $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
      foreach ($property in $saved.PSObject.Properties) { $state[$property.Name] = [long]$property.Value }
    } catch {
      Write-Warning "Could not read $StateFile. Starting from now."
      $state = @{}
    }
  }
  return $state
}

function Save-State($State) {
  $folder = Split-Path -Parent $StateFile
  if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
  $temporary = "$StateFile.tmp"
  $State | ConvertTo-Json | Set-Content -LiteralPath $temporary -Encoding UTF8
  Move-Item -LiteralPath $temporary -Destination $StateFile -Force
}

# Returns the HTTP status, or 0 when the server cannot be reached.
function Send-Events([object[]]$Events) {
  $json = ConvertTo-Json -InputObject @{ events = @($Events) } -Depth 8 -Compress
  try {
    $response = Invoke-RestMethod -Method Post -Uri "$Server/api/telemetry/ingest" -TimeoutSec 60 `
      -Headers @{ Authorization = "Bearer $Token" } -ContentType 'application/json; charset=utf-8' `
      -Body ([Text.Encoding]::UTF8.GetBytes($json))
    return @{ Status = 200; Result = $response }
  } catch {
    $status = 0
    if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
    return @{ Status = $status; Error = $_.Exception.Message }
  }
}

function Get-IdFilter([int[]]$Ids) {
  if ($Ids.Count -eq 0) { return '' }
  return ' and (' + (($Ids | ForEach-Object { "EventID=$_" }) -join ' or ') + ')'
}

function Get-Events([string]$Channel, [string]$XPath, [int]$Limit, [switch]$Newest) {
  try {
    return @(Get-WinEvent -LogName $Channel -FilterXPath $XPath -MaxEvents $Limit -Oldest:(-not $Newest))
  } catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
    throw
  }
}

# Shapes a record like a Winlogbeat document, which the server understands.
function ConvertTo-Document($Record) {
  $data = [ordered]@{}
  $xml = [xml]$Record.ToXml()
  $position = 0
  foreach ($node in @($xml.Event.EventData.Data)) {
    if ($null -eq $node) { continue }
    $position++
    $isElement = $node -is [System.Xml.XmlElement]
    $name = if ($isElement -and $node.GetAttribute('Name')) { $node.GetAttribute('Name') } else { "param$position" }
    $text = if ($isElement) { $node.InnerText } else { [string]$node }
    if ($text.Length -gt $MaxValueLength) { $text = $text.Substring(0, $MaxValueLength) }
    $data[$name] = $text
  }
  return @{
    '@timestamp' = $Record.TimeCreated.ToUniversalTime().ToString('o')
    event        = @{
      id       = '{0}:{1}:{2}' -f $Record.MachineName, $Record.LogName, $Record.RecordId
      code     = $Record.Id
      provider = $Record.ProviderName
    }
    host         = @{ name = $Record.MachineName }
    winlog       = @{
      channel       = $Record.LogName
      provider_name = $Record.ProviderName
      record_id     = $Record.RecordId
      event_id      = $Record.Id
      event_data    = $data
    }
  }
}

$state = Read-State
$readable = @()
foreach ($channel in $Channels) {
  try {
    $newest = Get-Events $channel.Name '*' 1 -Newest
    $lastId = if ($newest.Count) { [long]$newest[0].RecordId } else { 0 }
    # A cleared log starts counting again from 1.
    if (-not $state.ContainsKey($channel.Name) -or $state[$channel.Name] -gt $lastId) {
      $start = $lastId
      if ($state.ContainsKey($channel.Name)) {
        $start = 0
      } elseif ($BackfillMinutes -gt 0) {
        $first = Get-Events $channel.Name "*[System[TimeCreated[timediff(@SystemTime) <= $($BackfillMinutes * 60000)]]]" 1
        if ($first.Count) { $start = [long]$first[0].RecordId - 1 }
      }
      $state[$channel.Name] = $start
    }
    $readable += $channel
  } catch {
    $reason = 'not available on this computer'
    if ($_.Exception -is [UnauthorizedAccessException] -or "$($_.Exception.Message)" -match 'unauthorized|denied') {
      $reason = 'needs an administrator window'
    }
    Write-Status "Skipping $($channel.Name): $reason."
  }
}
if ($readable.Count -eq 0) { throw 'None of the event logs can be read.' }
Save-State $state
Write-Status "Reading $($readable.Count) logs and sending to $Server."

$lastContact = [datetime]::MinValue
$offline = $false
$badToken = 'The server does not accept this token. Add the collector again to get a new one.'

# Checks the address and token now, even when there is nothing to send yet.
$hello = Send-Events @()
if ($hello.Status -eq 401) { throw $badToken }
if ($hello.Status -eq 200) {
  $lastContact = Get-Date
} else {
  Write-Status "Waiting for the server: $($hello.Error)"
  $offline = $true
}
while ($true) {
  $sent = 0
  $alerts = 0
  $more = $false
  $failed = $false
  foreach ($channel in $readable) {
    try {
      $xpath = "*[System[EventRecordID > $($state[$channel.Name])$(Get-IdFilter $channel.Ids)]]"
      $records = Get-Events $channel.Name $xpath $ReadLimit
    } catch {
      Write-Status "Could not read $($channel.Name): $($_.Exception.Message)"
      continue
    }
    if ($records.Count -eq 0) {
      # Clearing a log can restart its numbering, and attackers clear logs to hide.
      $newest = @(try { Get-Events $channel.Name '*' 1 -Newest } catch { })
      if ($newest.Count -and [long]$newest[0].RecordId -lt $state[$channel.Name]) {
        Write-Status "$($channel.Name) was cleared. Reading it from the start."
        $state[$channel.Name] = 0
        $more = $true
      }
      continue
    }
    if ($records.Count -eq $ReadLimit) { $more = $true }

    for ($i = 0; $i -lt $records.Count; $i += $BatchSize) {
      $batch = @($records[$i..([Math]::Min($i + $BatchSize, $records.Count) - 1)])
      # Leaves out what this script itself does, which would otherwise feed back into the log.
      $documents = @($batch | Where-Object { $_.ProcessId -ne $PID -or $_.ProviderName -notlike '*PowerShell*' } |
          ForEach-Object { ConvertTo-Document $_ })
      if ($documents.Count -gt 0) {
        $reply = Send-Events $documents
        if ($reply.Status -eq 401) { throw $badToken }
        if ($reply.Status -eq 422) {
          Write-Status "The server could not read $($documents.Count) events from $($channel.Name). Skipping them."
        } elseif ($reply.Status -ne 200) {
          if (-not $offline) { Write-Status "Waiting for the server: $($reply.Error)" }
          $offline = $true
          $failed = $true
          break
        } else {
          $sent += $documents.Count
          $alerts += [int]$reply.Result.detectionsTriggered
        }
        if ($offline) { Write-Status 'Connected again.' }
        $offline = $false
        $lastContact = Get-Date
      }
      $state[$channel.Name] = [long]$batch[-1].RecordId
      Save-State $state
    }
    if ($failed) { break }
  }

  if ($sent -gt 0) { Write-Status "Sent $sent events. New detections: $alerts." }
  if ($Once -and ($offline -or -not $more)) {
    if ($offline) { exit 1 }
    Save-State $state
    break
  }
  if (((Get-Date) - $lastContact).TotalSeconds -ge $HeartbeatSeconds) {
    $reply = Send-Events @()
    if ($reply.Status -eq 401) { throw $badToken }
    if ($reply.Status -eq 200) {
      if ($offline) { Write-Status 'Connected again.' }
      $offline = $false
      $lastContact = Get-Date
    }
  }
  if (-not $more -or $offline) { Start-Sleep -Seconds $IntervalSeconds }
}

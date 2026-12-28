# KRYPTONIX Windows event collector (PowerShell 5.1+).
# Uses the supported Windows Event Log API. This is NOT a raw ETW session provider.
param([string]$Gateway = "http://127.0.0.1:8788", [string]$LogName = "Security")
$ErrorActionPreference = "Stop"
Write-Host "KRYPTONIX visible event-log collector: $LogName (Ctrl+C to stop)"
$last = Get-Date
while ($true) {
  try {
    $items = Get-WinEvent -FilterHashtable @{LogName=$LogName; StartTime=$last} -MaxEvents 40 -ErrorAction SilentlyContinue
    foreach ($item in ($items | Sort-Object TimeCreated)) {
      $event = @{
        source="windows-eventlog"; host=$env:COMPUTERNAME
        category="windows_event"; action=("event_id_" + $item.Id)
        timestamp=$item.TimeCreated.ToUniversalTime().ToString("o")
        attributes=@{ provider=$item.ProviderName; record_id=$item.RecordId; level=$item.LevelDisplayName; message=($item.Message -replace '\s+',' ').Substring(0,[Math]::Min(4000,$item.Message.Length)) }
      } | ConvertTo-Json -Depth 5
      Invoke-RestMethod -Uri "$Gateway/api/v2/ingest" -Method Post -ContentType "application/json" -Body $event | Out-Null
    }
    if ($items) { $last = ( $items | Measure-Object TimeCreated -Maximum ).Maximum.AddMilliseconds(1) }
  } catch { Write-Warning $_ }
  Start-Sleep -Seconds 2
}

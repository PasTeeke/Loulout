<#
  Raccorde un serveur Windows à Louloute EN MODE INGESTION NATIVE (SIEM_PROVIDER=none).
  Lit les journaux d'événements (Security, System, Application) et les pousse vers /api/ingest.
  Usage :
    .\enroll-ingest.ps1 -LoulouteUrl "https://louloute.entreprise.fr" -Token "<INGEST_TOKEN>"
  Installation en tâche planifiée récurrente : ajouter -Install
#>
param(
  [Parameter(Mandatory=$true)][string]$LoulouteUrl,
  [Parameter(Mandatory=$true)][string]$Token,
  [string[]]$Logs = @("Security","System","Application"),
  [int]$Minutes = 10,
  [switch]$Install
)

$ErrorActionPreference = "Stop"
$Host = $env:COMPUTERNAME

function Send-Batch($events) {
  if ($events.Count -eq 0) { return }
  $payload = $events | ForEach-Object {
    @{
      host     = $Host
      source   = "winlog:$($_.LogName)"
      level    = switch ($_.LevelDisplayName) { "Critical" {"critical"} "Error" {"high"} "Warning" {"medium"} default {"info"} }
      message  = "$($_.Id) $($_.ProviderName): $($_.Message -replace '\s+',' ')".Substring(0,[Math]::Min(2000,"$($_.Id) $($_.ProviderName): $($_.Message)".Length))
      "@timestamp" = $_.TimeCreated.ToString("o")
    }
  }
  $body = $payload | ConvertTo-Json -Depth 4 -Compress
  if ($payload.Count -eq 1) { $body = "[$body]" }
  try {
    Invoke-RestMethod -Uri "$($LoulouteUrl.TrimEnd('/'))/api/ingest" -Method Post `
      -Headers @{ Authorization = "Bearer $Token"; "Content-Type" = "application/json" } `
      -Body $body -TimeoutSec 15 | Out-Null
    Write-Host "[Louloute] $($payload.Count) evenement(s) envoye(s)."
  } catch { Write-Warning "[Louloute] Echec envoi : $_" }
}

if ($Install) {
  $scriptPath = $MyInvocation.MyCommand.Path
  $action  = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -LoulouteUrl `"$LoulouteUrl`" -Token `"$Token`" -Minutes $Minutes"
  $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes $Minutes)
  Register-ScheduledTask -TaskName "Louloute-LogShipper" -Action $action -Trigger $trigger -RunLevel Highest -Force
  Write-Host "[Louloute] Tache planifiee 'Louloute-LogShipper' installee (toutes les $Minutes min)." -ForegroundColor Green
  exit 0
}

$since = (Get-Date).AddMinutes(-$Minutes)
foreach ($log in $Logs) {
  try {
    $events = Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -ErrorAction SilentlyContinue
    Send-Batch $events
  } catch { Write-Warning "Journal $log : $_" }
}

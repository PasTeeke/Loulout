<#
  Raccorde un serveur Windows à la brique SIEM (OpenSearch/Elasticsearch) via Winlogbeat.
  Usage :
    .\enroll-winlogbeat.ps1 -SiemHost "opensearch.entreprise.fr:9200" -User "admin" -Password "<pass>"
#>
param(
  [Parameter(Mandatory=$true)][string]$SiemHost,
  [string]$User = "admin",
  [Parameter(Mandatory=$true)][string]$Password,
  [string]$Version = "8.15.0"
)
$ErrorActionPreference = "Stop"
$dir = "C:\Program Files\Winlogbeat"

Write-Host "[Louloute] Telechargement de Winlogbeat $Version..."
$zip = "$env:TEMP\winlogbeat.zip"
Invoke-WebRequest -Uri "https://artifacts.elastic.co/downloads/beats/winlogbeat/winlogbeat-$Version-windows-x86_64.zip" -OutFile $zip
Expand-Archive -Path $zip -DestinationPath "C:\Program Files\" -Force
if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
Rename-Item "C:\Program Files\winlogbeat-$Version-windows-x86_64" $dir

$config = @"
winlogbeat.event_logs:
  - name: Security
  - name: System
  - name: Application
  - name: Microsoft-Windows-Sysmon/Operational
output.elasticsearch:
  hosts: ["https://$SiemHost"]
  username: "$User"
  password: "$Password"
  ssl.verification_mode: none
  index: "louloute-logs-%{+yyyy.MM.dd}"
setup.template.name: "louloute-logs"
setup.template.pattern: "louloute-logs-*"
setup.ilm.enabled: false
"@
Set-Content -Path "$dir\winlogbeat.yml" -Value $config -Encoding UTF8

Push-Location $dir
& ".\install-service-winlogbeat.ps1"
Start-Service winlogbeat
Pop-Location
Write-Host "[Louloute] Winlogbeat installe et demarre. Index : louloute-logs-*" -ForegroundColor Green

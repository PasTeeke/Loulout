<#
  Installe et enrôle l'agent Wazuh sur un hôte Windows.
  Usage :
    .\enroll-wazuh-agent.ps1 -Manager "wazuh.entreprise.fr" -AgentName "$env:COMPUTERNAME"
#>
param(
  [Parameter(Mandatory=$true)][string]$Manager,
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$Version = "4.9.2"
)
$ErrorActionPreference = "Stop"
$msi = "$env:TEMP\wazuh-agent.msi"

Write-Host "[Wazuh] Telechargement de l'agent $Version..."
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi" -OutFile $msi

Write-Host "[Wazuh] Installation (manager=$Manager, nom=$AgentName)..."
Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$Manager`" WAZUH_AGENT_NAME=`"$AgentName`"" -Wait

Write-Host "[Wazuh] Demarrage du service..."
& "$env:ProgramFiles\ossec-agent\wazuh-agent.exe" install-service 2>$null
Start-Service WazuhSvc
Write-Host "[Wazuh] Agent enrole et demarre. Verifiez-le dans le dashboard Wazuh puis dans Louloute." -ForegroundColor Green

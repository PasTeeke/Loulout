# Installateur Louloute (Windows / PowerShell). Prépare .env et lance la stack Docker.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "=== Installation de Louloute ===" -ForegroundColor Cyan
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Error "Docker Desktop est requis."; exit 1 }

if (-not (Test-Path ".env")) {
  Copy-Item ".env.example" ".env"
  function New-Secret([int]$bytes) {
    $buffer = New-Object byte[] $bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buffer)
    -join ($buffer | ForEach-Object { "{0:x2}" -f $_ })
  }
  $jwt = New-Secret 32; $ing = New-Secret 24; $dbp = New-Secret 16; $adm = New-Secret 12
  (Get-Content .env) `
    -replace '^JWT_SECRET=.*', "JWT_SECRET=$jwt" `
    -replace '^INGEST_TOKEN=.*', "INGEST_TOKEN=$ing" `
    -replace '^POSTGRES_PASSWORD=.*', "POSTGRES_PASSWORD=$dbp" `
    -replace '^SEED_ADMIN_PASSWORD=.*', "SEED_ADMIN_PASSWORD=$adm" | Set-Content .env
  Write-Host "Secrets generes automatiquement dans .env." -ForegroundColor Green
  Write-Host "Mot de passe administrateur : $adm" -ForegroundColor Yellow
}

Write-Host "Construction et demarrage des conteneurs..."
docker compose up -d --build

Write-Host ""
Write-Host "=== Louloute est en cours de demarrage ===" -ForegroundColor Green
Write-Host "Interface : http://localhost:9000"
Write-Host "Suivez les logs : docker compose logs -f backend"

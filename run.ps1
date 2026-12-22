# Starts API-Gapwolf and the VAmPI practice lab, then opens the dashboard.
# Lab use only. Run from anywhere:  .\demo.ps1
Set-Location $PSScriptRoot

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Docker is not running. Open Docker Desktop and wait for 'Engine running'."
    exit 1
}

Write-Host "Starting API-Gapwolf (the first run takes a few minutes)..."
docker compose up -d --build
if ($LASTEXITCODE -ne 0) { Write-Host "docker compose failed."; exit 1 }

Write-Host "Starting the VAmPI lab on 127.0.0.1:5000..."
docker rm -f vampi *> $null
docker run -d --name vampi -p 127.0.0.1:5000:5000 erev0s/vampi | Out-Null

Write-Host "Waiting for the lab..."
$lab = $false
for ($i = 0; $i -lt 30; $i++) {
    try { Invoke-RestMethod http://127.0.0.1:5000/createdb | Out-Null; $lab = $true; break }
    catch { Start-Sleep -Seconds 2 }
}
if (-not $lab) { Write-Host "The lab did not start. Check: docker logs vampi"; exit 1 }

Write-Host "Waiting for the dashboard..."
$ui = $false
for ($i = 0; $i -lt 30; $i++) {
    try { Invoke-WebRequest http://localhost:5173 -UseBasicParsing | Out-Null; $ui = $true; break }
    catch { Start-Sleep -Seconds 2 }
}
if (-not $ui) { Write-Host "The dashboard did not start. Check: docker compose logs"; exit 1 }

Start-Process "http://localhost:5173"
Write-Host "Ready. Dashboard: http://localhost:5173   Lab: http://127.0.0.1:5000"
Write-Host "To stop everything: .\stop.ps1"

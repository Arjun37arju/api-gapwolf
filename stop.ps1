# Stops API-Gapwolf and the VAmPI lab.
Set-Location $PSScriptRoot
docker compose down
Write-Host "Stopped."

# Stops API-Gapwolf and the VAmPI lab.
Set-Location $PSScriptRoot
docker compose down
docker rm -f vampi *> $null
Write-Host "Stopped."

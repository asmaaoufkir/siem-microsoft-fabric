# Répare l'erreur Docker Desktop « Inference manager ... dockerInference : Le système ne peut pas accéder au fichier ».
# Ferme Docker Desktop, supprime uniquement le fichier de socket périmé, puis relance Docker Desktop.
# Aucune image, aucun conteneur, aucun volume n'est touché.

$run = Join-Path $env:LOCALAPPDATA 'Docker\run'
$sock = Join-Path $run 'dockerInference'

Write-Host '1. Fermeture de Docker Desktop...'
Get-Process 'Docker Desktop', 'com.docker.backend', 'com.docker.build', 'com.docker.dev-envs', 'docker-sandbox' -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 5

Write-Host "2. Fichier en cause : $sock"
if (Test-Path -LiteralPath $sock) {
    cmd /c "fsutil reparsepoint delete `"$sock`"" 2>$null | Out-Null
    cmd /c "del /f /q /a `"$sock`"" 2>$null
    if (Test-Path -LiteralPath $sock) { cmd /c "rmdir /s /q `"$sock`"" 2>$null }
}
if (Test-Path -LiteralPath $sock) { Write-Host '   ECHEC : le fichier est toujours là.'; exit 1 }
Write-Host '   supprimé (ou déjà absent).'

Write-Host '3. Relance de Docker Desktop...'
Start-Process 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Seconds 5
    docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Host '   Docker répond.'; docker ps -a --format '{{.Names}}  {{.Status}}'; exit 0 }
}
Write-Host '   Docker ne répond pas encore après 200 s.'
exit 1

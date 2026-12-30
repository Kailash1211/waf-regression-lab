param(
    [switch]$PurgeData,
    [switch]$RemoveVenv
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

Write-Host "==> Stopping WAF Regression Lab containers..." -ForegroundColor Cyan
if (Get-Command docker -ErrorAction SilentlyContinue) {
    & docker compose down -v --remove-orphans
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "docker compose down returned exit code $LASTEXITCODE (containers may already be stopped)."
    }
}

if ($RemoveVenv -and (Test-Path ".venv")) {
    Write-Host "==> Removing .venv..."
    Remove-Item -Recurse -Force ".venv"
}

if ($PurgeData) {
    Write-Host "==> Purging results, SQLite database, and audit logs..."
    Remove-Item -Force "results\run-*.json" -ErrorAction SilentlyContinue
    Remove-Item -Force "data\*.db" -ErrorAction SilentlyContinue
    Remove-Item -Force "lab\waf\logs\*.log" -ErrorAction SilentlyContinue
}

Write-Host "Uninstall complete." -ForegroundColor Green

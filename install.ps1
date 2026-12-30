param(
    [switch]$StartLab,
    [switch]$SkipDoctor
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

Write-Host "==> WAF Regression Test Lab Installer (Windows)" -ForegroundColor Cyan

# 1. Verify Python 3.11+
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    throw "Python 3.11+ not found. Install Python from https://www.python.org/downloads/ and re-run."
}
$verCheck = & python -c "import sys; print(int(sys.version_info >= (3, 11)), f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"
$parts = $verCheck.Split(" ")
if ($parts[0] -ne "1") {
    throw "Python 3.11+ required, found $($parts[1])."
}
Write-Host "    Python $($parts[1]) OK"

# 2. Verify Docker CLI
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker CLI not found. Install Docker Desktop from https://www.docker.com/products/docker-desktop/ and re-run."
}
Write-Host "    Docker CLI found OK"

# 3. Create .venv and install package + dev tools
if (-not (Test-Path ".venv")) {
    Write-Host "==> Creating virtual environment (.venv)..."
    & python -m venv .venv
}
$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$WafLab = Join-Path $RepoRoot ".venv\Scripts\waf-lab.exe"

Write-Host "==> Installing waf-regression-lab (editable) and dependencies..."
& $VenvPy -m pip install --upgrade pip --quiet
& $VenvPy -m pip install -e ".[dev]" --quiet

# 4. Initialize .env and required folders
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "    Created .env from .env.example"
}
New-Item -ItemType Directory -Force -Path "lab\waf\logs", "results", "data" | Out-Null

# 5. Build corpora if missing
if (-not (Test-Path "corpora\full-regression.jsonl")) {
    Write-Host "==> Building default labeled corpora..."
    & $WafLab build-corpora --output-dir corpora
}

# 6. Pre-flight check
if (-not $SkipDoctor) {
    Write-Host "==> Running pre-flight checks (waf-lab doctor)..."
    & $WafLab doctor
}

# 7. Optional lab startup
if ($StartLab) {
    Write-Host "==> Starting Docker WAF lab stack..."
    & $WafLab up --build
}

Write-Host "`nInstall complete!" -ForegroundColor Green
Write-Host "Next steps:"
Write-Host "  .\.venv\Scripts\waf-lab.exe up"
Write-Host "  .\.venv\Scripts\waf-lab.exe run --min-dr 0.90 --max-fpr 0.10"
Write-Host "  .\.venv\Scripts\waf-lab.exe dashboard"

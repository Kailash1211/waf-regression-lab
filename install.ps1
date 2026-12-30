param(
    [switch]$StartLab,
    [switch]$SkipDoctor
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Command,
        [Parameter(Mandatory = $true)][string]$Step
    )
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed with exit code $LASTEXITCODE."
    }
}

Write-Host "==> WAF Regression Test Lab Installer (Windows)" -ForegroundColor Cyan

# 1. Verify Python 3.11+
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    throw "Python 3.11+ not found. Install Python from https://www.python.org/downloads/ and re-run."
}
$verCheck = & python -c "import sys; print(int(sys.version_info >= (3, 11)), f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"
if ($LASTEXITCODE -ne 0) {
    throw "Failed to inspect Python version."
}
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
    Invoke-Checked { & python -m venv .venv } "Creating virtual environment"
}
$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$WafLab = Join-Path $RepoRoot ".venv\Scripts\waf-lab.exe"

Write-Host "==> Installing tested pinned dependencies and waf-regression-lab..."
Invoke-Checked { & $VenvPy -m pip install --upgrade pip --quiet } "Upgrading pip"
if (Test-Path "requirements.txt") {
    Invoke-Checked { & $VenvPy -m pip install -r requirements.txt --quiet } "Installing pinned requirements.txt"
    Invoke-Checked { & $VenvPy -m pip install -e . --no-deps --quiet } "Installing waf-regression-lab (editable, pinned deps)"
} else {
    Invoke-Checked { & $VenvPy -m pip install -e ".[dev]" --quiet } "Installing waf-regression-lab"
}

# Verify packaged dashboard templates and static assets are accessible.
Invoke-Checked {
    & $VenvPy -c "import pathlib, waf_lab; b=pathlib.Path(waf_lab.__file__).resolve().parent; [(_ for _ in ()).throw(FileNotFoundError(b/r)) if not (b/r).is_file() else None for r in ('templates/dashboard.html','static/dashboard.css','static/dashboard.js')]; print('    Dashboard assets verified OK')"
} "Verifying dashboard assets"

# 4. Initialize .env and required folders
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "    Created .env from .env.example"
}
New-Item -ItemType Directory -Force -Path "lab\waf\logs", "results", "data" | Out-Null

# 5. Build corpora if missing
if (-not (Test-Path "corpora\full-regression.jsonl")) {
    Write-Host "==> Building default labeled corpora..."
    Invoke-Checked { & $WafLab build-corpora --output-dir corpora } "Building default corpora"
}

# 6. Pre-flight check
if (-not $SkipDoctor) {
    Write-Host "==> Running pre-flight checks (waf-lab doctor)..."
    Invoke-Checked { & $WafLab doctor } "Pre-flight doctor check"
}

# 7. Optional lab startup
if ($StartLab) {
    Write-Host "==> Starting Docker WAF lab stack..."
    Invoke-Checked { & $WafLab up --build } "Starting Docker WAF lab"
}

Write-Host "`nInstall complete!" -ForegroundColor Green
Write-Host "Next steps:"
Write-Host "  .\.venv\Scripts\waf-lab.exe up"
Write-Host "  .\.venv\Scripts\waf-lab.exe run --min-dr 0.90 --max-fpr 0.10 --strict-audit"
Write-Host "  .\.venv\Scripts\waf-lab.exe dashboard"

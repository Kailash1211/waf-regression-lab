#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

START_LAB=false
SKIP_DOCTOR=false
for arg in "$@"; do
  case "$arg" in
    --start-lab) START_LAB=true ;;
    --skip-doctor) SKIP_DOCTOR=true ;;
    *) echo "Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

echo "==> WAF Regression Test Lab Installer (POSIX)"

# 1. Verify Python 3.11+
PYTHON_BIN="$(command -v python3 || command -v python || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "ERROR: Python 3.11+ not found." >&2
  exit 1
fi
PY_OK="$("$PYTHON_BIN" -c 'import sys; print(int(sys.version_info >= (3, 11)))')"
PY_VER="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
if [[ "$PY_OK" != "1" ]]; then
  echo "ERROR: Python 3.11+ required, found $PY_VER." >&2
  exit 1
fi
echo "    Python $PY_VER OK"

# 2. Verify Docker CLI
if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker CLI not found. Install Docker Engine or Docker Desktop first." >&2
  exit 1
fi
echo "    Docker CLI found OK"

# 3. Create .venv and install package
if [[ ! -d ".venv" ]]; then
  echo "==> Creating virtual environment (.venv)..."
  "$PYTHON_BIN" -m venv .venv
fi

echo "==> Installing tested pinned dependencies and waf-regression-lab..."
.venv/bin/python -m pip install --upgrade pip --quiet
if [[ -f "requirements.txt" ]]; then
  .venv/bin/python -m pip install -r requirements.txt --quiet
  .venv/bin/python -m pip install -e . --no-deps --quiet
else
  .venv/bin/python -m pip install -e ".[dev]" --quiet
fi

# Verify packaged dashboard templates and static assets are accessible.
.venv/bin/python -c "
import pathlib, waf_lab
base = pathlib.Path(waf_lab.__file__).resolve().parent
for rel in ('templates/dashboard.html', 'static/dashboard.css', 'static/dashboard.js'):
    p = base / rel
    assert p.is_file(), f'Missing packaged dashboard asset: {p}'
print('    Dashboard assets verified OK')
"

# 4. Initialize .env and least-privilege directories (never chmod 777)
if [[ ! -f ".env" ]]; then
  cp .env.example .env
  chmod 600 .env || true
  echo "    Created .env from .env.example"
fi
mkdir -p lab/waf/logs results data
chmod 750 lab/waf/logs results data || true
if [[ "$(id -u)" -eq 0 ]]; then
  chown 101:101 lab/waf/logs || true
  chown 10001:10001 data || true
else
  echo "    Note: if Docker reports permission denied on lab/waf/logs, run: sudo chown 101:101 lab/waf/logs && chmod 750 lab/waf/logs"
fi

# 5. Build corpora if missing
if [[ ! -f "corpora/full-regression.jsonl" ]]; then
  echo "==> Building default labeled corpora..."
  .venv/bin/waf-lab build-corpora --output-dir corpora
fi

# 6. Pre-flight check
if [[ "$SKIP_DOCTOR" == "false" ]]; then
  echo "==> Running pre-flight checks (waf-lab doctor)..."
  .venv/bin/waf-lab doctor
fi

# 7. Optional startup
if [[ "$START_LAB" == "true" ]]; then
  echo "==> Starting Docker WAF lab stack..."
  .venv/bin/waf-lab up --build
fi

echo ""
echo "Install complete!"
echo "Next steps:"
echo "  .venv/bin/waf-lab up"
echo "  .venv/bin/waf-lab run --min-dr 0.90 --max-fpr 0.10 --strict-audit"
echo "  .venv/bin/waf-lab dashboard"

#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

PURGE_DATA=false
REMOVE_VENV=false
for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE_DATA=true ;;
    --remove-venv) REMOVE_VENV=true ;;
    *) echo "Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

echo "==> Stopping WAF Regression Lab containers..."
if command -v docker >/dev/null 2>&1; then
  docker compose down -v --remove-orphans || true
fi

if [[ "$REMOVE_VENV" == "true" && -d ".venv" ]]; then
  echo "==> Removing .venv..."
  rm -rf .venv
fi

if [[ "$PURGE_DATA" == "true" ]]; then
  echo "==> Purging results, SQLite database, and audit logs..."
  rm -f results/run-*.json data/*.db lab/waf/logs/*.log
fi

echo "Uninstall complete."

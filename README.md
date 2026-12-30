# WAF Regression Test Lab (ModSecurity v3 + OWASP CRS)

An installable, local-only WAF regression lab for **ModSecurity v3** and the **OWASP Core Rule Set (CRS)**. It spins up `nginx + ModSecurity v3 + CRS` in front of a local test app, replays labeled attack and benign corpora (plus imported client HAR or access logs), maps every block to exact CRS rule IDs via JSON audit logs, tracks run history in SQLite, diffs configs and regressions in a dashboard, recommends scoped exclusions with written justifications, and enforces CI quality gates via CLI.

> **Scope & Safety:** Strictly for local testing (`127.0.0.1` / `localhost` / `::1`). The runner refuses remote hosts, and the local test app stubs (`/api/files`, `/api/tools/ping`, `/api/webhooks/preview`) never execute commands, read host files, or make outbound requests.

---

## Key Features

- **Docker WAF Lab:** `owasp/modsecurity-crs:nginx` (ModSecurity-nginx `v1.0.5`, `libmodsecurity3 v3.0.19`, OWASP CRS `v4.32.0`) in front of a FastAPI test app with configurable paranoia level (`1–4`), anomaly thresholds, `ALLOWED_METHODS`, and mounted exclusion files.
- **Labeled Corpora (`corpora/`):** `108` attack requests across **5 classes** (`sqli`, `xss`, `path_traversal`, `cmdi`, `ssrf`) + `82` realistic benign requests (including `22` deliberate false-positive probes).
- **Client Traffic Importers:** Import **HAR 1.2** exports (strips hop-by-hop headers, redacts auth/cookie headers by default, skips static assets) and **nginx/Apache Combined, Common, or JSON access logs**.
- **Deterministic Replay & Audit Parser:** Dual-path replay (direct app baseline vs WAF), warmup sampling, unique `X-Lab-Request-ID` header correlation for `100%` audit-log matching, non-blocking anomaly score estimation, and `avg`/`p50`/`p95`/`p99` overhead percentiles.
- **Web Dashboard (`http://127.0.0.1:8090`):** Zero CDN / zero Node build step. Four tabs: **Overview**, **Requests & Drill-down** (slide-over drawer), **Config Diff**, and **Suggested Exclusions**.
- **Exclusion Recommender:** Generates narrow, route-and-parameter-scoped `ctl:ruleRemoveTargetById` snippets with **True Positive (`TP`) overlap** counts, risk levels, and written justifications.
- **CI-Friendly CLI (`waf-lab`):** Exit `0` pass, `1` quality gate/regression failure, `2` runtime/config error; structured `--json` and `--json-logs` output.
- **Startup Diagnostics:** `waf-lab doctor` and automatic failure classification for port conflicts, ModSecurity/CRS rule syntax errors, audit log permissions, upstream failures, and Docker daemon issues.

---

## Prerequisites

- **Docker Desktop** (Windows/macOS) or **Docker Engine + Compose v2** (Linux) — running
- **Python 3.11+**
- Ports `8088` (WAF) and `8089` (test app) free on localhost (configurable in `.env`) — dashboard defaults to `8090`

---

## Install (One Command)

### Windows (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```
Pass `-StartLab` to build and start the Docker containers immediately.

### Linux / macOS (Bash)
```bash
chmod +x install.sh uninstall.sh
./install.sh
```
Pass `--start-lab` to build and start the Docker containers immediately.

Both installers verify Python/Docker, create `.venv`, install `waf-regression-lab` editable with the `waf-lab` CLI, copy `.env.example` → `.env`, ensure writable log/data directories, generate corpora if missing, and run `waf-lab doctor`.

---

## Configure (`.env` & Exclusion Rules)

Edit `.env` (copied from `.env.example`):

```dotenv
WAF_PORT=8088
APP_PORT=8089
WAF_IMAGE=owasp/modsecurity-crs:nginx
MODSEC_RULE_ENGINE=On
MODSEC_AUDIT_ENGINE=On
BLOCKING_PARANOIA=1
DETECTION_PARANOIA=1
ANOMALY_INBOUND=5
ANOMALY_OUTBOUND=4
ALLOWED_METHODS=GET HEAD POST PUT PATCH DELETE OPTIONS
```

Custom exclusion files mounted into the WAF container:
- `lab/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` (phase 1/2 `ctl:ruleRemoveTargetById` route+field exclusions)
- `lab/waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf` (configure-time `SecRuleUpdateTargetById` exclusions)
- Pre-built tuned profile: `lab/waf/rules/profiles/pl3-tuned.conf`

> **Important:** After editing an exclusion file on disk, reload ModSecurity with `waf-lab up --recreate` (nginx reads rule files at startup).

---

## Usage

Activate the CLI path (or prefix with `.\.venv\Scripts\waf-lab.exe` on Windows / `.venv/bin/waf-lab` on Linux/macOS):

```bash
# 1. Run pre-flight diagnostics
waf-lab doctor

# 2. Start the WAF lab stack (default PL=1)
waf-lab up --build

# 3. Replay the full 190-request regression corpus with CI gates
waf-lab run --corpus corpora/full-regression.jsonl --min-dr 0.90 --max-fpr 0.05 --strict-audit

# 4. Test a higher paranoia level and compare runs
waf-lab up --paranoia-level 3 --recreate
waf-lab run --corpus corpora/full-regression.jsonl --paranoia-level 3 --config-id crs-pl3-untuned
waf-lab diff --base <RUN_ID_PL1> --target <RUN_ID_PL3> --fail-on-regression

# 5. Print justified, scoped exclusion rules for false positives
waf-lab exclusions --run <RUN_ID_PL3>

# 6. Import client traffic samples (HAR or nginx/Apache access log)
waf-lab import har --input client-checkout.har --output corpora/client-har.jsonl --label benign
waf-lab import log --input access.log --output corpora/client-log.jsonl --label benign
waf-lab run --corpus corpora/client-har.jsonl --corpus corpora/attack-core.jsonl

# 7. Launch the web dashboard
waf-lab dashboard --port 8090
# Open http://127.0.0.1:8090

# 8. Stop the lab
waf-lab down
```

For machine-readable CI pipelines, add `--json` to `run`, `diff`, `exclusions`, or `doctor`, and `--json-logs` globally.

---

## PL1 → PL3 Tuning Summary (Live Benchmark)

Measured on `corpora/full-regression.jsonl` (`108` attacks, `82` benign, OWASP CRS `v4.32.0`, 2 warmup requests):

| Configuration | Detection Rate | False Positive Rate | Avg / P95 Overhead |
| :--- | :---: | :---: | :---: |
| **PL1 (default)** | `94.4%` (`102/108`) | `2.4%` (`2/82`) | `1.44` / `2.89 ms` |
| **PL2 (untuned)** | `99.1%` (`107/108`) | `24.4%` (`20/82`) | `1.95` / `3.85 ms` |
| **PL3 (untuned)** | **`100.0%` (`108/108`)** | `31.7%` (`26/82`) | `2.26` / `3.91 ms` |
| **PL3 (tuned exclusions)** | **`99.1%` (`107/108`)** | **`6.1%` (`5/82`)** | `2.35` / `4.21 ms` |

See [docs/tuning-pl1-to-pl3.md](docs/tuning-pl1-to-pl3.md) for the complete analysis, including the real `dict://` SSRF exclusion trade-off caught by regression testing!

---

## Running Tests

```bash
# Windows
.\.venv\Scripts\python.exe -m pytest -v

# Linux / macOS
.venv/bin/python -m pytest -v
```

---

## Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `port is already allocated` | `8088` or `8089` in use on host | Change `WAF_PORT` / `APP_PORT` in `.env` and run `waf-lab up` |
| `ALLOWED_METHODS` blocks `PUT`/`PATCH`/`DELETE` (rule `911100`) | Default CRS allows only `GET HEAD POST OPTIONS` | Verify `ALLOWED_METHODS` in `.env` and run `waf-lab up --recreate` |
| Every request hits rule `920350` | Targeting numeric IP (`127.0.0.1`) instead of hostname | Use `http://localhost:8088` (default in runner) |
| Edited exclusion file had no effect | Container wasn't restarted after host file edit | Run `waf-lab up --recreate` |
| `Permission denied` on `modsec_audit.log` (Linux) | Host folder not writable by container `nginx` user | Run `chmod -R 777 lab/waf/logs` and `waf-lab up --recreate` |
| `ModSecurity ... Rules error` | Syntax error or duplicate rule ID in custom `.conf` | Check `REQUEST-900` / `RESPONSE-999` rule IDs (use `100000+`) |
| Docker daemon unreachable | Docker Desktop/Engine stopped | Start Docker, then run `waf-lab doctor` |

---

## Uninstall

```powershell
# Windows (stop containers only; keep run history)
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
# Full clean removal
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -RemoveVenv -PurgeData
```

```bash
# Linux / macOS
./uninstall.sh
./uninstall.sh --remove-venv --purge-data
```

---

## Corporate Security & Hardening (`v1.1.0`)

- **Dashboard Auth & Headers:** Binding outside `127.0.0.1` fails closed unless `WAF_LAB_DASHBOARD_PASSWORD` is set (enables constant-time Basic Auth across all routes except minimal `/health`). Responses include strict `CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
- **PII / Secret Scrubbing:** `waf-lab import` recursively redacts passwords, secrets, API keys, JWTs, Bearer tokens, AWS keys, card numbers, session IDs, and non-example emails by default (`--no-redact-pii` opt-out).
- **Pinned Image Digest:** Default `WAF_IMAGE` is pinned to a verified SHA-256 digest in `docker-compose.yml` and `.env.example`.
- **Apache Engine Option:** Run `waf-lab up --engine apache` (uses `docker-compose.apache.yml`).
- **Audit Log Rotation & Concurrency:** Logs auto-rotate in place when exceeding `WAF_LAB_MAX_AUDIT_MB` (`25 MB` default, 3 backups). Use `--concurrency N` on `waf-lab run` for parallel replay testing.
- **CI Workflow:** Ready-to-use GitHub Actions workflow template in `ci/github-actions-ci.yml` (copy to `.github/workflows/ci.yml` to enable).
- **Clean Installs vs Review Demo:** The versioned release archive (`waf-regression-lab-v1.1.0.zip`) excludes `demo-results/`, `results/run-*.json`, `data/*.db`, and logs so fresh installs start with an empty dashboard. `demo-results/` is kept in this repo strictly for the hosted Render review dashboard (`render.yaml` + `Dockerfile.dashboard`).

## Documentation

- [docs/design.md](docs/design.md) — Architecture & data schemas
- [docs/hosting-guide.md](docs/hosting-guide.md) — Render & Linux VM HTTPS hosting guide
- [docs/corporate-readiness-report.md](docs/corporate-readiness-report.md) — `v1.1.0` security hardening report
- [docs/tuning-pl1-to-pl3.md](docs/tuning-pl1-to-pl3.md) — Full PL1 → PL3 tuned benchmark & trade-offs
- [docs/demo-video-script.md](docs/demo-video-script.md) — 5–8 minute demo walkthrough script
- [CHANGELOG.md](CHANGELOG.md) — Release history

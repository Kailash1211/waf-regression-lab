# WAF Regression Test Lab (`v1.3.0`)

An installable, local-only WAF regression lab for **ModSecurity v3** and the **OWASP Core Rule Set (CRS `v4.32.0`)**.

> **Important distinction:**
> - **Local installable WAF product** (`waf-regression-lab-v1.2.0.zip` / CLI): Runs live `nginx + ModSecurity v3 + CRS` (or Apache override) in Docker on your machine against a local test app, replays attack and benign corpora, parses JSON audit logs, persists immutable snapshots in SQLite, and starts with an **empty dashboard** (`results/` contains no prior run history).
> - **Render-hosted historical results dashboard** (`render.yaml` + `Dockerfile.dashboard`): Password-protected read-only web dashboard pre-loaded with the synthetic `demo-results/` benchmarks so reviewers can explore charts, request drill-downs, config diffs, and exclusion justifications in any browser without installing Docker. Render's free tier does **not** run live ModSecurity containers.

> **Scope & Safety:** Replay is strictly restricted to local targets (`127.0.0.1`, `localhost`, `::1`). Environment HTTP proxies are disabled (`trust_env=False`), final resolved request destinations are validated before sending, redirects are never followed, and all local test app stubs (`/api/files`, `/api/tools/ping`, `/api/webhooks/preview`) never execute commands, touch host files, or make outbound requests. Never send attack payloads to public or third-party sites.

---

## Corpus Sources & Limitations

- **Built-in attack corpus (`corpora/attack-core.jsonl`, `108` requests):** Representative canonical payloads adapted from public **OWASP CRS regression tests**, **PayloadsAllTheThings**, and **PortSwigger Web Security Academy** cheatsheets across 5 classes (`sqli`: 22, `xss`: 22, `path_traversal`: 22, `cmdi`: 22, `ssrf`: 20).
- **Built-in benign corpus (`corpora/benign-app.jsonl`, `82` requests):** Synthetic e-commerce/SaaS workload matching `lab/app/main.py`, including `22` deliberately FP-prone probes tagged `["fp-probe"]`.
- **Combined regression corpus (`corpora/full-regression.jsonl`, `190` requests):** Used for all benchmark runs below.
- **Known limitation of access log imports:** Ordinary nginx/Apache access logs record only method, URI/query, status, and optional headers (`Referer`/`User-Agent`). They **cannot reconstruct HTTP request bodies**, so imported `POST`/`PUT`/`PATCH` entries are flagged with `body_available: false` and explicit `import_warnings`. Use **HAR 1.2** exports when request bodies matter.
- **Other known limitations:**
  - Sequential replay (`--concurrency 1`, default) measures single-request overhead; use `--concurrency N` for throughput/parallel audit-correlation checks.
  - Apache override (`docker-compose.apache.yml`) config is validated with `docker compose config`, not yet benchmarked live against an Apache container.
  - Anomaly scores for non-blocking requests (where CRS does not emit rule `949110`/`959100`) are **estimated** from matched rule severity weights and explicitly labeled `estimated`.
  - GitHub Actions workflow (`.github/workflows/ci.yml`) requires the GitHub `workflow` OAuth scope when pushing.

---

## Prerequisites

- **Docker Desktop** (Windows/macOS) or **Docker Engine + Compose v2** (Linux) — running
- **Python 3.11+** (on Debian/Ubuntu, also install `python3-venv`: `sudo apt-get install -y python3-venv`)
- Local ports `8088` (WAF), `8089` (test app), and `8090` (dashboard) free on `127.0.0.1` (configurable in `.env`)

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

Both installers check every command for failures, verify Python `3.11+` and Docker CLI, create `.venv`, install the **tested pinned versions** from `requirements.txt` (`pip install -r requirements.txt && pip install -e . --no-deps`), verify packaged dashboard templates/static assets exist, initialize `.env`, create least-privilege folders (`chmod 750` on POSIX, **no** `chmod 777`), build corpora if missing, and run `waf-lab doctor`.

*(A clean UTF-8 pinned `requirements.txt` is also provided for environments that inspect or install directly.)*

---

## Configure (`.env` & Exclusion Rules)

Edit `.env` (copied from `.env.example`):

```dotenv
WAF_PORT=8088
APP_PORT=8089
WAF_IMAGE=owasp/modsecurity-crs@sha256:b30b113eb1a37c16055b200c0a8f107c2698ecca1c8fc9b249516db39b4c67e8
WAF_APACHE_IMAGE=owasp/modsecurity-crs:apache
MODSEC_RULE_ENGINE=On
MODSEC_AUDIT_ENGINE=On
BLOCKING_PARANOIA=1
DETECTION_PARANOIA=1
ANOMALY_INBOUND=5
ANOMALY_OUTBOUND=4
ALLOWED_METHODS=GET HEAD POST PUT PATCH DELETE OPTIONS

# Required when binding the dashboard outside 127.0.0.1
# WAF_LAB_DASHBOARD_USER=reviewer
# WAF_LAB_DASHBOARD_PASSWORD=change-me-strong-password

# Audit log rotation threshold (MB)
WAF_LAB_MAX_AUDIT_MB=25
```

Custom exclusion files mounted read-only into the WAF container:
- `lab/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`
- `lab/waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf`
- Reusable tuned profile: `lab/waf/rules/profiles/pl3-tuned.conf`

After editing any exclusion file, reload ModSecurity with **`waf-lab up --recreate`**. During `waf-lab run`, the lab inspects the running container (`docker inspect` + mounted rules) to record **actual effective settings**, hashes both exclusion files, flags any mismatch with host files or CLI flags, and computes `config_hash` over effective settings.

---

## Usage & CI Gates

Prefix commands with `.\.venv\Scripts\waf-lab.exe` (Windows) or `.venv/bin/waf-lab` (Linux/macOS):

```bash
# Pre-flight checks
waf-lab doctor

# Start the WAF lab (default PL=1)
waf-lab up --build

# Run regression corpus with strict CI quality gates
waf-lab run \
  --corpus corpora/full-regression.jsonl \
  --min-dr 0.90 \
  --max-fpr 0.05 \
  --strict-audit \
  --fail-on-config-mismatch

# Switch to PL3 with the tuned profile and compare against PL3 untuned
cp lab/waf/rules/profiles/pl3-tuned.conf lab/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
waf-lab up --paranoia-level 3 --recreate
waf-lab run --corpus corpora/full-regression.jsonl --paranoia-level 3 --config-id pl3-tuned --strict-audit --fail-on-config-mismatch

# Diff two runs (shows actual exclusion SHA-256 + unified diff!)
waf-lab diff --base <RUN_A> --target <RUN_B> --fail-on-regression

# Suggest scoped ModSecurity exclusions for false positives
waf-lab exclusions --run <RUN_ID>

# Import client traffic (preserves duplicate query params & order; redacts secrets/PII by default)
waf-lab import har --input client.har --output corpora/client-har.jsonl --corpus-name client-a
waf-lab import log --input access.log --output corpora/client-log.jsonl --corpus-name client-b

# Launch local dashboard (http://127.0.0.1:8090)
waf-lab dashboard --port 8090

# Stop lab
waf-lab down
```

**CI exit codes:** `0` = pass, `1` = quality gate / regression / error / inconclusive / malformed audit failure, `2` = runtime or config error. `ERROR` and `INCONCLUSIVE` requests are excluded from DR/FPR denominators and fail CI gates by default (use `--allow-inconclusive` only when explicitly desired).

**GitHub Actions workflow:** `.github/workflows/ci.yml` installs the package, verifies dashboard assets, validates all Compose configs, runs `pytest`, starts the WAF lab, executes regression CI gates, uploads run results, and tears down containers with `if: always()`.

---

## Verified PL1 → PL3 Benchmark Results (`v1.3.0`)

Live runs against `owasp/modsecurity-crs@sha256:b30b113e...` (`libmodsecurity3 3.0.19`, CRS `4.32.0`, `Verified=True`, `Errors=0`, `Inconclusive=0`, `190/190` audit log coverage) on `corpora/full-regression.jsonl`:

| Profile | Run ID | Rules | Config Hash | Excl. SHA-256 | Detection Rate | False Positive Rate | Avg / P95 Overhead |
| :--- | :--- | :---: | :--- | :--- | :---: | :---: | :---: |
| **PL1 (default)** | `20261230T152706Z-25ff2404` | `873` | `ed4780446acfe1e5` | `e3b0c44298fc1c14` | `94.4%` (`102/108`) | **`2.4%` (`2/82`)** | `1.33 / 2.64 ms` |
| **PL2 (untuned)** | `20261230T152730Z-8f2a0776` | `873` | `600cc3ad396b8b80` | `e3b0c44298fc1c14` | `99.1%` (`107/108`) | `24.4%` (`20/82`) | `2.19 / 4.00 ms` |
| **PL3 (untuned)** | `20261230T152753Z-c3b93541` | `873` | `1259ae9619570b9c` | `e3b0c44298fc1c14` | **`100.0%` (`108/108`)** | `31.7%` (`26/82`) | `2.27 / 4.22 ms` |
| **PL3 (tuned)** | `20261230T152922Z-1abf4887` | `880` | `49adcf498e53fc2f` | `dbfe67f75a296a6f` | **`100.0%` (`108/108`)** | **`6.1%` (`5/82`)** | `2.49 / 4.62 ms` |

Full details: [docs/tuning-pl1-to-pl3.md](docs/tuning-pl1-to-pl3.md).

---

## Running Tests

```powershell
# Windows
.\.venv\Scripts\python.exe -m pytest -v
```
```bash
# Linux / macOS
.venv/bin/python -m pytest -v
```

---

## Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `port is already allocated` | `8088`/`8089` in use on host | Update `WAF_PORT` / `APP_PORT` in `.env` and run `waf-lab up` |
| `Permission denied` on `modsec_audit.log` (Linux) | Host folder not writable by container `nginx` user | Run `sudo chown -R 101:"$(id -g)" lab/waf/logs && sudo chmod 2770 lab/waf/logs` and `waf-lab up --recreate` |
| `Host REQUEST-900 exclusion file differs from container copy` | Edited exclusion file without recreating WAF container | Run `waf-lab up --recreate` |
| `INCONCLUSIVE` outcome on HTTP `403` | App returned `403` or audit log entry missing | Check baseline status and confirm `MODSEC_AUDIT_ENGINE=On` |
| `Duplicate request ID` on replay | Two imported corpora share identical IDs | Re-import with distinct `--corpus-name` values |
| Dashboard refuses `0.0.0.0` bind | Auth required outside loopback | Set `WAF_LAB_DASHBOARD_PASSWORD` (and `WAF_LAB_DASHBOARD_USER`) |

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

## Documentation

- [docs/design.md](docs/design.md) — Architecture & data schemas
- [docs/tuning-pl1-to-pl3.md](docs/tuning-pl1-to-pl3.md) — Verified `v1.2.0` PL1 → PL3 tuning report
- [docs/hosting-guide.md](docs/hosting-guide.md) — Render historical dashboard & Linux VM HTTPS hosting
- [docs/corporate-readiness-report.md](docs/corporate-readiness-report.md) — `v1.1.0` security hardening notes
- [docs/demo-video-script.md](docs/demo-video-script.md) — 5–8 minute demo walkthrough script
- [CHANGELOG.md](CHANGELOG.md) — Release history

# Changelog

All notable changes to **WAF Regression Test Lab** are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [1.3.0] - 2026-12-30 (Independent QA Follow-Up Release)

### Fixed
- **Authoritative ModSecurity interruption detection (`audit_parser.py`):** Uses ModSecurity v3's native `transaction.is_interrupted` boolean when present (falling back strictly to explicit `949110`/`959100`/disruptive messages), so non-disruptive `CRITICAL` rule matches on app-generated `403`s stay `INCONCLUSIVE`, while custom `deny` rules (e.g. `100207`) are accurately classified as WAF blocks.
- **Baseline `5xx` classification (`replay.py`):** Direct app `5xx` responses are now classified `INCONCLUSIVE` (`baseline_5xx`) and excluded from DR/FPR denominators.
- **Exact outgoing duplicate query parameter ordering (`replay.py`):** Encodes `query_params` directly into the URL via `urlencode(..., doseq=False)` because `httpx`'s `params=` regroups duplicate keys (`id=1&sort=asc&id=2` → `id=1&id=2&sort=asc`).
- **Cookies, form-encoded passwords & audit-log redaction (`importers.py`, `replay.py`):** Redacts `Cookie`/`Set-Cookie` headers, `application/x-www-form-urlencoded` bodies, error strings, and sensitive ModSecurity `matched_data` / `message` values before persistence or export.
- **Strict loaded-config verification (`diagnostics.py`, `cli.py`, `models.py`, `analysis.py`):** Parses actual nginx startup logs (`blocking_paranoia_level`, `detection_paranoia_level`, anomaly thresholds, `loaded_rules_count`, `libmodsecurity3 version`), checks exclusion file `mtime` vs container `StartedAt`, and fails closed when `--fail-on-config-mismatch` sees unverified configs or warnings.
- **Pinned installs (`install.ps1`, `install.sh`, `Dockerfile.dashboard`):** Installs exact tested versions from `requirements.txt` followed by `pip install -e . --no-deps` (`--no-deps .` in Docker). Normalized shell scripts to pure LF.
- **Regression tests:** Added `tests/test_v13_regression_fixes.py` (`41/41` passing on Windows; `40/40` pre-final test run passing as non-root `uid=10001` on Linux `python:3.11-slim`).
- **Fresh `v1.3.0` strict benchmarks:** `PL1` (`873` rules), `PL2` (`873`), `PL3 untuned` (`873`), `PL3 tuned` (`880` rules, `100.0%` DR, `6.1%` FPR, `0` errors, `0` inconclusive, `190/190` audit coverage).

## [1.2.0] - 2026-12-30 (Senior QA & Engineering Review Release)

### Added
- **Effective live WAF config tracking (`diagnostics.py`, `cli.py`, `models.py`, `analysis.py`):**
  - Inspects running `waf-lab-proxy` container via `docker inspect` / `docker exec` to record actual `blocking_paranoia_level`, `detection_paranoia_level`, anomaly thresholds, rule/audit engine modes, `ALLOWED_METHODS`, image digest, CRS version (`ver:'OWASP_CRS/x.y.z'`), and mounted exclusion file contents + SHA-256 hashes.
  - Computes `config_hash` strictly over effective WAF behavior (excluding label/verification metadata).
  - Surfaces host-vs-container exclusion mismatches and adds `--fail-on-config-mismatch` / `--no-verify-container`.
  - Computes and displays unified line diffs for `REQUEST-900` and `RESPONSE-999` in `diff_runs()` and the Config Diff UI.
- **Explicit `ERROR` & `INCONCLUSIVE` outcomes (`replay.py`, `audit_parser.py`, `cli.py`):**
  - Correlates HTTP status with audit-log interruption evidence so timeouts, connection errors, upstream `5xx`, baseline errors, and app-generated `403`s are never misclassified as `TN` or `FP`.
  - Excludes `ERROR`/`INCONCLUSIVE` from DR, FPR, and latency denominators; adds `audit_coverage`, `estimated_score_count`, and `classification_reason`.
  - CI quality gates now fail closed on errors, inconclusive requests (unless `--allow-inconclusive`), zero denominators, and malformed audit lines.
  - Flags non-blocking fallback scores explicitly with `score_estimated=True`.
- **Improved HAR & access log imports (`importers.py`, `models.py`, `replay.py`):**
  - Preserves duplicate query parameters and exact ordering via `query_params`.
  - Deterministic content-hashed ID prefixes prevent collisions across corpora; `load_corpora()` rejects duplicate IDs.
  - Extended credential redaction (PEM private keys, GitHub/Slack/Stripe tokens, Basic Auth, URL userinfo, sensitive query keys).
  - Strict UTF-8 and HAR schema validation; explicit `body_available=False` and `import_warnings` on access logs.
- **Immutable request snapshots & SQLite migration (`storage.py`, `dashboard.py`):**
  - Stores sanitized `request_snapshot` with every `RequestResult` so historical drill-down remains intact even if corpora change or are deleted.
  - Idempotent schema migration adds new columns cleanly to existing `v1.0`/`v1.1` SQLite databases.
- **Rule-level & paranoia-level dashboard metrics:** Added `Rule-Level Metrics` table, `Paranoia-Level Breakdown`, `audit_coverage` + `estimated score` badges, `ERROR`/`INCONCLUSIVE` filter chips, `classification_reason`, `payload_source`, and unified exclusion diffs.
- **Security & isolation hardening:** Disabled environment HTTP proxies (`trust_env=False`), validated final resolved request destinations, rejected unsafe paths (`//`, `/@`), restricted imported corpus file permissions (`0o600` on POSIX), and replaced `chmod 777` with least-privilege `chmod 750` (`chown 101:101`).
- **GitHub Actions CI:** Activated `.github/workflows/ci.yml` covering asset verification, Compose validation (nginx/apache/prod), `pytest`, live WAF integration gates, result upload, and `if: always()` teardown.
- **Packaging & installers:** Converted `requirements.txt` to pinned clean UTF-8 (no BOM), added `Invoke-Checked` error checks to `install.ps1`, added packaged dashboard asset checks to both installers, and hardened `uninstall.ps1`.
- **Tests:** Expanded suite from `26` to **`34/34` passing tests**.
- **Fresh `v1.2.0` live benchmarks:** Re-ran `PL1`, `PL2`, `PL3 untuned`, and `PL3 tuned` with live container verification (`CRS=4.32.0`, `Verified=True`, `190/190` audit coverage, `0` errors, `0` inconclusive).

### Fixed
- Live CRS version parser matched a comment (`OWASP_CRS/3.1.0`) in `REQUEST-901-INITIALIZATION.conf` instead of `ver:'OWASP_CRS/4.32.0'`. Fixed and re-ran all 4 benchmarks cleanly.

## [1.1.0] - 2026-12-30 (Corporate Hardening Release)

### Added
- Optional constant-time Basic Auth and fail-closed non-loopback bind guard on dashboard, strict security headers (`CSP`, `nosniff`, `DENY`, `no-referrer`, `no-store`).
- Recursive PII/secret scrubbing on imports.
- Pinned CRS image digest, `docker-compose.apache.yml`, audit log rotation, pooled `--concurrency N` replay, and `pl3-tuned.conf` v2 positive `^https?://` scheme allowlist (`id:100207`).

## [1.0.0] - 2026-12-30 (Day 5 — Release)

### Added
- Initial PL1 → PL3 tuning report, `waf-lab up --recreate`, `README.md`, `CHANGELOG.md`, `docs/demo-video-script.md`, and clean-install verification.

## [0.4.0] - 2026-12-30 (Day 4 — Packaging & Tests)
- PEP 621 `pyproject.toml`, `waf-lab` CLI, cross-platform install/uninstall scripts, startup diagnostics, and `22` unit tests.

## [0.3.0] - 2026-12-30 (Day 3 — Metrics & Dashboard)
- SQLite storage, config diff engine, scoped exclusion recommender, and offline-capable dashboard.

## [0.2.0] - 2026-12-30 (Day 2 — Corpora & Runner)
- `190`-request labeled corpora, HAR/access log importers, warmup sampling, latency percentiles, and `ALLOWED_METHODS`.

## [0.1.0] - 2026-12-30 (Day 1 — Design & Lab)
- Design doc, Docker Compose WAF lab, JSON audit log parser, and 10-request smoke replay.

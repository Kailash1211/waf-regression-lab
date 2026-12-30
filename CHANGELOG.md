# Changelog

All notable changes to **WAF Regression Test Lab** are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [1.1.0] - 2026-12-30 (Corporate Hardening Release)

### Added
- **Dashboard auth & security headers:** Optional constant-time Basic Auth (`WAF_LAB_DASHBOARD_USER` / `WAF_LAB_DASHBOARD_PASSWORD`), fail-closed non-loopback bind guard, strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
- **Deep PII / secret scrubbing on imports:** Recursive redaction for passwords, secrets, API keys, JWTs, Bearer tokens, AWS keys, card numbers, session IDs, and non-example emails (enabled by default; `--no-redact-pii` opt-out).
- **Pinned container digest & Apache override:** Default `WAF_IMAGE` pinned to `owasp/modsecurity-crs@sha256:b30b113e...`; added `docker-compose.apache.yml` and `waf-lab up --engine apache|nginx`.
- **Audit log rotation & concurrent replay:** `rotate_audit_log()` (truncate-in-place with `.1`–`.3` backups, `--max-audit-mb`, default `25 MB`) and thread-local pooled `--concurrency N` replay (`190/190` deterministic audit correlation verified at `concurrency=4`).
- **CI/CD workflow template:** Added `.github/workflows/ci.yml` covering Compose validation, `pytest`, and WAF regression CI gates.
- **PL3 Tuned v2 SSRF fix:** Added positive `^https?://` scheme allowlist rule (`id:100207`) alongside `931130` exclusion on `/api/webhooks/preview`, restoring **`100.0%` detection (`108/108`)** at **`6.1%` FPR (`5/82`)**.
- Expanded test suite to **`26/26` passing tests** and verified `install.sh`/`uninstall.sh` syntax in WSL2 Ubuntu (`bash -n`).

## [1.0.0] - 2026-12-30 (Day 5 — Release)

### Added
- Live **PL1 → PL2 → PL3 → PL3 (Tuned)** benchmark on `corpora/full-regression.jsonl` (`190` requests) documented in `docs/tuning-pl1-to-pl3.md`.
- Reusable tuned exclusion profile at `lab/waf/rules/profiles/pl3-tuned.conf` reducing PL3 false positives from `31.7%` (`26/82`) to `6.1%` (`5/82`) while maintaining `99.1%` detection (`107/108`).
- `waf-lab up --recreate` flag to force nginx/ModSecurity rule reload after editing mounted exclusion files.
- Dashboard polish: streamlined Overview to essential KPIs, Top False-Positive Rules, and Run History; removed redundant config/trace/button clutter and fixed empty-state hint to reference `waf-lab run`.
- Full `README.md`, `CHANGELOG.md`, and `docs/demo-video-script.md`.
- Versioned release archive (`dist/waf-regression-lab-v1.0.0.zip`) verified via clean-directory install test.

## [0.4.0] - 2026-12-30 (Day 4 — Packaging & Tests)

### Added
- PEP 621 `pyproject.toml` with `waf-lab` CLI console entrypoint (`doctor`, `up`, `down`, `run`, `diff`, `exclusions`, `import`, `build-corpora`, `dashboard`).
- Cross-platform one-command scripts: `install.ps1`, `install.sh`, `uninstall.ps1`, `uninstall.sh`.
- Structured text and `--json-logs` logging plus `src/waf_lab/diagnostics.py` startup failure classifier.
- CI exit codes (`0` pass, `1` gate/regression failure, `2` runtime/config error) with `--min-dr`, `--max-fpr`, `--strict-audit`, and `--fail-on-regression`.
- Expanded `pytest` suite (`22/22` tests passing).

### Fixed
- Permission-denied failure log regex ordering in `diagnostics.py` to match real nginx `open() ".../modsec_audit.log" failed (13: Permission denied)` output.

## [0.3.0] - 2026-12-30 (Day 3 — Metrics & Dashboard)

### Added
- SQLite persistence (`data/waf_lab.db`) with idempotent JSON run importer (`src/waf_lab/storage.py`).
- Config diff, category delta, regression detector, and scoped rule-exclusion recommender with TP-overlap risk scoring (`src/waf_lab/analysis.py`).
- Offline-capable FastAPI + Jinja2 + inline SVG dashboard (`Overview`, `Requests & Drill-down` drawer, `Config Diff`, `Suggested Exclusions`).
- Live PL2 comparison run (`99.1%` DR, `24.4%` FPR).

## [0.2.0] - 2026-12-30 (Day 2 — Corpora & Runner)

### Added
- Deterministic corpus builder (`src/waf_lab/corpus_builder.py`) producing `108` labeled attacks (SQLi, XSS, path traversal, CMDi, SSRF) and `82` realistic benign requests (`22` FP probes).
- HAR 1.2 and Apache/nginx Combined/Common/JSON access log importers (`src/waf_lab/importers.py`) with static asset filtering and auth-header redaction.
- Upgraded local FastAPI test app (`v0.2.0`) with realistic SaaS/e-commerce routes.
- Runner warmup sampling, `p50`/`p95`/`p99` overhead percentiles, `top_fp_rules`, and `localhost` default target.

### Fixed
- Configured `ALLOWED_METHODS=GET HEAD POST PUT PATCH DELETE OPTIONS` to eliminate Day 1 `911100` REST-method false positives and `localhost` default to eliminate `920350` numeric-IP warnings.

## [0.1.0] - 2026-12-30 (Day 1 — Design & Lab)

### Added
- Architecture & data schema design (`docs/design.md`, `src/waf_lab/models.py`).
- Docker Compose lab stack (`owasp/modsecurity-crs:nginx` + FastAPI test app).
- ModSecurity v3 JSON audit log parser with `X-Lab-Request-ID` deterministic request correlation and non-blocking anomaly score estimation.
- 10-request smoke corpus replay and unit tests.

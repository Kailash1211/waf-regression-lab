# Corporate Hardening Report — WAF Regression Test Lab (`v1.1.0`)

**Date:** 2026-12-30  
**Release Artifact:** `dist/waf-regression-lab-v1.1.0.zip` (`54` files, `115,421` bytes)  
**SHA-256:** `3c7fb1d30c547e9edb1428b0bf55ce044d56c0916cc15dd94c9ba13d4dffc422`

- Dashboard auth & headers: optional constant-time Basic Auth, fail-closed non-loopback bind, strict `CSP`, `nosniff`, `DENY`, `no-referrer`, `no-store`.
- Deep PII/secret scrubbing on HAR & log imports (passwords, API keys, JWTs, Bearer tokens, AWS keys, card numbers, session IDs, non-example emails).
- Pinned CRS image digest in `docker-compose.yml` + `docker-compose.apache.yml` override (`waf-lab up --engine apache|nginx`).
- Audit log rotation (`WAF_LAB_MAX_AUDIT_MB`) + thread-local pooled concurrent replay (`--concurrency 4`: `190/190` matched in `11.04s`).
- `pl3-tuned.conf` v2 positive `^https?://` scheme allowlist (`id:100207`): **`100.0%` DR (`108/108`) & `6.1%` FPR (`5/82`)**.
- `.github/workflows/ci.yml` template + WSL2 Ubuntu `bash -n` verified (`exit=0`) + **`26/26` pytest passing** (`0.84s`).

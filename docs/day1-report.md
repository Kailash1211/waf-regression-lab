# Day 1 Report — WAF Regression Test Lab (ModSecurity v3 + OWASP CRS)

**Date:** 2026-12-30  
**Project Root:** `C:\Users\kaila\.gemini\antigravity\scratch\waf-regression-lab`  
**Status:** Complete — all Day 1 deliverables built, running, and verified.

## 1. Environment Check & Installed Dependencies

- OS: Windows 11 Home Single Language (64-bit, `10.0.26300`)
- Docker Engine: `29.7.2` (running) | Docker Compose: `v5.4.0`
- Python: `3.11.9` | Git: `2.55.0` | Node: `v24.20.0` | WSL2 Ubuntu
- Pulled images: `owasp/modsecurity-crs:nginx` (ModSecurity-nginx `v1.0.5`, `libmodsecurity3 v3.0.19`, OWASP CRS `v4.32.0`, `872` rules loaded) and `python:3.11-slim`
- Created `.venv` with `httpx==0.29.0`, `pydantic==2.14.4`, `pytest==9.2.0` (`requirements.txt` frozen)
- Bound lab to `127.0.0.1:8088` (WAF) and `127.0.0.1:8089` (App) because `8080` and `8000` were already in use.

## 2. Canonical Day 1 Replay (`results/run-20261230T073827Z-79013a31.json`)

- Config Hash: `050d56fd01f5a499` (`PL=1`, CRS `v4.32.0`, `ANOMALY_INBOUND=5`, `ANOMALY_OUTBOUND=4`)
- Audit Log Matched: **`10/10` (`0` malformed lines)**
- Detection Rate: **`100.0%` (`5/5`)** — SQLi (`942100/942190/942270/942360`), XSS (`941100/941110/941160/941390`), Path Traversal (`930100/930110/930120/932160`), CMDi (`930120/932160`), SSRF (`931100/934110`)
- False Positive Rate: **`20.0%` (`1/5`)** — `ben-profile-005` (`PUT /api/profile`) blocked with score `8` by `911100` (method `PUT` not allowed by default CRS policy, +5) + `920350` (numeric IP Host header `127.0.0.1`, +3)
- Latency: Baseline avg `2.67 ms` | WAF avg `6.41 ms` | Avg overhead `3.74 ms` (cold first request `+26.41 ms`; steady-state ~`1.2 ms`)
- Tests: `pytest -v` — `4 passed in 0.15s`

See `docs/design.md` for full schemas and architecture.

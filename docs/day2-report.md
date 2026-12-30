# Day 2 Report — Corpora, Importers & Full Replay Runner

**Date:** 2026-12-30  
**Status:** Complete — verified against live OWASP CRS `v4.32.0` (`PL=1`).

- Corpora generated: `corpora/attack-core.jsonl` (`108`: 22 SQLi, 22 XSS, 22 path traversal, 22 CMDi, 20 SSRF), `corpora/benign-app.jsonl` (`82`, including `22` FP probes), `corpora/full-regression.jsonl` (`190`).
- Importers verified: `sample-client.har` (`2/3` imported, auth headers redacted, static skipped) and `sample-nginx.log` (`3/4` imported, static skipped); both replayed end-to-end with 100% audit-log match.
- Full replay (`results/run-20261230T074822Z-0176c207.json`, config hash `aaccac3432c90c32`):
  - Audit match: **`190/190`** (`0` unmatched, `0` malformed)
  - Detection rate: **`94.4%` (`102/108`)** — path_traversal `100.0%`, xss `100.0%`, sqli `95.5%`, ssrf `90.0%`, cmdi `86.4%`
  - False positive rate: **`2.4%` (`2/82`)** — `ben-commen-070` (`942190`) and `ben-commen-073` (`932235`)
  - Missed attacks (`6` FNs): `atk-sqli-017`, `atk-cmdi-002`, `atk-cmdi-006`, `atk-cmdi-015`, `atk-ssrf-011`, `atk-ssrf-018`
  - Latency overhead (2 warmups): `avg=1.44 ms`, `p50=1.01 ms`, `p95=2.89 ms`, `p99=3.26 ms`
- Automated tests: `pytest -v` — **`9 passed in 0.26s`**.

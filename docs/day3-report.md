# Day 3 Report — Metrics, Persistence, Exclusion Recommender & Dashboard

**Date:** 2026-12-30  
**Live Dashboard:** `http://127.0.0.1:8090`  
**Status:** Complete — verified against real `PL=1` and `PL=2` runs.

- SQLite persistence (`data/waf_lab.db`) with idempotent JSON run import (`5` stored runs).
- Config diff & regression engine (`src/waf_lab/analysis.py`) + scoped ModSecurity rule-exclusion recommender with TP-overlap risk scoring and written justifications.
- Zero-CDN FastAPI + Jinja2 + inline SVG dashboard (`Overview`, `Requests & Drill-down` drawer, `Config Diff`, `Suggested Exclusions`).
- Live `PL=1` → `PL=2` comparison (`full-regression`, `190` requests):
  - Detection Rate: `94.4%` (`102/108`) → **`99.1%` (`107/108`)** (`+4.6%`, caught `atk-cmdi-002`, `atk-cmdi-006`, `atk-sqli-017`, `atk-ssrf-011`, `atk-ssrf-018`)
  - False Positive Rate: `2.4%` (`2/82`) → **`24.4%` (`20/82`)** (`+22.0%`, driven primarily by `931130` with 11 FPs)
  - Avg Overhead: `1.44 ms` → `1.95 ms` (`+0.51 ms`)
  - Suggested exclusions: `PL1 = 2` (both medium risk due to TP overlap), `PL2 = 28`
- Tests: `pytest -v` — **`11 passed in 0.72s`**.

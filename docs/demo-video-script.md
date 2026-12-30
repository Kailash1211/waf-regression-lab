# Demo Video Script (6–7 Minutes) — WAF Regression Test Lab

**Goal:** Show clean install, real WAF replay against ModSecurity v3 + OWASP CRS v4.32.0, HAR/log import, PL1 → PL3 tuning trade-offs in the dashboard, and CI regression gates.

---

## Segment 1 — The Problem & Architecture (0:00–0:45)
- **Show:** Title slide or `README.md` architecture section.
- **Say:** "Cehpoint tunes ModSecurity CRS by trial and error—too strict breaks checkout, too loose lets attacks pass. This lab puts nginx + ModSecurity v3 + OWASP CRS in front of a local test app, replays labeled attack and benign traffic, parses JSON audit logs by correlation ID, and tracks every config change in a dashboard."

## Segment 2 — One-Command Install & Doctor (0:45–1:45)
- **Run:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\install.ps1
  .\.venv\Scripts\waf-lab.exe doctor
  .\.venv\Scripts\waf-lab.exe up
  ```
- **Show:** All 16 checks `[OK]`, Docker containers healthy on `localhost:8088` (WAF) and `localhost:8089` (app).
- **Say:** "One script sets up the venv, `.env`, corpora, and runs `waf-lab doctor` to catch port conflicts, Docker issues, or syntax errors before startup."

## Segment 3 — Replay & Client Traffic Import (1:45–3:00)
- **Run:**
  ```powershell
  .\.venv\Scripts\waf-lab.exe import har --input corpora/fixtures/sample-client.har --output corpora/demo-har.jsonl
  .\.venv\Scripts\waf-lab.exe run --corpus corpora/full-regression.jsonl --min-dr 0.90 --max-fpr 0.05 --strict-audit
  ```
- **Show:** `190/190` audit-log match (`0` malformed), `94.4%` DR, `2.4%` FPR, `1.44 ms` avg overhead, `CI GATE PASSED`.
- **Say:** "Every request carries an `X-Lab-Request-ID` header so we deterministically join responses to ModSecurity JSON audit logs—including non-blocking near-miss rules. Auth headers in HAR files are redacted automatically."

## Segment 4 — Dashboard Walkthrough (3:00–4:45)
- **Run / Open:** `.\.venv\Scripts\waf-lab.exe dashboard` → `http://127.0.0.1:8090`
- **Click through:**
  1. **Overview:** KPI cards, Detection Rate by attack class SVG chart, latency percentiles, Run History.
  2. **Requests & Drill-down:** Click `FP` chip → click `ben-commen-070` → show detail drawer with matched rule `942190(ARGS:json.body)`, score `5`, and exact JSON payload.
  3. **Config Diff:** Compare **PL1** vs **PL3 (untuned)** → highlight DR `94.4% → 100.0%` vs FPR `2.4% → 31.7%` (auth logins 100% blocked by `932331`!). Then compare **PL3 (untuned)** vs **PL3 (tuned)** → FPR drops **`31.7% → 6.1%`** while DR stays **`99.1%`**, and point out the single caught SSRF regression (`atk-ssrf-018`)!
  4. **Suggested Exclusions:** Show scoped `ctl:ruleRemoveTargetById` snippet, risk badge, TP overlap count, and copy button.

## Segment 5 — CI Gate & Startup Error Handling (4:45–5:45)
- **Run:**
  ```powershell
  .\.venv\Scripts\waf-lab.exe diff --base <PL1_RUN_ID> --target <PL3_UNTUNED_ID> --fail-on-regression
  .\.venv\Scripts\waf-lab.exe --json-logs up --inbound-threshold 0
  ```
- **Show:** Clean exit code `1` on regression, exit code `2` with structured JSON error on invalid config.
- **Say:** "Teams can drop `waf-lab run` and `waf-lab diff --fail-on-regression` straight into CI so no CRS update silently breaks checkout or weakens detection."

## Segment 6 — Tests & Wrap-Up (5:45–6:30)
- **Run:** `.\.venv\Scripts\python.exe -m pytest -v`
- **Show:** `22/22` tests passing, clean repo structure, `CHANGELOG.md`, and `v1.0.0` release zip.
- **Say:** "All core logic—audit parsing, HAR/log import, metrics, config diff, exclusion suggestions, and failure diagnostics—is tested and packaged for clean-machine installs."

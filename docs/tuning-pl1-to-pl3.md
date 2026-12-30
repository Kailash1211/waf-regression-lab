# Paranoia Level Tuning Report: PL1 → PL2 → PL3 → PL3 (Tuned)

**Date:** 2026-12-30  
**Engine:** nginx + ModSecurity-nginx `v1.0.5` + `libmodsecurity3 v3.0.19` + OWASP CRS `v4.32.0`  
**Corpus:** `corpora/full-regression.jsonl` (`190` labeled requests: `108` attack, `82` benign including `22` FP probes)  
**Settings:** `ANOMALY_INBOUND=5`, `ANOMALY_OUTBOUND=4`, `ALLOWED_METHODS=GET HEAD POST PUT PATCH DELETE OPTIONS`, `2` warmup requests

---

## 1. Summary Comparison Matrix

| Profile | Run ID | Config Hash | Detection Rate | TP / FN | False Positive Rate | FP / TN | Avg / P50 / P95 / P99 Overhead | Audit Match |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **PL1 (default)** | `20261230T074822Z-0176c207` | `aaccac3432c90c32` | `94.4%` | `102 / 6` | **`2.4%`** | `2 / 80` | `1.44 / 1.01 / 2.89 / 3.26 ms` | `190/190` |
| **PL2 (untuned)** | `20261230T075251Z-030626e1` | `a402190374913c8c` | `99.1%` | `107 / 1` | `24.4%` | `20 / 62` | `1.95 / 1.52 / 3.85 / 4.87 ms` | `190/190` |
| **PL3 (untuned)** | `20261230T080018Z-270a879b` | `8d03708a0f9d2282` | **`100.0%`** | `108 / 0` | `31.7%` | `26 / 56` | `2.26 / 1.76 / 3.91 / 4.84 ms` | `190/190` |
| **PL3 (tuned v1)** | `20261230T080135Z-e28aa1c4` | `31dc55772b10044b` | `99.1%` | `107 / 1` | **`6.1%`** | `5 / 77` | `2.35 / 1.81 / 4.21 / 4.86 ms` | `190/190` |
| **PL3 (tuned v2 — scheme allowlist)** | `20261230T081748Z-af260d79` | `c392399f9e3db4ba` | **`100.0%`** | **`108 / 0`** | **`6.1%`** | `5 / 77` | `2.35 / 1.87 / 4.19 / 4.68 ms` | `190/190` |

> **Latency takeaway:** Escalating from PL1 to PL3 added less than **`+0.91 ms` average overhead** (`+1.32 ms` at p95) on the local test app. The true engineering cost of higher paranoia levels is **false positives**, not CPU latency.

---

## 2. Detection Rate by Attack Class

| Attack Class (n) | PL1 | PL2 | PL3 (untuned) | PL3 (tuned) |
| :--- | :---: | :---: | :---: | :---: |
| `sqli` (22) | `95.5%` | `100.0%` | `100.0%` | `100.0%` |
| `xss` (22) | `100.0%` | `100.0%` | `100.0%` | `100.0%` |
| `path_traversal` (22) | `100.0%` | `100.0%` | `100.0%` | `100.0%` |
| `cmdi` (22) | `86.4%` | `95.5%` | `100.0%` | `100.0%` |
| `ssrf` (20) | `90.0%` | `100.0%` | `100.0%` | **`95.0%`** *(1 regression)* |

### What higher paranoia levels caught
- **PL1 → PL2 (+5 caught):** `atk-sqli-017` (path SQLi), `atk-cmdi-002` (`&& id`), `atk-cmdi-006` (`` `id` ``), `atk-ssrf-011` (hex IP `0x7f000001`), `atk-ssrf-018` (`dict://` scheme).
- **PL2 → PL3 (+1 caught):** `atk-cmdi-015` (newline-separated command injection `127.0.0.1\nid`).

---

## 3. False Positive Rate by Benign Category

| Benign Category (n) | PL1 | PL2 | PL3 (untuned) | PL3 (tuned) |
| :--- | :---: | :---: | :---: | :---: |
| `auth` (5) | `0.0%` | `0.0%` | **`100.0%`** (`932331`!) | **`0.0%`** |
| `account` (6) | `0.0%` | `83.3%` | `83.3%` | **`0.0%`** |
| `analytics` (5) | `0.0%` | `100.0%` | `100.0%` | **`0.0%`** |
| `checkout` (8) | `0.0%` | `25.0%` | `25.0%` | **`0.0%`** |
| `comments` (8) | `25.0%` | `25.0%` | `37.5%` | **`0.0%`** |
| `webhooks` (1) | `0.0%` | `100.0%` | `100.0%` | **`0.0%`** |
| `search` (23) | `0.0%` | `21.7%` | `21.7%` | `21.7%` *(intentionally not exempted)* |
| All other benign (26) | `0.0%` | `0.0%` | `0.0%` | `0.0%` |

---

## 4. Two Key Real-World Lessons Caught by the Lab

### Lesson A: PL3 breaks 100% of strong passwords on login (`932331`)
Rule **`932331`** (`Unix shell history invocation`) fired on `StrongPassword!2026` (`!2`) inside `ARGS:json.password` on `/api/auth/login` with **`0` TP overlap** (`LOW RISK`). Scoping `ctl:ruleRemoveTargetById=932331;ARGS:json.password` on `/api/auth/login` immediately dropped login FPR from **`100%` → `0%`** with zero security loss.

### Lesson B: Regression testing caught a subtle SSRF exclusion regression!
To allow legitimate public HTTPS webhook URLs (`https://hooks.example.com/v1/orders`) at PL3, we added a scoped exclusion for **`931130`** (`Off-Domain Reference/Link`) on `ARGS:json.url` at `/api/webhooks/preview`. Re-running the full corpus **immediately revealed**:
- **`atk-ssrf-018`** (`dict://127.0.0.1:11211/stat`) slipped through (`ssrf` DR dropped `100.0%` → `95.0%`).
- **Resolved in `pl3-tuned.conf` v2 (run `20261230T081748Z-af260d79`):** Added explicit positive scheme allowlist rule `id:100207` (`!@rx ^https?://` on `ARGS:json.url` → `deny,status:403`). Re-running the full 190-request corpus achieved **`100.0%` detection (`108/108`) AND `6.1%` FPR (`5/82`)** (`0.0%` webhook FPR, `100.0%` SSRF DR).

### Lesson C: Why we intentionally left 5 `search` FPs alone
The 5 remaining FPs on `GET /api/search` (`select a monitor from catalog`, `1=1 ratio square display`, `keyboard & mouse combo -- wireless`, `width > 24 and height < 18`, `exec desk organizer`) are deliberately adversarial natural-language queries on the app's highest-risk input vector (`ARGS:q`). Broadly excluding SQLi/CMDi rules on `/api/search` would reopen real vulnerabilities.

---

## 5. Applied Tuned Profile

Saved at [`lab/waf/rules/profiles/pl3-tuned.conf`](../lab/waf/rules/profiles/pl3-tuned.conf) (`879` rules loaded cleanly vs `872` default). Covers **6 endpoints**:
1. `/api/auth/login` — `932331` on `ARGS:json.password`
2. `/api/analytics/event` — `931130`/`932190`/`932200` on `ARGS:json.referrer`, `942120` on `ARGS:json.properties.expr`, route-scoped `920230`/`942131`/`942134`
3. `/api/profile` — `931130`/`932190` on `ARGS:json.website`, SQL/prose rules on `ARGS:json.bio`, route-scoped `920272`/`942131`/`942134`
4. `/api/checkout` — `942431`/`942440`/`942460` on `ARGS:json.note`, `942440` on `ARGS:json.coupon` (keeping `942100` libinjection active!)
5. `/api/comments` — prose/markdown exclusions on `ARGS:json.body`, route-scoped `920272` (keeping `941xxx` XSS & `942100` SQLi active!)
6. `/api/webhooks/preview` — `931130` on `ARGS:json.url` *(see Lesson B caveat above)*

## 6. Recommendation for Cehpoint Client Deployments

- **Default starting point:** `PL=1` with `ALLOWED_METHODS` matched to the client's API verbs (`2.4%` FPR, `94.4%` DR).
- **High-security APIs / staged rollout:** Enable `PL=2` or `PL=3` in `DetectionOnly` mode against **imported client HAR/log samples**, review top FP rules in the dashboard, apply scoped `REQUEST-900` exclusions, and **re-run the attack corpus** to verify zero unexpected regressions (`waf-lab diff --fail-on-regression`) before flipping to blocking mode.

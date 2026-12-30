# Paranoia Level Tuning Report (`v1.3.0`): PL1 → PL2 → PL3 → PL3 (Tuned)

**Date:** 2026-12-30  
**Engine:** nginx + ModSecurity-nginx `v1.0.5` + `libmodsecurity3 v3.0.19` + OWASP CRS `v4.32.0` (`owasp/modsecurity-crs@sha256:b30b113eb1a37c16055b200c0a8f107c2698ecca1c8fc9b249516db39b4c67e8`)  
**Corpus:** `corpora/full-regression.jsonl` (`190` labeled requests: `108` attack, `82` benign including `22` FP probes)  
**Verification:** All 4 runs recorded with `verified_against_container=True`, startup log loaded-rule verification (`873` default / `880` tuned), `--strict-audit`, `--fail-on-config-mismatch`, `errors_count=0`, `inconclusive_count=0`, and `190/190` (`100.0%`) audit-log coverage.

---

## 1. Summary Comparison Matrix (Verified Live Runs)

| Profile | Run ID | Rules | Config Hash | Excl. SHA-256 (`REQUEST-900`) | Detection Rate | False Positive Rate | Est. Scores | Avg / P50 / P95 / P99 Overhead |
| :--- | :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: |
| **PL1 (default)** | `20261230T152706Z-25ff2404` | `873` | `ed4780446acfe1e5` | `e3b0c44298fc1c14` *(none)* | `94.4%` (`102/108`) | **`2.4%` (`2/82`)** | `0` | `1.33 / 0.95 / 2.64 / 2.96 ms` |
| **PL2 (untuned)** | `20261230T152730Z-8f2a0776` | `873` | `600cc3ad396b8b80` | `e3b0c44298fc1c14` *(none)* | `99.1%` (`107/108`) | `24.4%` (`20/82`) | `0` | `2.19 / 1.91 / 4.00 / 4.61 ms` |
| **PL3 (untuned)** | `20261230T152753Z-c3b93541` | `873` | `1259ae9619570b9c` | `e3b0c44298fc1c14` *(none)* | **`100.0%` (`108/108`)** | `31.7%` (`26/82`) | `1` | `2.27 / 1.90 / 4.22 / 5.13 ms` |
| **PL3 (tuned)** | `20261230T152922Z-1abf4887` | `880` | `49adcf498e53fc2f` | `dbfe67f75a296a6f` *(`pl3-tuned.conf`)* | **`100.0%` (`108/108`)** | **`6.1%` (`5/82`)** | `1` | `2.49 / 2.20 / 4.62 / 5.07 ms` |

---

## 2. Detection Rate by Attack Class

| Attack Class (n) | PL1 | PL2 | PL3 (untuned) | PL3 (tuned) |
| :--- | :---: | :---: | :---: | :---: |
| `sqli` (22) | `95.5%` | `100.0%` | `100.0%` | `100.0%` |
| `xss` (22) | `100.0%` | `100.0%` | `100.0%` | `100.0%` |
| `path_traversal` (22) | `100.0%` | `100.0%` | `100.0%` | `100.0%` |
| `cmdi` (22) | `86.4%` | `95.5%` | `100.0%` | `100.0%` |
| `ssrf` (20) | `90.0%` | `100.0%` | `100.0%` | **`100.0%`** *(rule `100207` active)* |

## 3. False Positive Rate by Benign Category

| Benign Category (n) | PL1 | PL2 | PL3 (untuned) | PL3 (tuned) |
| :--- | :---: | :---: | :---: | :---: |
| `auth` (5) | `0.0%` | `0.0%` | **`100.0%`** (`932331`) | **`0.0%`** |
| `account` (6) | `0.0%` | `83.3%` | `83.3%` | **`0.0%`** |
| `analytics` (5) | `0.0%` | `100.0%` | `100.0%` | **`0.0%`** |
| `checkout` (8) | `0.0%` | `25.0%` | `25.0%` | **`0.0%`** |
| `comments` (8) | `25.0%` | `25.0%` | `37.5%` | **`0.0%`** |
| `webhooks` (1) | `0.0%` | `100.0%` | `100.0%` | **`0.0%`** |
| `search` (23) | `0.0%` | `21.7%` | `21.7%` | `21.7%` *(intentionally not exempted)* |
| All other benign (26) | `0.0%` | `0.0%` | `0.0%` | `0.0%` |

## 4. Paranoia-Level Rule Telemetry (`v1.2.0` PL3 Tuned Run)

| Rule Tag PL | Total Matches | TP Requests | FP Requests |
| :--- | :---: | :---: | :---: |
| `PL1` | `272` | `100` | **`0`** |
| `PL2` | `208` | `77` | `5` |
| `PL3` | `81` | `52` | `1` |
| `untagged` | `12` | `10` | `1` |

## 5. Effective Exclusion Diff (`PL3 untuned` → `PL3 tuned`)

Comparing `20261230T145904Z-2a6e6740` → `20261230T145928Z-9c7d5e2a` now displays:
- `exclusions_before_crs_sha256`: `e3b0c44298fc1c14` → `dbfe67f75a296a6f`
- `exclusions_before_crs`: empty → active rule IDs (`100201`–`100207`) and excluded CRS IDs
- **54-line unified diff** showing exact `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` changes (including positive `^https?://` scheme allowlist rule `100207` that closed the earlier `dict://` SSRF regression!)
- Zero attack regressions (`0` newly missed) and **`21` resolved false positives (`31.7% → 6.1%`)**.

*(Full profile stored at `lab/waf/rules/profiles/pl3-tuned.conf`.)*

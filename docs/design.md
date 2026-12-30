# Day 1 Architecture & Data Design — WAF Regression Test Lab

## 1. Purpose & Scope

Cehpoint deploys ModSecurity v3 with the OWASP Core Rule Set (CRS) in front of client web applications. This lab makes WAF tuning measurable and repeatable: every change in paranoia level, anomaly threshold, or rule exclusion can be replayed against a labeled corpus of attack and benign traffic, producing comparable metrics and rule-level evidence.

**Out of scope:** testing live sites or third-party WAFs, writing new detection engines, commercial WAF products. All replay targets are restricted to local lab hosts (`127.0.0.1` / `localhost` / Docker internal services).

## 2. Lab Topology (Day 1)

```mermaid
flowchart LR
    Runner["Python Replay Runner\n(src/waf_lab/replay.py)"]
    WAF["nginx + ModSecurity v3\n+ OWASP CRS\n(127.0.0.1:8088)"]
    App["Local Test App\nFastAPI Shop/Account\n(127.0.0.1:8089)"]
    AuditLog["ModSecurity JSON Audit Log\n(lab/waf/logs/modsec_audit.log)"]
    Parser["Audit Log Parser\n(src/waf_lab/audit_parser.py)"]
    Results["Run Artifact\n(results/run-*.json)"]

    Runner -- "Direct baseline\n(no WAF)" --> App
    Runner -- "X-Lab-Request-ID\n(via WAF)" --> WAF
    WAF -- "Proxy pass\n(allowed requests)" --> App
    WAF -. "Writes JSON lines" .-> AuditLog
    AuditLog --> Parser
    Runner --> Results
    Parser --> Results
```

### Why dual-path replay (Direct + WAF)?
- **Baseline latency**: measures the test app directly without ModSecurity inspection.
- **WAF latency**: measures the exact same request passing through nginx + ModSecurity + CRS.
- **Overhead**: `waf_latency_ms - baseline_latency_ms` isolates the inspection cost.
- **Deterministic correlation**: every request through the WAF carries a unique `X-Lab-Request-ID` header, which ModSecurity preserves in the audit log's request headers (`transaction.request.headers`), allowing 1:1 matching between corpus requests and triggered rules.

### Why `SecAuditEngine On` inside the lab?
Production deployments usually use `RelevantOnly` to save disk. Inside the lab we set `MODSEC_AUDIT_ENGINE=On` so that even *allowed* requests with non-blocking rule hits (e.g., anomaly score 3 < blocking threshold 5) appear in the audit log. That makes near-miss false positives and paranoia-level tuning visible.

## 3. Core Data Models

### 3.1 Corpora (`CorpusRequest`)
Each corpus file is UTF-8 JSON Lines (`.jsonl`), one labeled HTTP request per line.

| Field | Type | Description |
| :--- | :--- | :--- |
| `id` | `string` | Stable identifier inside the corpus (e.g., `atk-sqli-001`, `ben-search-002`) |
| `corpus` | `string` | Corpus name (e.g., `day1-smoke`, `crs-regression-v1`, `client-har-import`) |
| `label` | `attack \| benign` | Ground-truth classification |
| `category` | `string` | `sqli`, `xss`, `path_traversal`, `cmdi`, `ssrf`, `search`, `checkout`, `account`, `health`, `custom` |
| `method` | `string` | HTTP verb (`GET`, `POST`, `PUT`, etc.) |
| `path` | `string` | Request path (e.g., `/api/search`) |
| `query` | `dict[str, str]` | Query string parameters |
| `headers` | `dict[str, str]` | Custom request headers |
| `body` | `str \| dict \| null` | Raw string or JSON body |
| `content_type` | `string \| null` | Optional explicit `Content-Type` header |
| `expected_app_status` | `int` | Expected status when hitting the app directly |
| `source` | `string` | Origin (`day1-synthetic`, `public-list:<name>`, `har-import:<file>`) |
| `tags` | `list[str]` | Free-form metadata tags (e.g., `["fp-prone", "json"]`) |
| `notes` | `string` | Human-readable rationale |

### 3.2 Configurations (`WafConfig`)
Snapshots the exact WAF configuration used for a run so Day 3 config diffs are exact and reproducible.

| Field | Type | Description |
| :--- | :--- | :--- |
| `config_id` | `string` | Friendly ID (e.g., `crs-pl1-default`) |
| `engine` | `string` | `nginx-modsecurity-v3` (or `apache-modsecurity-v3`) |
| `waf_image` | `string` | Container image reference (e.g., `owasp/modsecurity-crs:nginx`) |
| `crs_version` | `string` | OWASP CRS version reported by the image/headers |
| `blocking_paranoia_level` | `int (1–4)` | CRS `tx.blocking_paranoia_level` |
| `detection_paranoia_level` | `int (1–4)` | CRS `tx.detection_paranoia_level` |
| `inbound_anomaly_threshold` | `int` | Inbound anomaly score required to block (default `5`) |
| `outbound_anomaly_threshold` | `int` | Outbound anomaly score required to block (default `4`) |
| `rule_engine` | `string` | `On`, `DetectionOnly`, or `Off` |
| `audit_engine` | `string` | `On` or `RelevantOnly` |
| `exclusions_before_crs` | `list[str]` | Rule IDs / snippet contents from `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` |
| `exclusions_after_crs` | `list[str]` | Rule IDs / snippet contents from `RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf` |
| `config_hash` | `string` | First 16 hex chars of SHA-256 over canonical config fields |

### 3.3 Runs (`RunRecord`)
Represents one execution of a corpus against a `WafConfig`.

| Field | Type | Description |
| :--- | :--- | :--- |
| `run_id` | `string` | Unique run identifier (UTC timestamp + short ID) |
| `started_at` / `finished_at` | `datetime` | ISO-8601 UTC timestamps |
| `corpus_name` | `string` | Corpus replayed |
| `config` | `WafConfig` | Full immutable config snapshot |
| `target_waf_url` | `string` | Local WAF URL (`http://127.0.0.1:8088`) |
| `target_app_url` | `string` | Local test app URL (`http://127.0.0.1:8089`) |
| `summary` | `RunSummary` | Aggregated counts, detection rate, FP rate, latency stats, top FP rules |
| `results` | `list[RequestResult]` | Per-request execution and audit log mapping |

### 3.4 Results (`RequestResult` & `RuleMatch`)
Each replayed request produces one `RequestResult` linked to zero or more `RuleMatch` records parsed from the ModSecurity audit log.

- **Classification (`outcome`)**:
  - `label == attack` and `blocked == true` → **`TP`** (True Positive — attack caught)
  - `label == attack` and `blocked == false` → **`FN`** (False Negative — attack missed)
  - `label == benign` and `blocked == true` → **`FP`** (False Positive — legitimate request blocked)
  - `label == benign` and `blocked == false` → **`TN`** (True Negative — legitimate request allowed)
- **Blocked heuristic**: `waf_status in {403, 406}` (or audit log contains an interrupting rule such as CRS inbound blocking rule `949110` / outbound `959100`). Note: checking both HTTP status and interrupting rule prevents misclassifying an app-level `400/404` as a WAF block.
- **`RuleMatch`**:
  - `rule_id`, `message`, `severity`, `paranoia_level` (derived from CRS tags like `paranoia-level/1`), `matched_data`, `variable` (extracted from message details), `tags`, `file`, `line`.

## 4. Storage Plan (Day 1 → Day 3)

- **Day 1:** Immutable JSON artifacts written to `results/<run_id>.json` for easy inspection and diffing.
- **Day 3:** SQLite database (`data/waf_lab.db`) storing normalized tables: `runs`, `configs`, `corpora_requests`, `request_results`, and `rule_matches`, indexed by `run_id`, `config_hash`, `rule_id`, and `outcome` for fast dashboard history queries and config diffs.

## 5. Planned 5-Day Progression

- **Day 1 (Today):** Design schemas, stand up nginx + ModSecurity v3 + CRS + local FastAPI test app, replay 10 labeled smoke requests, parse JSON audit log, verify rule mapping.
- **Day 2:** Expand attack corpus (SQLi, XSS, path traversal, CMDi, SSRF) from public lists + realistic benign workload; add HAR and access-log importers.
- **Day 3:** Metrics engine (per-class DR, FP rate, top FP rules, p50/p95/p99 latency overhead), exclusion recommender with written justification, SQLite history, dashboard with config diff & per-request drill-down.
- **Day 4:** One-command install, CI-friendly CLI with exit thresholds, WAF startup failure diagnostics, expanded automated tests.
- **Day 5:** PL1 → PL3 tuning benchmark & trade-off report, README, CHANGELOG, clean-machine install verification, versioned release zip.

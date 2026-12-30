from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .models import RunRecord

DEFAULT_DB_PATH = Path("data/waf_lab.db")


class LabStorage:
    """SQLite persistence for WAF regression runs, configs, and per-request results."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    corpus_name TEXT NOT NULL,
                    config_id TEXT NOT NULL,
                    config_hash TEXT NOT NULL,
                    blocking_pl INTEGER NOT NULL,
                    detection_pl INTEGER NOT NULL,
                    crs_version TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    target_waf_url TEXT NOT NULL,
                    target_app_url TEXT NOT NULL,
                    total_requests INTEGER NOT NULL,
                    detection_rate REAL,
                    false_positive_rate REAL,
                    avg_overhead_ms REAL,
                    p95_overhead_ms REAL
                );

                CREATE INDEX IF NOT EXISTS idx_runs_started_at ON runs (started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_runs_config_hash ON runs (config_hash);

                CREATE TABLE IF NOT EXISTS request_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL REFERENCES runs (run_id) ON DELETE CASCADE,
                    request_id TEXT NOT NULL,
                    lab_trace_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    category TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    baseline_status INTEGER,
                    baseline_latency_ms REAL,
                    waf_status INTEGER,
                    waf_latency_ms REAL,
                    latency_overhead_ms REAL,
                    blocked INTEGER NOT NULL,
                    outcome TEXT NOT NULL,
                    classification_reason TEXT NOT NULL DEFAULT '',
                    error TEXT,
                    audit_transaction_id TEXT,
                    inbound_anomaly_score INTEGER NOT NULL DEFAULT 0,
                    outbound_anomaly_score INTEGER NOT NULL DEFAULT 0,
                    score_estimated INTEGER NOT NULL DEFAULT 0,
                    matched_rules_json TEXT NOT NULL,
                    request_snapshot_json TEXT,
                    UNIQUE (run_id, request_id)
                );

                CREATE INDEX IF NOT EXISTS idx_req_run_outcome ON request_results (run_id, outcome);
                CREATE INDEX IF NOT EXISTS idx_req_run_category ON request_results (run_id, category);
                """
            )
            self._migrate_schema(conn)

    @staticmethod
    def _migrate_schema(conn: sqlite3.Connection) -> None:
        """Idempotently migrate older v1.0/v1.1 databases without losing stored runs."""
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(request_results)").fetchall()}
        migrations = [
            ("classification_reason", "ALTER TABLE request_results ADD COLUMN classification_reason TEXT NOT NULL DEFAULT ''"),
            ("score_estimated", "ALTER TABLE request_results ADD COLUMN score_estimated INTEGER NOT NULL DEFAULT 0"),
            ("request_snapshot_json", "ALTER TABLE request_results ADD COLUMN request_snapshot_json TEXT"),
        ]
        for col_name, ddl in migrations:
            if col_name not in cols:
                conn.execute(ddl)

    def save_run(self, record: RunRecord, *, overwrite: bool = False) -> bool:
        """Persist a RunRecord. Returns True if inserted (or overwritten), False if skipped."""
        cfg = record.config
        s = record.summary
        with self._connect() as conn:
            exists = conn.execute("SELECT 1 FROM runs WHERE run_id = ?", (record.run_id,)).fetchone()
            if exists and not overwrite:
                return False
            if exists and overwrite:
                conn.execute("DELETE FROM runs WHERE run_id = ?", (record.run_id,))

            conn.execute(
                """
                INSERT INTO runs (
                    run_id, started_at, finished_at, corpus_name, config_id, config_hash,
                    blocking_pl, detection_pl, crs_version, config_json, summary_json,
                    target_waf_url, target_app_url, total_requests, detection_rate,
                    false_positive_rate, avg_overhead_ms, p95_overhead_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.run_id,
                    record.started_at.isoformat(),
                    record.finished_at.isoformat(),
                    record.corpus_name,
                    str(cfg.get("config_id", "")),
                    str(cfg.get("config_hash", "")),
                    int(cfg.get("blocking_paranoia_level", 1)),
                    int(cfg.get("detection_paranoia_level", 1)),
                    str(cfg.get("crs_version", "unknown")),
                    json.dumps(cfg),
                    s.model_dump_json(),
                    record.target_waf_url,
                    record.target_app_url,
                    s.total_requests,
                    s.detection_rate,
                    s.false_positive_rate,
                    s.avg_overhead_ms,
                    s.p95_overhead_ms,
                ),
            )

            conn.executemany(
                """
                INSERT INTO request_results (
                    run_id, request_id, lab_trace_id, label, category, method, path,
                    baseline_status, baseline_latency_ms, waf_status, waf_latency_ms,
                    latency_overhead_ms, blocked, outcome, classification_reason, error,
                    audit_transaction_id, inbound_anomaly_score, outbound_anomaly_score,
                    score_estimated, matched_rules_json, request_snapshot_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        record.run_id,
                        r.request_id,
                        r.lab_trace_id,
                        r.label,
                        r.category,
                        r.method,
                        r.path,
                        r.baseline_status,
                        r.baseline_latency_ms,
                        r.waf_status,
                        r.waf_latency_ms,
                        r.latency_overhead_ms,
                        1 if r.blocked else 0,
                        r.outcome,
                        r.classification_reason,
                        r.error,
                        r.audit_transaction_id,
                        r.inbound_anomaly_score,
                        r.outbound_anomaly_score,
                        1 if r.score_estimated else 0,
                        json.dumps([m.model_dump(mode="json") for m in r.matched_rules]),
                        json.dumps(r.request_snapshot) if r.request_snapshot is not None else None,
                    )
                    for r in record.results
                ],
            )
            return True

    def import_run_file(self, path: str | Path, *, overwrite: bool = False) -> bool:
        raw = Path(path).read_text(encoding="utf-8")
        record = RunRecord.model_validate_json(raw)
        return self.save_run(record, overwrite=overwrite)

    def import_results_dir(self, results_dir: str | Path = "results") -> dict[str, int]:
        directory = Path(results_dir)
        stats = {"scanned": 0, "imported": 0, "skipped": 0, "errors": 0}
        if not directory.exists():
            return stats
        for file_path in sorted(directory.glob("run-*.json")):
            stats["scanned"] += 1
            try:
                inserted = self.import_run_file(file_path)
                if inserted:
                    stats["imported"] += 1
                else:
                    stats["skipped"] += 1
            except Exception:
                stats["errors"] += 1
        return stats

    def list_runs(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, started_at, finished_at, corpus_name, config_id, config_hash,
                       blocking_pl, detection_pl, crs_version, total_requests,
                       detection_rate, false_positive_rate, avg_overhead_ms, p95_overhead_ms,
                       summary_json
                FROM runs
                ORDER BY started_at DESC
                """
            ).fetchall()
        runs: list[dict[str, Any]] = []
        for row in rows:
            summary = json.loads(row["summary_json"])
            runs.append(
                {
                    "run_id": row["run_id"],
                    "started_at": row["started_at"],
                    "finished_at": row["finished_at"],
                    "corpus_name": row["corpus_name"],
                    "config_id": row["config_id"],
                    "config_hash": row["config_hash"],
                    "blocking_pl": row["blocking_pl"],
                    "detection_pl": row["detection_pl"],
                    "crs_version": row["crs_version"],
                    "total_requests": row["total_requests"],
                    "attacks_total": summary.get("attacks_total", 0),
                    "benign_total": summary.get("benign_total", 0),
                    "true_positives": summary.get("true_positives", 0),
                    "false_negatives": summary.get("false_negatives", 0),
                    "false_positives": summary.get("false_positives", 0),
                    "true_negatives": summary.get("true_negatives", 0),
                    "errors_count": summary.get("errors_count", 0),
                    "inconclusive_count": summary.get("inconclusive_count", 0),
                    "audit_coverage": summary.get("audit_coverage"),
                    "estimated_score_count": summary.get("estimated_score_count", 0),
                    "detection_rate": row["detection_rate"],
                    "false_positive_rate": row["false_positive_rate"],
                    "avg_overhead_ms": row["avg_overhead_ms"],
                    "p95_overhead_ms": row["p95_overhead_ms"],
                }
            )
        return runs

    def get_run(self, run_id: str, *, include_results: bool = True) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if not row:
                return None
            payload: dict[str, Any] = {
                "run_id": row["run_id"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "corpus_name": row["corpus_name"],
                "target_waf_url": row["target_waf_url"],
                "target_app_url": row["target_app_url"],
                "config": json.loads(row["config_json"]),
                "summary": json.loads(row["summary_json"]),
            }
            if include_results:
                payload["results"] = self._fetch_results(conn, run_id)
            return payload

    def get_results(
        self,
        run_id: str,
        *,
        outcome: str | None = None,
        category: str | None = None,
        rule_id: str | None = None,
        query: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            items = self._fetch_results(conn, run_id, outcome=outcome, category=category)

        if rule_id:
            rid = rule_id.strip()
            items = [
                item for item in items
                if any(m.get("rule_id") == rid for m in item["matched_rules"])
            ]
        if query:
            needle = query.strip().lower()
            items = [
                item for item in items
                if needle in item["request_id"].lower()
                or needle in item["path"].lower()
                or needle in item["category"].lower()
                or needle in item["method"].lower()
                or any(
                    needle in str(m.get("rule_id", "")).lower()
                    or needle in str(m.get("message", "")).lower()
                    or needle in str(m.get("variable", "")).lower()
                    for m in item["matched_rules"]
                )
            ]
        return items

    def get_single_result(self, run_id: str, request_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM request_results WHERE run_id = ? AND request_id = ?",
                (run_id, request_id),
            ).fetchone()
            return self._row_to_result(row) if row else None

    def _fetch_results(
        self,
        conn: sqlite3.Connection,
        run_id: str,
        *,
        outcome: str | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM request_results WHERE run_id = ?"
        params: list[Any] = [run_id]
        if outcome and outcome.upper() in {"TP", "FN", "FP", "TN", "ERROR", "INCONCLUSIVE"}:
            sql += " AND outcome = ?"
            params.append(outcome.upper())
        if category:
            sql += " AND category = ?"
            params.append(category)
        sql += " ORDER BY id ASC"
        rows = conn.execute(sql, params).fetchall()
        return [self._row_to_result(r) for r in rows]

    @staticmethod
    def _row_to_result(row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())
        raw_snapshot = row["request_snapshot_json"] if "request_snapshot_json" in keys else None
        return {
            "request_id": row["request_id"],
            "lab_trace_id": row["lab_trace_id"],
            "label": row["label"],
            "category": row["category"],
            "method": row["method"],
            "path": row["path"],
            "baseline_status": row["baseline_status"],
            "baseline_latency_ms": row["baseline_latency_ms"],
            "waf_status": row["waf_status"],
            "waf_latency_ms": row["waf_latency_ms"],
            "latency_overhead_ms": row["latency_overhead_ms"],
            "blocked": bool(row["blocked"]),
            "outcome": row["outcome"],
            "classification_reason": row["classification_reason"] if "classification_reason" in keys else "",
            "error": row["error"],
            "audit_transaction_id": row["audit_transaction_id"],
            "inbound_anomaly_score": row["inbound_anomaly_score"],
            "outbound_anomaly_score": row["outbound_anomaly_score"],
            "score_estimated": bool(row["score_estimated"]) if "score_estimated" in keys else False,
            "matched_rules": json.loads(row["matched_rules_json"]),
            "request_snapshot": json.loads(raw_snapshot) if raw_snapshot else None,
        }

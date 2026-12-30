from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.analysis import diff_runs
from waf_lab.audit_parser import parse_audit_entry
from waf_lab.cli import EXIT_GATE_FAIL, main as cli_main
from waf_lab.dashboard import create_app
from waf_lab.diagnostics import read_exclusion_file_snapshot
from waf_lab.importers import import_access_log_file, import_har_file, redact_sensitive_value
from waf_lab.models import AuditTransaction, RequestResult, RuleMatch, RunRecord, WafConfig
from waf_lab.replay import (
    _assert_safe_request_path,
    classify_request_outcome,
    compute_summary,
    load_corpora,
)
from waf_lab.storage import LabStorage


def test_classification_distinguishes_errors_inconclusive_and_app_403() -> None:
    # Failed benign request must be ERROR, never TN.
    out, blocked, reason = classify_request_outcome(
        label="benign",
        baseline_status=200,
        baseline_error=None,
        waf_status=None,
        waf_error="timeout: read timed out",
        tx=None,
    )
    assert out == "ERROR" and blocked is False and reason == "waf_timeout"

    # Upstream 502 without WAF interruption must be ERROR.
    out, blocked, reason = classify_request_outcome(
        label="benign",
        baseline_status=200,
        baseline_error=None,
        waf_status=502,
        waf_error=None,
        tx=None,
    )
    assert out == "ERROR" and blocked is False and reason == "upstream_502"

    # Baseline failure must be INCONCLUSIVE.
    out, blocked, reason = classify_request_outcome(
        label="attack",
        baseline_status=None,
        baseline_error="connection refused",
        waf_status=200,
        waf_error=None,
        tx=None,
    )
    assert out == "INCONCLUSIVE" and blocked is False and reason == "baseline_error"

    # App-generated 403 (both baseline and WAF return 403, no WAF intervention) -> INCONCLUSIVE, NOT FP.
    out, blocked, reason = classify_request_outcome(
        label="benign",
        baseline_status=403,
        baseline_error=None,
        waf_status=403,
        waf_error=None,
        tx=AuditTransaction(transaction_id="tx-app-403", interrupted=False),
    )
    assert out == "INCONCLUSIVE" and blocked is False and reason == "app_generated_403"

    # HTTP 403 without audit evidence -> INCONCLUSIVE, never blindly FP/TP.
    out, blocked, reason = classify_request_outcome(
        label="attack",
        baseline_status=200,
        baseline_error=None,
        waf_status=403,
        waf_error=None,
        tx=None,
    )
    assert out == "INCONCLUSIVE" and blocked is False and reason == "http_403_no_audit_evidence"

    # Genuine WAF interruption -> TP / FP.
    out, blocked, reason = classify_request_outcome(
        label="attack",
        baseline_status=200,
        baseline_error=None,
        waf_status=403,
        waf_error=None,
        tx=AuditTransaction(transaction_id="tx-waf", interrupted=True),
    )
    assert out == "TP" and blocked is True and reason == "waf_interrupted"


def test_metrics_exclude_error_and_inconclusive_from_denominators() -> None:
    results = [
        RequestResult(
            request_id="a1", lab_trace_id="t1", label="attack", category="sqli",
            method="GET", path="/api/search", blocked=True, outcome="TP",
            audit_transaction_id="tx1",
            matched_rules=[RuleMatch(rule_id="942100", message="SQLi", paranoia_level=1)],
        ),
        RequestResult(
            request_id="a2", lab_trace_id="t2", label="attack", category="sqli",
            method="GET", path="/api/search", blocked=False, outcome="ERROR",
            classification_reason="waf_timeout",
        ),
        RequestResult(
            request_id="b1", lab_trace_id="t3", label="benign", category="account",
            method="GET", path="/api/profile", blocked=False, outcome="TN",
            audit_transaction_id="tx3", score_estimated=True, inbound_anomaly_score=3,
            matched_rules=[RuleMatch(rule_id="920350", message="Numeric IP", paranoia_level=1)],
        ),
        RequestResult(
            request_id="b2", lab_trace_id="t4", label="benign", category="account",
            method="GET", path="/api/profile", blocked=False, outcome="INCONCLUSIVE",
            classification_reason="app_generated_403",
        ),
    ]
    s = compute_summary(results)
    assert s.valid_attacks_total == 1
    assert s.valid_benign_total == 1
    assert s.detection_rate == 1.0  # 1/1 valid, NOT 1/2
    assert s.false_positive_rate == 0.0  # 0/1 valid, NOT 0/2
    assert s.errors_count == 1
    assert s.inconclusive_count == 1
    assert s.audit_coverage == 0.5
    assert s.estimated_score_count == 1
    assert s.by_paranoia_level["PL1"]["matches"] == 2
    assert any(r["rule_id"] == "942100" and r["tp_count"] == 1 for r in s.rule_metrics)


def test_audit_parser_marks_estimated_vs_direct_scores() -> None:
    est_tx = parse_audit_entry(
        {
            "transaction": {
                "unique_id": "tx-est",
                "request": {"method": "GET", "uri": "/ok", "headers": {}},
                "response": {"http_code": 200},
                "messages": [
                    {"message": "Warning rule", "details": {"ruleId": "920350", "severity": "4", "tags": ["paranoia-level/1"]}}
                ],
            }
        }
    )
    assert est_tx.inbound_anomaly_score == 3
    assert est_tx.score_estimated is True

    direct_tx = parse_audit_entry(
        {
            "transaction": {
                "unique_id": "tx-dir",
                "request": {"method": "GET", "uri": "/block", "headers": {}},
                "response": {"http_code": 403},
                "messages": [
                    {"message": "Inbound Anomaly Score Exceeded (Total Score: 5)", "details": {"ruleId": "949110", "severity": "0"}}
                ],
            }
        }
    )
    assert direct_tx.inbound_anomaly_score == 5
    assert direct_tx.score_estimated is False


def test_ci_gate_fails_on_errors_inconclusive_and_malformed_audit(tmp_path: Path, monkeypatch, capsys) -> None:
    corpus = tmp_path / "c.jsonl"
    corpus.write_text('{"id":"b1","label":"benign","category":"health","method":"GET","path":"/health"}\n', encoding="utf-8")

    bad_record = RunRecord(
        run_id="err-run",
        corpus_name="c",
        config=WafConfig(config_id="ci").snapshot(),
        target_waf_url="http://localhost:8088",
        target_app_url="http://localhost:8089",
        summary=compute_summary(
            [
                RequestResult(
                    request_id="b1", lab_trace_id="t1", label="benign", category="health",
                    method="GET", path="/health", outcome="ERROR", classification_reason="waf_timeout",
                )
            ]
        ),
        results=[],
    )
    import waf_lab.cli as cli_mod

    monkeypatch.setattr(cli_mod, "run_replay", lambda **kwargs: (bad_record, tmp_path / "out.json", 2))
    code = cli_main(
        [
            "run", "--corpus", str(corpus), "--db", str(tmp_path / "ci.db"),
            "--no-verify-container", "--max-fpr", "0.05", "--strict-audit", "--json",
        ]
    )
    assert code == EXIT_GATE_FAIL
    payload = json.loads(capsys.readouterr().out)
    assert payload["ci_passed"] is False
    assert any("errors_count" in g for g in payload["gate_failures"])
    assert any("malformed_audit_lines" in g for g in payload["gate_failures"])
    assert any("valid_benign_total is 0" in g for g in payload["gate_failures"])


def test_har_and_log_importers_preserve_duplicate_query_order_and_unique_ids(tmp_path: Path) -> None:
    har_a = tmp_path / "a.har"
    har_b = tmp_path / "b.har"
    har_body = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://corp.example/api/search?id=1&sort=asc&id=2",
                        "headers": [{"name": "User-Agent", "value": "QA"}],
                        "queryString": [
                            {"name": "id", "value": "1"},
                            {"name": "sort", "value": "asc"},
                            {"name": "id", "value": "2"},
                        ],
                    },
                    "response": {"status": 200},
                }
            ]
        }
    }
    har_a.write_text(json.dumps(har_body), encoding="utf-8")
    # Second file with different content to ensure distinct hash prefix.
    har_body["log"]["entries"][0]["response"]["status"] = 201
    har_b.write_text(json.dumps(har_body), encoding="utf-8")

    items_a, _ = import_har_file(har_a, corpus_name="import-one")
    items_b, _ = import_har_file(har_b, corpus_name="import-two")
    assert items_a[0].query_params == [("id", "1"), ("sort", "asc"), ("id", "2")]
    assert items_a[0].id != items_b[0].id

    log_file = tmp_path / "access.log"
    log_file.write_text(
        '127.0.0.1 - - [30/Dec/2026:12:00:01 +0000] "POST /api/items?tag=a&tag=b HTTP/1.1" 200 12 "-" "curl/8"\n',
        encoding="utf-8",
    )
    log_items, lstats = import_access_log_file(log_file)
    assert log_items[0].query_params == [("tag", "a"), ("tag", "b")]
    assert log_items[0].body_available is False
    assert lstats["missing_body_warnings"] == 1
    assert any("bodies" in w.lower() for w in log_items[0].import_warnings)

    bad_har = tmp_path / "bad.har"
    bad_har.write_text('{"not_log": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed HAR"):
        import_har_file(bad_har)


def test_extended_credential_redaction_and_duplicate_corpus_guard(tmp_path: Path) -> None:
    sample = {
        "gh": "ghp_1234567890abcdefghijklmnopqrstuvwx",
        "slack": "xoxb-1234567890-abcdef",
        "stripe": "sk_live_1234567890abcdefghij",
        "url": "https://admin:hunter2@internal.corp/api",
        "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n-----END RSA PRIVATE KEY-----",
    }
    red, count = redact_sensitive_value(sample)
    assert count >= 5
    assert "hunter2" not in red["url"]
    assert "[REDACTED_GITHUB_TOKEN]" in red["gh"]
    assert "[REDACTED_SLACK_TOKEN]" in red["slack"]
    assert "[REDACTED_STRIPE_KEY]" in red["stripe"]
    assert "[REDACTED_PRIVATE_KEY]" in red["pem"]

    c1 = tmp_path / "c1.jsonl"
    c2 = tmp_path / "c2.jsonl"
    line = '{"id":"dup-1","label":"benign","category":"health","method":"GET","path":"/health"}\n'
    c1.write_text(line, encoding="utf-8")
    c2.write_text(line, encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate request ID"):
        load_corpora([c1, c2])


def test_unsafe_replay_path_rejected() -> None:
    with pytest.raises(ValueError, match="unsafe request path"):
        _assert_safe_request_path("//evil.example/steal")
    with pytest.raises(ValueError, match="unsafe request path"):
        _assert_safe_request_path("/@evil.example/steal")


def test_exclusion_config_diff_and_sqlite_migration_with_immutable_snapshot(tmp_path: Path) -> None:
    f_before = tmp_path / "REQUEST-900.conf"
    f_before.write_text(
        "# comment only\nSecRule REQUEST_URI \"@streq /api/auth/login\" \"id:100201,phase:1,pass,nolog,ctl:ruleRemoveTargetById=932331;ARGS:json.password\"\n",
        encoding="utf-8",
    )
    summary, sha, active = read_exclusion_file_snapshot(f_before)
    assert "rule:100201" in summary
    assert "excludes:932331" in summary
    assert len(sha) == 16

    cfg_a = WafConfig(config_id="pl3-untuned", blocking_paranoia_level=3, detection_paranoia_level=3)
    cfg_b = WafConfig(
        config_id="pl3-tuned",
        blocking_paranoia_level=3,
        detection_paranoia_level=3,
        exclusions_before_crs=summary,
        exclusions_before_crs_sha256=sha,
        exclusions_before_crs_content=active,
    )
    assert cfg_a.config_hash != cfg_b.config_hash

    d = diff_runs(
        {"run_id": "a", "config": cfg_a.snapshot(), "summary": {}, "results": []},
        {"run_id": "b", "config": cfg_b.snapshot(), "summary": {}, "results": []},
    )
    assert any(c["field"] == "exclusions_before_crs_sha256" for c in d["config_diff"])
    assert any("100201" in line for line in d["exclusions_diff"]["before_crs"])

    # Simulate a legacy v1.1.0 SQLite DB missing new columns, then migrate and verify snapshot works.
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE runs (
            run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
            corpus_name TEXT NOT NULL, config_id TEXT NOT NULL, config_hash TEXT NOT NULL,
            blocking_pl INTEGER NOT NULL, detection_pl INTEGER NOT NULL, crs_version TEXT NOT NULL,
            config_json TEXT NOT NULL, summary_json TEXT NOT NULL, target_waf_url TEXT NOT NULL,
            target_app_url TEXT NOT NULL, total_requests INTEGER NOT NULL,
            detection_rate REAL, false_positive_rate REAL, avg_overhead_ms REAL, p95_overhead_ms REAL
        );
        CREATE TABLE request_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, request_id TEXT NOT NULL,
            lab_trace_id TEXT NOT NULL, label TEXT NOT NULL, category TEXT NOT NULL,
            method TEXT NOT NULL, path TEXT NOT NULL, baseline_status INTEGER, baseline_latency_ms REAL,
            waf_status INTEGER, waf_latency_ms REAL, latency_overhead_ms REAL, blocked INTEGER NOT NULL,
            outcome TEXT NOT NULL, error TEXT, audit_transaction_id TEXT,
            inbound_anomaly_score INTEGER NOT NULL DEFAULT 0, outbound_anomaly_score INTEGER NOT NULL DEFAULT 0,
            matched_rules_json TEXT NOT NULL, UNIQUE (run_id, request_id)
        );
        """
    )
    conn.close()

    storage = LabStorage(db_path)
    snap = {"id": "snap-1", "method": "POST", "path": "/api/test", "body": {"note": "immutable"}}
    rec = RunRecord(
        run_id="migrated-run",
        corpus_name="c",
        config=cfg_b.snapshot(),
        target_waf_url="http://localhost:8088",
        target_app_url="http://localhost:8089",
        summary=compute_summary(
            [
                RequestResult(
                    request_id="snap-1", lab_trace_id="t1", label="benign", category="test",
                    method="POST", path="/api/test", outcome="TN", request_snapshot=snap,
                )
            ]
        ),
        results=[
            RequestResult(
                request_id="snap-1", lab_trace_id="t1", label="benign", category="test",
                method="POST", path="/api/test", outcome="TN", request_snapshot=snap,
            )
        ],
    )
    storage.save_run(rec)
    app = create_app(db_path=db_path, results_dir=tmp_path / "empty_res", corpora_dir=tmp_path / "empty_corp")
    client = TestClient(app)
    detail = client.get("/api/runs/migrated-run/results/snap-1").json()
    assert detail["payload_source"] == "stored_snapshot"
    assert detail["request_payload"]["body"] == {"note": "immutable"}

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.audit_parser import parse_audit_entry
from waf_lab.cli import EXIT_GATE_FAIL, EXIT_OK, main as cli_main
from waf_lab.diagnostics import analyze_failure_logs, validate_env_config
from waf_lab.models import RequestResult, RuleMatch, RunRecord, WafConfig
from waf_lab.replay import compute_summary, percentile
from waf_lab.storage import LabStorage


@pytest.mark.parametrize(
    ("log_text", "expected_fragment"),
    [
        ("Bind for 127.0.0.1:8088 failed: port is already allocated", "port conflict"),
        ("nginx: [emerg] \"modsecurity_rules_file\" directive Rules error. File: test.conf", "syntax error"),
        ("open() \"/var/log/modsecurity/audit/modsec_audit.log\" failed (13: Permission denied)", "not writable"),
        ("nginx: [emerg] host not found in upstream \"app:8000\"", "resolve the backend"),
        ("Cannot connect to the Docker daemon at unix:///var/run/docker.sock", "Docker daemon"),
        ("error mounting \"/foo/bar\" to rootfs: not a directory", "Bind-mount"),
    ],
)
def test_analyze_failure_logs_classifies_common_errors(log_text: str, expected_fragment: str) -> None:
    summary, hints = analyze_failure_logs(log_text)
    assert expected_fragment.lower() in summary.lower()
    assert len(hints) >= 1


def test_validate_env_config_catches_invalid_values() -> None:
    ok_checks = validate_env_config(
        {
            "WAF_PORT": "8088",
            "APP_PORT": "8089",
            "BLOCKING_PARANOIA": "2",
            "DETECTION_PARANOIA": "2",
            "ANOMALY_INBOUND": "5",
            "ANOMALY_OUTBOUND": "4",
            "ALLOWED_METHODS": "GET POST",
        }
    )
    assert all(c.status == "ok" for c in ok_checks)

    bad_checks = validate_env_config(
        {
            "WAF_PORT": "99999",
            "BLOCKING_PARANOIA": "9",
            "ANOMALY_INBOUND": "0",
            "ALLOWED_METHODS": "   ",
        }
    )
    assert all(c.status == "fail" for c in bad_checks)
    assert len(bad_checks) == 4


def test_audit_parser_outbound_and_direct_406_edges() -> None:
    tx = parse_audit_entry(
        {
            "transaction": {
                "unique_id": "tx-out",
                "request": {"method": "GET", "uri": "/leak", "headers": {"X-LAB-REQUEST-ID": "tr-out"}},
                "response": {"http_code": 403},
                "messages": [
                    {
                        "message": "Outbound Anomaly Score Exceeded (Total Score: 4)",
                        "details": {"ruleId": "959100", "severity": "0", "tags": ["OWASP_CRS"]},
                    }
                ],
            }
        }
    )
    assert tx.lab_request_id == "tr-out"
    assert tx.outbound_anomaly_score == 4
    assert tx.interrupted is True

    tx_406 = parse_audit_entry(
        {
            "transaction": {
                "unique_id": "tx-406",
                "request": {"method": "GET", "uri": "/bad"},
                "response": {"http_code": 406},
                "messages": [{"message": "Blocked by policy"}],
            }
        }
    )
    assert tx_406.interrupted is True


def test_metrics_edge_cases_empty_and_single_value() -> None:
    assert percentile([7.5], 99) == 7.5
    empty = compute_summary([])
    assert empty.detection_rate is None
    assert empty.false_positive_rate is None
    assert empty.p95_overhead_ms is None
    assert empty.audit_unmatched_requests == 0


def test_cli_run_ci_gates_and_json_output(tmp_path: Path, monkeypatch, capsys) -> None:
    corpus = tmp_path / "c.jsonl"
    corpus.write_text('{"id":"a1","label":"attack","category":"sqli","method":"GET","path":"/api/search"}\n', encoding="utf-8")

    fake_record = RunRecord(
        run_id="ci-run-1",
        corpus_name="c",
        config=WafConfig(config_id="ci-pl1").snapshot(),
        target_waf_url="http://localhost:8088",
        target_app_url="http://localhost:8089",
        summary=compute_summary(
            [
                RequestResult(
                    request_id="a1",
                    lab_trace_id="t1",
                    label="attack",
                    category="sqli",
                    method="GET",
                    path="/api/search",
                    blocked=False,
                    outcome="FN",
                    audit_transaction_id="tx1",
                )
            ]
        ),
        results=[
            RequestResult(
                request_id="a1",
                lab_trace_id="t1",
                label="attack",
                category="sqli",
                method="GET",
                path="/api/search",
                blocked=False,
                outcome="FN",
                audit_transaction_id="tx1",
            )
        ],
    )

    import waf_lab.cli as cli_mod

    monkeypatch.setattr(cli_mod, "run_replay", lambda **kwargs: (fake_record, tmp_path / "out.json", 0))

    db_path = tmp_path / "ci.db"
    code_pass = cli_main(["run", "--corpus", str(corpus), "--db", str(db_path), "--json"])
    assert code_pass == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["ci_passed"] is True

    code_fail = cli_main(["run", "--corpus", str(corpus), "--db", str(db_path), "--min-dr", "0.90", "--json"])
    assert code_fail == EXIT_GATE_FAIL
    payload_fail = json.loads(capsys.readouterr().out)
    assert payload_fail["ci_passed"] is False
    assert any("detection_rate" in g for g in payload_fail["gate_failures"])


def test_cli_diff_fail_on_regression(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "diff.db"
    storage = LabStorage(db_path)

    def _rec(rid: str, outcome: str) -> RunRecord:
        res = [
            RequestResult(
                request_id="r1",
                lab_trace_id="t",
                label="attack",
                category="sqli",
                method="GET",
                path="/api/search",
                blocked=(outcome == "TP"),
                outcome=outcome,
                matched_rules=[RuleMatch(rule_id="942100", message="SQLi")] if outcome == "TP" else [],
            )
        ]
        return RunRecord(
            run_id=rid,
            corpus_name="c",
            config=WafConfig(config_id=rid).snapshot(),
            target_waf_url="http://localhost:8088",
            target_app_url="http://localhost:8089",
            summary=compute_summary(res),
            results=res,
        )

    storage.save_run(_rec("base", "TP"))
    storage.save_run(_rec("good", "TP"))
    storage.save_run(_rec("bad", "FN"))

    assert cli_main(["diff", "--base", "base", "--target", "good", "--db", str(db_path), "--results-dir", str(tmp_path), "--fail-on-regression"]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["diff", "--base", "base", "--target", "bad", "--db", str(db_path), "--results-dir", str(tmp_path), "--fail-on-regression", "--json"]) == EXIT_GATE_FAIL
    out = json.loads(capsys.readouterr().out)
    assert out["has_regression"] is True

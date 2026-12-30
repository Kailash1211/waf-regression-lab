from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.analysis import diff_runs, suggest_exclusions
from waf_lab.dashboard import create_app
from waf_lab.models import RequestResult, RuleMatch, RunRecord, WafConfig
from waf_lab.replay import compute_summary
from waf_lab.storage import LabStorage


def _make_run(run_id: str, pl: int, results: list[RequestResult]) -> RunRecord:
    cfg = WafConfig(
        config_id=f"test-pl{pl}",
        crs_version="4.32.0",
        blocking_paranoia_level=pl,
        detection_paranoia_level=pl,
    )
    return RunRecord(
        run_id=run_id,
        corpus_name="unit-corpus",
        config=cfg.snapshot(),
        target_waf_url="http://localhost:8088",
        target_app_url="http://localhost:8089",
        summary=compute_summary(results),
        results=results,
    )


def test_storage_diff_and_exclusions(tmp_path: Path) -> None:
    db_path = tmp_path / "lab.db"
    storage = LabStorage(db_path)

    run_a = _make_run(
        "run-a",
        1,
        [
            RequestResult(
                request_id="atk-1",
                lab_trace_id="ta1",
                label="attack",
                category="cmdi",
                method="POST",
                path="/api/tools/ping",
                baseline_status=200,
                waf_status=200,
                latency_overhead_ms=1.0,
                blocked=False,
                outcome="FN",
                audit_transaction_id="txa1",
            ),
            RequestResult(
                request_id="ben-1",
                lab_trace_id="ta2",
                label="benign",
                category="comments",
                method="POST",
                path="/api/comments",
                baseline_status=200,
                waf_status=403,
                latency_overhead_ms=1.5,
                blocked=True,
                outcome="FP",
                audit_transaction_id="txa2",
                inbound_anomaly_score=5,
                matched_rules=[
                    RuleMatch(rule_id="942190", message="SQLi code exec", variable="ARGS:json.body", paranoia_level=1),
                    RuleMatch(rule_id="949110", message="Inbound Anomaly Score Exceeded"),
                ],
            ),
        ],
    )
    run_b = _make_run(
        "run-b",
        2,
        [
            RequestResult(
                request_id="atk-1",
                lab_trace_id="tb1",
                label="attack",
                category="cmdi",
                method="POST",
                path="/api/tools/ping",
                baseline_status=200,
                waf_status=403,
                latency_overhead_ms=2.0,
                blocked=True,
                outcome="TP",
                audit_transaction_id="txb1",
                inbound_anomaly_score=5,
                matched_rules=[
                    RuleMatch(rule_id="932100", message="RCE Unix", variable="ARGS:json.host", paranoia_level=2),
                    RuleMatch(rule_id="949110", message="Inbound Anomaly Score Exceeded"),
                ],
            ),
            RequestResult(
                request_id="ben-1",
                lab_trace_id="tb2",
                label="benign",
                category="comments",
                method="POST",
                path="/api/comments",
                baseline_status=200,
                waf_status=403,
                latency_overhead_ms=2.2,
                blocked=True,
                outcome="FP",
                audit_transaction_id="txb2",
                inbound_anomaly_score=5,
                matched_rules=[
                    RuleMatch(rule_id="942190", message="SQLi code exec", variable="ARGS:json.body", paranoia_level=1),
                    RuleMatch(rule_id="949110", message="Inbound Anomaly Score Exceeded"),
                ],
            ),
        ],
    )

    assert storage.save_run(run_a) is True
    assert storage.save_run(run_a) is False  # idempotent skip
    assert storage.save_run(run_b) is True

    d = diff_runs(storage.get_run("run-a"), storage.get_run("run-b"))
    assert d["metric_deltas"]["detection_rate"]["delta"] == 1.0
    assert any(c["field"] == "blocking_paranoia_level" and c["before"] == 1 and c["after"] == 2 for c in d["config_diff"])
    assert [x["request_id"] for x in d["request_changes"]["newly_caught_attacks"]] == ["atk-1"]

    sug = suggest_exclusions(storage.get_run("run-b"))
    assert len(sug) == 1
    assert sug[0]["rule_id"] == "942190"
    assert "ctl:ruleRemoveTargetById=942190;ARGS:json.body" in sug[0]["snippet"]
    assert "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf" in sug[0]["placement"]
    assert sug[0]["risk"] == "low"
    assert "ben-1" in sug[0]["justification"]


def test_dashboard_api_endpoints(tmp_path: Path) -> None:
    db_path = tmp_path / "dash.db"
    results_dir = tmp_path / "results"
    results_dir.mkdir()
    run_a = _make_run(
        "run-1",
        1,
        [
            RequestResult(
                request_id="ben-1",
                lab_trace_id="t1",
                label="benign",
                category="account",
                method="PUT",
                path="/api/profile",
                baseline_status=200,
                waf_status=403,
                latency_overhead_ms=1.2,
                blocked=True,
                outcome="FP",
                audit_transaction_id="tx1",
                inbound_anomaly_score=5,
                matched_rules=[RuleMatch(rule_id="911100", message="Method is not allowed by policy")],
            )
        ],
    )
    (results_dir / "run-1.json").write_text(run_a.model_dump_json(), encoding="utf-8")

    app = create_app(db_path=db_path, results_dir=results_dir, corpora_dir=tmp_path)
    client = TestClient(app)

    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/").status_code == 200
    assert len(client.get("/api/runs").json()["runs"]) == 1
    assert client.get("/api/runs/run-1/results?outcome=FP").json()["count"] == 1
    assert client.get("/api/runs/run-1/results/ben-1").json()["method"] == "PUT"
    exc = client.get("/api/runs/run-1/exclusions").json()["suggestions"]
    assert exc[0]["rule_id"] == "911100"
    assert "ALLOWED_METHODS" in exc[0]["snippet"]
    assert client.get("/api/runs/missing").status_code == 404

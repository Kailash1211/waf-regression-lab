from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.corpus_builder import build_all
from waf_lab.models import RequestResult, RuleMatch
from waf_lab.replay import _assert_local_target, compute_summary, load_corpus, percentile


def test_corpus_builder_generates_labeled_unique_balanced_corpora(tmp_path: Path) -> None:
    counts = build_all(tmp_path)
    assert counts["attack-core"] >= 100
    assert counts["benign-app"] >= 60
    assert counts["full-regression"] == counts["attack-core"] + counts["benign-app"]

    attacks = load_corpus(tmp_path / "attack-core.jsonl")
    attack_ids = [r.id for r in attacks]
    assert len(attack_ids) == len(set(attack_ids))
    assert {r.category for r in attacks} == {"sqli", "xss", "path_traversal", "cmdi", "ssrf"}

    benign = load_corpus(tmp_path / "benign-app.jsonl")
    assert all(r.label == "benign" for r in benign)
    assert any("fp-probe" in r.tags for r in benign)


def test_percentile_and_summary_top_fp_rules() -> None:
    assert percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50) == 3.0
    assert percentile([1.0, 2.0, 3.0, 4.0, 5.0], 95) == 4.8
    assert percentile([], 50) is None

    results = [
        RequestResult(
            request_id="b1",
            lab_trace_id="t1",
            label="benign",
            category="search",
            method="GET",
            path="/api/search",
            baseline_latency_ms=2.0,
            waf_latency_ms=4.0,
            latency_overhead_ms=2.0,
            blocked=True,
            outcome="FP",
            audit_transaction_id="tx1",
            matched_rules=[
                RuleMatch(rule_id="942100", message="SQLi libinjection"),
                RuleMatch(rule_id="949110", message="Inbound Anomaly Score Exceeded"),
            ],
        ),
        RequestResult(
            request_id="a1",
            lab_trace_id="t2",
            label="attack",
            category="sqli",
            method="GET",
            path="/api/search",
            baseline_latency_ms=2.0,
            waf_latency_ms=3.0,
            latency_overhead_ms=1.0,
            blocked=True,
            outcome="TP",
            audit_transaction_id="tx2",
            matched_rules=[RuleMatch(rule_id="942100", message="SQLi libinjection")],
        ),
    ]
    summary = compute_summary(results)
    assert summary.detection_rate == 1.0
    assert summary.false_positive_rate == 1.0
    assert summary.p50_overhead_ms == 1.5
    assert summary.top_fp_rules == [{"rule_id": "942100", "fp_requests": 1, "sample_message": "SQLi libinjection"}]
    assert summary.by_category["sqli"]["detection_rate"] == 1.0
    assert summary.by_category["search"]["false_positive_rate"] == 1.0


def test_assert_local_target_blocks_remote_hosts() -> None:
    _assert_local_target("http://localhost:8088")
    _assert_local_target("http://127.0.0.1:8089")
    with pytest.raises(ValueError, match="Refusing to replay"):
        _assert_local_target("https://example.com")

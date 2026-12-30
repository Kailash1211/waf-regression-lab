from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.audit_parser import index_by_trace_id, parse_audit_entry, parse_audit_log_text
from waf_lab.models import WafConfig


SAMPLE_ENTRY = {
    "transaction": {
        "client_ip": "172.18.0.1",
        "time_stamp": "Wed Dec 30 07:40:00 2026",
        "unique_id": "tx-001",
        "request": {
            "method": "GET",
            "http_version": 1.1,
            "uri": "/api/search?q=1%27+UNION+SELECT+1--",
            "headers": {
                "Host": "127.0.0.1:8088",
                "x-lab-request-id": "trace-abc-123",
            },
        },
        "response": {
            "http_code": 403,
        },
        "messages": [
            {
                "message": "SQL Injection Attack Detected via libinjection",
                "details": {
                    "ruleId": "942100",
                    "severity": "CRITICAL",
                    "file": "/etc/modsecurity.d/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
                    "lineNumber": "46",
                    "data": "Matched Data: s&1c found within ARGS:q: 1' UNION SELECT 1--",
                    "tags": [
                        "application-multi",
                        "attack-sqli",
                        "paranoia-level/1",
                        "OWASP_CRS",
                    ],
                },
            },
            {
                "message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                "details": {
                    "ruleId": "949110",
                    "severity": "CRITICAL",
                    "file": "/etc/modsecurity.d/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf",
                    "lineNumber": "238",
                    "data": "",
                    "tags": ["OWASP_CRS"],
                },
            },
        ],
    }
}


def test_parse_audit_entry_extracts_trace_rules_and_score() -> None:
    tx = parse_audit_entry(SAMPLE_ENTRY)
    assert tx.transaction_id == "tx-001"
    assert tx.lab_request_id == "trace-abc-123"
    assert tx.response_status == 403
    assert tx.interrupted is True
    assert tx.inbound_anomaly_score == 5
    assert [r.rule_id for r in tx.matched_rules] == ["942100", "949110"]
    assert tx.matched_rules[0].paranoia_level == 1
    assert tx.matched_rules[0].variable == "ARGS:q"


def test_parse_audit_log_text_counts_malformed_lines() -> None:
    raw = "\n".join(
        [
            json.dumps(SAMPLE_ENTRY),
            "not-json-at-all",
            json.dumps({"missing": "transaction"}),
            "",
        ]
    )
    txs, malformed = parse_audit_log_text(raw)
    assert len(txs) == 1
    assert malformed == 2
    idx = index_by_trace_id(txs)
    assert "trace-abc-123" in idx


def test_waf_config_hash_is_deterministic_and_sensitive_to_changes() -> None:
    c1 = WafConfig(config_id="a", blocking_paranoia_level=1, detection_paranoia_level=1)
    c2 = WafConfig(config_id="a", blocking_paranoia_level=1, detection_paranoia_level=1)
    c3 = WafConfig(config_id="a", blocking_paranoia_level=2, detection_paranoia_level=2)
    assert c1.config_hash == c2.config_hash
    assert c1.config_hash != c3.config_hash


def test_parse_audit_entry_estimates_non_blocking_score_and_bare_variable() -> None:
    entry = {
        "transaction": {
            "unique_id": "tx-002",
            "request": {"method": "GET", "uri": "/api/files?path=../a", "headers": {"X-Lab-Request-ID": "trace-2"}},
            "response": {"http_code": 200},
            "messages": [
                {
                    "message": "Host header is a numeric IP address",
                    "details": {
                        "ruleId": "920350",
                        "severity": "4",
                        "data": "Matched Data: 127.0.0.1 found within REQUEST_HEADERS:Host: 127.0.0.1:8088",
                        "tags": ["paranoia-level/1"],
                    },
                },
                {
                    "message": "Path test",
                    "details": {
                        "ruleId": "930110",
                        "severity": "2",
                        "data": "Matched Data: /../ found within REQUEST_URI_RAW: /api/files?path=../a",
                        "tags": ["paranoia-level/1"],
                    },
                },
            ],
        }
    }
    tx = parse_audit_entry(entry)
    assert tx.interrupted is False
    assert tx.inbound_anomaly_score == 8
    assert tx.matched_rules[0].variable == "REQUEST_HEADERS:Host"
    assert tx.matched_rules[1].variable == "REQUEST_URI_RAW"

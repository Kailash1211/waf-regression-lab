from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.audit_parser import parse_audit_entry
from waf_lab.cli import EXIT_RUNTIME_ERROR, main as cli_main
from waf_lab.diagnostics import parse_waf_startup_logs
from waf_lab.importers import redact_audit_text, redact_body_for_content_type, redact_sensitive_value
from waf_lab.models import CorpusRequest, RuleMatch
from waf_lab.replay import _sanitize_matched_rules, _send_request, classify_request_outcome


def test_app_403_with_non_disruptive_critical_rule_is_inconclusive() -> None:
    # CRITICAL (severity=2) rule matched, e.g. DetectionOnly or score 5 < threshold 10,
    # NO 949110/959100 and NO "Access denied" disruption message.
    tx = parse_audit_entry(
        {
            "transaction": {
                "unique_id": "tx-crit-nondisrupt",
                "request": {"method": "GET", "uri": "/admin"},
                "response": {"http_code": 403},
                "messages": [
                    {
                        "message": "SQL Injection Attack Detected via libinjection",
                        "details": {"ruleId": "942100", "severity": "2", "tags": ["paranoia-level/1"]},
                    }
                ],
            }
        }
    )
    assert tx.interrupted is False
    assert tx.disruptive_action is False
    assert tx.score_estimated is True

    outcome, blocked, reason = classify_request_outcome(
        label="benign",
        baseline_status=403,
        baseline_error=None,
        waf_status=403,
        waf_error=None,
        tx=tx,
    )
    assert outcome == "INCONCLUSIVE"
    assert blocked is False
    assert reason == "app_generated_403"


def test_baseline_5xx_is_classified_inconclusive() -> None:
    outcome, blocked, reason = classify_request_outcome(
        label="benign",
        baseline_status=503,
        baseline_error=None,
        waf_status=200,
        waf_error=None,
        tx=None,
    )
    assert outcome == "INCONCLUSIVE"
    assert blocked is False
    assert reason == "baseline_503"


def test_outgoing_replay_preserves_exact_duplicate_query_param_order() -> None:
    captured_paths: list[str] = []

    class _EchoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            captured_paths.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = CorpusRequest(
            id="dup-order-1",
            label="benign",
            category="search",
            method="GET",
            path="/api/search",
            query_params=[("id", "1"), ("sort", "asc"), ("id", "2"), ("tag", "z"), ("tag", "a")],
        )
        with httpx.Client(trust_env=False, follow_redirects=False) as client:
            status, _, err = _send_request(client, f"http://127.0.0.1:{port}", req)
        assert err is None and status == 200
        assert captured_paths == ["/api/search?id=1&sort=asc&id=2&tag=z&tag=a"]
    finally:
        server.shutdown()
        server.server_close()


def test_redaction_covers_cookies_form_passwords_and_audit_log_data() -> None:
    # Cookie & Set-Cookie headers
    headers, n_h = redact_sensitive_value(
        {
            "Cookie": "sid=supersecret123; theme=dark",
            "Set-Cookie": "session=abc987; HttpOnly",
            "X-Note": "Cookie: raw_cookie=xyz789",
        }
    )
    assert n_h >= 3
    assert headers["Cookie"] == "[REDACTED]"
    assert headers["Set-Cookie"] == "[REDACTED]"
    assert "raw_cookie=xyz789" not in headers["X-Note"]

    # Form-encoded password body
    body, n_b = redact_body_for_content_type(
        "username=alice&password=MyRealPassword!&csrf_token=tok123&note=hello",
        "application/x-www-form-urlencoded",
    )
    assert n_b >= 2
    assert "MyRealPassword" not in body
    assert "tok123" not in body
    assert "username=alice" in body
    assert "note=hello" in body

    # Sensitive ModSecurity audit log Matched Data
    safe_data, n_a = redact_audit_text(
        "Matched Data: MyRealPassword! found within ARGS:password: MyRealPassword!",
        variable="ARGS:password",
    )
    assert n_a == 1
    assert "MyRealPassword" not in safe_data
    assert "ARGS:password" in safe_data

    sanitized_rules = _sanitize_matched_rules(
        [
            RuleMatch(
                rule_id="942100",
                message="Matched secret Bearer abcdef1234567890",
                variable="REQUEST_COOKIES:session",
                matched_data="Matched Data: sid123456 found within REQUEST_COOKIES:session: sid123456",
            )
        ]
    )
    assert "sid123456" not in sanitized_rules[0].matched_data
    assert "abcdef1234567890" not in sanitized_rules[0].message


def test_parse_waf_startup_logs_extracts_loaded_settings() -> None:
    sample_logs = "\n".join(
        [
            "Configuring 900000 for BLOCKING_PARANOIA with blocking_paranoia_level=3",
            "Configuring 900001 for DETECTION_PARANOIA with detection_paranoia_level=3",
            "Configuring 900110 for ANOMALY_INBOUND with inbound_anomaly_score_threshold=5",
            "Configuring 900110 for ANOMALY_OUTBOUND with outbound_anomaly_score_threshold=4",
            "Configuring 900200 for ALLOWED_METHODS with allowed_methods=|GET| |HEAD| |POST|",
            "2026/12/30 14:59:47 [notice] 1#1: ModSecurity-nginx v1.0.5 (rules loaded inline/local/remote: 0/880/0)",
            "2026/12/30 14:59:47 [notice] 1#1: libmodsecurity3 version 3.0.19",
        ]
    )
    parsed = parse_waf_startup_logs(sample_logs)
    assert parsed["blocking_paranoia_level"] == 3
    assert parsed["detection_paranoia_level"] == 3
    assert parsed["inbound_anomaly_score_threshold"] == 5
    assert parsed["outbound_anomaly_score_threshold"] == 4
    assert parsed["loaded_rules_count"] == 880
    assert parsed["modsecurity_version"] == "3.0.19"
    assert parsed["allowed_methods"] == "|GET| |HEAD| |POST|"


def test_strict_verification_rejects_unverified_config(tmp_path: Path) -> None:
    corpus = tmp_path / "c.jsonl"
    corpus.write_text('{"id":"b1","label":"benign","category":"health","method":"GET","path":"/health"}\n', encoding="utf-8")
    code = cli_main(
        [
            "run",
            "--corpus", str(corpus),
            "--db", str(tmp_path / "strict.db"),
            "--no-verify-container",
            "--fail-on-config-mismatch",
        ]
    )
    assert code == EXIT_RUNTIME_ERROR


def test_audit_parser_trusts_native_is_interrupted_flag() -> None:
    # Custom deny rule (e.g. 100207) sets is_interrupted=true even without 949110.
    blocked_tx = parse_audit_entry(
        {
            "transaction": {
                "unique_id": "tx-custom-deny",
                "is_interrupted": True,
                "request": {"method": "POST", "uri": "/api/webhooks/preview"},
                "response": {"http_code": 403},
                "messages": [{"message": "Webhook URL scheme must be http or https", "details": {"ruleId": "100207", "severity": "0"}}],
            }
        }
    )
    assert blocked_tx.interrupted is True
    assert blocked_tx.disruptive_action is True

    # DetectionOnly / non-disruptive rule with is_interrupted=false MUST stay False even on HTTP 403.
    not_blocked_tx = parse_audit_entry(
        {
            "transaction": {
                "unique_id": "tx-detect-only",
                "is_interrupted": False,
                "request": {"method": "GET", "uri": "/admin"},
                "response": {"http_code": 403},
                "messages": [{"message": "SQL Injection Attack", "details": {"ruleId": "942100", "severity": "2"}}],
            }
        }
    )
    assert not_blocked_tx.interrupted is False
    assert not_blocked_tx.disruptive_action is False

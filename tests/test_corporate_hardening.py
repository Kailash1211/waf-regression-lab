from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.cli import EXIT_RUNTIME_ERROR, main as cli_main
from waf_lab.dashboard import create_app, validate_bind_security
from waf_lab.importers import import_har_file, redact_sensitive_value
from waf_lab.replay import rotate_audit_log


def test_dashboard_security_headers_and_basic_auth(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "sec.db",
        results_dir=tmp_path / "results",
        corpora_dir=tmp_path,
        auth_user="secops",
        auth_password="strong-lab-password",
    )
    client = TestClient(app)

    # /health stays minimal and open for container/orchestrator probes.
    h = client.get("/health")
    assert h.status_code == 200
    assert h.headers["x-content-type-options"] == "nosniff"
    assert h.headers["x-frame-options"] == "DENY"
    assert h.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in h.headers["content-security-policy"]

    # Protected routes reject unauthenticated requests.
    unauth = client.get("/api/runs")
    assert unauth.status_code == 401
    assert unauth.headers["www-authenticate"].startswith("Basic")
    assert client.get("/").status_code == 401

    # Wrong password rejected.
    bad_tok = base64.b64encode(b"secops:wrong").decode()
    assert client.get("/api/runs", headers={"Authorization": f"Basic {bad_tok}"}).status_code == 401

    # Valid credentials succeed with Cache-Control: no-store on API.
    good_tok = base64.b64encode(b"secops:strong-lab-password").decode()
    ok = client.get("/api/runs", headers={"Authorization": f"Basic {good_tok}"})
    assert ok.status_code == 200
    assert ok.headers["cache-control"] == "no-store"
    assert client.get("/", headers={"Authorization": f"Basic {good_tok}"}).status_code == 200


def test_non_loopback_bind_fails_closed_without_auth(monkeypatch) -> None:
    validate_bind_security("127.0.0.1", "")
    validate_bind_security("0.0.0.0", "secret-pass")
    validate_bind_security("0.0.0.0", "", allow_unauthenticated=True)

    with pytest.raises(ValueError, match="without authentication"):
        validate_bind_security("0.0.0.0", "")

    monkeypatch.delenv("WAF_LAB_DASHBOARD_PASSWORD", raising=False)
    assert cli_main(["dashboard", "--host", "0.0.0.0"]) == EXIT_RUNTIME_ERROR


def test_deep_pii_and_secret_scrubbing_on_har(tmp_path: Path) -> None:
    payload = {
        "user": "alice@corp.internal",
        "password": "MySecretPassword!",
        "nested": {
            "api_key": "sk-live-12345",
            "note": "Token Bearer abcdef1234567890 and key AKIAIOSFODNN7EXAMPLE",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        },
        "synthetic": "buyer@example.com",
    }
    redacted, count = redact_sensitive_value(payload)
    assert count >= 5
    assert redacted["user"] == "a***@corp.internal"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["nested"]["api_key"] == "[REDACTED]"
    assert "[REDACTED_TOKEN]" in redacted["nested"]["note"]
    assert "[REDACTED_AWS_KEY]" in redacted["nested"]["note"]
    assert redacted["nested"]["jwt"] == "[REDACTED_JWT]"
    assert redacted["synthetic"] == "buyer@example.com"

    har_file = tmp_path / "pii.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://app.corp.internal/api/login?session_id=abc123",
                                "headers": [{"name": "Content-Type", "value": "application/json"}],
                                "queryString": [{"name": "session_id", "value": "abc123"}],
                                "postData": {"mimeType": "application/json", "text": json.dumps(payload)},
                            },
                            "response": {"status": 200},
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    items, stats = import_har_file(har_file)
    assert stats["redacted_fields"] >= 6
    assert items[0].query["session_id"] == "[REDACTED]"
    assert items[0].body["password"] == "[REDACTED]"


def test_audit_log_rotation(tmp_path: Path) -> None:
    log_file = tmp_path / "modsec_audit.log"
    log_file.write_bytes(b"x" * 2048)

    # Below threshold -> no rotation
    assert rotate_audit_log(log_file, max_mb=1.0) is False
    assert log_file.stat().st_size == 2048

    # Above tiny threshold -> rotated and truncated in place
    assert rotate_audit_log(log_file, max_mb=0.001, backups=2) is True
    assert log_file.stat().st_size == 0
    backup1 = tmp_path / "modsec_audit.log.1"
    assert backup1.exists() and backup1.stat().st_size == 2048

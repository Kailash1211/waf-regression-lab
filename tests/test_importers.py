from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from waf_lab.importers import import_access_log_file, import_har_file


def test_import_har_filters_static_and_redacts_auth(tmp_path: Path) -> None:
    har_file = tmp_path / "client.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://shop.example.org/api/search?q=desk",
                                "headers": [
                                    {"name": "Host", "value": "shop.example.org"},
                                    {"name": "Authorization", "value": "Bearer super-secret"},
                                    {"name": "Cookie", "value": "sid=xyz"},
                                    {"name": "User-Agent", "value": "TestAgent/1.0"},
                                ],
                                "queryString": [{"name": "q", "value": "desk"}],
                            },
                            "response": {"status": 200},
                        },
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://shop.example.org/api/checkout",
                                "headers": [{"name": "Content-Type", "value": "application/json"}],
                                "postData": {"mimeType": "application/json", "text": '{"coupon":"SAVE10"}'},
                            },
                            "response": {"status": 201},
                        },
                        {
                            "request": {"method": "GET", "url": "https://shop.example.org/static/app.css", "headers": []},
                            "response": {"status": 200},
                        },
                        {"broken": True},
                    ],
                }
            }
        ),
        encoding="utf-8",
    )

    items, stats = import_har_file(har_file)
    assert stats == {"seen": 4, "imported": 2, "skipped_static": 1, "skipped_malformed": 1, "redacted_fields": 2}
    assert items[0].path == "/api/search"
    assert items[0].query == {"q": "desk"}
    assert "Authorization" not in items[0].headers
    assert "Cookie" not in items[0].headers
    assert "Host" not in items[0].headers
    assert items[0].headers["User-Agent"] == "TestAgent/1.0"
    assert items[1].body == {"coupon": "SAVE10"}
    assert items[1].expected_app_status == 201


def test_import_access_log_handles_combined_json_and_malformed(tmp_path: Path) -> None:
    log_file = tmp_path / "access.log"
    log_file.write_text(
        "\n".join(
            [
                '127.0.0.1 - - [30/Dec/2026:12:00:01 +0000] "GET /api/products?category=audio HTTP/1.1" 200 100 "https://shop.example/" "Mozilla/5.0"',
                '127.0.0.1 - - [30/Dec/2026:12:00:02 +0000] "GET /img/banner.png HTTP/1.1" 200 999 "-" "Mozilla/5.0"',
                json.dumps({"method": "GET", "uri": "/api/search?q=usb", "status": 200, "http_user_agent": "JSONClient/1.0"}),
                "not a valid log line",
            ]
        ),
        encoding="utf-8",
    )

    items, stats = import_access_log_file(log_file)
    assert stats == {
        "seen": 4,
        "imported": 2,
        "skipped_static": 1,
        "skipped_malformed": 1,
        "redacted_fields": 0,
        "missing_body_warnings": 0,
    }
    assert items[0].method == "GET"
    assert items[0].path == "/api/products"
    assert items[0].query == {"category": "audio"}
    assert items[0].headers["User-Agent"] == "Mozilla/5.0"
    assert items[1].path == "/api/search"
    assert items[1].query == {"q": "usb"}
    assert items[1].headers["User-Agent"] == "JSONClient/1.0"

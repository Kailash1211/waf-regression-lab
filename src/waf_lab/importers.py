from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .models import CorpusRequest, Label

STATIC_EXTENSIONS = {
    ".css",
    ".js",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".webm",
}

SKIP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
    "upgrade-insecure-requests",
}
AUTH_HEADERS = {"authorization", "cookie", "x-api-key", "proxy-authorization"}

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|cvv|cvc|ssn|card[_-]?number|credit[_-]?card|iban|session[_-]?id|csrf)",
    re.I,
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{10,}", re.I)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")

# Apache / nginx Combined (and Common) Log Format
_ACCESS_LOG_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})\s+(?:\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def _redact_string(value: str) -> tuple[str, int]:
    count = 0
    for pattern, repl in (
        (_JWT_RE, "[REDACTED_JWT]"),
        (_BEARER_RE, "Bearer [REDACTED_TOKEN]"),
        (_AWS_KEY_RE, "[REDACTED_AWS_KEY]"),
        (_CARD_RE, "[REDACTED_CARD]"),
    ):
        value, n = pattern.subn(repl, value)
        count += n

    def _mask_email(m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        local, domain = m.group(1), m.group(2)
        if domain.endswith(("example.com", "example.org", "example.net", ".test")):
            # Preserve synthetic RFC 2606 example domains as non-PII test data.
            count -= 1
            return m.group(0)
        return f"{local[0]}***@{domain}"

    value = _EMAIL_RE.sub(_mask_email, value)
    return value, count


def redact_sensitive_value(value: Any, key_name: str = "") -> tuple[Any, int]:
    """Recursively redact secrets, tokens, payment numbers, and real emails."""
    if key_name and SENSITIVE_KEY_RE.search(key_name):
        return "[REDACTED]", 1
    if isinstance(value, dict):
        total = 0
        out: dict[str, Any] = {}
        for k, v in value.items():
            redacted, n = redact_sensitive_value(v, key_name=str(k))
            out[k] = redacted
            total += n
        return out, total
    if isinstance(value, list):
        total = 0
        out_list = []
        for item in value:
            redacted, n = redact_sensitive_value(item)
            out_list.append(redacted)
            total += n
        return out_list, total
    if isinstance(value, str):
        return _redact_string(value)
    return value, 0


def _is_static_path(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(ext) for ext in STATIC_EXTENSIONS)


def _parse_query_map(query_string: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in parse_qsl(query_string, keep_blank_values=True):
        result[k] = v
    return result


def import_har_file(
    path: str | Path,
    *,
    default_label: Label = "benign",
    corpus_name: str = "har-import",
    include_static: bool = False,
    redact_auth: bool = True,
    redact_pii: bool = True,
    max_requests: int | None = None,
) -> tuple[list[CorpusRequest], dict[str, int]]:
    har_path = Path(path)
    data = json.loads(har_path.read_text(encoding="utf-8"))
    entries = ((data.get("log") or {}).get("entries")) or []

    requests: list[CorpusRequest] = []
    stats = {"seen": 0, "imported": 0, "skipped_static": 0, "skipped_malformed": 0, "redacted_fields": 0}

    for entry in entries:
        if max_requests is not None and len(requests) >= max_requests:
            break
        stats["seen"] += 1
        try:
            req_obj = entry["request"]
            method = str(req_obj["method"]).upper()
            raw_url = str(req_obj["url"])
        except (KeyError, TypeError):
            stats["skipped_malformed"] += 1
            continue

        parsed = urlparse(raw_url)
        req_path = parsed.path or "/"
        if not include_static and _is_static_path(req_path):
            stats["skipped_static"] += 1
            continue

        query = _parse_query_map(parsed.query)
        for qitem in req_obj.get("queryString") or []:
            if isinstance(qitem, dict) and qitem.get("name"):
                query[str(qitem["name"])] = str(qitem.get("value", ""))

        headers: dict[str, str] = {}
        content_type: str | None = None
        for h in req_obj.get("headers") or []:
            if not isinstance(h, dict) or not h.get("name"):
                continue
            name = str(h["name"])
            lower = name.lower()
            if lower.startswith(":") or lower in SKIP_HEADERS:
                continue
            if redact_auth and lower in AUTH_HEADERS:
                stats["redacted_fields"] += 1
                continue
            value = str(h.get("value", ""))
            if lower == "content-type":
                content_type = value
            else:
                headers[name] = value

        body: str | dict[str, Any] | None = None
        post_data = req_obj.get("postData") or {}
        if isinstance(post_data, dict):
            if not content_type and post_data.get("mimeType"):
                content_type = str(post_data["mimeType"])
            text = post_data.get("text")
            if isinstance(text, str) and text != "":
                if content_type and "json" in content_type.lower():
                    try:
                        parsed_body = json.loads(text)
                        body = parsed_body if isinstance(parsed_body, dict) else text
                    except json.JSONDecodeError:
                        body = text
                else:
                    body = text

        if redact_pii:
            query, n_q = redact_sensitive_value(query)
            headers, n_h = redact_sensitive_value(headers)
            body, n_b = redact_sensitive_value(body)
            stats["redacted_fields"] += n_q + n_h + n_b

        resp_status = (entry.get("response") or {}).get("status")
        expected_status = int(resp_status) if isinstance(resp_status, int) and resp_status > 0 else 200

        idx = len(requests) + 1
        requests.append(
            CorpusRequest(
                id=f"har-{idx:04d}",
                corpus=corpus_name,
                label=default_label,
                category="imported",
                method=method,
                path=req_path,
                query=query,
                headers=headers,
                body=body,
                content_type=content_type,
                expected_app_status=expected_status,
                source=f"har-import:{har_path.name}",
                tags=["imported", "har"],
                notes=f"Imported from {har_path.name}",
            )
        )
        stats["imported"] += 1

    return requests, stats


def import_access_log_file(
    path: str | Path,
    *,
    default_label: Label = "benign",
    corpus_name: str = "log-import",
    include_static: bool = False,
    redact_pii: bool = True,
    max_requests: int | None = None,
) -> tuple[list[CorpusRequest], dict[str, int]]:
    log_path = Path(path)
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()

    requests: list[CorpusRequest] = []
    stats = {"seen": 0, "imported": 0, "skipped_static": 0, "skipped_malformed": 0, "redacted_fields": 0}

    for line in lines:
        if max_requests is not None and len(requests) >= max_requests:
            break
        stripped = line.strip()
        if not stripped:
            continue
        stats["seen"] += 1

        method: str
        target: str
        status_code = 200
        headers: dict[str, str] = {}

        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
                method = str(obj.get("method") or obj.get("request_method") or "").upper()
                target = str(obj.get("uri") or obj.get("request_uri") or obj.get("path") or "")
                raw_status = obj.get("status")
                if raw_status is not None and str(raw_status).isdigit():
                    status_code = int(raw_status)
                if obj.get("http_user_agent"):
                    headers["User-Agent"] = str(obj["http_user_agent"])
                if obj.get("http_referer") and obj["http_referer"] != "-":
                    headers["Referer"] = str(obj["http_referer"])
            except json.JSONDecodeError:
                stats["skipped_malformed"] += 1
                continue
            if not method or not target:
                stats["skipped_malformed"] += 1
                continue
        else:
            match = _ACCESS_LOG_RE.match(stripped)
            if not match:
                stats["skipped_malformed"] += 1
                continue
            method = match.group("method").upper()
            target = match.group("target")
            status_code = int(match.group("status"))
            referer = match.group("referer")
            ua = match.group("ua")
            if referer and referer != "-":
                headers["Referer"] = referer
            if ua and ua != "-":
                headers["User-Agent"] = ua

        parsed = urlparse(target)
        req_path = parsed.path or "/"
        if not include_static and _is_static_path(req_path):
            stats["skipped_static"] += 1
            continue

        query = _parse_query_map(parsed.query)
        if redact_pii:
            query, n_q = redact_sensitive_value(query)
            headers, n_h = redact_sensitive_value(headers)
            stats["redacted_fields"] += n_q + n_h

        idx = len(requests) + 1
        requests.append(
            CorpusRequest(
                id=f"log-{idx:04d}",
                corpus=corpus_name,
                label=default_label,
                category="imported",
                method=method,
                path=req_path,
                query=query,
                headers=headers,
                expected_app_status=status_code,
                source=f"log-import:{log_path.name}",
                tags=["imported", "access-log"],
                notes=f"Imported from {log_path.name}",
            )
        )
        stats["imported"] += 1

    return requests, stats


def write_corpus_jsonl(requests: list[CorpusRequest], output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(r.model_dump_json() for r in requests) + ("\n" if requests else "")
    out.write_text(text, encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import HAR or nginx/Apache access logs into lab JSONL corpora.")
    sub = parser.add_subparsers(dest="format", required=True)

    for fmt in ("har", "log"):
        p = sub.add_parser(fmt)
        p.add_argument("--input", type=Path, required=True)
        p.add_argument("--output", type=Path, required=True)
        p.add_argument("--label", choices=["benign", "attack"], default="benign")
        p.add_argument("--corpus-name", default=f"{fmt}-import")
        p.add_argument("--include-static", action="store_true")
        p.add_argument("--no-redact-pii", action="store_true")
        p.add_argument("--max-requests", type=int, default=None)
        if fmt == "har":
            p.add_argument("--keep-auth-headers", action="store_true")

    args = parser.parse_args(argv)
    if args.format == "har":
        requests, stats = import_har_file(
            args.input,
            default_label=args.label,
            corpus_name=args.corpus_name,
            include_static=args.include_static,
            redact_auth=not args.keep_auth_headers,
            redact_pii=not args.no_redact_pii,
            max_requests=args.max_requests,
        )
    else:
        requests, stats = import_access_log_file(
            args.input,
            default_label=args.label,
            corpus_name=args.corpus_name,
            include_static=args.include_static,
            redact_pii=not args.no_redact_pii,
            max_requests=args.max_requests,
        )

    out = write_corpus_jsonl(requests, args.output)
    print(
        f"Imported {stats['imported']}/{stats['seen']} requests -> {out} "
        f"(static skipped: {stats['skipped_static']}, malformed: {stats['skipped_malformed']}, "
        f"redacted: {stats['redacted_fields']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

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
AUTH_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token", "proxy-authorization", "x-csrf-token"}

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|cvv|cvc|ssn|card[_-]?number|credit[_-]?card|iban|session([_-]?id)?|sid|csrf|xsrf|auth(entication|orization)?|set-cookie|cookie|sig(nature)?)",
    re.I,
)
_SENSITIVE_VAR_RE = re.compile(
    r"(REQUEST_COOKIES|REQUEST_HEADERS:(?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token)|ARGS(?::json)?\.(?:pass|pwd|secret|token|api_?key|session|csrf|auth)|ARGS:(?:pass|pwd|secret|token|api_?key|session|csrf|auth))",
    re.I,
)
_COOKIE_LINE_RE = re.compile(r"\b((?:Set-)?Cookie\s*:\s*)([^\r\n]+)", re.I)
_MATCHED_DATA_VAL_RE = re.compile(r"(Matched Data:\s*)(.+?)(\s+found within\s+)(.+)$", re.I | re.S)
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{10,}", re.I)
_BASIC_RE = re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}", re.I)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOK_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_SLACK_TOK_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_STRIPE_KEY_RE = re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")
_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@", re.I)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")

# Apache / nginx Combined (and Common) Log Format
_ACCESS_LOG_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})\s+(?:\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def _restrict_file_mode(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _redact_string(value: str) -> tuple[str, int]:
    count = 0
    for pattern, repl in (
        (_PEM_RE, "[REDACTED_PRIVATE_KEY]"),
        (_JWT_RE, "[REDACTED_JWT]"),
        (_BEARER_RE, "Bearer [REDACTED_TOKEN]"),
        (_BASIC_RE, "Basic [REDACTED_CREDENTIALS]"),
        (_AWS_KEY_RE, "[REDACTED_AWS_KEY]"),
        (_GITHUB_TOK_RE, "[REDACTED_GITHUB_TOKEN]"),
        (_SLACK_TOK_RE, "[REDACTED_SLACK_TOKEN]"),
        (_STRIPE_KEY_RE, "[REDACTED_STRIPE_KEY]"),
        (_CARD_RE, "[REDACTED_CARD]"),
    ):
        value, n = pattern.subn(repl, value)
        count += n

    value, ui_n = _URL_USERINFO_RE.subn(r"\1[REDACTED]:[REDACTED]@", value)
    count += ui_n

    value, ck_n = _COOKIE_LINE_RE.subn(r"\1[REDACTED_COOKIE]", value)
    count += ck_n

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


def redact_form_encoded(body: str) -> tuple[str, int]:
    """Redact sensitive keys/values inside application/x-www-form-urlencoded bodies."""
    if not body or "=" not in body:
        return _redact_string(body)
    pairs = parse_qsl(body, keep_blank_values=True)
    if not pairs:
        return _redact_string(body)
    total = 0
    redacted_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        rv, n = redact_sensitive_value(v, key_name=k)
        redacted_pairs.append((k, str(rv)))
        total += n
    return urlencode(redacted_pairs, doseq=False), total


def redact_body_for_content_type(body: Any, content_type: str | None = None) -> tuple[Any, int]:
    """Redact JSON, form-encoded, or raw text request bodies safely."""
    if isinstance(body, str) and content_type and "x-www-form-urlencoded" in content_type.lower():
        return redact_form_encoded(body)
    if isinstance(body, str) and (not content_type) and "=" in body and "\n" not in body and not body.lstrip().startswith(("{", "<")):
        # Heuristic fallback for form-encoded strings missing explicit Content-Type.
        if any(SENSITIVE_KEY_RE.search(k) for k, _ in parse_qsl(body, keep_blank_values=True)):
            return redact_form_encoded(body)
    return redact_sensitive_value(body)


def redact_audit_text(text: str, variable: str = "") -> tuple[str, int]:
    """Redact secrets, cookies, passwords, and tokens from ModSecurity audit-log snippets."""
    if not text:
        return text, 0
    m = _MATCHED_DATA_VAL_RE.match(text)
    target_var = variable or (m.group(4) if m else "")
    is_sensitive_var = bool(target_var and _SENSITIVE_VAR_RE.search(target_var))
    if m and is_sensitive_var:
        # Preserve variable name & rule context while removing raw secret value.
        var_part = m.group(4).split(":", 2)
        safe_target = ":".join(var_part[:2]) if len(var_part) >= 2 else var_part[0]
        return f"{m.group(1)}[REDACTED]{m.group(3)}{safe_target}: [REDACTED]", 1
    redacted, count = _redact_string(text)
    if is_sensitive_var and count == 0:
        return "[REDACTED]", 1
    return redacted, count


def redact_sensitive_value(value: Any, key_name: str = "") -> tuple[Any, int]:
    """Recursively redact secrets, tokens, payment numbers, URL credentials, and real emails."""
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
            if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str):
                rk, rv = item[0], item[1]
                red_v, n = redact_sensitive_value(rv, key_name=rk)
                out_list.append([rk, red_v] if isinstance(item, list) else (rk, red_v))
                total += n
            else:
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


def _parse_query_pairs(query_string: str) -> list[tuple[str, str]]:
    return [(k, v) for k, v in parse_qsl(query_string, keep_blank_values=True)]


def _pairs_to_compat_dict(pairs: list[tuple[str, str]]) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in pairs:
        result[k] = v
    return result


def _slug_prefix(name: str, source_bytes: bytes) -> str:
    safe = re.sub(r"[^a-zA-Z0-9]+", "-", name).strip("-").lower()[:24] or "imp"
    digest = hashlib.sha256(source_bytes).hexdigest()[:6]
    return f"{safe}-{digest}"


def _read_text_utf8_strict(path: Path) -> tuple[str, bytes]:
    if not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    raw_bytes = path.read_bytes()
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Input file '{path}' is not valid UTF-8 text: {exc}") from exc
    return text, raw_bytes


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
    text, raw_bytes = _read_text_utf8_strict(har_path)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid HAR JSON in '{har_path}': {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("log"), dict):
        raise ValueError(f"Malformed HAR file '{har_path}': expected top-level object with 'log' object.")
    entries = data["log"].get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"Malformed HAR file '{har_path}': 'log.entries' must be a list.")

    id_prefix = _slug_prefix(corpus_name, raw_bytes)
    requests: list[CorpusRequest] = []
    stats = {"seen": 0, "imported": 0, "skipped_static": 0, "skipped_malformed": 0, "redacted_fields": 0}

    for entry in entries:
        if max_requests is not None and len(requests) >= max_requests:
            break
        stats["seen"] += 1
        if not isinstance(entry, dict):
            stats["skipped_malformed"] += 1
            continue
        try:
            req_obj = entry["request"]
            if not isinstance(req_obj, dict):
                raise TypeError("request is not an object")
            method = str(req_obj["method"]).upper()
            raw_url = str(req_obj["url"])
        except (KeyError, TypeError):
            stats["skipped_malformed"] += 1
            continue

        parsed = urlparse(raw_url)
        if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
            stats["skipped_malformed"] += 1
            continue
        req_path = parsed.path or "/"
        if not req_path.startswith("/"):
            req_path = "/" + req_path
        if not include_static and _is_static_path(req_path):
            stats["skipped_static"] += 1
            continue

        # Preserve exact duplicate query parameter names and ordering.
        # Prefer HAR queryString when populated; otherwise fall back to URL query.
        har_qs = req_obj.get("queryString")
        query_pairs: list[tuple[str, str]] = []
        if isinstance(har_qs, list) and har_qs:
            for qitem in har_qs:
                if isinstance(qitem, dict) and qitem.get("name"):
                    query_pairs.append((str(qitem["name"]), str(qitem.get("value", ""))))
        else:
            query_pairs = _parse_query_pairs(parsed.query)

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
            body_text = post_data.get("text")
            if isinstance(body_text, str) and body_text != "":
                if content_type and "json" in content_type.lower():
                    try:
                        parsed_body = json.loads(body_text)
                        body = parsed_body if isinstance(parsed_body, dict) else body_text
                    except json.JSONDecodeError:
                        body = body_text
                else:
                    body = body_text

        if redact_pii:
            red_pairs: list[tuple[str, str]] = []
            for qk, qv in query_pairs:
                new_v, n_q = redact_sensitive_value(qv, key_name=qk)
                red_pairs.append((qk, str(new_v)))
                stats["redacted_fields"] += n_q
            query_pairs = red_pairs
            headers, n_h = redact_sensitive_value(headers)
            body, n_b = redact_body_for_content_type(body, content_type)
            stats["redacted_fields"] += n_h + n_b

        resp_status = (entry.get("response") or {}).get("status") if isinstance(entry.get("response"), dict) else None
        expected_status = int(resp_status) if isinstance(resp_status, int) and resp_status > 0 else 200

        idx = len(requests) + 1
        requests.append(
            CorpusRequest(
                id=f"{id_prefix}-har-{idx:04d}",
                corpus=corpus_name,
                label=default_label,
                category="imported",
                method=method,
                path=req_path,
                query=_pairs_to_compat_dict(query_pairs),
                query_params=query_pairs,
                headers=headers,
                body=body,
                content_type=content_type,
                expected_app_status=expected_status,
                body_available=True,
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
    text, raw_bytes = _read_text_utf8_strict(log_path)
    lines = text.splitlines()

    id_prefix = _slug_prefix(corpus_name, raw_bytes)
    requests: list[CorpusRequest] = []
    stats = {
        "seen": 0,
        "imported": 0,
        "skipped_static": 0,
        "skipped_malformed": 0,
        "redacted_fields": 0,
        "missing_body_warnings": 0,
    }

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
            except json.JSONDecodeError:
                stats["skipped_malformed"] += 1
                continue
            if not isinstance(obj, dict):
                stats["skipped_malformed"] += 1
                continue
            method = str(obj.get("method") or obj.get("request_method") or "").upper()
            target = str(obj.get("uri") or obj.get("request_uri") or obj.get("path") or "")
            raw_status = obj.get("status")
            if raw_status is not None and str(raw_status).isdigit():
                status_code = int(raw_status)
            if obj.get("http_user_agent"):
                headers["User-Agent"] = str(obj["http_user_agent"])
            if obj.get("http_referer") and obj["http_referer"] != "-":
                headers["Referer"] = str(obj["http_referer"])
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
        if not req_path.startswith("/"):
            req_path = "/" + req_path
        if not include_static and _is_static_path(req_path):
            stats["skipped_static"] += 1
            continue

        query_pairs = _parse_query_pairs(parsed.query)
        if redact_pii:
            red_pairs: list[tuple[str, str]] = []
            for qk, qv in query_pairs:
                new_v, n_q = redact_sensitive_value(qv, key_name=qk)
                red_pairs.append((qk, str(new_v)))
                stats["redacted_fields"] += n_q
            query_pairs = red_pairs
            headers, n_h = redact_sensitive_value(headers)
            stats["redacted_fields"] += n_h

        warnings = ["Access logs do not record HTTP request bodies; request payload cannot be reconstructed."]
        if method in ("POST", "PUT", "PATCH"):
            warnings.append(f"{method} request imported without its original body.")
            stats["missing_body_warnings"] += 1

        idx = len(requests) + 1
        requests.append(
            CorpusRequest(
                id=f"{id_prefix}-log-{idx:04d}",
                corpus=corpus_name,
                label=default_label,
                category="imported",
                method=method,
                path=req_path,
                query=_pairs_to_compat_dict(query_pairs),
                query_params=query_pairs,
                headers=headers,
                expected_app_status=status_code,
                body_available=False,
                import_warnings=warnings,
                source=f"log-import:{log_path.name}",
                tags=["imported", "access-log"],
                notes=f"Imported from {log_path.name} (bodies unavailable in access logs)",
            )
        )
        stats["imported"] += 1

    return requests, stats


def write_corpus_jsonl(requests: list[CorpusRequest], output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(r.model_dump_json() for r in requests) + ("\n" if requests else "")
    out.write_text(text, encoding="utf-8")
    _restrict_file_mode(out)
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
    try:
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
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    extra = f", missing_body_warnings: {stats['missing_body_warnings']}" if "missing_body_warnings" in stats else ""
    print(
        f"Imported {stats['imported']}/{stats['seen']} requests -> {out} "
        f"(static skipped: {stats['skipped_static']}, malformed: {stats['skipped_malformed']}, "
        f"redacted: {stats['redacted_fields']}{extra})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

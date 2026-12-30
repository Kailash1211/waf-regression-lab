from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import sys
import threading
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .audit_parser import index_by_trace_id, parse_audit_log_file
from .models import CorpusRequest, RequestResult, RunRecord, RunSummary, WafConfig

TRACE_HEADER = "X-Lab-Request-ID"
ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
SCORE_ONLY_RULE_IDS = {"949110", "959100", "980130", "980140"}


def _assert_local_target(url: str) -> None:
    host = (urlparse(url).hostname or "").lower()
    if host not in ALLOWED_LOCAL_HOSTS:
        raise ValueError(
            f"Refusing to replay against non-local host '{host}'. "
            "This lab only replays against local targets (127.0.0.1 / localhost)."
        )


def load_corpus(path: Path) -> list[CorpusRequest]:
    requests: list[CorpusRequest] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            requests.append(CorpusRequest.model_validate_json(stripped))
        except Exception as exc:
            raise ValueError(f"Invalid corpus entry at {path}:{line_no}: {exc}") from exc
    return requests


def load_corpora(paths: list[Path]) -> list[CorpusRequest]:
    items: list[CorpusRequest] = []
    for path in paths:
        items.extend(load_corpus(path))
    return items


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    sorted_vals = sorted(values)
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    low = int(rank)
    high = min(low + 1, len(sorted_vals) - 1)
    frac = rank - low
    return round(sorted_vals[low] + frac * (sorted_vals[high] - sorted_vals[low]), 2)


def _send_request(
    client: httpx.Client,
    base_url: str,
    req: CorpusRequest,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int | None, float | None, str | None]:
    headers = dict(req.headers)
    if req.content_type:
        headers["Content-Type"] = req.content_type
    if extra_headers:
        headers.update(extra_headers)

    url = f"{base_url.rstrip('/')}{req.path}"
    kwargs: dict[str, Any] = {
        "method": req.method.upper(),
        "url": url,
        "params": req.query or None,
        "headers": headers,
    }
    if isinstance(req.body, dict):
        kwargs["json"] = req.body
    elif isinstance(req.body, str):
        kwargs["content"] = req.body.encode("utf-8")

    start = time.perf_counter()
    try:
        response = client.request(**kwargs)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return response.status_code, round(elapsed_ms, 2), None
    except httpx.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return None, round(elapsed_ms, 2), str(exc)


def _warmup(client: httpx.Client, waf_url: str, app_url: str, count: int) -> None:
    for _ in range(max(0, count)):
        for url in (app_url, waf_url):
            try:
                client.get(f"{url.rstrip('/')}/health")
            except httpx.HTTPError:
                pass


def _classify_outcome(label: str, blocked: bool) -> str:
    if label == "attack":
        return "TP" if blocked else "FN"
    return "FP" if blocked else "TN"


def compute_summary(results: list[RequestResult]) -> RunSummary:
    attacks = [r for r in results if r.label == "attack"]
    benign = [r for r in results if r.label == "benign"]
    tp = sum(1 for r in results if r.outcome == "TP")
    fn = sum(1 for r in results if r.outcome == "FN")
    fp = sum(1 for r in results if r.outcome == "FP")
    tn = sum(1 for r in results if r.outcome == "TN")

    base_lat = [r.baseline_latency_ms for r in results if r.baseline_latency_ms is not None]
    waf_lat = [r.waf_latency_ms for r in results if r.waf_latency_ms is not None]
    overhead = [r.latency_overhead_ms for r in results if r.latency_overhead_ms is not None]

    rule_counter: Counter[str] = Counter()
    fp_rule_counter: Counter[str] = Counter()
    rule_messages: dict[str, str] = {}
    by_category: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "TP": 0, "FN": 0, "FP": 0, "TN": 0}
    )

    for res in results:
        cat = by_category[res.category]
        cat["total"] += 1
        cat[res.outcome] += 1
        seen_in_fp: set[str] = set()
        for rule in res.matched_rules:
            if not rule.rule_id:
                continue
            rule_counter[rule.rule_id] += 1
            if rule.rule_id not in rule_messages and rule.message:
                rule_messages[rule.rule_id] = rule.message
            if res.outcome == "FP" and rule.rule_id not in SCORE_ONLY_RULE_IDS and rule.rule_id not in seen_in_fp:
                fp_rule_counter[rule.rule_id] += 1
                seen_in_fp.add(rule.rule_id)

    for cat in by_category.values():
        cat_attacks = cat["TP"] + cat["FN"]
        cat_benign = cat["FP"] + cat["TN"]
        cat["detection_rate"] = round(cat["TP"] / cat_attacks, 4) if cat_attacks else None
        cat["false_positive_rate"] = round(cat["FP"] / cat_benign, 4) if cat_benign else None

    top_rules = [
        {"rule_id": rid, "count": count, "sample_message": rule_messages.get(rid, "")}
        for rid, count in rule_counter.most_common(10)
    ]
    top_fp_rules = [
        {"rule_id": rid, "fp_requests": count, "sample_message": rule_messages.get(rid, "")}
        for rid, count in fp_rule_counter.most_common(10)
    ]

    matched_count = sum(1 for r in results if r.audit_transaction_id)
    return RunSummary(
        total_requests=len(results),
        attacks_total=len(attacks),
        benign_total=len(benign),
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        detection_rate=round(tp / len(attacks), 4) if attacks else None,
        false_positive_rate=round(fp / len(benign), 4) if benign else None,
        avg_baseline_latency_ms=round(sum(base_lat) / len(base_lat), 2) if base_lat else None,
        avg_waf_latency_ms=round(sum(waf_lat) / len(waf_lat), 2) if waf_lat else None,
        avg_overhead_ms=round(sum(overhead) / len(overhead), 2) if overhead else None,
        p50_overhead_ms=percentile(overhead, 50),
        p95_overhead_ms=percentile(overhead, 95),
        p99_overhead_ms=percentile(overhead, 99),
        audit_matched_requests=matched_count,
        audit_unmatched_requests=len(results) - matched_count,
        top_triggered_rules=top_rules,
        top_fp_rules=top_fp_rules,
        by_category=dict(sorted(by_category.items())),
    )


def rotate_audit_log(audit_log_path: Path, max_mb: float = 25.0, backups: int = 3) -> bool:
    """Rotate ModSecurity audit log if it exceeds max_mb. Returns True when rotated."""
    if max_mb <= 0 or not audit_log_path.is_file():
        return False
    size_bytes = audit_log_path.stat().st_size
    if size_bytes < int(max_mb * 1024 * 1024):
        return False
    for idx in range(backups, 0, -1):
        src = audit_log_path.with_name(f"{audit_log_path.name}.{idx}" if idx > 1 else audit_log_path.name)
        if idx == 1:
            dst = audit_log_path.with_name(f"{audit_log_path.name}.1")
            if src.exists():
                shutil.copy2(src, dst)
                # Truncate in place so open file handles inside nginx keep writing cleanly.
                src.write_bytes(b"")
        else:
            prev = audit_log_path.with_name(f"{audit_log_path.name}.{idx - 1}")
            dst = audit_log_path.with_name(f"{audit_log_path.name}.{idx}")
            if prev.exists():
                shutil.move(str(prev), str(dst))
    return True


def run_replay(
    corpus_paths: list[Path],
    waf_url: str,
    app_url: str,
    audit_log_path: Path,
    output_dir: Path,
    config: WafConfig,
    audit_wait_seconds: float = 1.0,
    warmup_count: int = 2,
    timeout_seconds: float = 10.0,
    concurrency: int = 1,
    max_audit_mb: float = 25.0,
) -> tuple[RunRecord, Path, int]:
    _assert_local_target(waf_url)
    _assert_local_target(app_url)
    rotate_audit_log(audit_log_path, max_mb=max_audit_mb)

    requests = load_corpora(corpus_paths)
    started_at = datetime.now(timezone.utc)
    run_id = f"{started_at.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

    def _execute_one(req: CorpusRequest, client: httpx.Client) -> dict[str, Any]:
        trace_id = f"{run_id}-{req.id}-{uuid.uuid4().hex[:6]}"
        base_status, base_ms, base_err = _send_request(client, app_url, req)
        waf_status, waf_ms, waf_err = _send_request(
            client,
            waf_url,
            req,
            extra_headers={TRACE_HEADER: trace_id},
        )
        return {
            "req": req,
            "trace_id": trace_id,
            "base_status": base_status,
            "base_ms": base_ms,
            "waf_status": waf_status,
            "waf_ms": waf_ms,
            "error": waf_err or base_err,
        }

    pending: list[dict[str, Any]] = []
    if concurrency <= 1:
        with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
            _warmup(client, waf_url, app_url, warmup_count)
            for req in requests:
                pending.append(_execute_one(req, client))
    else:
        local_state = threading.local()
        clients: list[httpx.Client] = []
        clients_lock = threading.Lock()

        def _get_worker_client() -> httpx.Client:
            c = getattr(local_state, "client", None)
            if c is None:
                c = httpx.Client(timeout=timeout_seconds, follow_redirects=False)
                local_state.client = c
                with clients_lock:
                    clients.append(c)
            return c

        with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as warm_client:
            _warmup(warm_client, waf_url, app_url, warmup_count)

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                pending = list(pool.map(lambda r: _execute_one(r, _get_worker_client()), requests))
        finally:
            for c in clients:
                c.close()

    time.sleep(audit_wait_seconds)
    transactions, malformed_lines = parse_audit_log_file(audit_log_path, trace_header=TRACE_HEADER)
    tx_index = index_by_trace_id(transactions)

    results: list[RequestResult] = []
    for item in pending:
        req: CorpusRequest = item["req"]
        tx = tx_index.get(item["trace_id"])
        waf_status = item["waf_status"]

        blocked = bool(waf_status in (403, 406) or (tx and tx.interrupted))
        overhead = (
            round(item["waf_ms"] - item["base_ms"], 2)
            if item["waf_ms"] is not None and item["base_ms"] is not None
            else None
        )
        results.append(
            RequestResult(
                request_id=req.id,
                lab_trace_id=item["trace_id"],
                label=req.label,
                category=req.category,
                method=req.method.upper(),
                path=req.path,
                baseline_status=item["base_status"],
                baseline_latency_ms=item["base_ms"],
                waf_status=waf_status,
                waf_latency_ms=item["waf_ms"],
                latency_overhead_ms=overhead,
                blocked=blocked,
                outcome=_classify_outcome(req.label, blocked),
                error=item["error"],
                audit_transaction_id=tx.transaction_id if tx else None,
                inbound_anomaly_score=tx.inbound_anomaly_score if tx else 0,
                outbound_anomaly_score=tx.outbound_anomaly_score if tx else 0,
                matched_rules=tx.matched_rules if tx else [],
            )
        )

    finished_at = datetime.now(timezone.utc)
    corpus_label = "+".join(p.stem for p in corpus_paths)
    record = RunRecord(
        run_id=run_id,
        started_at=started_at,
        finished_at=finished_at,
        corpus_name=corpus_label,
        config=config.snapshot(),
        target_waf_url=waf_url,
        target_app_url=app_url,
        summary=compute_summary(results),
        results=results,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    out_file = output_dir / f"run-{run_id}.json"
    out_file.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    return record, out_file, malformed_lines


def _print_report(record: RunRecord, out_file: Path, malformed_lines: int) -> None:
    s = record.summary
    print(f"\nRun ID: {record.run_id}")
    print(f"Corpus: {record.corpus_name} ({s.total_requests} requests: {s.attacks_total} attack, {s.benign_total} benign)")
    print(f"Config Hash: {record.config.get('config_hash')} | PL={record.config.get('blocking_paranoia_level')} | CRS={record.config.get('crs_version')}")
    print(f"Saved: {out_file}")
    print(f"Audit log matched: {s.audit_matched_requests}/{s.total_requests} (unmatched: {s.audit_unmatched_requests}, malformed: {malformed_lines})")
    dr = f"{s.detection_rate * 100:.1f}%" if s.detection_rate is not None else "n/a"
    fpr = f"{s.false_positive_rate * 100:.1f}%" if s.false_positive_rate is not None else "n/a"
    print(f"Detection Rate: {dr} ({s.true_positives}/{s.attacks_total}) | False Positive Rate: {fpr} ({s.false_positives}/{s.benign_total})")
    print(f"Latency Overhead: avg={s.avg_overhead_ms} ms | p50={s.p50_overhead_ms} ms | p95={s.p95_overhead_ms} ms | p99={s.p99_overhead_ms} ms")

    print("\nBy Category:")
    print(f"  {'CATEGORY':<16} {'TOT':<5} {'TP':<4} {'FN':<4} {'FP':<4} {'TN':<4} {'DR%':<7} {'FPR%'}")
    for cat_name, cat in s.by_category.items():
        cdr = f"{cat['detection_rate'] * 100:.1f}%" if cat.get("detection_rate") is not None else "-"
        cfpr = f"{cat['false_positive_rate'] * 100:.1f}%" if cat.get("false_positive_rate") is not None else "-"
        print(f"  {cat_name:<16} {cat['total']:<5} {cat['TP']:<4} {cat['FN']:<4} {cat['FP']:<4} {cat['TN']:<4} {cdr:<7} {cfpr}")

    if s.top_fp_rules:
        print("\nTop False-Positive Rules:")
        for r in s.top_fp_rules[:10]:
            print(f"  - {r['rule_id']} ({r['fp_requests']} benign blocked): {r['sample_message']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay labeled corpora through the local ModSecurity WAF lab.")
    parser.add_argument("--corpus", type=Path, action="append", help="Corpus JSONL path (repeatable).")
    parser.add_argument("--waf-url", default="http://localhost:8088")
    parser.add_argument("--app-url", default="http://localhost:8089")
    parser.add_argument("--audit-log", type=Path, default=Path("lab/waf/logs/modsec_audit.log"))
    parser.add_argument("--output-dir", type=Path, default=Path("results"))
    parser.add_argument("--paranoia-level", type=int, choices=[1, 2, 3, 4], default=1)
    parser.add_argument("--config-id", default="day2-crs-pl1")
    parser.add_argument("--crs-version", default="4.32.0")
    parser.add_argument("--inbound-threshold", type=int, default=5)
    parser.add_argument("--outbound-threshold", type=int, default=4)
    parser.add_argument("--allowed-methods", default="GET HEAD POST PUT PATCH DELETE OPTIONS")
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--max-audit-mb", type=float, default=float(os.environ.get("WAF_LAB_MAX_AUDIT_MB", "25")))
    args = parser.parse_args(argv)

    corpus_paths = args.corpus or [Path("corpora/full-regression.jsonl")]
    config = WafConfig(
        config_id=args.config_id,
        crs_version=args.crs_version,
        blocking_paranoia_level=args.paranoia_level,
        detection_paranoia_level=args.paranoia_level,
        inbound_anomaly_threshold=args.inbound_threshold,
        outbound_anomaly_threshold=args.outbound_threshold,
        allowed_methods=args.allowed_methods,
    )
    record, out_file, malformed_lines = run_replay(
        corpus_paths=corpus_paths,
        waf_url=args.waf_url,
        app_url=args.app_url,
        audit_log_path=args.audit_log,
        output_dir=args.output_dir,
        config=config,
        warmup_count=args.warmup,
        concurrency=max(1, args.concurrency),
        max_audit_mb=args.max_audit_mb,
    )
    _print_report(record, out_file, malformed_lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())

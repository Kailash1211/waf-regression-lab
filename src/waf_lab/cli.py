from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import uvicorn

from .analysis import diff_runs, suggest_exclusions
from .corpus_builder import build_all
from .dashboard import create_app, validate_bind_security
from .diagnostics import (
    build_effective_waf_config,
    checks_to_dict,
    configure_logging,
    diagnose_waf_failure,
    parse_env_file,
    run_doctor,
    validate_env_config,
)
from .importers import import_access_log_file, import_har_file, write_corpus_jsonl
from .models import WafConfig
from .replay import _print_report, run_replay
from .storage import DEFAULT_DB_PATH, LabStorage

EXIT_OK = 0
EXIT_GATE_FAIL = 1
EXIT_RUNTIME_ERROR = 2


def _cmd_doctor(args: argparse.Namespace, log) -> int:
    checks = run_doctor(args.project_dir)
    has_fail = any(c.status == "fail" for c in checks)
    if args.json:
        print(json.dumps({"ok": not has_fail, "checks": checks_to_dict(checks)}, indent=2))
    else:
        for c in checks:
            tag = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}[c.status]
            line = f"[{tag}] {c.name:<32} {c.detail}"
            print(line)
            if c.hint and c.status != "ok":
                print(f"       -> {c.hint}")
    return EXIT_GATE_FAIL if has_fail else EXIT_OK


def _cmd_up(args: argparse.Namespace, log) -> int:
    project_dir: Path = args.project_dir
    env = os.environ.copy()
    file_env = parse_env_file(project_dir / ".env")
    for k, v in file_env.items():
        env.setdefault(k, v)

    if args.paranoia_level is not None:
        env["BLOCKING_PARANOIA"] = str(args.paranoia_level)
        env["DETECTION_PARANOIA"] = str(args.paranoia_level)
    if args.inbound_threshold is not None:
        env["ANOMALY_INBOUND"] = str(args.inbound_threshold)
    if args.outbound_threshold is not None:
        env["ANOMALY_OUTBOUND"] = str(args.outbound_threshold)

    validation = validate_env_config(
        {k: env[k] for k in ("WAF_PORT", "APP_PORT", "BLOCKING_PARANOIA", "DETECTION_PARANOIA", "ANOMALY_INBOUND", "ANOMALY_OUTBOUND", "ALLOWED_METHODS") if k in env}
    )
    bad = [c for c in validation if c.status == "fail"]
    if bad:
        for c in bad:
            log.error("Invalid config %s: %s (%s)", c.name, c.detail, c.hint)
        return EXIT_RUNTIME_ERROR

    cmd = ["docker", "compose", "-f", "docker-compose.yml"]
    if args.engine == "apache":
        cmd.extend(["-f", "docker-compose.apache.yml"])
    cmd.extend(["up", "-d", "--wait"])
    if args.build:
        cmd.append("--build")
    if args.recreate:
        cmd.append("--force-recreate")

    log.info("Starting WAF lab stack (engine=%s, PL=%s)...", args.engine, env.get("BLOCKING_PARANOIA", "1"))
    proc = subprocess.run(cmd, cwd=str(project_dir), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        combined_err = (proc.stderr or "") + "\n" + (proc.stdout or "")
        diag = diagnose_waf_failure(project_dir, error_output=combined_err)
        log.error("WAF startup failed: %s", diag.summary)
        for hint in diag.hints:
            log.error("Hint: %s", hint)
        if diag.waf_log_excerpt:
            log.error("Last WAF logs:\n%s", diag.waf_log_excerpt)
        return EXIT_RUNTIME_ERROR

    log.info("WAF lab stack is healthy (WAF: http://localhost:%s, App: http://localhost:%s).", env.get("WAF_PORT", "8088"), env.get("APP_PORT", "8089"))
    return EXIT_OK


def _cmd_down(args: argparse.Namespace, log) -> int:
    cmd = ["docker", "compose", "down"]
    if args.volumes:
        cmd.append("-v")
    proc = subprocess.run(cmd, cwd=str(args.project_dir), capture_output=True, text=True)
    if proc.returncode != 0:
        log.error("Failed to stop WAF lab: %s", (proc.stderr or proc.stdout).strip())
        return EXIT_RUNTIME_ERROR
    log.info("WAF lab stack stopped.")
    return EXIT_OK


def _cmd_run(args: argparse.Namespace, log) -> int:
    corpus_paths = args.corpus or [Path("corpora/full-regression.jsonl")]
    for p in corpus_paths:
        if not p.is_file():
            log.error("Corpus file not found: %s", p)
            return EXIT_RUNTIME_ERROR

    effective_dict = build_effective_waf_config(
        config_id=args.config_id or f"crs-pl{args.paranoia_level}",
        requested_pl=args.paranoia_level,
        requested_crs_version=args.crs_version,
        requested_inbound_threshold=args.inbound_threshold,
        requested_outbound_threshold=args.outbound_threshold,
        requested_allowed_methods=args.allowed_methods,
        rules_dir=args.rules_dir,
        container_name=args.container_name,
        verify_container=not args.no_verify_container,
    )
    config = WafConfig.model_validate(effective_dict)
    for warn in config.verification_warnings:
        log.warning("Config verification: %s", warn)

    if args.fail_on_config_mismatch and (not config.verified_against_container or config.verification_warnings):
        log.error("Strict verification enabled (--fail-on-config-mismatch): rejecting unverified or mismatched WAF configuration.")
        return EXIT_RUNTIME_ERROR

    try:
        record, out_file, malformed_lines = run_replay(
            corpus_paths=corpus_paths,
            waf_url=args.waf_url,
            app_url=args.app_url,
            audit_log_path=args.audit_log,
            output_dir=args.output_dir,
            config=config,
            warmup_count=args.warmup,
            timeout_seconds=args.timeout,
            concurrency=max(1, args.concurrency),
            max_audit_mb=args.max_audit_mb,
        )
    except Exception as exc:
        log.error("Replay failed: %s", exc)
        return EXIT_RUNTIME_ERROR

    if not args.no_save_db:
        storage = LabStorage(args.db)
        storage.save_run(record)

    s = record.summary
    gate_failures: list[str] = []
    any_gate = any(
        [
            args.min_dr is not None,
            args.max_fpr is not None,
            args.strict_audit,
            args.fail_on_config_mismatch,
        ]
    )
    if args.min_dr is not None:
        if s.valid_attacks_total == 0 or s.detection_rate is None:
            gate_failures.append("valid_attacks_total is 0 (cannot evaluate min_dr)")
        elif s.detection_rate < args.min_dr:
            gate_failures.append(f"detection_rate {s.detection_rate:.4f} < min_dr {args.min_dr:.4f}")
    if args.max_fpr is not None:
        if s.valid_benign_total == 0 or s.false_positive_rate is None:
            gate_failures.append("valid_benign_total is 0 (cannot evaluate max_fpr)")
        elif s.false_positive_rate > args.max_fpr:
            gate_failures.append(f"false_positive_rate {s.false_positive_rate:.4f} > max_fpr {args.max_fpr:.4f}")
    if args.strict_audit:
        if s.audit_unmatched_requests > 0:
            gate_failures.append(f"audit_unmatched_requests {s.audit_unmatched_requests} > 0")
        if malformed_lines > 0:
            gate_failures.append(f"malformed_audit_lines {malformed_lines} > 0")
    if (any_gate or args.fail_on_errors) and not args.allow_inconclusive:
        if s.errors_count > 0:
            gate_failures.append(f"errors_count {s.errors_count} > 0")
        if s.inconclusive_count > 0:
            gate_failures.append(f"inconclusive_count {s.inconclusive_count} > 0")
    if args.fail_on_config_mismatch:
        if not config.verified_against_container:
            log.error("Strict config verification rejected unverified WAF configuration.")
            gate_failures.append("waf_config_unverified")
        if config.verification_warnings:
            gate_failures.append("container config verification warnings present")

    if args.json:
        print(
            json.dumps(
                {
                    "run_id": record.run_id,
                    "config_hash": record.config.get("config_hash"),
                    "output_file": str(out_file),
                    "malformed_audit_lines": malformed_lines,
                    "verification_warnings": config.verification_warnings,
                    "ci_passed": not gate_failures,
                    "gate_failures": gate_failures,
                    "summary": s.model_dump(mode="json"),
                },
                indent=2,
            )
        )
    else:
        _print_report(record, out_file, malformed_lines)
        if gate_failures:
            print("\nCI GATE FAILED:")
            for g in gate_failures:
                print(f"  - {g}")
        elif any_gate:
            print("\nCI GATE PASSED")

    return EXIT_GATE_FAIL if gate_failures else EXIT_OK


def _cmd_diff(args: argparse.Namespace, log) -> int:
    storage = LabStorage(args.db)
    storage.import_results_dir(args.results_dir)
    base_run = storage.get_run(args.base, include_results=True)
    target_run = storage.get_run(args.target, include_results=True)
    if not base_run:
        log.error("Baseline run not found: %s", args.base)
        return EXIT_RUNTIME_ERROR
    if not target_run:
        log.error("Target run not found: %s", args.target)
        return EXIT_RUNTIME_ERROR

    d = diff_runs(base_run, target_run)
    rc = d["request_changes"]
    has_regression = bool(rc["newly_missed_attacks"] or rc["new_false_positives"])

    if args.json:
        print(json.dumps({**d, "has_regression": has_regression}, indent=2))
    else:
        md = d["metric_deltas"]
        print(f"Diff: {args.base} -> {args.target}")
        print(f"  Config changes: {', '.join(c['field'] for c in d['config_diff']) or 'none'}")
        print(f"  Detection Rate: {md['detection_rate']['before']} -> {md['detection_rate']['after']} (delta: {md['detection_rate']['delta']})")
        print(f"  FP Rate:        {md['false_positive_rate']['before']} -> {md['false_positive_rate']['after']} (delta: {md['false_positive_rate']['delta']})")
        print(f"  Newly caught:   {len(rc['newly_caught_attacks'])} | Newly missed: {len(rc['newly_missed_attacks'])}")
        print(f"  Resolved FPs:   {len(rc['resolved_false_positives'])} | New FPs:      {len(rc['new_false_positives'])}")
        if args.fail_on_regression and has_regression:
            print("REGRESSION CHECK FAILED")

    return EXIT_GATE_FAIL if (args.fail_on_regression and has_regression) else EXIT_OK


def _cmd_exclusions(args: argparse.Namespace, log) -> int:
    storage = LabStorage(args.db)
    storage.import_results_dir(args.results_dir)
    run = storage.get_run(args.run, include_results=True)
    if not run:
        log.error("Run not found: %s", args.run)
        return EXIT_RUNTIME_ERROR

    suggestions = suggest_exclusions(run)
    if args.json:
        print(json.dumps({"run_id": args.run, "count": len(suggestions), "suggestions": suggestions}, indent=2))
    else:
        if not suggestions:
            print(f"No false positives in run {args.run} — no exclusions suggested.")
            return EXIT_OK
        for s in suggestions:
            print(f"\n[{s['risk'].upper()} RISK] Rule {s['rule_id']} on {s['path']} ({s['variable']}) — {s['fp_count']} FP, {s['tp_overlap_count']} TP overlap")
            print(f"  Place in: {s['placement']}")
            print(f"  Why: {s['justification']}")
            print("  Snippet:")
            for line in s["snippet"].splitlines():
                print(f"    {line}")
    return EXIT_OK


def _cmd_import(args: argparse.Namespace, log) -> int:
    try:
        if args.format == "har":
            items, stats = import_har_file(
                args.input,
                default_label=args.label,
                corpus_name=args.corpus_name,
                include_static=args.include_static,
                redact_auth=not args.keep_auth_headers,
                redact_pii=not args.no_redact_pii,
                max_requests=args.max_requests,
            )
        else:
            items, stats = import_access_log_file(
                args.input,
                default_label=args.label,
                corpus_name=args.corpus_name,
                include_static=args.include_static,
                redact_pii=not args.no_redact_pii,
                max_requests=args.max_requests,
            )
        out = write_corpus_jsonl(items, args.output)
    except Exception as exc:
        log.error("Import failed: %s", exc)
        return EXIT_RUNTIME_ERROR

    print(
        f"Imported {stats['imported']}/{stats['seen']} -> {out} "
        f"(static skipped: {stats['skipped_static']}, malformed: {stats['skipped_malformed']}, "
        f"redacted: {stats['redacted_fields']})"
    )
    return EXIT_OK


def _cmd_build_corpora(args: argparse.Namespace, log) -> int:
    counts = build_all(args.output_dir)
    for name, count in counts.items():
        print(f"Wrote {args.output_dir / (name + '.jsonl')}: {count} requests")
    return EXIT_OK


def _cmd_dashboard(args: argparse.Namespace, log) -> int:
    pw = os.environ.get("WAF_LAB_DASHBOARD_PASSWORD", "")
    try:
        validate_bind_security(args.host, pw, allow_unauthenticated=args.allow_unauthenticated)
    except ValueError as exc:
        log.error("%s", exc)
        return EXIT_RUNTIME_ERROR
    app = create_app(db_path=args.db, results_dir=args.results_dir, corpora_dir=args.corpora_dir)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="waf-lab", description="WAF Regression Test Lab CLI (ModSecurity v3 + OWASP CRS).")
    parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument("--json-logs", action="store_true", help="Emit structured JSON logs to stderr.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Run pre-flight checks on Docker, config, ports, and lab files.")
    p_doc.add_argument("--project-dir", type=Path, default=Path("."))
    p_doc.add_argument("--json", action="store_true")

    p_up = sub.add_parser("up", help="Start the Docker WAF lab stack with startup diagnostics.")
    p_up.add_argument("--project-dir", type=Path, default=Path("."))
    p_up.add_argument("--paranoia-level", type=int, choices=[1, 2, 3, 4], default=None)
    p_up.add_argument("--inbound-threshold", type=int, default=None)
    p_up.add_argument("--outbound-threshold", type=int, default=None)
    p_up.add_argument("--engine", choices=["nginx", "apache"], default="nginx", help="WAF proxy engine.")
    p_up.add_argument("--build", action="store_true")
    p_up.add_argument("--recreate", action="store_true", help="Force-recreate containers so edited exclusion files reload.")

    p_down = sub.add_parser("down", help="Stop the Docker WAF lab stack.")
    p_down.add_argument("--project-dir", type=Path, default=Path("."))
    p_down.add_argument("--volumes", action="store_true")

    p_run = sub.add_parser("run", help="Replay labeled corpora and enforce optional CI quality gates.")
    p_run.add_argument("--corpus", type=Path, action="append")
    p_run.add_argument("--waf-url", default="http://localhost:8088")
    p_run.add_argument("--app-url", default="http://localhost:8089")
    p_run.add_argument("--audit-log", type=Path, default=Path("lab/waf/logs/modsec_audit.log"))
    p_run.add_argument("--output-dir", type=Path, default=Path("results"))
    p_run.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_run.add_argument("--no-save-db", action="store_true")
    p_run.add_argument("--paranoia-level", type=int, choices=[1, 2, 3, 4], default=1)
    p_run.add_argument("--config-id", default=None)
    p_run.add_argument("--crs-version", default="4.32.0")
    p_run.add_argument("--inbound-threshold", type=int, default=5)
    p_run.add_argument("--outbound-threshold", type=int, default=4)
    p_run.add_argument("--allowed-methods", default="GET HEAD POST PUT PATCH DELETE OPTIONS")
    p_run.add_argument("--warmup", type=int, default=2)
    p_run.add_argument("--concurrency", type=int, default=1, help="Parallel replay workers (default 1).")
    p_run.add_argument("--max-audit-mb", type=float, default=float(os.environ.get("WAF_LAB_MAX_AUDIT_MB", "25")))
    p_run.add_argument("--timeout", type=float, default=10.0)
    p_run.add_argument("--min-dr", type=float, default=None, help="Fail (exit 1) if detection rate < value (0.0-1.0).")
    p_run.add_argument("--max-fpr", type=float, default=None, help="Fail (exit 1) if false positive rate > value (0.0-1.0).")
    p_run.add_argument("--rules-dir", type=Path, default=Path("lab/waf/rules"))
    p_run.add_argument("--container-name", default="waf-lab-proxy")
    p_run.add_argument("--no-verify-container", action="store_true")
    p_run.add_argument("--fail-on-config-mismatch", action="store_true")
    p_run.add_argument("--fail-on-errors", action="store_true")
    p_run.add_argument("--allow-inconclusive", action="store_true")
    p_run.add_argument("--strict-audit", action="store_true", help="Fail (exit 1) if any request lacks an audit log match or lines are malformed.")
    p_run.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Compare two runs (config diff + regressions).")
    p_diff.add_argument("--base", required=True)
    p_diff.add_argument("--target", required=True)
    p_diff.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_diff.add_argument("--results-dir", type=Path, default=Path("results"))
    p_diff.add_argument("--fail-on-regression", action="store_true")
    p_diff.add_argument("--json", action="store_true")

    p_exc = sub.add_parser("exclusions", help="Suggest scoped ModSecurity exclusions for false positives.")
    p_exc.add_argument("--run", required=True)
    p_exc.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_exc.add_argument("--results-dir", type=Path, default=Path("results"))
    p_exc.add_argument("--json", action="store_true")

    p_imp = sub.add_parser("import", help="Import HAR or nginx/Apache access logs into JSONL corpus.")
    p_imp.add_argument("format", choices=["har", "log"])
    p_imp.add_argument("--input", type=Path, required=True)
    p_imp.add_argument("--output", type=Path, required=True)
    p_imp.add_argument("--label", choices=["benign", "attack"], default="benign")
    p_imp.add_argument("--corpus-name", default="imported")
    p_imp.add_argument("--include-static", action="store_true")
    p_imp.add_argument("--keep-auth-headers", action="store_true")
    p_imp.add_argument("--no-redact-pii", action="store_true")
    p_imp.add_argument("--max-requests", type=int, default=None)

    p_bc = sub.add_parser("build-corpora", help="Regenerate labeled attack and benign corpora + fixtures.")
    p_bc.add_argument("--output-dir", type=Path, default=Path("corpora"))

    p_dash = sub.add_parser("dashboard", help="Launch the local web dashboard.")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8090)
    p_dash.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_dash.add_argument("--results-dir", type=Path, default=Path("results"))
    p_dash.add_argument("--corpora-dir", type=Path, default=Path("corpora"))
    p_dash.add_argument("--allow-unauthenticated", action="store_true")

    return parser


_DISPATCH: dict[str, Any] = {
    "doctor": _cmd_doctor,
    "up": _cmd_up,
    "down": _cmd_down,
    "run": _cmd_run,
    "diff": _cmd_diff,
    "exclusions": _cmd_exclusions,
    "import": _cmd_import,
    "build-corpora": _cmd_build_corpora,
    "dashboard": _cmd_dashboard,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    log = configure_logging(level=args.log_level, json_logs=args.json_logs)
    handler = _DISPATCH[args.command]
    return int(handler(args, log))


if __name__ == "__main__":
    raise SystemExit(main())

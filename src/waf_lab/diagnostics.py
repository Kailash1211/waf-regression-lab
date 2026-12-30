from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class _JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload)


def configure_logging(level: str = "INFO", json_logs: bool = False) -> logging.Logger:
    root = logging.getLogger("waf_lab")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    if json_logs:
        handler.setFormatter(_JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(levelname)s [%(name)s] %(message)s"))
    root.addHandler(handler)
    root.propagate = False
    return root


@dataclass
class CheckResult:
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str
    hint: str = ""


@dataclass
class FailureDiagnosis:
    summary: str
    hints: list[str] = field(default_factory=list)
    waf_log_excerpt: str = ""
    app_log_excerpt: str = ""


_FAILURE_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"address already in use|port is already allocated|bind.*failed", re.I),
        "Host port conflict prevented container binding.",
        "Change WAF_PORT or APP_PORT in .env to a free port (e.g. 8088/8089), then retry.",
    ),
    (
        re.compile(r"ModSecurity.*(Rules error|Error parsing|Syntax error)|nginx:\s*\[emerg\].*modsecurity", re.I),
        "ModSecurity or OWASP CRS rule syntax error detected.",
        "Inspect lab/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf and RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf for invalid syntax or duplicate rule IDs.",
    ),
    (
        re.compile(r"nginx:\s*\[emerg\]", re.I),
        "nginx configuration error during startup.",
        "Review the nginx [emerg] line above and verify environment variables in .env.",
    ),
    (
        re.compile(r"(permission denied.*(audit|modsec|log))|((audit|modsec|log).*permission denied)", re.I),
        "Audit log directory is not writable by the container's nginx user.",
        "On Linux/macOS ensure lab/waf/logs is owned by container nginx UID 101 (e.g. `sudo chown 101:101 lab/waf/logs && chmod 750 lab/waf/logs`) and restart.",
    ),
    (
        re.compile(r"host not found in upstream|could not resolve.*app", re.I),
        "WAF proxy could not resolve the backend test app service.",
        "Verify `waf-lab-app` is healthy in `docker compose ps` and BACKEND=http://app:8000 is set.",
    ),
    (
        re.compile(r"no such file or directory|error mounting|not a directory", re.I),
        "Bind-mount path missing or mismatched.",
        "Run commands from the repository root and confirm lab/waf/rules/*.conf files exist (not directories).",
    ),
    (
        re.compile(r"cannot connect to the docker daemon|pipe/docker_engine|is the docker daemon running", re.I),
        "Docker daemon is not running or inaccessible.",
        "Start Docker Desktop (Windows/macOS) or `sudo systemctl start docker` (Linux), then retry.",
    ),
]


def analyze_failure_logs(combined_logs: str) -> tuple[str, list[str]]:
    """Classify known WAF/nginx/ModSecurity/Docker startup failures from raw logs."""
    hints: list[str] = []
    summaries: list[str] = []
    for pattern, summary, hint in _FAILURE_PATTERNS:
        if pattern.search(combined_logs):
            summaries.append(summary)
            if hint not in hints:
                hints.append(hint)
    if not summaries:
        return (
            "WAF stack failed to start cleanly (unclassified error).",
            ["Inspect `docker compose ps` and `docker logs waf-lab-proxy` for details."],
        )
    return " ".join(summaries), hints


def parse_env_file(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def validate_env_config(env: dict[str, str]) -> list[CheckResult]:
    results: list[CheckResult] = []
    for key in ("WAF_PORT", "APP_PORT"):
        raw = env.get(key)
        if raw is None:
            continue
        if not raw.isdigit() or not (1 <= int(raw) <= 65535):
            results.append(CheckResult(f"env:{key}", "fail", f"Invalid port '{raw}'", "Use an integer between 1 and 65535."))
        else:
            results.append(CheckResult(f"env:{key}", "ok", f"Port {raw}"))

    for key in ("BLOCKING_PARANOIA", "DETECTION_PARANOIA"):
        raw = env.get(key)
        if raw is None:
            continue
        if raw not in {"1", "2", "3", "4"}:
            results.append(CheckResult(f"env:{key}", "fail", f"Invalid paranoia level '{raw}'", "Set to 1, 2, 3, or 4."))
        else:
            results.append(CheckResult(f"env:{key}", "ok", f"PL{raw}"))

    for key in ("ANOMALY_INBOUND", "ANOMALY_OUTBOUND"):
        raw = env.get(key)
        if raw is None:
            continue
        if not raw.isdigit() or int(raw) < 1:
            results.append(CheckResult(f"env:{key}", "fail", f"Invalid threshold '{raw}'", "Use a positive integer (default 5 inbound / 4 outbound)."))
        else:
            results.append(CheckResult(f"env:{key}", "ok", f"Threshold {raw}"))

    methods = env.get("ALLOWED_METHODS")
    if methods is not None and not methods.strip():
        results.append(CheckResult("env:ALLOWED_METHODS", "fail", "ALLOWED_METHODS is empty", "Set e.g. 'GET HEAD POST PUT PATCH DELETE OPTIONS'."))
    elif methods:
        results.append(CheckResult("env:ALLOWED_METHODS", "ok", methods.strip()))

    return results


def _run_cmd(cmd: list[str], cwd: Path | None = None, timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def check_port_available(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex((host, port)) != 0


def run_doctor(project_dir: Path = Path(".")) -> list[CheckResult]:
    checks: list[CheckResult] = []
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 11):
        checks.append(CheckResult("python", "ok", py_ver))
    else:
        checks.append(CheckResult("python", "fail", py_ver, "Python 3.11+ is required."))

    docker_bin = shutil.which("docker")
    docker_ok = False
    if not docker_bin:
        checks.append(CheckResult("docker", "fail", "docker CLI not found", "Install Docker Desktop or Docker Engine."))
    else:
        info = _run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"])
        if info.returncode == 0:
            docker_ok = True
            checks.append(CheckResult("docker", "ok", f"Daemon running (v{info.stdout.strip()})"))
        else:
            checks.append(CheckResult("docker", "fail", "Daemon unreachable", "Start Docker Desktop or Docker service."))

        comp = _run_cmd(["docker", "compose", "version", "--short"])
        if comp.returncode == 0:
            checks.append(CheckResult("docker-compose", "ok", f"v{comp.stdout.strip()}"))
        else:
            checks.append(CheckResult("docker-compose", "fail", "Compose plugin missing", "Install Docker Compose v2+."))

    env_path = project_dir / ".env"
    if env_path.exists():
        checks.append(CheckResult("env-file", "ok", str(env_path)))
        env = parse_env_file(env_path)
        checks.extend(validate_env_config(env))
    else:
        checks.append(CheckResult("env-file", "warn", ".env missing (using defaults)", "Copy .env.example to .env."))
        env = parse_env_file(project_dir / ".env.example")

    # Check exclusion files exist as files (not auto-created directories from failed mounts).
    for rel in (
        "lab/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf",
        "lab/waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf",
    ):
        p = project_dir / rel
        if p.is_file():
            checks.append(CheckResult(f"rule-file:{p.name}", "ok", "present"))
        else:
            checks.append(CheckResult(f"rule-file:{p.name}", "fail", "missing or not a regular file", f"Create file {rel} before running docker compose up."))

    if (project_dir / "corpora/full-regression.jsonl").is_file():
        checks.append(CheckResult("corpus:full-regression", "ok", "ready"))
    else:
        checks.append(CheckResult("corpus:full-regression", "warn", "not built yet", "Run `waf-lab build-corpora`."))

    if docker_ok:
        ps = _run_cmd(["docker", "compose", "ps", "--format", "json"], cwd=project_dir)
        running_services: dict[str, str] = {}
        if ps.returncode == 0 and ps.stdout.strip():
            for line in ps.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    if isinstance(item, dict) and item.get("Service"):
                        running_services[item["Service"]] = str(item.get("Health") or item.get("State") or "unknown")
                except json.JSONDecodeError:
                    continue
        if running_services:
            for svc, health in sorted(running_services.items()):
                status = "ok" if health in ("healthy", "running") else "warn"
                checks.append(CheckResult(f"service:{svc}", status, health))
        else:
            # Stack is stopped: check whether configured host ports are free.
            for key, default in (("WAF_PORT", 8088), ("APP_PORT", 8089)):
                raw = env.get(key)
                port = int(raw) if raw and raw.isdigit() else default
                if check_port_available("127.0.0.1", port):
                    checks.append(CheckResult(f"port:{port}", "ok", f"free for {key}"))
                else:
                    checks.append(CheckResult(f"port:{port}", "fail", f"already in use ({key})", f"Change {key} in .env to an unused port."))

    return checks


def diagnose_waf_failure(project_dir: Path = Path("."), error_output: str = "", tail_lines: int = 80) -> FailureDiagnosis:
    waf_logs = ""
    app_logs = ""
    try:
        wr = _run_cmd(["docker", "logs", "--tail", str(tail_lines), "waf-lab-proxy"], cwd=project_dir)
        waf_logs = (wr.stdout or "") + (wr.stderr or "")
    except Exception:
        pass
    try:
        ar = _run_cmd(["docker", "logs", "--tail", "40", "waf-lab-app"], cwd=project_dir)
        app_logs = (ar.stdout or "") + (ar.stderr or "")
    except Exception:
        pass

    combined = "\n".join(part for part in (error_output, waf_logs, app_logs) if part)
    summary, hints = analyze_failure_logs(combined)
    return FailureDiagnosis(
        summary=summary,
        hints=hints,
        waf_log_excerpt=waf_logs.strip()[-2000:],
        app_log_excerpt=app_logs.strip()[-1000:],
    )


def read_exclusion_file_snapshot(path: Path) -> tuple[list[str], str, str]:
    """Read a ModSecurity exclusion file and return (summary_rule_ids, sha256_hex, active_text)."""
    if not path.is_file():
        return [], "", ""
    raw = path.read_text(encoding="utf-8", errors="replace")
    active_lines = [line.rstrip() for line in raw.splitlines() if line.strip() and not line.strip().startswith("#")]
    active_text = "\n".join(active_lines)
    digest = hashlib.sha256(active_text.encode("utf-8")).hexdigest()[:16] if active_text else hashlib.sha256(b"").hexdigest()[:16]

    rule_ids = re.findall(r"\bid:(\d+)", active_text)
    remove_ids = re.findall(r"ruleRemove(?:Target)?ById=(\d+)", active_text)
    sec_remove = re.findall(r"SecRuleRemoveById\s+(\d+)", active_text, re.I)
    summary = []
    for rid in rule_ids:
        summary.append(f"rule:{rid}")
    for rid in sorted(set(remove_ids + sec_remove)):
        summary.append(f"excludes:{rid}")
    if not summary and active_lines:
        summary = active_lines[:10]
    return summary, digest, active_text


def parse_waf_startup_logs(logs: str) -> dict[str, Any]:
    """Extract actually loaded ModSecurity/CRS settings from nginx container startup logs."""
    parsed: dict[str, Any] = {}
    for key, pattern in (
        ("blocking_paranoia_level", r"blocking_paranoia_level=(\d+)"),
        ("detection_paranoia_level", r"detection_paranoia_level=(\d+)"),
        ("inbound_anomaly_score_threshold", r"inbound_anomaly_score_threshold=(\d+)"),
        ("outbound_anomaly_score_threshold", r"outbound_anomaly_score_threshold=(\d+)"),
        ("loaded_rules_count", r"rules loaded inline/local/remote:\s*\d+/(\d+)/\d+"),
    ):
        m = re.search(pattern, logs)
        if m:
            parsed[key] = int(m.group(1))
    m_modsec = re.search(r"libmodsecurity3 version\s+([0-9.]+)", logs)
    if m_modsec:
        parsed["modsecurity_version"] = m_modsec.group(1)
    m_methods = re.search(r"allowed_methods=([^\r\n]+)", logs)
    if m_methods:
        parsed["allowed_methods"] = m_methods.group(1).strip()
    return parsed


def _parse_iso_utc(ts: str) -> datetime | None:
    if not ts:
        return None
    normalized = ts.strip().replace("Z", "+00:00")
    # Truncate nanoseconds to microseconds for Python datetime.fromisoformat.
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?([+-]\d{2}:\d{2})$", normalized)
    if m:
        frac = (m.group(2) or "")[:7]
        normalized = f"{m.group(1)}{frac}{m.group(3)}"
    try:
        return datetime.fromisoformat(normalized).astimezone(timezone.utc)
    except ValueError:
        return None


def inspect_running_waf_container(container_name: str = "waf-lab-proxy") -> dict[str, Any] | None:
    """Inspect live Docker container env, image digest, CRS version, startup loaded config, and mounted exclusions."""
    if not shutil.which("docker"):
        return None
    try:
        proc = _run_cmd(["docker", "inspect", container_name], timeout=10)
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        items = json.loads(proc.stdout)
        if not items or not isinstance(items, list):
            return None
        info = items[0]
        state = info.get("State") or {}
        started_at = str(state.get("StartedAt") or "")
        cfg = info.get("Config") or {}
        env_map: dict[str, str] = {}
        for entry in cfg.get("Env") or []:
            if "=" in entry:
                k, v = entry.split("=", 1)
                env_map[k] = v

        image_ref = str(cfg.get("Image") or "")
        image_id = str(info.get("Image") or "")
        repo_digest = ""
        img_proc = _run_cmd(["docker", "image", "inspect", image_id, "--format", "{{json .RepoDigests}}"], timeout=10)
        if img_proc.returncode == 0 and img_proc.stdout.strip():
            try:
                digests = json.loads(img_proc.stdout.strip())
                if isinstance(digests, list) and digests:
                    repo_digest = str(digests[0])
            except json.JSONDecodeError:
                pass

        crs_version = ""
        ver_proc = _run_cmd(
            [
                "docker",
                "exec",
                container_name,
                "sh",
                "-c",
                "grep -m1 -oE \"ver:'OWASP_CRS/[0-9]+\\.[0-9]+\\.[0-9]+'\" /etc/modsecurity.d/owasp-crs/rules/REQUEST-901-INITIALIZATION.conf 2>/dev/null || grep -m1 -oE \"OWASP CRS ver\\.[0-9]+\\.[0-9]+\\.[0-9]+\" /etc/modsecurity.d/owasp-crs/crs-setup.conf 2>/dev/null || true",
            ],
            timeout=10,
        )
        if ver_proc.returncode == 0 and ver_proc.stdout.strip():
            m = re.search(r"(\d+\.\d+\.\d+)", ver_proc.stdout.strip())
            crs_version = m.group(1) if m else ver_proc.stdout.strip()

        logs_proc = _run_cmd(["docker", "logs", "--tail", "250", container_name], timeout=10)
        startup_loaded = parse_waf_startup_logs((logs_proc.stdout or "") + "\n" + (logs_proc.stderr or ""))

        before_content = ""
        after_content = ""
        for target_var, remote_path in (
            ("before", "/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"),
            ("after", "/etc/modsecurity.d/owasp-crs/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf"),
        ):
            rp = _run_cmd(["docker", "exec", container_name, "cat", remote_path], timeout=10)
            if rp.returncode == 0:
                if target_var == "before":
                    before_content = rp.stdout
                else:
                    after_content = rp.stdout

        return {
            "container_name": container_name,
            "started_at": started_at,
            "image": image_ref,
            "image_digest": repo_digest or image_id,
            "crs_version": crs_version,
            "startup_loaded": startup_loaded,
            "env": env_map,
            "before_crs_raw": before_content,
            "after_crs_raw": after_content,
        }
    except Exception:
        return None


def _parse_active_exclusion_text(raw: str) -> tuple[list[str], str, str]:
    active_lines = [line.rstrip() for line in raw.splitlines() if line.strip() and not line.strip().startswith("#")]
    active_text = "\n".join(active_lines)
    digest = hashlib.sha256(active_text.encode("utf-8")).hexdigest()[:16]
    rule_ids = re.findall(r"\bid:(\d+)", active_text)
    remove_ids = re.findall(r"ruleRemove(?:Target)?ById=(\d+)", active_text)
    sec_remove = re.findall(r"SecRuleRemoveById\s+(\d+)", active_text, re.I)
    summary = [f"rule:{rid}" for rid in rule_ids] + [f"excludes:{rid}" for rid in sorted(set(remove_ids + sec_remove))]
    if not summary and active_lines:
        summary = active_lines[:10]
    return summary, digest, active_text


def build_effective_waf_config(
    *,
    config_id: str,
    requested_pl: int | None = None,
    requested_crs_version: str = "4.32.0",
    requested_inbound_threshold: int | None = None,
    requested_outbound_threshold: int | None = None,
    requested_allowed_methods: str | None = None,
    rules_dir: Path = Path("lab/waf/rules"),
    container_name: str = "waf-lab-proxy",
    verify_container: bool = True,
) -> dict[str, Any]:
    """Build effective WAF config snapshot from mounted files and (when available) live container."""
    warnings: list[str] = []
    verified = False

    before_path = rules_dir / "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
    after_path = rules_dir / "RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf"
    b_summary, b_sha, b_text = read_exclusion_file_snapshot(before_path)
    a_summary, a_sha, a_text = read_exclusion_file_snapshot(after_path)

    engine = "nginx-modsecurity-v3"
    modsecurity_version = ""
    loaded_rules_count: int | None = None
    container_started_at = ""
    waf_image = "owasp/modsecurity-crs:nginx"
    waf_image_digest = ""
    crs_version = requested_crs_version
    blocking_pl = requested_pl or 1
    detection_pl = requested_pl or 1
    inbound_thr = requested_inbound_threshold if requested_inbound_threshold is not None else 5
    outbound_thr = requested_outbound_threshold if requested_outbound_threshold is not None else 4
    rule_engine = "On"
    audit_engine = "On"
    allowed_methods = requested_allowed_methods or "GET HEAD POST PUT PATCH DELETE OPTIONS"

    live = inspect_running_waf_container(container_name) if verify_container else None
    if live:
        env = live["env"]
        startup = live.get("startup_loaded") or {}
        container_started_at = str(live.get("started_at") or "")
        modsecurity_version = str(startup.get("modsecurity_version") or "")
        loaded_rules_count = startup.get("loaded_rules_count")
        waf_image = live["image"] or waf_image
        waf_image_digest = live["image_digest"]
        if "apache" in waf_image.lower():
            engine = "apache-modsecurity-v3"
        if live["crs_version"]:
            crs_version = live["crs_version"]

        verified = True
        if loaded_rules_count is None or loaded_rules_count <= 0:
            verified = False
            warnings.append("Could not verify ModSecurity loaded rules count from container startup logs.")

        live_bpl = env.get("BLOCKING_PARANOIA")
        live_dpl = env.get("DETECTION_PARANOIA")
        live_in = env.get("ANOMALY_INBOUND")
        live_out = env.get("ANOMALY_OUTBOUND")
        live_re = env.get("MODSEC_RULE_ENGINE")
        live_ae = env.get("MODSEC_AUDIT_ENGINE")
        live_methods = env.get("ALLOWED_METHODS")

        if live_bpl and live_bpl.isdigit():
            actual_bpl = int(live_bpl)
            if requested_pl is not None and requested_pl != actual_bpl:
                warnings.append(f"Requested PL={requested_pl} differs from running container BLOCKING_PARANOIA={actual_bpl}; recorded actual container value.")
            blocking_pl = actual_bpl
        if "blocking_paranoia_level" in startup and startup["blocking_paranoia_level"] != blocking_pl:
            verified = False
            warnings.append(
                f"ModSecurity startup log blocking_paranoia_level={startup['blocking_paranoia_level']} "
                f"differs from container env BLOCKING_PARANOIA={blocking_pl}."
            )
        if live_dpl and live_dpl.isdigit():
            detection_pl = int(live_dpl)
        if "detection_paranoia_level" in startup and startup["detection_paranoia_level"] != detection_pl:
            verified = False
            warnings.append(
                f"ModSecurity startup log detection_paranoia_level={startup['detection_paranoia_level']} "
                f"differs from container env DETECTION_PARANOIA={detection_pl}."
            )
        if live_in and live_in.isdigit():
            actual_in = int(live_in)
            if requested_inbound_threshold is not None and requested_inbound_threshold != actual_in:
                warnings.append(f"Requested inbound threshold={requested_inbound_threshold} differs from container ANOMALY_INBOUND={actual_in}; recorded actual container value.")
            inbound_thr = actual_in
        if "inbound_anomaly_score_threshold" in startup and startup["inbound_anomaly_score_threshold"] != inbound_thr:
            verified = False
            warnings.append(
                f"ModSecurity startup log inbound_anomaly_score_threshold={startup['inbound_anomaly_score_threshold']} "
                f"differs from container env ANOMALY_INBOUND={inbound_thr}."
            )
        if live_out and live_out.isdigit():
            actual_out = int(live_out)
            if requested_outbound_threshold is not None and requested_outbound_threshold != actual_out:
                warnings.append(f"Requested outbound threshold={requested_outbound_threshold} differs from container ANOMALY_OUTBOUND={actual_out}; recorded actual container value.")
            outbound_thr = actual_out
        if "outbound_anomaly_score_threshold" in startup and startup["outbound_anomaly_score_threshold"] != outbound_thr:
            verified = False
            warnings.append(
                f"ModSecurity startup log outbound_anomaly_score_threshold={startup['outbound_anomaly_score_threshold']} "
                f"differs from container env ANOMALY_OUTBOUND={outbound_thr}."
            )
        if live_re:
            rule_engine = live_re
        if live_ae:
            audit_engine = live_ae
        if live_methods:
            if requested_allowed_methods is not None and requested_allowed_methods.strip() != live_methods.strip():
                warnings.append(f"Requested ALLOWED_METHODS differs from container value '{live_methods}'; recorded actual container value.")
            allowed_methods = live_methods

        # Verify exclusion files match container copy AND were not edited after container startup.
        cb_sum, cb_sha, cb_text = _parse_active_exclusion_text(live.get("before_crs_raw", ""))
        ca_sum, ca_sha, ca_text = _parse_active_exclusion_text(live.get("after_crs_raw", ""))
        if b_sha and cb_sha and b_sha != cb_sha:
            verified = False
            warnings.append("Host REQUEST-900 exclusion file differs from container copy (run `waf-lab up --recreate`).")
        if a_sha and ca_sha and a_sha != ca_sha:
            verified = False
            warnings.append("Host RESPONSE-999 exclusion file differs from container copy (run `waf-lab up --recreate`).")

        started_dt = _parse_iso_utc(container_started_at)
        if started_dt is not None:
            for label, fpath in (("REQUEST-900", before_path), ("RESPONSE-999", after_path)):
                if fpath.is_file():
                    mtime_dt = datetime.fromtimestamp(fpath.stat().st_mtime, tz=timezone.utc)
                    # Allow 2s tolerance for container startup filesystem ordering.
                    if (mtime_dt - started_dt).total_seconds() > 2.0:
                        verified = False
                        warnings.append(
                            f"{label} exclusion file was modified after WAF container started; run `waf-lab up --recreate` to reload."
                        )

        b_summary, b_sha, b_text = cb_sum, cb_sha, cb_text
        a_summary, a_sha, a_text = ca_sum, ca_sha, ca_text
    elif verify_container:
        warnings.append(f"Could not inspect running container '{container_name}'; recorded requested/host settings without live verification.")

    return {
        "config_id": config_id,
        "engine": engine,
        "modsecurity_version": modsecurity_version,
        "loaded_rules_count": loaded_rules_count,
        "container_started_at": container_started_at,
        "waf_image": waf_image,
        "waf_image_digest": waf_image_digest,
        "crs_version": crs_version,
        "blocking_paranoia_level": blocking_pl,
        "detection_paranoia_level": detection_pl,
        "inbound_anomaly_threshold": inbound_thr,
        "outbound_anomaly_threshold": outbound_thr,
        "rule_engine": rule_engine,
        "audit_engine": audit_engine,
        "exclusions_before_crs": b_summary,
        "exclusions_after_crs": a_summary,
        "exclusions_before_crs_sha256": b_sha,
        "exclusions_after_crs_sha256": a_sha,
        "exclusions_before_crs_content": b_text,
        "exclusions_after_crs_content": a_text,
        "allowed_methods": allowed_methods,
        "verified_against_container": verified,
        "verification_warnings": warnings,
    }


def checks_to_dict(checks: list[CheckResult]) -> list[dict[str, Any]]:
    return [{"name": c.name, "status": c.status, "detail": c.detail, "hint": c.hint} for c in checks]

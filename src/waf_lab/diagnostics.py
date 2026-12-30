from __future__ import annotations

import json
import logging
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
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
        "On Linux/macOS run `chmod -R 777 lab/waf/logs` (or chown to container nginx UID 101) and restart.",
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


def checks_to_dict(checks: list[CheckResult]) -> list[dict[str, Any]]:
    return [{"name": c.name, "status": c.status, "detail": c.detail, "hint": c.hint} for c in checks]

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .analysis import diff_runs, suggest_exclusions
from .storage import DEFAULT_DB_PATH, LabStorage

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
LOCAL_BIND_HOSTS = {"127.0.0.1", "localhost", "::1"}

_CSP = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)


def _load_corpus_index(corpora_dir: Path) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    if not corpora_dir.exists():
        return index
    for path in sorted(corpora_dir.glob("*.jsonl")):
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                obj = json.loads(stripped)
                req_id = obj.get("id")
                if req_id and req_id not in index:
                    index[str(req_id)] = obj
        except Exception:
            continue
    return index


def _check_basic_auth(auth_header: str | None, expected_user: str, expected_password: str) -> bool:
    if not auth_header or not auth_header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(auth_header[6:].strip(), validate=True).decode("utf-8")
        user, sep, password = decoded.partition(":")
        if not sep:
            return False
        return secrets.compare_digest(user, expected_user) and secrets.compare_digest(password, expected_password)
    except Exception:
        return False


def validate_bind_security(host: str, password: str | None, allow_unauthenticated: bool = False) -> None:
    """Fail closed when binding outside loopback without dashboard authentication."""
    if host.lower() not in LOCAL_BIND_HOSTS and not password and not allow_unauthenticated:
        raise ValueError(
            f"Refusing to bind dashboard to non-loopback host '{host}' without authentication. "
            "Set WAF_LAB_DASHBOARD_PASSWORD (and optional WAF_LAB_DASHBOARD_USER) or bind to 127.0.0.1."
        )


def create_app(
    db_path: str | Path = DEFAULT_DB_PATH,
    results_dir: str | Path = "results",
    corpora_dir: str | Path = "corpora",
    auto_import: bool = True,
    auth_user: str | None = None,
    auth_password: str | None = None,
) -> FastAPI:
    storage = LabStorage(db_path)
    results_path = Path(results_dir)
    corpora_path = Path(corpora_dir)

    if auto_import:
        storage.import_results_dir(results_path)

    configured_user = auth_user if auth_user is not None else os.environ.get("WAF_LAB_DASHBOARD_USER", "admin")
    configured_password = (
        auth_password if auth_password is not None else os.environ.get("WAF_LAB_DASHBOARD_PASSWORD", "")
    )

    app = FastAPI(title="WAF Regression Test Lab Dashboard", version="1.2.0")

    @app.middleware("http")
    async def security_and_auth_middleware(request: Request, call_next) -> Response:
        if configured_password and request.url.path != "/health":
            auth_header = request.headers.get("Authorization")
            if not _check_basic_auth(auth_header, configured_user, configured_password):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Authentication required"},
                    headers={
                        "WWW-Authenticate": 'Basic realm="WAF Regression Lab"',
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                        "Cache-Control": "no-store",
                    },
                )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = _CSP
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    app.state.storage = storage
    app.state.results_dir = results_path
    app.state.corpora_dir = corpora_path

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "dashboard.html", {"title": "WAF Regression Lab"})

    @app.post("/api/runs/import")
    def import_runs() -> dict[str, int]:
        return storage.import_results_dir(results_path)

    @app.get("/api/runs")
    def list_runs() -> dict[str, Any]:
        return {"runs": storage.list_runs()}

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        run = storage.get_run(run_id, include_results=False)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        return run

    @app.get("/api/runs/{run_id}/results")
    def get_run_results(
        run_id: str,
        outcome: str | None = Query(default=None),
        category: str | None = Query(default=None),
        rule_id: str | None = Query(default=None),
        q: str | None = Query(default=None),
    ) -> dict[str, Any]:
        if not storage.get_run(run_id, include_results=False):
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        items = storage.get_results(run_id, outcome=outcome, category=category, rule_id=rule_id, query=q)
        return {"run_id": run_id, "count": len(items), "results": items}

    @app.get("/api/runs/{run_id}/results/{request_id}")
    def get_request_detail(run_id: str, request_id: str) -> dict[str, Any]:
        item = storage.get_single_result(run_id, request_id)
        if not item:
            raise HTTPException(status_code=404, detail=f"Request '{request_id}' not found in run '{run_id}'")
        if item.get("request_snapshot") is not None:
            item["request_payload"] = item["request_snapshot"]
            item["payload_source"] = "stored_snapshot"
        else:
            corpus_index = _load_corpus_index(corpora_path)
            fallback = corpus_index.get(request_id)
            item["request_payload"] = fallback
            item["payload_source"] = "corpus_fallback" if fallback is not None else "unavailable"
        return item

    @app.get("/api/runs/{run_id}/exclusions")
    def get_exclusions(run_id: str) -> dict[str, Any]:
        run = storage.get_run(run_id, include_results=True)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        suggestions = suggest_exclusions(run)
        return {"run_id": run_id, "count": len(suggestions), "suggestions": suggestions}

    @app.get("/api/diff")
    def get_diff(
        base: str = Query(..., description="Baseline run_id"),
        target: str = Query(..., description="Target run_id"),
    ) -> dict[str, Any]:
        base_run = storage.get_run(base, include_results=True)
        target_run = storage.get_run(target, include_results=True)
        if not base_run:
            raise HTTPException(status_code=404, detail=f"Baseline run '{base}' not found")
        if not target_run:
            raise HTTPException(status_code=404, detail=f"Target run '{target}' not found")
        return diff_runs(base_run, target_run)

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start the WAF Regression Lab dashboard server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    parser.add_argument("--corpora-dir", type=Path, default=Path("corpora"))
    parser.add_argument("--allow-unauthenticated", action="store_true")
    args = parser.parse_args(argv)

    pw = os.environ.get("WAF_LAB_DASHBOARD_PASSWORD", "")
    validate_bind_security(args.host, pw, allow_unauthenticated=args.allow_unauthenticated)

    app = create_app(db_path=args.db, results_dir=args.results_dir, corpora_dir=args.corpora_dir)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

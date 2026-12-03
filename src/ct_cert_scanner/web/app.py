"""FastAPI UI: start a scan, watch it, and download the report."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from ct_cert_scanner.domain import DomainError, normalize_domain
from ct_cert_scanner.models import (
    ScanOptions,
    default_connect_failures,
    default_connect_jitter,
    default_host_deadline,
    default_host_timeout,
    default_per_ip_concurrency,
    default_probe_jitter,
    default_scan_deadline,
    validate_options,
)
from ct_cert_scanner.pdf import PdfError, render_pdf_bytes
from ct_cert_scanner.report_html import render_html
from ct_cert_scanner.report_markdown import render_markdown
from ct_cert_scanner.web.basepath import BasePathMiddleware, configured_base_path, join_base
from ct_cert_scanner.web.jobs import Job, JobStore, TooManyScans, default_data_dir, job_public

_ROOT = Path(__file__).resolve().parent
_TEMPLATES = Jinja2Templates(directory=str(_ROOT / "templates"))


class ScanIn(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    port: int = 443
    max_hosts: int = 25
    ct_timeout: float = 45
    ct_retries: int = 4
    ct_limit: int = 2000
    exclude_expired: bool = False
    postgres_fallback: bool = True
    certspotter_fallback: bool = True
    concurrency: int = 6
    per_server_connections: int = 4
    network_timeout: int = 8
    network_retries: int = 0
    host_timeout: int | None = None
    connect_jitter: str | None = None
    probe_jitter: str | None = None
    per_ip_concurrency: int | None = None
    host_deadline: int | None = None
    scan_deadline: int | None = None
    connect_failures: int | None = None
    full: bool = False
    ct_only: bool = False
    expiry_days: int = 30


def create_app(runner=None, base_path: str | None = None, data_dir=None):
    """Build the UI.

    ``base_path=None`` reads ``CT_CERT_SCANNER_BASE_PATH``. Pass ``""`` to force
    the site root even when that variable is set. The returned app accepts the
    prefix both when a proxy strips it and when the prefix is still on the path.

    ``data_dir`` is where finished scans are stored. ``None`` uses
    ``CT_CERT_SCANNER_DATA_DIR`` or ``~/.local/share/ct-cert-scanner``.
    """
    configured = configured_base_path(base_path)
    app = FastAPI(title="ct-cert-scanner", docs_url=None, redoc_url=None)
    app.state.jobs = JobStore(runner=runner, data_dir=data_dir or default_data_dir())
    app.state.base_path = configured
    app.mount("/static", StaticFiles(directory=str(_ROOT / "static")), name="static")

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> HTMLResponse:
        return _page(
            request,
            "home.html",
            host_timeout=default_host_timeout(),
            connect_jitter=default_connect_jitter(),
            probe_jitter=default_probe_jitter(),
            per_ip_concurrency=default_per_ip_concurrency(),
            host_deadline=default_host_deadline(),
            scan_deadline=default_scan_deadline(),
            connect_failures=default_connect_failures(),
        )

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    def scan_page(request: Request, scan_id: str) -> HTMLResponse:
        job = request.app.state.jobs.get(scan_id)
        if job is None:
            return _page(request, "scan.html", missing=True, scan_id=scan_id, domain="")
        return _page(
            request,
            "scan.html",
            missing=False,
            scan_id=job.id,
            domain=job.options.get("domain", ""),
        )

    @app.post("/api/scans")
    def start_scan(payload: ScanIn, request: Request) -> dict:
        try:
            options = validate_options(
                ScanOptions(
                    domain=normalize_domain(payload.domain),
                    port=payload.port,
                    max_hosts=payload.max_hosts,
                    ct_timeout=payload.ct_timeout,
                    ct_retries=payload.ct_retries,
                    ct_limit=payload.ct_limit,
                    exclude_expired=payload.exclude_expired,
                    postgres_fallback=payload.postgres_fallback,
                    certspotter_fallback=payload.certspotter_fallback,
                    concurrency=payload.concurrency,
                    per_server_connections=payload.per_server_connections,
                    network_timeout=payload.network_timeout,
                    network_retries=payload.network_retries,
                    host_timeout=(
                        payload.host_timeout
                        if payload.host_timeout is not None
                        else default_host_timeout()
                    ),
                    connect_jitter=(
                        payload.connect_jitter
                        if payload.connect_jitter is not None
                        else default_connect_jitter()
                    ),
                    probe_jitter=(
                        payload.probe_jitter
                        if payload.probe_jitter is not None
                        else default_probe_jitter()
                    ),
                    per_ip_concurrency=(
                        payload.per_ip_concurrency
                        if payload.per_ip_concurrency is not None
                        else default_per_ip_concurrency()
                    ),
                    host_deadline=(
                        payload.host_deadline
                        if payload.host_deadline is not None
                        else default_host_deadline()
                    ),
                    scan_deadline=(
                        payload.scan_deadline
                        if payload.scan_deadline is not None
                        else default_scan_deadline()
                    ),
                    connect_failures=(
                        payload.connect_failures
                        if payload.connect_failures is not None
                        else default_connect_failures()
                    ),
                    full=payload.full,
                    ct_only=payload.ct_only,
                    expiry_days=payload.expiry_days,
                )
            )
        except DomainError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            job = request.app.state.jobs.start(options)
        except TooManyScans as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"id": job.id, "url": join_base(_request_base(request), f"/scans/{job.id}")}

    @app.get("/api/scans/{scan_id}")
    def scan_state(scan_id: str, request: Request) -> dict:
        return job_public(_job_or_404(request, scan_id))

    @app.get("/api/scans/{scan_id}/events")
    async def scan_events(scan_id: str, request: Request) -> StreamingResponse:
        _job_or_404(request, scan_id)

        async def generate():
            job = request.app.state.jobs.get(scan_id)
            index = resume_index(
                request.headers.get("last-event-id"),
                len(job.events) if job is not None else 0,
            )
            last_beat = time.monotonic()
            while True:
                if await request.is_disconnected():
                    break
                job = request.app.state.jobs.get(scan_id)
                if job is None:
                    missing = "This scan is not on this server."
                    yield format_sse({"phase": "error", "message": missing}, event_id=index)
                    index += 1
                    yield format_sse(
                        {"phase": "eof", "message": "error", "error": missing},
                        event_id=index,
                    )
                    break
                events = job.events
                while index < len(events):
                    yield format_sse(events[index], event_id=index)
                    index += 1
                    last_beat = time.monotonic()
                if job.status in {"done", "error"}:
                    yield format_sse(
                        {"phase": "eof", "message": job.status, "error": job.error},
                        event_id=index,
                    )
                    break
                now = time.monotonic()
                if now - last_beat >= SSE_HEARTBEAT_S:
                    yield format_sse_comment()
                    last_beat = now
                await asyncio.sleep(0.4)

        return StreamingResponse(
            generate(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/scans/{scan_id}/report")
    def scan_report(scan_id: str, request: Request) -> dict:
        job = _finished(request, scan_id)
        assert job.report is not None
        return job.report

    @app.get("/api/scans/{scan_id}/export.json")
    def export_json(scan_id: str, request: Request) -> Response:
        job = _finished(request, scan_id)
        body = json.dumps(job.report, indent=2).encode("utf-8")
        return _download(body, "application/json", f"{_safe_name(job)}-tls-review.json")

    @app.get("/api/scans/{scan_id}/export.md")
    def export_md(scan_id: str, request: Request) -> Response:
        job = _finished(request, scan_id)
        assert job.assessment is not None
        body = render_markdown(job.assessment).encode("utf-8")
        return _download(body, "text/markdown; charset=utf-8", f"{_safe_name(job)}-tls-review.md")

    @app.get("/api/scans/{scan_id}/export.html")
    def export_html(scan_id: str, request: Request) -> Response:
        job = _finished(request, scan_id)
        assert job.assessment is not None
        body = render_html(job.assessment).encode("utf-8")
        return _download(body, "text/html; charset=utf-8", f"{_safe_name(job)}-tls-review.html")

    @app.get("/api/scans/{scan_id}/export.pdf")
    def export_pdf(scan_id: str, request: Request) -> Response:
        job = _finished(request, scan_id)
        assert job.assessment is not None
        try:
            body = render_pdf_bytes(job.assessment)
        except PdfError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        return _download(body, "application/pdf", f"{_safe_name(job)}-tls-review.pdf")

    return BasePathMiddleware(app, configured)


def _request_base(request: Request) -> str:
    value = request.scope.get("ct_base_path") or ""
    return value if isinstance(value, str) else ""


def _page(request: Request, template: str, **extra) -> HTMLResponse:
    context = {"request": request, "base_path": _request_base(request), **extra}
    return _TEMPLATES.TemplateResponse(request, template, context)


def _job_or_404(request: Request, scan_id: str) -> Job:
    job = request.app.state.jobs.get(scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail="This scan is not on this server.")
    return job


def _finished(request: Request, scan_id: str) -> Job:
    job = _job_or_404(request, scan_id)
    if job.status == "error":
        raise HTTPException(status_code=409, detail=job.error or "Scan failed")
    if job.status != "done" or job.assessment is None or job.report is None:
        raise HTTPException(status_code=409, detail="Scan is still running")
    return job


def _safe_name(job: Job) -> str:
    domain = str(job.options.get("domain") or "report")
    cleaned = "".join(char if char.isalnum() or char in ".-" else "-" for char in domain)
    return cleaned.strip(".-") or "report"


def _download(body: bytes, media_type: str, filename: str) -> Response:
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


SSE_HEARTBEAT_S = 15.0


def resume_index(last_event_id: str | None, event_count: int) -> int:
    """Index of the first event to send after ``Last-Event-ID``."""
    if not last_event_id:
        return 0
    try:
        parsed = int(str(last_event_id).strip())
    except ValueError:
        return 0
    if parsed < 0:
        return 0
    return min(parsed + 1, max(event_count, 0))


def format_sse(payload: dict, event_id: int | None = None) -> str:
    parts: list[str] = []
    if event_id is not None:
        parts.append(f"id: {event_id}")
    parts.append("data: " + json.dumps(payload, separators=(",", ":")))
    return "\n".join(parts) + "\n\n"


def format_sse_comment(text: str = "keep-alive") -> str:
    return f": {text}\n\n"

"""Scan jobs for the local web UI, saved as JSON so a restart can still serve them."""

from __future__ import annotations

import json
import os
import re
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ct_cert_scanner.assess import run_assessment
from ct_cert_scanner.formatting import isoformat, utcnow
from ct_cert_scanner.models import Assessment, ProgressEvent, ScanOptions

Runner = Callable[..., Assessment]
_JOB_FILE = re.compile(r"^[0-9a-f]{12}\.json$")
INTERRUPTED = "This scan was interrupted when the server stopped. Start it again."
DATA_DIR_ENV = "CT_CERT_SCANNER_DATA_DIR"


class TooManyScans(RuntimeError):
    """Two scans are already running."""


def default_data_dir() -> Path:
    """Where finished scans are kept. ``CT_CERT_SCANNER_DATA_DIR`` overrides the default."""
    configured = os.environ.get(DATA_DIR_ENV)
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".local" / "share" / "ct-cert-scanner"


@dataclass
class Job:
    id: str
    status: str
    options: dict[str, Any]
    events: list[dict[str, Any]] = field(default_factory=list)
    report: dict[str, Any] | None = None
    assessment: Assessment | None = None
    error: str | None = None
    created_at: str = ""


class JobStore:
    def __init__(
        self,
        runner: Runner | None = None,
        max_running: int = 2,
        data_dir: Path | None = None,
        max_kept: int = 100,
    ) -> None:
        self._runner = runner or run_assessment
        self._max_running = max_running
        self._max_kept = max_kept
        self._dir = Path(data_dir) if data_dir is not None else default_data_dir()
        self._dir.mkdir(parents=True, exist_ok=True)
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        self._load()

    def start(self, options: ScanOptions) -> Job:
        with self._lock:
            running = sum(1 for job in self._jobs.values() if job.status == "running")
            if running >= self._max_running:
                raise TooManyScans("Two scans are already running. Wait for one to finish.")
            job = Job(
                id=uuid.uuid4().hex[:12],
                status="running",
                options=options.to_dict(),
                created_at=isoformat(utcnow()) or "",
            )
            job.events.append(ProgressEvent("start", f"Queued {options.domain}").to_dict())
            self._jobs[job.id] = job
            self._save_locked(job)
            self._trim_locked()
        thread = threading.Thread(target=self._run, args=(job.id, options), daemon=True)
        thread.start()
        return self.get(job.id) or job

    def _run(self, job_id: str, options: ScanOptions) -> None:
        def on_progress(event: ProgressEvent) -> None:
            self._append(job_id, event.to_dict())

        try:
            assessment = self._runner(options, on_progress=on_progress)
        except Exception as exc:
            message = str(exc) or exc.__class__.__name__
            self._append(job_id, ProgressEvent("error", message).to_dict())
            with self._lock:
                job = self._jobs.get(job_id)
                if job is None:
                    return
                job.status = "error"
                job.error = message
                self._save_locked(job)
            return
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.assessment = assessment
            job.report = assessment.to_dict()
            job.status = "done"
            self._save_locked(job)

    def _append(self, job_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.events.append(event)
            self._save_locked(job)

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            if job.assessment is None and job.report is not None:
                job.assessment = Assessment.from_dict(job.report)
            return Job(
                id=job.id,
                status=job.status,
                options=dict(job.options),
                events=list(job.events),
                report=job.report,
                assessment=job.assessment,
                error=job.error,
                created_at=job.created_at,
            )

    def _load(self) -> None:
        for path in sorted(self._dir.glob("*.json")):
            if not _JOB_FILE.match(path.name):
                continue
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                job = _job_from_payload(payload)
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                continue
            if job.status == "running":
                job.status = "error"
                job.error = INTERRUPTED
                job.events.append(ProgressEvent("error", INTERRUPTED).to_dict())
                self._jobs[job.id] = job
                self._save_locked(job)
                continue
            self._jobs[job.id] = job

    def _save_locked(self, job: Job) -> None:
        payload = {
            "id": job.id,
            "status": job.status,
            "options": job.options,
            "events": job.events,
            "report": job.report,
            "error": job.error,
            "created_at": job.created_at,
        }
        target = self._dir / f"{job.id}.json"
        temporary = target.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(payload), encoding="utf-8")
        temporary.replace(target)

    def _trim_locked(self) -> None:
        finished = [job for job in self._jobs.values() if job.status != "running"]
        finished.sort(key=lambda job: job.created_at)
        overflow = len(self._jobs) - self._max_kept
        for job in finished[: max(0, overflow)]:
            self._jobs.pop(job.id, None)
            path = self._dir / f"{job.id}.json"
            path.unlink(missing_ok=True)


def _job_from_payload(payload: dict[str, Any]) -> Job:
    job_id = str(payload.get("id") or "")
    if not re.fullmatch(r"[0-9a-f]{12}", job_id):
        raise ValueError("job id")
    report = payload.get("report")
    return Job(
        id=job_id,
        status=str(payload.get("status") or "error"),
        options=dict(payload.get("options") or {}),
        events=list(payload.get("events") or []),
        report=report if isinstance(report, dict) else None,
        error=payload.get("error"),
        created_at=str(payload.get("created_at") or ""),
    )


def job_public(job: Job) -> dict[str, Any]:
    return {
        "id": job.id,
        "status": job.status,
        "options": job.options,
        "events": job.events,
        "error": job.error,
        "created_at": job.created_at,
        "domain": job.options.get("domain"),
    }

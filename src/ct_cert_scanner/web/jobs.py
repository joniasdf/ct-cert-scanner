"""In-memory scan jobs for the local web UI."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ct_cert_scanner.assess import run_assessment
from ct_cert_scanner.formatting import isoformat, utcnow
from ct_cert_scanner.models import Assessment, ProgressEvent, ScanOptions

Runner = Callable[..., Assessment]


class TooManyScans(RuntimeError):
    """Two scans are already running."""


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
    def __init__(self, runner: Runner | None = None, max_running: int = 2) -> None:
        self._runner = runner or run_assessment
        self._max_running = max_running
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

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
            self._trim_locked()
        thread = threading.Thread(target=self._run, args=(job.id, options), daemon=True)
        thread.start()
        return job

    def _run(self, job_id: str, options: ScanOptions) -> None:
        def on_progress(event: ProgressEvent) -> None:
            self._append(job_id, event.to_dict())

        try:
            assessment = self._runner(options, on_progress=on_progress)
        except Exception as exc:
            message = str(exc) or exc.__class__.__name__
            self._append(job_id, ProgressEvent("error", message).to_dict())
            with self._lock:
                job = self._jobs[job_id]
                job.status = "error"
                job.error = message
            return
        with self._lock:
            job = self._jobs[job_id]
            job.assessment = assessment
            job.report = assessment.to_dict()
            job.status = "done"

    def _append(self, job_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            self._jobs[job_id].events.append(event)

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            # Return a shallow snapshot so callers are not racing the worker.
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

    def _trim_locked(self) -> None:
        finished = [job for job in self._jobs.values() if job.status != "running"]
        overflow = len(self._jobs) - 30
        for job in finished[: max(0, overflow)]:
            del self._jobs[job.id]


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

import json
import time

from fastapi.testclient import TestClient

from ct_cert_scanner.assess import run_assessment
from ct_cert_scanner.ct import CtLookup
from ct_cert_scanner.models import Assessment, ScanOptions
from ct_cert_scanner.pdf import render_pdf_bytes
from ct_cert_scanner.web.app import create_app
from ct_cert_scanner.web.jobs import INTERRUPTED, JobStore
from tests.test_reports import sample
from tests.test_web import _runner


def test_done_event_completes_the_progress_total(monkeypatch):
    monkeypatch.setattr(
        "ct_cert_scanner.assess.lookup_certificates",
        lambda *_args, **_kwargs: CtLookup(source="crt.sh JSON", certificates=[], notes=[]),
    )
    events = []
    run_assessment(
        ScanOptions(domain="example.com", ct_only=True),
        on_progress=events.append,
    )
    done = events[-1]
    assert done.phase == "done"
    assert done.completed == done.total > 0


def test_saved_scan_survives_a_new_process(tmp_path):
    first = TestClient(create_app(runner=_runner, base_path="", data_dir=tmp_path))
    started = first.post("/api/scans", json={"domain": "example.com", "ct_only": True})
    scan_id = started.json()["id"]
    for _ in range(50):
        state = first.get(f"/api/scans/{scan_id}").json()
        if state["status"] == "done":
            break
        time.sleep(0.02)
    assert state["status"] == "done"

    restarted = TestClient(create_app(runner=_runner, base_path="/certs", data_dir=tmp_path))
    page = restarted.get(f"/certs/scans/{scan_id}")
    assert page.status_code == 200
    assert "example.com" in page.text
    report = restarted.get(f"/certs/api/scans/{scan_id}/report")
    assert report.status_code == 200
    assert report.json()["domain"] == "example.com"
    pdf = restarted.get(f"/api/scans/{scan_id}/export.pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")


def test_running_scan_is_marked_interrupted_after_restart(tmp_path):
    job_id = "abc123abc123"
    payload = {
        "id": job_id,
        "status": "running",
        "options": {"domain": "rapanen.fi"},
        "events": [{"phase": "ct", "message": "Searching", "completed": 0, "total": 0}],
        "report": None,
        "error": None,
        "created_at": "2026-12-02T00:00:00Z",
    }
    (tmp_path / f"{job_id}.json").write_text(json.dumps(payload), encoding="utf-8")
    store = JobStore(runner=_runner, data_dir=tmp_path)
    job = store.get(job_id)
    assert job is not None
    assert job.status == "error"
    assert job.error == INTERRUPTED

    client = TestClient(create_app(runner=_runner, base_path="", data_dir=tmp_path))
    state = client.get(f"/api/scans/{job_id}")
    assert state.status_code == 200
    assert state.json()["status"] == "error"
    assert "interrupted" in state.json()["error"].lower()


def test_missing_scan_page_explains_the_absence(tmp_path):
    client = TestClient(create_app(runner=_runner, base_path="/certs", data_dir=tmp_path))
    page = client.get("/certs/scans/deadbeefdead")
    assert page.status_code == 200
    assert "not on this server" in page.text
    assert 'href="/certs/"' in page.text
    missing = client.get("/certs/api/scans/deadbeefdead")
    assert missing.status_code == 404
    assert missing.json()["detail"] == "This scan is not on this server."


def test_report_round_trip_can_render_pdf():
    original = sample()
    restored = Assessment.from_dict(original.to_dict())
    assert restored.summary()["overall_grade"] == original.summary()["overall_grade"]
    assert restored.domain == original.domain
    assert render_pdf_bytes(restored).startswith(b"%PDF")

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from tests.test_reports import sample

from ct_cert_scanner.models import ProgressEvent
from ct_cert_scanner.web.app import create_app

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def _runner(options, on_progress=None):
    if on_progress:
        on_progress(ProgressEvent("ct", f"Looking up {options.domain}"))
        on_progress(ProgressEvent("done", "Finished"))
    assessment = sample()
    assessment.domain = options.domain
    assessment.started_at = NOW - timedelta(seconds=2)
    assessment.finished_at = NOW
    return assessment


def test_home_and_scan_flow():
    client = TestClient(create_app(runner=_runner))
    home = client.get("/")
    assert home.status_code == 200
    assert "Scan domain" in home.text
    assert 'id="domain"' in home.text

    started = client.post("/api/scans", json={"domain": "https://Example.com/path", "max_hosts": 5})
    assert started.status_code == 200
    scan_id = started.json()["id"]

    page = client.get(f"/scans/{scan_id}")
    assert page.status_code == 200
    assert "example.com" in page.text
    assert "/static/app.js" in page.text

    for _ in range(50):
        state = client.get(f"/api/scans/{scan_id}").json()
        if state["status"] == "done":
            break
    assert state["status"] == "done"
    assert any(event["message"].startswith("Looking up") for event in state["events"])

    report = client.get(f"/api/scans/{scan_id}/report")
    assert report.status_code == 200
    assert report.json()["domain"] == "example.com"
    assert report.json()["summary"]["overall_grade"] == "B"

    pdf = client.get(f"/api/scans/{scan_id}/export.pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")
    assert "application/pdf" in pdf.headers["content-type"]

    exported = client.get(f"/api/scans/{scan_id}/export.json")
    assert exported.status_code == 200
    markdown = client.get(f"/api/scans/{scan_id}/export.md")
    assert b"TLS review" in markdown.content


def test_invalid_domain_is_rejected():
    client = TestClient(create_app(runner=_runner))
    response = client.post("/api/scans", json={"domain": "not a domain"})
    assert response.status_code == 400


def test_missing_scan_is_404():
    client = TestClient(create_app(runner=_runner))
    assert client.get("/api/scans/does-not-exist").status_code == 404

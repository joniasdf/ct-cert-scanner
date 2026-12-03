import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from ct_cert_scanner.models import ProgressEvent
from ct_cert_scanner.web.app import create_app, format_sse, format_sse_comment, resume_index
from tests.test_reports import sample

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


def test_home_offers_a_host_timeout():
    client = TestClient(create_app(runner=_runner))
    home = client.get("/")
    assert "Host timeout" in home.text
    assert 'name="host_timeout"' in home.text


def test_event_stream_resumes_after_the_last_event_id():
    client = TestClient(create_app(runner=_runner))
    scan_id = client.post("/api/scans", json={"domain": "example.com"}).json()["id"]
    for _ in range(50):
        if client.get(f"/api/scans/{scan_id}").json()["status"] == "done":
            break
    with client.stream(
        "GET",
        f"/api/scans/{scan_id}/events",
        headers={"Last-Event-ID": "0"},
    ) as response:
        assert response.status_code == 200
        body = "".join(response.iter_text())
    assert "id: 1" in body
    assert "Looking up example.com" in body
    assert "Queued example.com" not in body
    assert '"phase":"eof"' in body
    assert '"message":"done"' in body


def test_event_stream_sends_a_heartbeat_while_a_host_is_quiet(monkeypatch):
    monkeypatch.setattr("ct_cert_scanner.web.app.SSE_HEARTBEAT_S", 0.2)

    def slow(options, on_progress=None):
        time.sleep(0.7)
        if on_progress:
            on_progress(ProgressEvent("scan", "Still working on slow.example (1s)"))
        assessment = sample()
        assessment.domain = options.domain
        return assessment

    client = TestClient(create_app(runner=slow))
    scan_id = client.post("/api/scans", json={"domain": "example.com"}).json()["id"]
    with client.stream("GET", f"/api/scans/{scan_id}/events") as response:
        body = "".join(response.iter_text())
    assert ": keep-alive" in body
    assert '"phase":"eof"' in body


def test_sse_helpers():
    assert resume_index(None, 4) == 0
    assert resume_index("2", 4) == 3
    assert resume_index("9", 4) == 4
    assert resume_index("nope", 4) == 0
    frame = format_sse({"phase": "scan", "message": "hi"}, event_id=3)
    assert frame.startswith("id: 3\n")
    assert frame.endswith("\n\n")
    assert format_sse_comment() == ": keep-alive\n\n"


def test_browser_reconnect_policy():
    import shutil
    import subprocess

    node = shutil.which("node")
    assert node, "node is required to check the scan page reconnect policy"
    script = Path(__file__).with_name("stream_recovery_check.js")
    completed = subprocess.run([node, str(script)], check=False, capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr or completed.stdout

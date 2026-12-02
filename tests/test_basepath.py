import pytest
from fastapi.testclient import TestClient

from ct_cert_scanner.cli import main
from ct_cert_scanner.web.app import create_app
from ct_cert_scanner.web.basepath import (
    ENV_NAME,
    BasePathError,
    configured_base_path,
    join_base,
    normalize_base_path,
)
from tests.test_web import _runner


def test_normalize_base_path_accepts_a_prefix_and_the_root():
    assert normalize_base_path(None) == ""
    assert normalize_base_path("") == ""
    assert normalize_base_path("/") == ""
    assert normalize_base_path("certs") == "/certs"
    assert normalize_base_path("/certs/") == "/certs"
    assert normalize_base_path("/certs/scanner") == "/certs/scanner"


def test_normalize_base_path_rejects_unsafe_values():
    for value in ("../etc", "/certs/../secret", "http://evil.example/certs", "/certs?x=1", "/a//b"):
        with pytest.raises(BasePathError):
            normalize_base_path(value)


def test_configured_base_path_prefers_the_flag_over_the_environment():
    environ = {ENV_NAME: "/from-env"}
    assert configured_base_path("/from-flag", environ) == "/from-flag"
    assert configured_base_path(None, environ) == "/from-env"
    assert configured_base_path(None, {}) == ""
    assert configured_base_path("", environ) == ""


def test_join_base():
    assert join_base("", "/scans/abc") == "/scans/abc"
    assert join_base("/certs", "/scans/abc") == "/certs/scans/abc"
    assert join_base("/certs/", "static/app.js") == "/certs/static/app.js"


def test_root_urls_stay_at_the_site_root():
    client = TestClient(create_app(runner=_runner, base_path=""))
    home = client.get("/")
    assert home.status_code == 200
    assert 'href="/static/app.css"' in home.text
    assert 'href="/"' in home.text
    assert 'window.CT_BASE_PATH = "";' in home.text
    started = client.post("/api/scans", json={"domain": "example.com", "ct_only": True})
    assert started.json()["url"] == f"/scans/{started.json()['id']}"
    assert client.get("/certs/").status_code == 404


def test_configured_prefix_works_stripped_and_unstripped():
    client = TestClient(create_app(runner=_runner, base_path="/certs"))

    # Proxy left the prefix on the request (Caddy handle).
    mounted = client.get("/certs/")
    assert mounted.status_code == 200
    assert 'href="/certs/static/app.css"' in mounted.text
    assert 'href="/certs/"' in mounted.text
    assert 'window.CT_BASE_PATH = "/certs";' in mounted.text
    assert client.get("/certs").status_code == 200
    assert client.get("/certs/static/app.js").status_code == 200
    assert "function withBase" in client.get("/certs/static/app.js").text

    # Proxy stripped the prefix (Caddy handle_path). Links still use /certs.
    stripped = client.get("/")
    assert stripped.status_code == 200
    assert 'window.CT_BASE_PATH = "/certs";' in stripped.text
    assert client.get("/static/app.css").status_code == 200

    # A longer path that merely begins with the same letters is not the prefix.
    assert client.get("/certificates").status_code == 404

    started = client.post(
        "/certs/api/scans", json={"domain": "https://Example.com", "max_hosts": 2}
    )
    assert started.status_code == 200
    scan_id = started.json()["id"]
    assert started.json()["url"] == f"/certs/scans/{scan_id}"

    # The same API is reachable after the proxy strips /certs.
    again = client.post("/api/scans", json={"domain": "example.com"})
    assert again.status_code == 200
    assert again.json()["url"].startswith("/certs/scans/")

    page = client.get(f"/certs/scans/{scan_id}")
    assert page.status_code == 200
    assert 'window.CT_BASE_PATH = "/certs";' in page.text
    for _ in range(50):
        state = client.get(f"/certs/api/scans/{scan_id}").json()
        if state["status"] == "done":
            break
    assert state["status"] == "done"
    report = client.get(f"/api/scans/{scan_id}/report")
    assert report.status_code == 200
    pdf = client.get(f"/certs/api/scans/{scan_id}/export.pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")
    events = client.get(f"/certs/api/scans/{scan_id}/events")
    assert events.status_code == 200
    assert "eof" in events.text


def test_forwarded_prefix_is_used_when_the_process_has_no_base_path():
    client = TestClient(create_app(runner=_runner, base_path=""))
    headers = {"X-Forwarded-Prefix": "/certs"}
    home = client.get("/", headers=headers)
    assert home.status_code == 200
    assert 'src="/certs/static/app.js"' in home.text
    assert 'window.CT_BASE_PATH = "/certs";' in home.text

    started = client.post("/api/scans", json={"domain": "example.com"}, headers=headers)
    assert started.json()["url"].startswith("/certs/scans/")

    # Unstripped request plus the header routes the same way.
    mounted = client.get("/certs/", headers=headers)
    assert mounted.status_code == 200
    assert 'window.CT_BASE_PATH = "/certs";' in mounted.text


def test_explicit_base_path_is_not_overridden_by_the_header():
    client = TestClient(create_app(runner=_runner, base_path="/certs"))
    home = client.get("/", headers={"X-Forwarded-Prefix": "/other"})
    assert 'window.CT_BASE_PATH = "/certs";' in home.text


def test_environment_variable_sets_the_base_path(monkeypatch):
    monkeypatch.setenv(ENV_NAME, "/certs/")
    client = TestClient(create_app(runner=_runner))
    home = client.get("/certs/")
    assert home.status_code == 200
    assert 'window.CT_BASE_PATH = "/certs";' in home.text


def test_serve_rejects_a_bad_base_path():
    with pytest.raises(SystemExit) as caught:
        main(["serve", "--base-path", "../etc"])
    assert caught.value.code == 2

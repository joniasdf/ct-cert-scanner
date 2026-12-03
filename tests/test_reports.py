import json
from datetime import datetime, timedelta, timezone

from ct_cert_scanner.models import Assessment, CertificateRecord, Finding, HostReport, NameNote
from ct_cert_scanner.pdf import render_pdf_bytes
from ct_cert_scanner.report_html import render_html
from ct_cert_scanner.report_markdown import render_markdown
from ct_cert_scanner.report_text import render_text

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def sample() -> Assessment:
    host = HostReport(
        hostname="www.example.com",
        port=443,
        status="scanned",
        grade="B",
        error=None,
        ip_address="93.184.216.34",
        findings=[
            Finding(
                "low", "hsts_missing", "HSTS is not set", "No Strict-Transport-Security header."
            ),
        ],
        certificate={
            "common_name": "example.com",
            "issuer": "CN=R3",
            "issuer_cn": "R3",
            "serial": "abc",
            "not_before": "2026-09-01T00:00:00Z",
            "not_after": "2026-12-20T00:00:00Z",
            "status": "valid",
            "days_remaining": 18,
            "attention": "expiring",
            "dns_names": ["example.com", "www.example.com"],
            "key": "EC 256",
            "signature_algorithm": "sha256",
            "hostname_match": True,
            "trusted": True,
            "trust_stores": ["Mozilla"],
            "validation_error": None,
            "subject": "CN=example.com",
        },
        protocols=[
            {
                "version": "TLS 1.3",
                "supported": True,
                "suites": ["TLS_AES_128_GCM_SHA256"],
                "weak": [],
                "error": None,
            },
            {"version": "SSL 3.0", "supported": False, "suites": [], "weak": [], "error": None},
        ],
        checks={"heartbleed": "not vulnerable", "hsts": "not set", "robot": "not vulnerable"},
        command_errors=[],
    )
    missed = HostReport(
        hostname="gone.example.com",
        port=443,
        status="dns_failure",
        grade="N/A",
        error="Name did not resolve",
        ip_address=None,
        findings=[Finding("info", "dns_failure", "Name did not resolve", "No DNS answer.")],
        certificate=None,
        protocols=[],
        checks={},
        command_errors=[],
    )
    return Assessment(
        domain="example.com",
        started_at=NOW - timedelta(minutes=1),
        finished_at=NOW,
        ct_source="crt.sh JSON",
        ct_notes=["crt.sh JSON returned 2 rows before deduplication."],
        certificates=[
            CertificateRecord(
                "1",
                "example.com",
                "CN=R3",
                "abc",
                NOW - timedelta(days=40),
                NOW + timedelta(days=18),
                ["example.com", "*.example.com"],
            ),
            CertificateRecord(
                "2",
                "old.example.com",
                "CN=Old CA",
                "def",
                NOW - timedelta(days=800),
                NOW - timedelta(days=400),
                ["old.example.com"],
            ),
        ],
        names=[NameNote("*.example.com", "wildcard", "Wildcard names cannot be scanned directly.")],
        hosts=[host, missed],
        expiry_days=30,
        options={"ct_limit": 2000},
    )


def test_text_markdown_and_html_mention_the_domain():
    assessment = sample()
    text = render_text(assessment, color=False)
    assert "example.com" in text
    assert "Overall grade" in text
    assert "ignoreds" not in text
    assert "host caps" not in text
    assert "\033" not in text
    colored = render_text(assessment, color=True)
    assert "\033" in colored
    markdown = render_markdown(assessment)
    assert "# TLS review: example.com" in markdown
    assert "HSTS is not set" in markdown
    html = render_html(assessment)
    assert "<html" in html
    assert "www.example.com" in html
    assert "gone.example.com" in html


def test_partial_results_count_and_dns_failures_do_not():
    assessment = sample()
    partial = HostReport(
        hostname="slow.example.com",
        port=443,
        status="partial",
        grade="B",
        error="Stopped after 120s. Not finished: Heartbleed, ROBOT, CCS, compression, renegotiation, and HSTS.",
        ip_address="203.0.113.4",
        findings=[
            Finding("low", "hsts_missing", "HSTS is not set", "No header."),
            Finding(
                "info", "partial", "Scan stopped before every check finished", "Not finished: HSTS."
            ),
        ],
        certificate={"common_name": "slow.example.com", "key": "RSA 2048", "trusted": True},
        protocols=[
            {
                "version": "TLS 1.3",
                "supported": True,
                "suites": ["TLS_AES_128_GCM_SHA256"],
                "weak": [],
            }
        ],
        checks={"heartbleed": "not vulnerable"},
        command_errors=[],
        skipped=[
            "Heartbleed, ROBOT, CCS, compression, renegotiation, and HSTS",
            "post-quantum key exchange",
        ],
    )
    assessment.hosts.append(partial)
    summary = assessment.summary()
    assert summary["overall_grade"] == "B"
    assert summary["hosts_scanned"] == 2
    assert summary["hosts_partial"] == 1
    assert summary["hosts_unresolved"] == 1
    text = render_text(assessment, color=False)
    assert "Not resolvable" in text
    assert "gone.example.com" in text.split("Not resolvable", 1)[1]
    assert "slow.example.com" in text.split("Not resolvable", 1)[0]
    assert "partial" in text


def test_summary_grades_ignore_unreachable_hosts():
    summary = sample().summary()
    assert summary["overall_grade"] == "B"
    assert summary["hosts_failed"] == 0
    assert summary["hosts_unresolved"] == 1
    assert summary["certificates_expired"] == 1
    assert summary["certificates_expiring"] == 1
    payload = sample().to_dict()
    json.dumps(payload)
    assert payload["schema_version"] == 1


def test_pdf_starts_with_the_pdf_header():
    document = render_pdf_bytes(sample())
    assert document.startswith(b"%PDF")
    assert len(document) > 2000

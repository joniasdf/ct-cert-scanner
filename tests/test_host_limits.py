"""One slow or broken host must not decide the scan."""

import time

from ct_cert_scanner.models import (
    CertificateObservation,
    HostObservation,
    ProtocolObservation,
    ScanOptions,
)
from ct_cert_scanner.scanner import _connectivity_dead_end, scan_hosts


class _Location:
    def __init__(self, hostname, port=443):
        self.hostname = hostname
        self.port = port
        self.ip_address = "203.0.113.10"


def _options(**overrides):
    values = {
        "domain": "example.com",
        "host_timeout": 30,
        "concurrency": 2,
        "connect_jitter": "0",
    }
    values.update(overrides)
    return ScanOptions(**values)


def _scanned(hostname: str) -> HostObservation:
    return HostObservation(
        hostname=hostname,
        port=443,
        status="scanned",
        ip_address="203.0.113.10",
        protocols=[
            ProtocolObservation(
                version="TLS 1.3", supported=True, suites=["TLS_AES_128_GCM_SHA256"]
            )
        ],
    )


def _install(monkeypatch, group):
    monkeypatch.setattr("sslyze.ServerNetworkLocation", _Location)
    monkeypatch.setattr("ct_cert_scanner.scanner._run_command_group", group)
    monkeypatch.setattr(
        "ct_cert_scanner.scanner.probe_pqc",
        lambda hostname, port, timeout=12: {
            "supported": False,
            "group": None,
            "offered": [],
            "method": "test",
            "detail": "classical",
        },
    )


def test_host_timeout_does_not_block_the_other_host(monkeypatch):
    def group(active, commands, options):
        hostname = active[0][0]
        if hostname == "slow.test":
            time.sleep(3)
        return {hostname: _scanned(hostname)}

    _install(monkeypatch, group)
    started = time.monotonic()
    results = scan_hosts(["slow.test", "fast.test"], _options(host_timeout=1))
    elapsed = time.monotonic() - started
    by_name = {item.hostname: item for item in results}

    assert elapsed < 2.5
    assert by_name["slow.test"].status == "timeout"
    assert "Stopped after 1s" in (by_name["slow.test"].error or "")
    assert by_name["fast.test"].status == "scanned"
    assert by_name["fast.test"].pqc["supported"] is False


def test_connectivity_timeout_skips_the_remaining_checks(monkeypatch):
    calls = []

    def group(active, commands, options):
        hostname = active[0][0]
        calls.append(hostname)
        return {
            hostname: HostObservation(
                hostname=hostname,
                port=443,
                status="scanned",
                command_errors=[
                    "Certificate info: CONNECTIVITY_ISSUE: Connection to the server timed out"
                ],
            )
        }

    _install(monkeypatch, group)
    results = scan_hosts(["tarpit.test"], _options())
    assert calls == ["tarpit.test"]
    assert results[0].status == "connectivity_error"
    assert "Remaining TLS checks were skipped" in (results[0].error or "")


def test_exception_on_one_host_keeps_the_other(monkeypatch):
    def group(active, commands, options):
        hostname = active[0][0]
        if hostname == "boom.test":
            raise RuntimeError("plugin exploded")
        return {hostname: _scanned(hostname)}

    _install(monkeypatch, group)
    results = scan_hosts(["boom.test", "ok.test"], _options())
    by_name = {item.hostname: item for item in results}

    assert "plugin exploded" in (by_name["boom.test"].error or "")
    assert by_name["boom.test"].status == "connectivity_error"
    assert by_name["ok.test"].status == "scanned"


def test_waiting_hosts_are_named_in_the_log(monkeypatch):
    monkeypatch.setattr("ct_cert_scanner.scanner._STATUS_INTERVAL", 0.15)

    def group(active, commands, options):
        time.sleep(0.55)
        hostname = active[0][0]
        return {hostname: _scanned(hostname)}

    _install(monkeypatch, group)
    events = []
    scan_hosts(["wait.test"], _options(host_timeout=5), on_progress=events.append)
    messages = [event.message for event in events]
    assert any(message.startswith("Still working on wait.test") for message in messages)


def test_timeout_keeps_completed_checks_and_grades_them(monkeypatch):
    from datetime import datetime, timezone

    from ct_cert_scanner.findings import finalize_host

    leaf = CertificateObservation(
        subject="CN=slow.test",
        common_name="slow.test",
        issuer="CN=Test",
        serial="ab",
        not_before=datetime(2026, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2027, 1, 1, tzinfo=timezone.utc),
        dns_names=["slow.test"],
        key="RSA 2048",
        signature_algorithm="sha256",
        hostname_match=True,
        trusted=True,
        trust_stores=["Mozilla"],
        validation_error=None,
        sha1_in_chain=False,
        legacy_symantec=False,
        chain_order_valid=True,
        sct_count=0,
        ocsp_stapled=False,
        ev=False,
        must_staple=False,
    )

    def group(active, commands, options):
        hostname = active[0][0]
        if commands and len(commands) == 1:
            return {
                hostname: HostObservation(
                    hostname=hostname,
                    port=443,
                    status="scanned",
                    certificate=leaf,
                )
            }
        time.sleep(2)
        return {hostname: _scanned(hostname)}

    _install(monkeypatch, group)
    results = scan_hosts(["slow.test"], _options(host_timeout=1, concurrency=1))
    slow = results[0]
    assert slow.status == "partial"
    assert slow.certificate is not None
    assert slow.certificate.key == "RSA 2048"
    assert any("cipher" in name.lower() or "TLS" in name for name in slow.skipped)
    report = finalize_host(slow, datetime(2026, 6, 1, tzinfo=timezone.utc), 30)
    assert report.grade != "N/A"
    assert report.status == "partial"
    assert any(item.code == "partial" for item in report.findings)


def test_connectivity_dead_end_requires_a_timeout():
    refused = HostObservation(
        hostname="example.com",
        port=443,
        status="scanned",
        command_errors=["Certificate info: the server sent no certificate"],
    )
    assert _connectivity_dead_end(refused) is False
    timed_out = HostObservation(
        hostname="example.com",
        port=443,
        status="connectivity_error",
        error="Connection to the server timed out",
    )
    assert _connectivity_dead_end(timed_out) is True

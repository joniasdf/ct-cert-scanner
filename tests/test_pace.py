"""Connection jitter and the per-address cap."""

import threading
import time
from types import SimpleNamespace

import pytest

from ct_cert_scanner.domain import DomainError
from ct_cert_scanner.models import ScanOptions, validate_options
from ct_cert_scanner.pace import (
    ConnectPacer,
    HostClock,
    active_pacer,
    install_connection_pacing,
    paced_close,
    paced_pre_handshake,
    parse_jitter,
    reset_pacer,
    use_pacer,
)
from ct_cert_scanner.scanner import scan_hosts
from tests.test_host_limits import _install, _scanned


def test_parse_jitter_accepts_a_range_and_zero():
    assert parse_jitter("0.5-10") == (0.5, 10.0)
    assert parse_jitter("2") == (2.0, 2.0)
    assert parse_jitter("0") is None
    assert parse_jitter("0-0") is None
    with pytest.raises(ValueError):
        parse_jitter("10-1")
    with pytest.raises(ValueError):
        parse_jitter("later")


def test_invalid_jitter_is_rejected_with_the_other_options():
    with pytest.raises(DomainError):
        validate_options(ScanOptions(domain="example.com", connect_jitter="10-0.5"))


def test_options_record_the_pacing_settings():
    saved = ScanOptions(domain="example.com", connect_jitter="0", per_ip_concurrency=1).to_dict()
    assert saved["connect_jitter"] == "0"
    assert saved["per_ip_concurrency"] == 1


def test_paused_time_does_not_use_up_the_work_budget():
    clock = HostClock(1)
    clock.pause()
    time.sleep(0.3)
    assert clock.expired() is False
    clock.resume()
    assert clock.work_elapsed() < 0.2


def test_every_pre_handshake_waits_and_the_address_cap_is_one():
    delays: list[float] = []
    messages: list[str] = []
    pacer = ConnectPacer(
        jitter=(0.4, 0.4),
        per_ip=1,
        on_wait=lambda hostname, delay, ip: messages.append(f"{hostname}:{delay:.1f}"),
        sleep=lambda delay: delays.append(delay),
    )
    token = use_pacer(pacer)
    try:
        first = SimpleNamespace(
            _server_location=SimpleNamespace(hostname="a.example", ip_address="203.0.113.8")
        )
        second = SimpleNamespace(
            _server_location=SimpleNamespace(hostname="b.example", ip_address="203.0.113.8")
        )
        opened: list[str] = []

        def original(connection):
            opened.append(connection._server_location.hostname)

        paced_pre_handshake(original, first)
        paced_close(lambda connection: None, first)
        paced_pre_handshake(original, second)
        paced_close(lambda connection: None, second)
    finally:
        reset_pacer(token)

    assert opened == ["a.example", "b.example"]
    assert delays == [0.4, 0.4]
    assert messages == ["a.example:0.4", "b.example:0.4"]


def test_one_address_never_has_two_connections_open():
    pacer = ConnectPacer(jitter=None, per_ip=1, sleep=lambda _delay: None)
    current = 0
    peak = 0
    lock = threading.Lock()

    def hold(name: str) -> None:
        nonlocal current, peak
        with pacer.slot(name, "203.0.113.9"):
            with lock:
                current += 1
                peak = max(peak, current)
            time.sleep(0.15)
            with lock:
                current -= 1

    threads = [threading.Thread(target=hold, args=(f"h{index}.example",)) for index in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert peak == 1


def test_jitter_wait_does_not_time_the_host_out(monkeypatch):
    def group(active, commands, options):
        hostname = active[0][0]
        pacer = active_pacer(hostname)
        assert pacer is not None
        with pacer.slot(hostname, "203.0.113.10"):
            pass
        return {hostname: _scanned(hostname)}

    _install(monkeypatch, group)
    started = time.monotonic()
    events = []
    results = scan_hosts(
        ["paced.test"],
        ScanOptions(
            domain="example.com",
            host_timeout=1,
            connect_jitter="0.6-0.6",
            per_ip_concurrency=2,
            concurrency=1,
        ),
        on_progress=events.append,
    )
    elapsed = time.monotonic() - started
    assert results[0].status == "scanned"
    assert elapsed >= 1.5
    assert any(
        event.message.startswith("Waiting 0.6 s before connecting to paced.test")
        for event in events
    )


def test_sslyze_connection_setup_is_wrapped():
    install_connection_pacing()
    from sslyze.connection_helpers.tls_connection import SslConnection

    assert SslConnection._do_pre_handshake.__name__ == "_do_pre_handshake"
    assert "paced_pre_handshake" in SslConnection._do_pre_handshake.__code__.co_names

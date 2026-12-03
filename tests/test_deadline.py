"""A host that accepts TCP and never speaks TLS must still finish."""

import socket
import threading
import time

from ct_cert_scanner.models import ScanOptions
from ct_cert_scanner.scanner import scan_hosts


def test_tcp_blackhole_finishes_within_the_wall_deadline():
    accepted: list[socket.socket] = []
    stop = threading.Event()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    listener.settimeout(0.2)
    port = listener.getsockname()[1]

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _addr = listener.accept()
            except TimeoutError:
                continue
            conn.setblocking(False)
            accepted.append(conn)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    started = time.monotonic()
    try:
        results = scan_hosts(
            ["127.0.0.1"],
            ScanOptions(
                domain="example.com",
                port=port,
                host_timeout=30,
                host_deadline=6,
                scan_deadline=30,
                connect_failures=2,
                connect_jitter="0.2-0.2",
                probe_jitter="0.05-0.05",
                per_ip_concurrency=2,
                network_timeout=2,
                network_retries=0,
                concurrency=1,
                per_server_connections=4,
            ),
        )
    finally:
        stop.set()
        thread.join(timeout=1)
        listener.close()
        for conn in accepted:
            conn.close()
    elapsed = time.monotonic() - started
    host = results[0]
    assert elapsed < 20, (elapsed, host.status, host.error, len(accepted))
    assert host.status in {"partial", "timeout", "connectivity_error"}
    assert len(accepted) < 12
    assert host.error

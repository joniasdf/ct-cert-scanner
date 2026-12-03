"""Slow down TLS connections so a scan does not look like a denial of service.

sslyze opens a socket from ``SslConnection._do_pre_handshake`` for every check,
including each cipher-suite probe and each retry. This module wraps that method,
so the wait applies to every new connection rather than once per host. The
OpenSSL post-quantum probe takes the same per-address slot.

The random delay before the first connection of a host, and of each check
batch, is longer than the delay before later probes on that same host. A
wall-clock deadline and a run of connection timeouts both stop new sockets,
including ones already queued, so a host that accepts TCP and never finishes
TLS cannot keep the scan open.
"""

from __future__ import annotations

import os
import random
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

WaitFn = Callable[[str, float, str | None], None]
SleepFn = Callable[[float], None]

_current_pacer: ContextVar[ConnectPacer | None] = ContextVar("ct_connect_pacer", default=None)
_hosts: dict[str, ConnectPacer] = {}
_hosts_lock = threading.Lock()
_patch_installed = False


def bind_host(hostname: str, pacer: ConnectPacer) -> None:
    """Publish the pacer for threads sslyze starts itself.

    Those threads do not inherit a context variable on this runtime, but every
    connection knows the hostname it is about to dial.
    """
    with _hosts_lock:
        _hosts[hostname] = pacer


def unbind_host(hostname: str, pacer: ConnectPacer) -> None:
    with _hosts_lock:
        if _hosts.get(hostname) is pacer:
            _hosts.pop(hostname, None)


def active_pacer(hostname: str | None = None) -> ConnectPacer | None:
    if hostname:
        with _hosts_lock:
            found = _hosts.get(hostname)
        if found is not None:
            return found
    return _current_pacer.get()


def default_connect_jitter() -> str:
    """Jitter range. ``CT_CERT_SCANNER_CONNECT_JITTER`` overrides ``0.5-10``."""
    raw = os.environ.get("CT_CERT_SCANNER_CONNECT_JITTER", "").strip()
    if not raw:
        return "0.5-10"
    try:
        parse_jitter(raw)
    except ValueError:
        return "0.5-10"
    return raw


def default_probe_jitter() -> str:
    """Shorter delay for later probes on a host. The environment overrides ``0.1-1``."""
    raw = os.environ.get("CT_CERT_SCANNER_PROBE_JITTER", "").strip()
    if not raw:
        return "0.1-1"
    try:
        parse_jitter(raw)
    except ValueError:
        return "0.1-1"
    return raw


def default_host_deadline() -> int:
    """Wall-clock seconds for one host, including waits. The environment overrides 600."""
    return _env_int("CT_CERT_SCANNER_HOST_DEADLINE", 600, low=30, high=7200)


def default_scan_deadline() -> int:
    """Wall-clock seconds for the whole scan. The environment overrides 1800 (30 minutes)."""
    return _env_int("CT_CERT_SCANNER_SCAN_DEADLINE", 1800, low=60, high=21600)


def default_connect_failures() -> int:
    """Consecutive connection timeouts before a host is stopped. The environment overrides 2."""
    return _env_int("CT_CERT_SCANNER_CONNECT_FAILURES", 2, low=1, high=20)


def _env_int(name: str, default: int, *, low: int, high: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    if not low <= value <= high:
        return default
    return value


def default_per_ip_concurrency() -> int:
    """How many connections may be open to one address. The environment overrides 2."""
    raw = os.environ.get("CT_CERT_SCANNER_PER_IP_CONCURRENCY", "").strip()
    if not raw:
        return 2
    try:
        value = int(raw)
    except ValueError:
        return 2
    if not 1 <= value <= 20:
        return 2
    return value


def parse_jitter(value: str) -> tuple[float, float] | None:
    """Return ``(min, max)`` seconds, or None when jitter is disabled.

    ``0`` and ``0-0`` disable the delay. ``0.5-10`` is a uniform range. A single
    number such as ``2`` is a fixed delay. Raises ``ValueError`` when the text
    cannot be used.
    """
    text = (value or "").strip()
    if text in {"", "0", "0.0", "0-0", "0.0-0.0"}:
        return None
    try:
        if "-" in text:
            left, right = text.split("-", 1)
            low = float(left.strip())
            high = float(right.strip())
        else:
            low = high = float(text)
    except ValueError as exc:
        raise ValueError(
            "Connect jitter must be 0 or MIN-MAX seconds, for example 0.5-10."
        ) from exc
    if low < 0 or high < 0 or high > 120 or low > high:
        raise ValueError(
            "Connect jitter must be 0 or MIN-MAX seconds between 0 and 120, for example 0.5-10."
        )
    if low == 0 and high == 0:
        return None
    return (low, high)


def describe_pacing(
    jitter: str,
    probe_jitter: str,
    per_ip: int,
    host_timeout: int,
    host_deadline: int,
) -> str:
    try:
        disabled = parse_jitter(jitter) is None and parse_jitter(probe_jitter) is None
    except ValueError:
        disabled = False
    if disabled:
        wait = "Connections are not delayed"
    else:
        wait = (
            f"The first connection of each check waits {jitter} s; "
            f"later probes on that host wait {probe_jitter} s"
        )
    return (
        f"Each host gets {host_timeout}s of TLS work, not counting connection waits, "
        f"and {host_deadline}s of wall-clock time including waits. "
        f"{wait}. At most {per_ip} connections are open to one address at a time."
    )


def pacing_note(options: dict[str, Any] | None) -> str | None:
    """One sentence for a report, when the scan recorded pacing settings."""
    if not options:
        return None
    if "connect_jitter" not in options and "per_ip_concurrency" not in options:
        return None
    jitter = str(options.get("connect_jitter") or "0")
    probe = str(options.get("probe_jitter") or jitter)
    per_ip = options.get("per_ip_concurrency") or 1
    try:
        disabled = parse_jitter(jitter) is None and parse_jitter(probe) is None
    except ValueError:
        disabled = False
    if disabled:
        wait = "Connections were not delayed."
    else:
        wait = (
            f"The first connection of each check waited {jitter} s; "
            f"later probes on that host waited {probe} s."
        )
    return f"{wait} At most {per_ip} connections were open to one address at a time."


class HostClock:
    """Work-time budget. Time inside ``pause`` does not count."""

    def __init__(self, budget: float) -> None:
        self.budget = max(1.0, float(budget))
        self.paused = 0.0
        self._lock = threading.Lock()
        self._pause_started: dict[int, float] = {}
        self._depth: dict[int, int] = {}
        self.started = time.monotonic()

    def pause(self) -> None:
        ident = threading.get_ident()
        with self._lock:
            self._depth[ident] = self._depth.get(ident, 0) + 1
            if ident not in self._pause_started:
                self._pause_started[ident] = time.monotonic()

    def resume(self) -> None:
        ident = threading.get_ident()
        with self._lock:
            depth = self._depth.get(ident, 0) - 1
            if depth > 0:
                self._depth[ident] = depth
                return
            self._depth.pop(ident, None)
            started = self._pause_started.pop(ident, None)
            if started is not None:
                self.paused += time.monotonic() - started

    def work_elapsed(self) -> float:
        now = time.monotonic()
        with self._lock:
            inflight = sum(now - started for started in self._pause_started.values())
            return max(0.0, now - self.started - self.paused - inflight)

    def expired(self) -> bool:
        return self.work_elapsed() >= self.budget

    def remaining(self) -> float:
        return max(0.0, self.budget - self.work_elapsed())


class HostStopped(Exception):
    """New sockets to this host must not be opened."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Gate:
    def __init__(self, wall: float) -> None:
        self.started = time.monotonic()
        self.wall = wall
        self.timeouts = 0
        self.cancelled = False
        self.reason = ""
        self.fresh = True


class ConnectPacer:
    """Per-address connection slots, two jitter ranges, and hard stop conditions."""

    def __init__(
        self,
        jitter: tuple[float, float] | None,
        per_ip: int,
        probe_jitter: tuple[float, float] | None = None,
        on_wait: WaitFn | None = None,
        sleep: SleepFn | None = None,
        rng: random.Random | None = None,
        host_deadline: float = 600,
        connect_failures: int = 2,
        scan_deadline_at: float | None = None,
    ) -> None:
        self._jitter = jitter
        self._probe_jitter = jitter if probe_jitter is None else probe_jitter
        self._per_ip = max(1, per_ip)
        self._on_wait = on_wait
        self._sleep = sleep or time.sleep
        self._rng = rng or random.Random()
        self._host_deadline = host_deadline
        self._failures = max(1, connect_failures)
        self.scan_deadline_at = scan_deadline_at
        self._lock = threading.Lock()
        self._sems: dict[str, threading.BoundedSemaphore] = {}
        self._permits: dict[int, threading.BoundedSemaphore] = {}
        self._clocks: dict[str, HostClock] = {}
        self._gates: dict[str, _Gate] = {}

    def register(self, hostname: str, clock: HostClock) -> None:
        with self._lock:
            self._clocks[hostname] = clock
            self._gates[hostname] = _Gate(self._host_deadline)

    def unregister(self, hostname: str) -> None:
        with self._lock:
            self._clocks.pop(hostname, None)

    def begin_batch(self, hostname: str) -> None:
        """The next connection to this host uses the longer jitter."""
        gate = self._ensure(hostname)
        with self._lock:
            gate.fresh = True

    def should_stop(self, hostname: str) -> bool:
        reason = self._stop_reason(hostname)
        if reason is None:
            return False
        self.cancel(hostname, reason)
        return True

    def reason(self, hostname: str) -> str:
        with self._lock:
            gate = self._gates.get(hostname)
            if gate and gate.reason:
                return gate.reason
        return self._stop_reason(hostname) or "stopped"

    def cancel(self, hostname: str, reason: str) -> None:
        gate = self._ensure(hostname)
        with self._lock:
            gate.cancelled = True
            if not gate.reason:
                gate.reason = reason

    def record_timeout(self, hostname: str) -> None:
        gate = self._ensure(hostname)
        with self._lock:
            gate.timeouts += 1
            count = gate.timeouts
            limit = self._failures
        if count >= limit:
            self.cancel(hostname, f"{count} consecutive connection timeouts")

    def record_success(self, hostname: str) -> None:
        gate = self._ensure(hostname)
        with self._lock:
            gate.timeouts = 0

    def sample_delay(self, kind: str = "connect") -> float:
        span = self._jitter if kind == "connect" else self._probe_jitter
        if span is None:
            return 0.0
        low, high = span
        if high <= 0:
            return 0.0
        if low == high:
            return low
        return self._rng.uniform(low, high)

    def before_open(self, hostname: str, ip: str | None, owner: object) -> None:
        """Reserve one slot for ``ip``, then wait out the jitter. Holds the slot."""
        self.after_close(owner)
        if self.should_stop(hostname):
            raise HostStopped(self.reason(hostname))
        key = ip or hostname
        semaphore = self._semaphore(key)
        clock = self._clock(hostname)
        acquired = False
        try:
            while not semaphore.acquire(timeout=0.2):
                if self.should_stop(hostname):
                    raise HostStopped(self.reason(hostname))
            acquired = True
            if self.should_stop(hostname):
                raise HostStopped(self.reason(hostname))
            kind = self._take_kind(hostname)
            delay = self.sample_delay(kind)
            if delay > 0 and self._on_wait is not None:
                self._on_wait(hostname, delay, ip)
            if delay > 0:
                self._sleep_checked(delay, hostname, clock)
            with self._lock:
                self._permits[id(owner)] = semaphore
            acquired = False
        finally:
            if acquired:
                semaphore.release()

    def _ensure(self, hostname: str) -> _Gate:
        with self._lock:
            gate = self._gates.get(hostname)
            if gate is None:
                gate = _Gate(self._host_deadline)
                self._gates[hostname] = gate
            return gate

    def _stop_reason(self, hostname: str) -> str | None:
        if self.scan_deadline_at is not None and time.monotonic() >= self.scan_deadline_at:
            return "scan deadline"
        with self._lock:
            gate = self._gates.get(hostname)
            if gate is None:
                return None
            if gate.cancelled:
                return gate.reason or "stopped"
            if time.monotonic() - gate.started >= gate.wall:
                return "host deadline"
        return None

    def _take_kind(self, hostname: str) -> str:
        gate = self._ensure(hostname)
        with self._lock:
            if gate.fresh:
                gate.fresh = False
                return "connect"
        return "probe"

    def _sleep_checked(self, delay: float, hostname: str, clock: HostClock | None) -> None:
        if self._sleep is not time.sleep:
            if clock is not None:
                clock.pause()
            try:
                self._sleep(delay)
            finally:
                if clock is not None:
                    clock.resume()
            return
        end = time.monotonic() + delay
        if clock is not None:
            clock.pause()
        try:
            while True:
                if self.should_stop(hostname):
                    raise HostStopped(self.reason(hostname))
                left = end - time.monotonic()
                if left <= 0:
                    return
                time.sleep(min(0.1, left))
        finally:
            if clock is not None:
                clock.resume()

    def after_close(self, owner: object) -> None:
        with self._lock:
            semaphore = self._permits.pop(id(owner), None)
        if semaphore is not None:
            semaphore.release()

    @contextmanager
    def slot(self, hostname: str, ip: str | None) -> Iterator[None]:
        token = object()
        self.before_open(hostname, ip, token)
        try:
            yield
        finally:
            self.after_close(token)

    def _semaphore(self, ip: str) -> threading.BoundedSemaphore:
        with self._lock:
            semaphore = self._sems.get(ip)
            if semaphore is None:
                semaphore = threading.BoundedSemaphore(self._per_ip)
                self._sems[ip] = semaphore
            return semaphore

    def _clock(self, hostname: str) -> HostClock | None:
        with self._lock:
            return self._clocks.get(hostname)


def current_pacer() -> ConnectPacer | None:
    return active_pacer()


def use_pacer(pacer: ConnectPacer) -> Any:
    return _current_pacer.set(pacer)


def reset_pacer(token: Any) -> None:
    _current_pacer.reset(token)


def _raise_stopped(connection: Any, reason: str) -> None:
    from sslyze.errors import TlsHandshakeTimedOut

    raise TlsHandshakeTimedOut(
        server_location=connection._server_location,
        network_configuration=connection._network_configuration,
        error_message=f"Stopped ({reason}). No further connection was opened.",
    )


def paced_connect(original: Callable[..., Any], connection: Any, *args: Any, **kwargs: Any) -> Any:
    """Count handshake timeouts and refuse new connections after the host is stopped."""

    from sslyze.errors import ConnectionToServerTimedOut, TlsHandshakeTimedOut

    location = connection._server_location
    hostname = location.hostname
    pacer = active_pacer(hostname)
    if pacer is not None and pacer.should_stop(hostname):
        _raise_stopped(connection, pacer.reason(hostname))
    try:
        result = original(connection, *args, **kwargs)
    except HostStopped as exc:
        _raise_stopped(connection, exc.reason)
    except (TimeoutError, ConnectionToServerTimedOut, TlsHandshakeTimedOut):
        if pacer is not None:
            pacer.record_timeout(hostname)
        raise
    else:
        if pacer is not None:
            pacer.record_success(hostname)
        return result


def paced_pre_handshake(original: Callable[[Any], Any], connection: Any) -> Any:
    """Run sslyze's socket open after pacing, when a pacer is active."""
    location = connection._server_location
    hostname = getattr(location, "hostname", None)
    pacer = active_pacer(hostname)
    if pacer is None:
        return original(connection)
    ip = getattr(location, "ip_address", None)
    try:
        pacer.before_open(hostname, None if ip is None else str(ip), connection)
        return original(connection)
    except HostStopped as exc:
        pacer.after_close(connection)
        _raise_stopped(connection, exc.reason)
    except BaseException:
        pacer.after_close(connection)
        raise


def paced_close(original: Callable[[Any], Any], connection: Any) -> Any:
    try:
        return original(connection)
    finally:
        location = getattr(connection, "_server_location", None)
        hostname = getattr(location, "hostname", None)
        pacer = active_pacer(hostname)
        if pacer is not None:
            pacer.after_close(connection)


def install_connection_pacing() -> None:
    """Wrap sslyze so every new TLS socket waits. Safe to call more than once."""
    global _patch_installed
    if _patch_installed:
        return
    from sslyze.connection_helpers.tls_connection import SslConnection

    original_pre = SslConnection._do_pre_handshake
    original_close = SslConnection.close
    original_connect = SslConnection.connect

    def _do_pre_handshake(self: Any) -> Any:
        return paced_pre_handshake(original_pre, self)

    def close(self: Any) -> Any:
        return paced_close(original_close, self)

    def connect(self: Any, *args: Any, **kwargs: Any) -> Any:
        return paced_connect(original_connect, self, *args, **kwargs)

    SslConnection._do_pre_handshake = _do_pre_handshake  # type: ignore[method-assign]
    SslConnection.close = close  # type: ignore[method-assign]
    SslConnection.connect = connect  # type: ignore[method-assign]
    _patch_installed = True

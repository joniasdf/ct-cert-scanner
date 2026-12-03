"""Slow down TLS connections so a scan does not look like a denial of service.

sslyze opens a socket from ``SslConnection._do_pre_handshake`` for every check,
including each cipher-suite probe and each retry. This module wraps that method,
so the wait applies to every new connection rather than once per host. The
OpenSSL post-quantum probe takes the same per-address slot.

Waiting does not consume the per-host work budget. Time spent queued for that
slot, and the random delay itself, are paused on the host clock.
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


def describe_pacing(jitter: str, per_ip: int, host_timeout: int) -> str:
    parsed = None
    try:
        parsed = parse_jitter(jitter)
    except ValueError:
        parsed = None
    if parsed is None:
        wait = "Connections are not delayed"
    else:
        wait = f"Each new TLS connection waits {jitter} s"
    return (
        f"Each host gets {host_timeout}s of TLS work, not counting connection waits. "
        f"{wait}. At most {per_ip} connections are open to one address at a time."
    )


def pacing_note(options: dict[str, Any] | None) -> str | None:
    """One sentence for a report, when the scan recorded pacing settings."""
    if not options:
        return None
    if "connect_jitter" not in options and "per_ip_concurrency" not in options:
        return None
    jitter = str(options.get("connect_jitter") or "0")
    per_ip = options.get("per_ip_concurrency") or 1
    try:
        disabled = parse_jitter(jitter) is None
    except ValueError:
        disabled = False
    if disabled:
        wait = "Connections were not delayed."
    else:
        wait = f"Each new TLS connection waited a random {jitter} s."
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


class ConnectPacer:
    """Per-address connection slots and a random delay before each connection."""

    def __init__(
        self,
        jitter: tuple[float, float] | None,
        per_ip: int,
        on_wait: WaitFn | None = None,
        sleep: SleepFn | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self._jitter = jitter
        self._per_ip = max(1, per_ip)
        self._on_wait = on_wait
        self._sleep = sleep or time.sleep
        self._rng = rng or random.Random()
        self._lock = threading.Lock()
        self._sems: dict[str, threading.BoundedSemaphore] = {}
        self._permits: dict[int, threading.BoundedSemaphore] = {}
        self._clocks: dict[str, HostClock] = {}

    def register(self, hostname: str, clock: HostClock) -> None:
        with self._lock:
            self._clocks[hostname] = clock

    def unregister(self, hostname: str) -> None:
        with self._lock:
            self._clocks.pop(hostname, None)

    def sample_delay(self) -> float:
        if self._jitter is None:
            return 0.0
        low, high = self._jitter
        if high <= 0:
            return 0.0
        if low == high:
            return low
        return self._rng.uniform(low, high)

    def before_open(self, hostname: str, ip: str | None, owner: object) -> None:
        """Reserve one slot for ``ip``, then wait out the jitter. Holds the slot."""
        self.after_close(owner)
        key = ip or hostname
        semaphore = self._semaphore(key)
        clock = self._clock(hostname)
        if clock is not None:
            clock.pause()
        acquired = False
        try:
            semaphore.acquire()
            acquired = True
            delay = self.sample_delay()
            if delay > 0 and self._on_wait is not None:
                self._on_wait(hostname, delay, ip)
            if delay > 0:
                self._sleep(delay)
            with self._lock:
                self._permits[id(owner)] = semaphore
            acquired = False
        finally:
            if clock is not None:
                clock.resume()
            if acquired:
                semaphore.release()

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


def paced_pre_handshake(original: Callable[[Any], Any], connection: Any) -> Any:
    """Run sslyze's socket open after pacing, when a pacer is active."""
    location = connection._server_location
    pacer = active_pacer(getattr(location, "hostname", None))
    if pacer is None:
        return original(connection)
    ip = getattr(location, "ip_address", None)
    pacer.before_open(location.hostname, None if ip is None else str(ip), connection)
    try:
        return original(connection)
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

    def _do_pre_handshake(self: Any) -> Any:
        return paced_pre_handshake(original_pre, self)

    def close(self: Any) -> Any:
        return paced_close(original_close, self)

    SslConnection._do_pre_handshake = _do_pre_handshake  # type: ignore[method-assign]
    SslConnection.close = close  # type: ignore[method-assign]
    _patch_installed = True

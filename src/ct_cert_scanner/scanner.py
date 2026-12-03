"""sslyze scans. One host failing DNS, timing out, or raising does not stop the others."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from ct_cert_scanner.ciphers import weak_cipher_reason
from ct_cert_scanner.domain import hostname_matches
from ct_cert_scanner.formatting import ensure_utc, estimate_eta, format_duration, short
from ct_cert_scanner.models import (
    CertificateObservation,
    CheckObservation,
    HostObservation,
    ProgressEvent,
    ProtocolObservation,
    ScanOptions,
)
from ct_cert_scanner.pace import (
    ConnectPacer,
    HostClock,
    active_pacer,
    bind_host,
    describe_pacing,
    install_connection_pacing,
    parse_jitter,
    reset_pacer,
    unbind_host,
    use_pacer,
)
from ct_cert_scanner.pqc import pqc_label, probe_pqc

ProgressFn = Callable[[ProgressEvent], None]
_STATUS_INTERVAL = 15.0

_PROTOCOLS = (
    ("ssl_2_0_cipher_suites", "SSL 2.0"),
    ("ssl_3_0_cipher_suites", "SSL 3.0"),
    ("tls_1_0_cipher_suites", "TLS 1.0"),
    ("tls_1_1_cipher_suites", "TLS 1.1"),
    ("tls_1_2_cipher_suites", "TLS 1.2"),
    ("tls_1_3_cipher_suites", "TLS 1.3"),
)


def scan_hosts(
    hostnames: list[str],
    options: ScanOptions,
    on_progress: ProgressFn | None = None,
) -> list[HostObservation]:
    """Scan each hostname on the configured port. Unresolvable names are reported."""
    progress = on_progress or (lambda _event: None)
    if not hostnames:
        return []

    import warnings

    warnings.filterwarnings("ignore", message="Parsed a serial number")
    warnings.filterwarnings(
        "ignore",
        module="sslyze.plugins.certificate_info.trust_stores.trust_store",
    )

    from sslyze import ServerNetworkLocation
    from sslyze.errors import ServerHostnameCouldNotBeResolved

    total = len(hostnames)
    prepared: dict[str, HostObservation] = {}
    resolvable: list[tuple[str, Any]] = []
    state = {"units": 0}
    progress_lock = threading.Lock()
    hosts_done_box = [0]

    def emit(message: str, **kwargs: Any) -> None:
        with progress_lock:
            done = hosts_done_box[0]
        progress(
            ProgressEvent(
                message=message,
                hosts_done=kwargs.pop("hosts_done", done),
                hosts_total=total,
                **kwargs,
            )
        )

    for hostname in hostnames:
        emit(
            f"Queued {hostname}",
            phase="dns",
            hostname=hostname,
            status="queued",
            completed=hosts_done_box[0],
            total=total,
        )
        emit(
            f"Resolving {hostname}",
            phase="dns",
            hostname=hostname,
            status="resolving",
            detail="DNS lookup",
            completed=hosts_done_box[0],
            total=total,
        )
        try:
            location = ServerNetworkLocation(hostname=hostname, port=options.port)
        except ServerHostnameCouldNotBeResolved:
            prepared[hostname] = _unreachable(
                hostname, options.port, "dns_failure", "Name did not resolve"
            )
            hosts_done_box[0] += 1
            emit(
                f"{hostname} did not resolve",
                phase="dns",
                hostname=hostname,
                status="dns_failure",
                detail="no address",
                completed=hosts_done_box[0],
                total=total,
            )
            continue
        except Exception as exc:
            detail = short(str(exc), 240) or "Name could not be resolved"
            prepared[hostname] = _unreachable(hostname, options.port, "dns_failure", detail)
            hosts_done_box[0] += 1
            emit(
                f"{hostname} could not be resolved: {detail}",
                phase="dns",
                hostname=hostname,
                status="dns_failure",
                detail=detail,
                completed=hosts_done_box[0],
                total=total,
            )
            continue
        ip_address = getattr(location, "ip_address", None)
        emit(
            f"Resolved {hostname} to {ip_address}",
            phase="dns",
            hostname=hostname,
            status="resolved",
            detail=str(ip_address or ""),
            ip=ip_address,
            completed=hosts_done_box[0],
            total=total,
        )
        resolvable.append((hostname, location))

    observations: dict[str, HostObservation] = {}
    units_total = max(len(resolvable), 1)
    scan_started = time.monotonic()
    in_progress: dict[str, tuple[float, Any]] = {}
    finished: set[str] = set()

    def current_eta() -> float | None:
        return estimate_eta(time.monotonic() - scan_started, state["units"], units_total)

    install_connection_pacing()
    deadline_at = options.deadline_at or (time.monotonic() + options.scan_deadline)
    pacer = ConnectPacer(
        jitter=parse_jitter(options.connect_jitter),
        probe_jitter=parse_jitter(options.probe_jitter),
        per_ip=options.per_ip_concurrency,
        host_deadline=options.host_deadline,
        connect_failures=options.connect_failures,
        scan_deadline_at=deadline_at,
        on_wait=lambda hostname, delay, ip: emit(
            f"Waiting {delay:.1f} s before connecting to {hostname}",
            phase="scan",
            hostname=hostname,
            status="scanning",
            detail=f"waiting {delay:.1f} s",
            ip=ip,
            completed=hosts_done_box[0],
            total=total,
            eta_s=current_eta(),
        ),
    )
    pacer_token = use_pacer(pacer)

    if resolvable:
        emit(
            f"Scanning {len(resolvable)} hosts on port {options.port}. "
            + describe_pacing(
                options.connect_jitter,
                options.probe_jitter,
                options.per_ip_concurrency,
                options.host_timeout,
                options.host_deadline,
            ),
            phase="scan",
            completed=hosts_done_box[0],
            total=total,
            eta_s=None,
        )

    stop_status = threading.Event()

    def announce_waiting() -> None:
        while not stop_status.wait(_STATUS_INTERVAL):
            now = time.monotonic()
            with progress_lock:
                waiting = list(in_progress.items())
            for hostname, (started, ip_address) in waiting:
                elapsed = now - started
                emit(
                    f"Still working on {hostname} ({format_duration(elapsed)})",
                    phase="scan",
                    hostname=hostname,
                    status="scanning",
                    detail=f"still working · {format_duration(elapsed)}",
                    ip=ip_address,
                    elapsed_s=elapsed,
                    completed=hosts_done_box[0],
                    total=total,
                    eta_s=current_eta(),
                )

    status_thread = threading.Thread(target=announce_waiting, daemon=True)
    status_thread.start()
    try:
        workers = max(1, min(options.concurrency, len(resolvable) or 1))
        if resolvable:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(
                        _scan_one_host,
                        hostname,
                        location,
                        options,
                        emit,
                        progress_lock,
                        in_progress,
                        hosts_done_box,
                        state,
                        current_eta,
                        total,
                        finished,
                        pacer,
                    ): hostname
                    for hostname, location in resolvable
                }
                for future in as_completed(futures):
                    hostname = futures[future]
                    try:
                        observations[hostname] = future.result()
                    except Exception as exc:
                        detail = short(str(exc), 240) or exc.__class__.__name__
                        observations[hostname] = _unreachable(
                            hostname,
                            options.port,
                            "connectivity_error",
                            f"Scan failed: {detail}",
                        )
                        _finish_host_progress(
                            hostname,
                            observations[hostname],
                            options,
                            emit,
                            progress_lock,
                            in_progress,
                            hosts_done_box,
                            state,
                            current_eta,
                            total,
                            finished,
                        )
    finally:
        stop_status.set()
        status_thread.join(timeout=1)
        reset_pacer(pacer_token)

    ordered: list[HostObservation] = []
    for hostname in hostnames:
        if hostname in observations:
            ordered.append(observations[hostname])
        elif hostname in prepared:
            ordered.append(prepared[hostname])
        else:
            ordered.append(
                _unreachable(
                    hostname, options.port, "connectivity_error", "Scan produced no result"
                )
            )
    return ordered


def _scan_one_host(
    hostname: str,
    location: Any,
    options: ScanOptions,
    emit: ProgressFn,
    progress_lock: threading.Lock,
    in_progress: dict[str, tuple[float, Any]],
    hosts_done_box: list[int],
    state: dict[str, int],
    current_eta: Callable[[], float | None],
    total: int,
    finished: set[str],
    pacer: ConnectPacer | None = None,
) -> HostObservation:
    """Scan one host. A timeout or exception stays on this host."""
    ip_address = getattr(location, "ip_address", None)
    observation = HostObservation(
        hostname=hostname,
        port=options.port,
        status="scanned",
        ip_address=ip_address,
    )
    with progress_lock:
        in_progress[hostname] = (time.monotonic(), ip_address)
    clock = HostClock(options.host_timeout)
    if pacer is not None:
        bind_host(hostname, pacer)
        pacer.register(hostname, clock)
    try:
        groups = _command_groups(options.full)
        for index, (kind, commands, label) in enumerate(groups):
            if pacer is not None:
                pacer.begin_batch(hostname)
            if _host_stopped(clock, pacer, hostname):
                reason = _stop_reason(clock, pacer, hostname)
                _mark_timeout(
                    observation,
                    _stop_seconds(reason, options),
                    _remaining_checks(groups, index),
                    reason,
                )
                break
            group_started = time.monotonic()
            emit(
                f"{hostname}: running {label}",
                phase="scan",
                hostname=hostname,
                status="scanning",
                detail=label,
                ip=ip_address,
                completed=hosts_done_box[0],
                total=total,
                eta_s=current_eta(),
            )
            try:
                grouped = _run_bounded(
                    [(hostname, location)], commands, options, clock, pacer, hostname
                )
            except Exception as exc:
                _record_host_exception(observation, exc)
                break
            if grouped is None or _host_stopped(clock, pacer, hostname):
                reason = _stop_reason(clock, pacer, hostname)
                _mark_timeout(
                    observation,
                    _stop_seconds(reason, options),
                    _remaining_checks(groups, index),
                    reason,
                )
                break
            got = grouped.get(hostname)
            if got is None:
                _record_host_exception(observation, RuntimeError("Scan produced no result"))
                break
            if _connectivity_dead_end(got):
                _apply_dead_end(observation, got)
                emit(
                    f"{hostname}: {observation.error}",
                    phase="scan",
                    hostname=hostname,
                    status="error",
                    detail=observation.error,
                    ip=observation.ip_address,
                    completed=hosts_done_box[0],
                    total=total,
                    eta_s=current_eta(),
                )
                break
            _merge_observation(observation, got)
            summary = _summarize_group(kind, got)
            emit(
                f"{hostname}: {summary}",
                phase="scan",
                hostname=hostname,
                status="scanning",
                detail=summary,
                ip=observation.ip_address,
                elapsed_s=time.monotonic() - group_started,
                completed=hosts_done_box[0],
                total=total,
                eta_s=current_eta(),
            )
        else:
            _probe_pqc(
                hostname, observation, options, clock, emit, hosts_done_box, current_eta, total
            )
    except Exception as exc:
        _record_host_exception(observation, exc)
    finally:
        if pacer is not None:
            pacer.unregister(hostname)
            unbind_host(hostname, pacer)
    _finish_host_progress(
        hostname,
        observation,
        options,
        emit,
        progress_lock,
        in_progress,
        hosts_done_box,
        state,
        current_eta,
        total,
        finished,
    )
    return observation


def _host_stopped(clock: HostClock, pacer: ConnectPacer | None, hostname: str) -> bool:
    if clock.expired():
        return True
    return pacer is not None and pacer.should_stop(hostname)


def _stop_reason(clock: HostClock, pacer: ConnectPacer | None, hostname: str) -> str:
    if pacer is not None and pacer.should_stop(hostname):
        return pacer.reason(hostname)
    if clock.expired():
        return "host work budget"
    return "stopped"


def _stop_seconds(reason: str, options: ScanOptions) -> int:
    if reason == "host work budget":
        return options.host_timeout
    if reason == "scan deadline":
        return options.scan_deadline
    if reason == "host deadline":
        return options.host_deadline
    return options.host_deadline


def _probe_pqc(
    hostname: str,
    observation: HostObservation,
    options: ScanOptions,
    clock: HostClock,
    emit: ProgressFn,
    hosts_done_box: list[int],
    current_eta: Callable[[], float | None],
    total: int,
) -> None:
    if observation.status != "scanned":
        return
    pacer = active_pacer(hostname)
    if pacer is not None:
        pacer.begin_batch(hostname)
    remaining = clock.remaining()
    if _host_stopped(clock, pacer, hostname) or remaining <= 0:
        observation.pqc = {
            "supported": None,
            "group": None,
            "offered": [],
            "method": "openssl s_client -tls1_3 -groups",
            "detail": "The per-host time limit ran out before the post-quantum probe.",
        }
        return
    emit(
        f"{hostname}: checking hybrid post-quantum key exchange",
        phase="pqc",
        hostname=hostname,
        status="scanning",
        detail="PQC key exchange",
        ip=observation.ip_address,
        completed=hosts_done_box[0],
        total=total,
        eta_s=current_eta(),
    )
    try:
        if pacer is None:
            observation.pqc = probe_pqc(
                hostname,
                options.port,
                timeout=max(3, min(max(remaining, 0.1), float(options.network_timeout) + 4)),
            )
        else:
            with pacer.slot(
                hostname, None if observation.ip_address is None else str(observation.ip_address)
            ):
                observation.pqc = probe_pqc(
                    hostname,
                    options.port,
                    timeout=max(
                        3, min(max(clock.remaining(), 0.1), float(options.network_timeout) + 4)
                    ),
                )
    except Exception as exc:
        observation.pqc = {
            "supported": None,
            "group": None,
            "offered": [],
            "method": "openssl s_client -tls1_3 -groups",
            "detail": (
                f"Post-quantum probe failed ({short(str(exc), 160)}). "
                "The certificate stays classical."
            ),
        }


def _run_bounded(
    active: list[tuple[str, Any]],
    commands: set[Any],
    options: ScanOptions,
    clock: HostClock,
    pacer: ConnectPacer | None,
    hostname: str,
) -> dict[str, HostObservation] | None:
    """Run one sslyze group. None means this host should be stopped."""
    if _host_stopped(clock, pacer, hostname):
        if pacer is not None:
            pacer.cancel(hostname, _stop_reason(clock, pacer, hostname))
        return None
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["result"] = _run_command_group(active, commands, options)
        except Exception as exc:
            box["error"] = exc

    thread = threading.Thread(target=work, name="sslyze-host", daemon=True)
    thread.start()
    while thread.is_alive():
        if _host_stopped(clock, pacer, hostname):
            if pacer is not None:
                pacer.cancel(hostname, _stop_reason(clock, pacer, hostname))
            return None
        thread.join(0.05)
    if "error" in box:
        raise box["error"]
    result = box.get("result")
    return result if isinstance(result, dict) else {}


def _connectivity_dead_end(observation: HostObservation) -> bool:
    """True when this group never completed a handshake, so later commands would wait too."""
    if observation.status in {"connectivity_error", "timeout", "dns_failure"}:
        return True
    if observation.certificate is not None:
        return False
    if any(item.supported for item in observation.protocols):
        return False
    texts = list(observation.command_errors)
    texts.extend(item.error or "" for item in observation.protocols)
    if observation.error:
        texts.append(observation.error)
    blob = " ".join(texts).lower()
    if not blob:
        return False
    markers = ("connectivity", "timed out", "timeout", "connection to the server")
    return any(marker in blob for marker in markers)


def _apply_dead_end(base: HostObservation, got: HostObservation) -> None:
    message = got.error or next((item for item in got.command_errors if item), "")
    if not message:
        message = "Connection to the server timed out"
    if "remaining tls checks" not in message.lower():
        message = message.rstrip(".") + ". Remaining TLS checks were skipped."
    base.ip_address = got.ip_address or base.ip_address
    base.command_errors.extend(got.command_errors)
    if base.certificate is None and not base.protocols:
        base.status = "connectivity_error"
        base.error = message
        return
    base.command_errors.append(message)


def _remaining_checks(groups: list[tuple[str, set[Any], str]], index: int) -> list[str]:
    labels = [label for _kind, _commands, label in groups[index:]]
    labels.append("post-quantum key exchange")
    return labels


def _has_review_data(observation: HostObservation) -> bool:
    if observation.certificate is not None or observation.protocols:
        return True
    checks = observation.checks
    for name in (
        "heartbleed",
        "robot",
        "ccs_injection",
        "compression",
        "secure_renegotiation",
        "client_renegotiation_dos",
        "fallback_scsv",
        "ems",
        "early_data",
        "hsts_present",
        "session_resumption",
    ):
        if getattr(checks, name) is not None:
            return True
    return bool(checks.curves)


def _mark_timeout(
    observation: HostObservation, seconds: int, skipped: list[str], reason: str
) -> None:
    observation.skipped = list(skipped)
    unfinished = ", ".join(skipped) if skipped else "remaining checks"
    observation.error = f"Stopped after {seconds}s ({reason}). Not finished: {unfinished}."
    if _has_review_data(observation):
        observation.status = "partial"
        return
    observation.status = "timeout"


def _record_host_exception(observation: HostObservation, exc: BaseException) -> None:
    detail = short(str(exc), 240) or exc.__class__.__name__
    message = f"Scan failed: {detail}"
    if observation.certificate is None and not observation.protocols:
        observation.status = "connectivity_error"
        observation.error = message
        return
    observation.command_errors.append(message)


def _finish_host_progress(
    hostname: str,
    observation: HostObservation,
    options: ScanOptions,
    emit: ProgressFn,
    progress_lock: threading.Lock,
    in_progress: dict[str, tuple[float, Any]],
    hosts_done_box: list[int],
    state: dict[str, int],
    current_eta: Callable[[], float | None],
    total: int,
    finished: set[str],
) -> None:
    with progress_lock:
        if hostname in finished:
            return
        finished.add(hostname)
        in_progress.pop(hostname, None)
        state["units"] += 1
        hosts_done_box[0] += 1
        done = hosts_done_box[0]
    if observation.status == "partial":
        phase_status = "partial"
        message = f"{hostname} partial after {options.host_timeout}s"
    elif observation.status == "timeout":
        phase_status = "timeout"
        message = f"{hostname} timed out after {options.host_timeout}s"
    elif observation.status != "scanned":
        phase_status = "error"
        message = f"{hostname} could not be scanned"
    else:
        phase_status = "done"
        label = pqc_label(observation.pqc) if observation.pqc else "finished"
        message = (
            f"{hostname}: post-quantum key exchange {label}"
            if observation.pqc
            else f"{hostname} finished"
        )
    emit(
        message,
        phase="pqc" if observation.pqc else "scan",
        hostname=hostname,
        status=phase_status,
        detail=observation.error or (observation.pqc or {}).get("detail") or phase_status,
        ip=observation.ip_address,
        completed=done,
        total=total,
        hosts_done=done,
        eta_s=current_eta(),
        result=_result_snapshot(observation, options),
    )


def _result_snapshot(observation: HostObservation, options: ScanOptions) -> dict[str, Any]:
    from ct_cert_scanner.findings import finalize_host
    from ct_cert_scanner.formatting import utcnow

    try:
        report = finalize_host(observation, utcnow(), options.expiry_days)
    except Exception as exc:
        return {
            "grade": "N/A",
            "status": observation.status,
            "error": observation.error or short(str(exc), 200),
            "findings": 0,
            "pqc": "not tested",
        }
    return {
        "grade": report.grade,
        "status": report.status,
        "error": report.error,
        "findings": len([item for item in report.findings if item.severity != "info"]),
        "pqc": pqc_label(report.pqc),
    }


def _command_groups(full: bool) -> list[tuple[str, set[Any], str]]:
    from sslyze import ScanCommand

    cipher = {
        ScanCommand.SSL_2_0_CIPHER_SUITES,
        ScanCommand.SSL_3_0_CIPHER_SUITES,
        ScanCommand.TLS_1_0_CIPHER_SUITES,
        ScanCommand.TLS_1_1_CIPHER_SUITES,
        ScanCommand.TLS_1_2_CIPHER_SUITES,
        ScanCommand.TLS_1_3_CIPHER_SUITES,
    }
    vulns = {
        ScanCommand.TLS_COMPRESSION,
        ScanCommand.HEARTBLEED,
        ScanCommand.ROBOT,
        ScanCommand.OPENSSL_CCS_INJECTION,
        ScanCommand.SESSION_RENEGOTIATION,
        ScanCommand.HTTP_HEADERS,
        ScanCommand.TLS_FALLBACK_SCSV,
        ScanCommand.TLS_EXTENDED_MASTER_SECRET,
        ScanCommand.TLS_1_3_EARLY_DATA,
    }
    if full:
        vulns.add(ScanCommand.SESSION_RESUMPTION)
        vulns.add(ScanCommand.ELLIPTIC_CURVES)
    return [
        ("certificate", {ScanCommand.CERTIFICATE_INFO}, "certificate info"),
        ("ciphers", cipher, "TLS versions and cipher suites"),
        ("vulns", vulns, "Heartbleed, ROBOT, CCS, compression, renegotiation, and HSTS"),
    ]


def _run_command_group(
    active: list[tuple[str, Any]],
    commands: set[Any],
    options: ScanOptions,
) -> dict[str, HostObservation]:
    from sslyze import Scanner, ServerNetworkConfiguration, ServerScanRequest
    from sslyze.scanner.scanner_observer import ScannerObserver

    if not active:
        return {}
    requests = []
    for _hostname, location in active:
        network = ServerNetworkConfiguration(
            tls_server_name_indication=location.hostname,
            network_timeout=options.network_timeout,
            network_max_retries=options.network_retries,
        )
        requests.append(
            ServerScanRequest(
                server_location=location,
                network_configuration=network,
                scan_commands=commands,
            )
        )

    class _Observer(ScannerObserver):
        def server_connectivity_test_error(
            self, server_scan_request: Any, connectivity_error: Any
        ) -> None:
            return None

        def server_connectivity_test_completed(
            self, server_scan_request: Any, connectivity_result: Any
        ) -> None:
            return None

        def server_scan_completed(self, server_scan_result: Any) -> None:
            return None

        def all_server_scans_completed(self) -> None:
            return None

    scanner = Scanner(
        per_server_concurrent_connections_limit=options.per_server_connections,
        concurrent_server_scans_limit=options.concurrency,
        observers=[_Observer()],
    )
    scanner.queue_scans(requests)
    found: dict[str, HostObservation] = {}
    for result in scanner.get_results():
        observation = _observation_from_result(result, options.port)
        found[observation.hostname] = observation
    for hostname, location in active:
        if hostname not in found:
            found[hostname] = _unreachable(
                hostname, options.port, "connectivity_error", "Scan produced no result"
            )
            found[hostname].ip_address = getattr(location, "ip_address", None)
    return found


def _merge_observation(base: HostObservation, extra: HostObservation) -> None:
    if extra.ip_address:
        base.ip_address = extra.ip_address
    if extra.certificate is not None:
        base.certificate = extra.certificate
    base.protocols.extend(extra.protocols)
    for name in (
        "heartbleed",
        "robot",
        "ccs_injection",
        "compression",
        "secure_renegotiation",
        "client_renegotiation_dos",
        "fallback_scsv",
        "ems",
        "early_data",
        "hsts_present",
        "hsts_max_age",
        "hsts_include_subdomains",
        "hsts_preload",
        "http_error",
        "session_resumption",
    ):
        value = getattr(extra.checks, name)
        if value is not None:
            setattr(base.checks, name, value)
    if extra.checks.curves:
        base.checks.curves = list(extra.checks.curves)
    base.command_errors.extend(extra.command_errors)


def _summarize_group(kind: str, observation: HostObservation) -> str:
    if observation.status != "scanned":
        return observation.error or "did not complete"
    if kind == "certificate":
        cert = observation.certificate
        if cert is None:
            return "no certificate returned"
        end = cert.not_after.strftime("%Y-%m-%d") if cert.not_after else "an unknown date"
        trust = "trusted" if cert.trusted else "not trusted"
        match = "hostname matches" if cert.hostname_match else "hostname does not match"
        return f"{cert.key or 'key unknown'}, {trust}, {match}, not after {end}"
    if kind == "ciphers":
        supported = [item for item in observation.protocols if item.supported]
        if not supported:
            return "no TLS version accepted"
        bits = [f"{item.version} ({len(item.suites)})" for item in supported]
        weak = sum(len(item.weak) for item in observation.protocols)
        weak_text = "no weak ciphers" if not weak else f"{weak} weak cipher suites"
        return ", ".join(bits) + "; " + weak_text
    lines = observation.checks.summary_lines()
    parts = [
        f"Heartbleed {lines.get('heartbleed', 'n/a')}",
        f"ROBOT {lines.get('robot', 'n/a')}",
        f"CCS {lines.get('ccs_injection', 'n/a')}",
        f"HSTS {lines.get('hsts', 'n/a')}",
    ]
    return " · ".join(parts)


def _unreachable(hostname: str, port: int, status: str, error: str) -> HostObservation:
    return HostObservation(hostname=hostname, port=port, status=status, error=error)


def _observation_from_result(result: Any, port: int) -> HostObservation:
    location = result.server_location
    hostname = location.hostname
    ip_address = getattr(location, "ip_address", None)
    status_value = getattr(getattr(result, "scan_status", None), "value", "")
    if status_value != "COMPLETED" or result.scan_result is None:
        return HostObservation(
            hostname=hostname,
            port=port,
            status="connectivity_error",
            error=_trace_message(getattr(result, "connectivity_error_trace", None)),
            ip_address=ip_address,
        )
    try:
        return _parse_scan(hostname, port, ip_address, result.scan_result)
    except Exception as exc:
        return HostObservation(
            hostname=hostname,
            port=port,
            status="connectivity_error",
            error=f"Could not read the scan result ({short(str(exc), 200)})",
            ip_address=ip_address,
        )


def _parse_scan(
    hostname: str, port: int, ip_address: str | None, scan_result: Any
) -> HostObservation:
    errors: list[str] = []
    protocols: list[ProtocolObservation] = []
    for field, label in _PROTOCOLS:
        outcome, error = _command_result(scan_result, field)
        if error:
            errors.append(f"{label}: {error}")
            protocols.append(ProtocolObservation(version=label, supported=None, error=error))
            continue
        if outcome is None:
            continue
        suites: list[str] = []
        weak: list[str] = []
        for accepted in outcome.accepted_cipher_suites:
            suite = accepted.cipher_suite
            suites.append(suite.name)
            reason = weak_cipher_reason(
                suite.name,
                openssl_name=getattr(suite, "openssl_name", ""),
                key_size=getattr(suite, "key_size", None),
                is_anonymous=bool(getattr(suite, "is_anonymous", False)),
            )
            if reason:
                weak.append(f"{suite.name} ({reason})")
        protocols.append(
            ProtocolObservation(
                version=label,
                supported=bool(outcome.accepted_cipher_suites),
                suites=suites,
                weak=weak,
            )
        )

    certificate, cert_error = _certificate(hostname, scan_result)
    if cert_error:
        errors.append(cert_error)
    checks, check_errors = _checks(scan_result)
    errors.extend(check_errors)
    return HostObservation(
        hostname=hostname,
        port=port,
        status="scanned",
        ip_address=ip_address,
        certificate=certificate,
        protocols=protocols,
        checks=checks,
        command_errors=errors,
    )


def _certificate(
    hostname: str, scan_result: Any
) -> tuple[CertificateObservation | None, str | None]:
    outcome, error = _command_result(scan_result, "certificate_info")
    if error:
        return None, f"Certificate info: {error}"
    if outcome is None:
        return None, None
    deployments = list(outcome.certificate_deployments or [])
    if not deployments:
        return None, "Certificate info: the server sent no certificate"
    deployment = deployments[0]
    chain = list(deployment.received_certificate_chain or [])
    if not chain:
        return None, "Certificate info: empty certificate chain"
    leaf = chain[0]
    dns_names = _leaf_names(leaf)
    trusted_stores: list[str] = []
    validation_error = None
    for path in deployment.path_validation_results or []:
        store = getattr(getattr(path, "trust_store", None), "name", "trust store")
        if getattr(path, "was_validation_successful", False):
            trusted_stores.append(str(store))
        elif validation_error is None and getattr(path, "validation_error", None):
            validation_error = short(f"{store}: {path.validation_error}", 240)
    return (
        CertificateObservation(
            subject=leaf.subject.rfc4514_string(),
            common_name=_common_name(leaf),
            issuer=leaf.issuer.rfc4514_string(),
            serial=format(leaf.serial_number, "x"),
            not_before=_cert_date(leaf, "not_valid_before"),
            not_after=_cert_date(leaf, "not_valid_after"),
            dns_names=dns_names,
            key=_key_label(leaf),
            signature_algorithm=_signature(leaf),
            hostname_match=hostname_matches(hostname, dns_names),
            trusted=bool(trusted_stores),
            trust_stores=trusted_stores,
            validation_error=None if trusted_stores else validation_error,
            sha1_in_chain=getattr(deployment, "verified_chain_has_sha1_signature", None),
            legacy_symantec=getattr(deployment, "verified_chain_has_legacy_symantec_anchor", None),
            chain_order_valid=getattr(deployment, "received_chain_has_valid_order", None),
            sct_count=getattr(
                deployment, "leaf_certificate_signed_certificate_timestamps_count", None
            ),
            ocsp_stapled=getattr(deployment, "ocsp_response", None) is not None,
            ev=bool(getattr(deployment, "leaf_certificate_is_ev", False)),
            must_staple=bool(
                getattr(deployment, "leaf_certificate_has_must_staple_extension", False)
            ),
        ),
        None,
    )


def _checks(scan_result: Any) -> tuple[CheckObservation, list[str]]:
    errors: list[str] = []
    checks = CheckObservation()

    heartbleed, error = _command_result(scan_result, "heartbleed")
    if error:
        errors.append(f"Heartbleed: {error}")
    elif heartbleed is not None:
        checks.heartbleed = bool(heartbleed.is_vulnerable_to_heartbleed)

    robot, error = _command_result(scan_result, "robot")
    if error:
        errors.append(f"ROBOT: {error}")
    elif robot is not None:
        raw = getattr(robot, "robot_result", None)
        checks.robot = getattr(raw, "value", None) or (str(raw) if raw is not None else None)

    ccs, error = _command_result(scan_result, "openssl_ccs_injection")
    if error:
        errors.append(f"CCS injection: {error}")
    elif ccs is not None:
        checks.ccs_injection = bool(ccs.is_vulnerable_to_ccs_injection)

    compression, error = _command_result(scan_result, "tls_compression")
    if error:
        errors.append(f"TLS compression: {error}")
    elif compression is not None:
        checks.compression = bool(compression.supports_compression)

    renegotiation, error = _command_result(scan_result, "session_renegotiation")
    if error:
        errors.append(f"Renegotiation: {error}")
    elif renegotiation is not None:
        checks.secure_renegotiation = bool(renegotiation.supports_secure_renegotiation)
        checks.client_renegotiation_dos = bool(
            renegotiation.is_vulnerable_to_client_renegotiation_dos
        )

    fallback, error = _command_result(scan_result, "tls_fallback_scsv")
    if error:
        errors.append(f"Fallback SCSV: {error}")
    elif fallback is not None:
        checks.fallback_scsv = bool(fallback.supports_fallback_scsv)

    ems, error = _command_result(scan_result, "tls_extended_master_secret")
    if error:
        errors.append(f"Extended master secret: {error}")
    elif ems is not None:
        checks.ems = bool(ems.supports_ems_extension)

    early, error = _command_result(scan_result, "tls_1_3_early_data")
    if error:
        errors.append(f"TLS 1.3 early data: {error}")
    elif early is not None:
        checks.early_data = bool(early.supports_early_data)

    headers, error = _command_result(scan_result, "http_headers")
    if error:
        errors.append(f"HTTP headers: {error}")
    elif headers is not None:
        if getattr(headers, "http_error_trace", None) is not None:
            checks.http_error = _trace_message(headers.http_error_trace)
            checks.hsts_present = None
        else:
            hsts = getattr(headers, "strict_transport_security_header", None)
            checks.hsts_present = hsts is not None
            if hsts is not None:
                checks.hsts_max_age = getattr(hsts, "max_age", None)
                checks.hsts_include_subdomains = bool(getattr(hsts, "include_subdomains", False))
                checks.hsts_preload = bool(getattr(hsts, "preload", False))

    curves, error = _command_result(scan_result, "elliptic_curves")
    if error:
        errors.append(f"Elliptic curves: {error}")
    elif curves is not None and getattr(curves, "supported_curves", None):
        checks.curves = [getattr(curve, "name", str(curve)) for curve in curves.supported_curves]

    resumption, error = _command_result(scan_result, "session_resumption")
    if error:
        errors.append(f"Session resumption: {error}")
    elif resumption is not None:
        session_ids = _enum_text(getattr(resumption, "session_id_resumption_result", None))
        tickets = _enum_text(getattr(resumption, "tls_ticket_resumption_result", None))
        checks.session_resumption = f"session ids {session_ids}; tickets {tickets}"

    return checks, errors


def _command_result(scan_result: Any, field: str) -> tuple[Any, str | None]:
    attempt = getattr(scan_result, field, None)
    if attempt is None:
        return None, None
    status = getattr(getattr(attempt, "status", None), "value", "")
    if status == "COMPLETED":
        return attempt.result, None
    if status in {"", "NOT_SCHEDULED"}:
        return None, None
    reason = getattr(getattr(attempt, "error_reason", None), "value", "") or "failed"
    detail = _trace_message(getattr(attempt, "error_trace", None))
    if detail and detail != "connection failed":
        return None, f"{reason}: {detail}"
    return None, reason


def _leaf_names(leaf: Any) -> list[str]:
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID

    names: list[str] = []
    try:
        for attribute in leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            if attribute.value:
                names.append(str(attribute.value))
    except Exception:
        pass
    try:
        extension = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        names.extend(extension.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    except Exception:
        pass
    deduped: list[str] = []
    seen: set[str] = set()
    for name in names:
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(name)
    return deduped


def _common_name(leaf: Any) -> str:
    from cryptography.x509.oid import NameOID

    try:
        attributes = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except Exception:
        return ""
    if not attributes:
        return ""
    return str(attributes[0].value)


def _cert_date(leaf: Any, which: str) -> Any:
    utc_name = which + "_utc"
    value = getattr(leaf, utc_name, None)
    if value is None:
        value = getattr(leaf, which)
    return ensure_utc(value)


def _key_label(leaf: Any) -> str:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    key = leaf.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.key_size} {key.curve.name}"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    return key.__class__.__name__


def _signature(leaf: Any) -> str:
    algorithm = getattr(leaf, "signature_hash_algorithm", None)
    if algorithm is not None and getattr(algorithm, "name", None):
        return str(algorithm.name)
    oid = getattr(leaf, "signature_algorithm_oid", None)
    return str(getattr(oid, "dotted_string", oid or "unknown"))


def _enum_text(value: Any) -> str:
    if value is None:
        return "unknown"
    raw = getattr(value, "value", None) or getattr(value, "name", None) or str(value)
    return str(raw).replace("_", " ").lower()


def _trace_message(trace: Any) -> str:
    if trace is None:
        return "connection failed"
    formatter = getattr(trace, "format", None)
    lines: list[str] = []
    if callable(formatter):
        try:
            lines = [line.strip() for line in formatter() if str(line).strip()]
        except Exception:
            lines = []
    if not lines:
        text = str(trace).strip()
        return short(text, 240) or "connection failed"
    last = lines[-1]
    if ": " in last:
        last = last.split(": ", 1)[1]
    return short(last, 240) or "connection failed"

"""Run a Certificate Transparency lookup and the TLS reviews that follow it."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ct_cert_scanner.ct import lookup_certificates
from ct_cert_scanner.domain import build_scan_plan
from ct_cert_scanner.findings import finalize_host
from ct_cert_scanner.formatting import short, utcnow
from ct_cert_scanner.models import (
    GRADE_ORDER,
    Assessment,
    HostReport,
    ProgressEvent,
    ScanOptions,
    validate_options,
)
from ct_cert_scanner.scanner import scan_hosts

ProgressFn = Callable[[ProgressEvent], None]


def run_assessment(
    options: ScanOptions,
    on_progress: ProgressFn | None = None,
) -> Assessment:
    options = validate_options(options)
    progress = on_progress or (lambda _event: None)
    started = utcnow()
    progress(ProgressEvent(phase="start", message=f"Assessing {options.domain}"))

    lookup = lookup_certificates(
        options.domain,
        timeout=options.ct_timeout,
        retries=options.ct_retries,
        limit=options.ct_limit,
        exclude_expired=options.exclude_expired,
        postgres_fallback=options.postgres_fallback,
        certspotter_fallback=options.certspotter_fallback,
        on_progress=progress,
    )
    discovered: list[str] = []
    for certificate in lookup.certificates:
        discovered.extend(certificate.names)
    plan = build_scan_plan(discovered, options.domain, options.max_hosts)
    progress(
        ProgressEvent(
            phase="plan",
            message=(
                f"{len(lookup.certificates)} certificates after deduplication, "
                f"{len(plan.targets)} hostnames to scan"
            ),
            completed=len(lookup.certificates),
            total=len(lookup.certificates),
        )
    )

    observations = []
    if options.ct_only:
        progress(ProgressEvent(phase="scan", message="TLS scans skipped (--ct-only)"))
    elif not plan.targets:
        progress(ProgressEvent(phase="scan", message="No scannable hostnames were found"))
    else:
        observations = scan_hosts(plan.targets, options, on_progress=progress)

    finished = utcnow()
    hosts = []
    for observation in observations:
        try:
            hosts.append(finalize_host(observation, finished, options.expiry_days))
        except Exception as exc:
            hosts.append(
                _host_record_failed(
                    observation, f"Could not record this host ({short(str(exc), 200)})"
                )
            )
    hosts.sort(key=lambda host: (GRADE_ORDER.index(host.grade), host.hostname))
    notes = list(lookup.notes)
    if lookup.truncated:
        notes.append(f"Certificate list truncated to {options.ct_limit} entries.")
    if options.ct_only:
        notes.append("TLS scans were not run.")
    if not lookup.certificates:
        notes.append("No certificates for this domain were found in the CT source.")

    finished_steps = max(len(hosts), 1)
    progress(
        ProgressEvent(
            phase="done",
            message=f"Assessment of {options.domain} complete",
            completed=finished_steps,
            total=finished_steps,
        )
    )
    return Assessment(
        domain=options.domain,
        started_at=started,
        finished_at=finished,
        ct_source=lookup.source,
        ct_notes=notes,
        certificates=lookup.certificates,
        names=plan.notes,
        hosts=hosts,
        expiry_days=options.expiry_days,
        options=options.to_dict(),
        ct_truncated=lookup.truncated,
    )


def _host_record_failed(observation: Any, message: str) -> HostReport:
    return HostReport(
        hostname=getattr(observation, "hostname", "") or "",
        port=int(getattr(observation, "port", None) or 443),
        status="connectivity_error",
        grade="N/A",
        error=message,
        ip_address=getattr(observation, "ip_address", None),
    )

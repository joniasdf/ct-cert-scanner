"""Turn a TLS observation into findings and a letter grade."""

from __future__ import annotations

from datetime import datetime

from ct_cert_scanner.formatting import attention, days_remaining, validity
from ct_cert_scanner.models import (
    GRADE_ORDER,
    Finding,
    HostObservation,
    HostReport,
    ProtocolObservation,
)

_DEPRECATED = {
    "SSL 2.0": "critical",
    "SSL 3.0": "critical",
    "TLS 1.0": "medium",
    "TLS 1.1": "medium",
}

_ROBOT_BAD = {
    "VULNERABLE_STRONG_ORACLE": ("critical", "ROBOT: a strong padding oracle"),
    "VULNERABLE_WEAK_ORACLE": ("high", "ROBOT: a weak padding oracle"),
    "UNKNOWN_INCONSISTENT_RESULTS": ("medium", "ROBOT result was inconclusive"),
}


def grade_for(status: str, findings: list[Finding]) -> str:
    """Letter grade from the worst finding. Hosts with no TLS data are N/A."""
    if status not in {"scanned", "partial"}:
        return "N/A"
    rank = {"critical": "F", "high": "D", "medium": "C", "low": "B"}
    chosen = "A"
    chosen_index = GRADE_ORDER.index(chosen)
    for finding in findings:
        letter = rank.get(finding.severity)
        if letter is None:
            continue
        index = GRADE_ORDER.index(letter)
        if index < chosen_index:
            chosen = letter
            chosen_index = index
    return chosen


def build_findings(obs: HostObservation, now: datetime, expiry_days: int) -> list[Finding]:
    if obs.status == "dns_failure":
        return [
            Finding(
                "info",
                "dns_failure",
                "Name did not resolve",
                obs.error or "No DNS answer, so there was nothing to scan.",
            )
        ]
    if obs.status == "timeout":
        return [
            Finding(
                "info",
                "timeout",
                "Host scan timed out",
                obs.error or "The host did not finish within the per-host time limit.",
            )
        ]
    if obs.status not in {"scanned", "partial"}:
        return [
            Finding(
                "info",
                "connectivity",
                "Host did not complete a TLS handshake",
                obs.error or "The host did not accept a TLS connection.",
            )
        ]

    findings: list[Finding] = []
    cert = obs.certificate
    if cert is None:
        findings.append(
            Finding(
                "high",
                "no_certificate",
                "No certificate was returned",
                "The TLS handshake did not yield a certificate to evaluate.",
            )
        )
    else:
        status = validity(cert.not_before, cert.not_after, now)
        remaining = days_remaining(cert.not_after, now)
        state = attention(status, remaining, expiry_days)
        if state == "expired":
            findings.append(
                Finding(
                    "critical",
                    "cert_expired",
                    "Certificate is expired",
                    f"Not valid after {_when(cert.not_after)}.",
                )
            )
        elif state == "not_yet_valid":
            findings.append(
                Finding(
                    "high",
                    "cert_not_yet_valid",
                    "Certificate is not yet valid",
                    f"Not valid before {_when(cert.not_before)}.",
                )
            )
        elif state == "expiring":
            findings.append(
                Finding(
                    "medium",
                    "cert_expiring",
                    "Certificate expires soon",
                    f"Expires {_when(cert.not_after)} ({remaining} days).",
                )
            )
        if not cert.hostname_match:
            presented = ", ".join(cert.dns_names) or cert.common_name or "no DNS names"
            findings.append(
                Finding(
                    "critical",
                    "hostname_mismatch",
                    "Certificate does not match the hostname",
                    f"{obs.hostname} is not covered by {presented}.",
                )
            )
        if not cert.trusted:
            detail = cert.validation_error or "No packaged trust store accepted the chain."
            findings.append(
                Finding("high", "chain_untrusted", "Certificate chain is not trusted", detail)
            )
        if cert.sha1_in_chain:
            findings.append(
                Finding(
                    "high",
                    "sha1_signature",
                    "A certificate in the chain is signed with SHA-1",
                    "SHA-1 signatures are not acceptable on a public TLS chain.",
                )
            )
        if cert.legacy_symantec:
            findings.append(
                Finding(
                    "medium",
                    "legacy_symantec",
                    "Chain anchors on a distrusted legacy Symantec root",
                    "Browsers distrust this Symantec-era hierarchy.",
                )
            )
        if cert.chain_order_valid is False:
            findings.append(
                Finding(
                    "low",
                    "chain_order",
                    "Certificate chain is not in order",
                    "The server sent the chain in an order clients may reject.",
                )
            )
        if cert.trusted and cert.sct_count == 0:
            findings.append(
                Finding(
                    "low",
                    "no_sct",
                    "No embedded signed certificate timestamps",
                    "The leaf did not include SCTs. Some clients expect them.",
                )
            )
        _key_findings(cert.key, findings)

    supported = {item.version: item for item in obs.protocols if item.supported}
    for version, severity in _DEPRECATED.items():
        item = supported.get(version)
        if item is None:
            continue
        findings.append(
            Finding(
                severity,
                "deprecated_protocol",
                f"{version} is enabled",
                _suite_detail(item),
            )
        )
    weak_lines: list[str] = []
    for item in obs.protocols:
        if item.supported and item.weak:
            weak_lines.extend(f"{item.version}: {name}" for name in item.weak)
    if weak_lines:
        preview = "; ".join(weak_lines[:8])
        extra = len(weak_lines) - 8
        if extra > 0:
            preview += f"; and {extra} more"
        findings.append(Finding("high", "weak_ciphers", "Weak cipher suites are accepted", preview))

    known = [item for item in obs.protocols if item.supported is not None]
    if known and not supported:
        findings.append(
            Finding(
                "high",
                "no_protocol",
                "No TLS version was accepted",
                "Every probed SSL/TLS version was rejected.",
            )
        )
    elif not known and obs.command_errors:
        findings.append(
            Finding(
                "medium",
                "protocol_scan_failed",
                "TLS versions could not be determined",
                "The version probes failed, so protocol support is unknown.",
            )
        )

    checks = obs.checks
    if checks.heartbleed:
        findings.append(
            Finding(
                "critical",
                "heartbleed",
                "Vulnerable to Heartbleed",
                "The server answered a Heartbleed probe.",
            )
        )
    if checks.ccs_injection:
        findings.append(
            Finding(
                "critical",
                "ccs_injection",
                "Vulnerable to OpenSSL CCS injection",
                "CVE-2014-0224 appears exploitable on this host.",
            )
        )
    if checks.robot in _ROBOT_BAD:
        severity, title = _ROBOT_BAD[checks.robot]
        findings.append(Finding(severity, "robot", title, "The ROBOT check reported this result."))
    if checks.compression:
        findings.append(
            Finding(
                "high",
                "crime",
                "TLS compression is enabled",
                "Compression makes the CRIME attack possible.",
            )
        )
    if checks.secure_renegotiation is False:
        findings.append(
            Finding(
                "high",
                "insecure_renegotiation",
                "Secure renegotiation is not supported",
                "The server is exposed to insecure renegotiation (CVE-2009-3555).",
            )
        )
    if checks.client_renegotiation_dos:
        findings.append(
            Finding(
                "high",
                "client_renegotiation",
                "Client-initiated renegotiation is accepted",
                "A client can force repeated handshakes and exhaust the server.",
            )
        )
    legacy_or_12 = any(
        supported.get(version) for version in ("SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2")
    )
    if checks.fallback_scsv is False and legacy_or_12:
        findings.append(
            Finding(
                "medium",
                "fallback_scsv",
                "TLS_FALLBACK_SCSV is not supported",
                "A downgrade attempt would not be signaled on this server.",
            )
        )
    if checks.ems is False and supported.get("TLS 1.2"):
        findings.append(
            Finding(
                "low",
                "no_ems",
                "Extended master secret is not supported",
                "TLS 1.2 handshakes do not use the extended master secret extension.",
            )
        )
    if checks.early_data:
        findings.append(
            Finding(
                "low",
                "early_data",
                "TLS 1.3 early data is accepted",
                "0-RTT data can be replayed. Confirm the application tolerates that.",
            )
        )
    if checks.http_error:
        findings.append(
            Finding(
                "info",
                "http_headers",
                "HTTP security headers were not readable",
                checks.http_error,
            )
        )
    elif checks.hsts_present is False:
        findings.append(
            Finding(
                "low",
                "hsts_missing",
                "HSTS is not set",
                "The response did not include a Strict-Transport-Security header.",
            )
        )
    elif (
        checks.hsts_present
        and checks.hsts_max_age is not None
        and checks.hsts_max_age < 180 * 86400
    ):
        findings.append(
            Finding(
                "low",
                "hsts_short",
                "HSTS max-age is short",
                f"max-age is {checks.hsts_max_age} seconds, under 180 days.",
            )
        )

    for error in obs.command_errors:
        findings.append(Finding("info", "scan_command", "A TLS check did not finish", error))

    if obs.status == "partial":
        skipped = ", ".join(obs.skipped) or "remaining checks"
        findings.append(
            Finding(
                "info",
                "partial",
                "Scan stopped before every check finished",
                f"Not finished: {skipped}.",
            )
        )

    return findings


def finalize_host(obs: HostObservation, now: datetime, expiry_days: int) -> HostReport:
    findings = build_findings(obs, now, expiry_days)
    certificate = obs.certificate.view(now, expiry_days) if obs.certificate else None
    protocols = [
        {
            "version": item.version,
            "supported": item.supported,
            "suites": list(item.suites),
            "weak": list(item.weak),
            "error": item.error,
        }
        for item in obs.protocols
    ]
    return HostReport(
        hostname=obs.hostname,
        port=obs.port,
        status=obs.status,
        grade=grade_for(obs.status, findings),
        error=obs.error,
        ip_address=obs.ip_address,
        findings=findings,
        certificate=certificate,
        protocols=protocols,
        checks=obs.checks.summary_lines(),
        command_errors=list(obs.command_errors),
        pqc=obs.pqc,
        skipped=list(obs.skipped),
    )


def _key_findings(key: str, findings: list[Finding]) -> None:
    text = key.upper()
    size = _leading_int(text)
    if text.startswith("RSA") and size is not None and size < 2048:
        findings.append(
            Finding(
                "high",
                "small_key",
                f"RSA key is {size} bits",
                "Public RSA keys should be at least 2048 bits.",
            )
        )
    if text.startswith("EC") and size is not None and size < 224:
        findings.append(
            Finding(
                "high",
                "small_key",
                f"Elliptic curve key is {size} bits",
                "Curves smaller than 224 bits are not appropriate for TLS.",
            )
        )


def _leading_int(text: str) -> int | None:
    digits = ""
    started = False
    for char in text:
        if char.isdigit():
            digits += char
            started = True
        elif started:
            break
    return int(digits) if digits else None


def _suite_detail(item: ProtocolObservation) -> str:
    count = len(item.suites)
    if count == 0:
        return "The server accepted this protocol."
    noun = "suite" if count == 1 else "suites"
    return f"The server accepted {count} {noun}."


def _when(value: datetime | None) -> str:
    if value is None:
        return "an unknown date"
    return value.strftime("%Y-%m-%d")

"""Plain-text report for the terminal."""

from __future__ import annotations

from ct_cert_scanner.formatting import plural
from ct_cert_scanner.models import SEVERITY_ORDER, Assessment
from ct_cert_scanner.pace import pacing_note
from ct_cert_scanner.pqc import pqc_label


class _Paint:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def grade(self, grade: str) -> str:
        colors = {"A": "32", "B": "36", "C": "33", "D": "31", "F": "31;1", "N/A": "2"}
        return self.wrap(colors.get(grade, "0"), grade)

    def severity(self, severity: str) -> str:
        colors = {"critical": "31;1", "high": "31", "medium": "33", "low": "36", "info": "2"}
        return self.wrap(colors.get(severity, "0"), severity.upper())


def render_text(assessment: Assessment, *, color: bool = False) -> str:
    paint = _Paint(color)
    summary = assessment.summary()
    lines: list[str] = []
    lines.append(f"ct-cert-scanner  {assessment.domain}")
    lines.append(
        f"Overall grade {paint.grade(summary['overall_grade'])}"
        f"   {assessment.ct_source}"
        f"   {_stamp(assessment.started_at)} → {_stamp(assessment.finished_at)} UTC"
    )
    lines.append("")
    lines.append("Certificate Transparency")
    lines.append(
        "  "
        + "   ".join(
            [
                plural(summary["certificate_count"], "unique certificate"),
                f"{summary['certificates_valid']} valid",
                f"{summary['certificates_expired']} expired",
                f"{summary['certificates_expiring']} expiring within {assessment.expiry_days} days",
                plural(summary["issuer_count"], "issuer"),
            ]
        )
    )
    lines.append(
        "  "
        + ", ".join(
            [
                plural(summary["hosts_scheduled"], "hostname") + " to scan",
                plural(summary["wildcard_count"], "wildcard"),
                f"{summary['ignored_count']} ignored",
                f"{summary['capped_count']} past the host cap",
            ]
        )
    )
    if assessment.ct_truncated:
        lines.append(
            f"  Certificate list was capped at {assessment.options.get('ct_limit', 'the limit')}."
        )
    for note in assessment.ct_notes:
        lines.append(f"  {note}")

    views = assessment.certificate_views()
    preview = [item for item in views if item["attention"] != "expired"][:8]
    expired = [item for item in views if item["attention"] == "expired"][:5]
    if preview or expired:
        lines.append("")
        lines.append("  STATUS          NOT AFTER    ISSUER")
        for item in preview + expired:
            lines.append(_cert_line(item))
            names = ", ".join(item["names"][:6]) or item["common_name"]
            extra = len(item["names"]) - 6
            if extra > 0:
                names += f" (+{extra})"
            lines.append(f"                  {names}")
        hidden = len(views) - len(preview) - len(expired)
        if hidden > 0:
            lines.append(f"  {hidden} more certificates are in the JSON, HTML, and PDF reports.")

    wildcards = [note for note in assessment.names if note.kind == "wildcard"]
    if wildcards:
        lines.append("")
        lines.append("Wildcards")
        for note in wildcards:
            lines.append(f"  {note.name}")
            lines.append(f"    {note.detail}")

    ignored = [note for note in assessment.names if note.kind == "ignored"]
    if ignored:
        lines.append("")
        lines.append("Names not scanned")
        for note in ignored[:12]:
            lines.append(f"  {note.name}  ({note.detail})")
        if len(ignored) > 12:
            lines.append(f"  … {len(ignored) - 12} more")

    capped = [note for note in assessment.names if note.kind == "capped"]
    if capped:
        lines.append("")
        lines.append("Over the host cap")
        for note in capped:
            lines.append(f"  {note.name}")

    lines.append("")
    lines.append("TLS review")
    note = pacing_note(assessment.options)
    if note:
        lines.append(f"  {note}")
    graded = [host for host in assessment.hosts if host.status != "dns_failure"]
    unresolved = [host for host in assessment.hosts if host.status == "dns_failure"]
    if not graded:
        lines.append("  No hosts were scanned.")
    for host in graded:
        lines.extend(_host_block(host, paint))
    if unresolved:
        lines.append("")
        lines.append("Not resolvable")
        lines.append("  These names had no address, so they are not part of the grade.")
        for host in unresolved:
            lines.append(f"  {host.hostname}  {host.error or 'Name did not resolve'}")

    lines.append(
        "  Post-quantum key exchange: "
        f"{summary.get('pqc_ready', 0)} ready, {summary.get('pqc_classical', 0)} classical only. "
        "Certificates themselves stay RSA or ECDSA."
    )
    counts = summary["findings"]
    tally = ", ".join(
        f"{counts[severity]} {severity}" for severity in SEVERITY_ORDER if severity != "info"
    )
    lines.append("")
    lines.append(
        f"Findings: {tally or 'none'}."
        f"  Scanned {summary['hosts_scanned']}, unreachable {summary['hosts_failed']}."
    )
    return "\n".join(lines).rstrip() + "\n"


def _cert_line(item: dict) -> str:
    status = item["attention"].replace("_", " ")
    not_after = (item["not_after"] or "")[:10]
    issuer = item["issuer_cn"]
    if len(issuer) > 48:
        issuer = issuer[:47] + "…"
    return f"  {status:<15} {not_after:<12} {issuer}"


def _host_block(host, paint: _Paint) -> list[str]:
    where = host.ip_address or "no address"
    marker = " partial" if host.status == "partial" else ""
    header = (
        f"  {host.hostname}:{host.port}   {paint.grade(host.grade)}{marker}"
        f"   {where}   {host.status.replace('_', ' ')}"
    )
    lines = ["", header]
    if host.skipped:
        lines.append("    Not finished  " + ", ".join(host.skipped))
    if host.error and host.status not in {"scanned", "partial"}:
        lines.append(f"    {host.error}")
        if not host.certificate and not host.protocols:
            return lines
    cert = host.certificate or {}
    if cert:
        window = _window(cert)
        trust = "trusted" if cert.get("trusted") else "not trusted"
        stores = ", ".join(cert.get("trust_stores") or [])
        if stores:
            trust += f" ({stores})"
        match = "hostname matches" if cert.get("hostname_match") else "hostname does not match"
        lines.append(
            f"    Certificate  {cert.get('common_name') or cert.get('subject') or 'unknown'}"
        )
        lines.append(
            f"                 {window}  {cert.get('key') or ''}  {cert.get('signature_algorithm') or ''}"
        )
        lines.append(f"                 {trust}; {match}")
        if cert.get("validation_error"):
            lines.append(f"                 {cert['validation_error']}")
    supported = [item for item in host.protocols if item.get("supported")]
    if supported:
        bits = []
        for item in supported:
            count = len(item.get("suites") or [])
            bits.append(f"{item['version']} ({count})")
        lines.append("    Protocols    " + ", ".join(bits))
    weak = [name for item in host.protocols for name in (item.get("weak") or [])]
    if weak:
        lines.append("    Weak ciphers " + "; ".join(weak[:6]))
    if host.pqc:
        lines.append(f"    PQC exchange  {pqc_label(host.pqc)}")
        lines.append(f"                 {host.pqc.get('detail', '')}")
    if host.checks:
        lines.append(
            "    Checks       "
            + "  ".join(
                [
                    f"Heartbleed {host.checks.get('heartbleed', 'n/a')}",
                    f"ROBOT {host.checks.get('robot', 'n/a')}",
                    f"CCS {host.checks.get('ccs_injection', 'n/a')}",
                ]
            )
        )
        lines.append(
            "                 "
            + "  ".join(
                [
                    f"Compression {host.checks.get('compression', 'n/a')}",
                    f"Renegotiation {host.checks.get('renegotiation', 'n/a')}",
                    f"HSTS {host.checks.get('hsts', 'n/a')}",
                ]
            )
        )
    visible = [finding for finding in host.findings if finding.severity != "info"]
    if visible:
        lines.append("    Findings")
        for finding in visible:
            lines.append(f"      {paint.severity(finding.severity):<8}  {finding.title}")
            lines.append(f"               {finding.detail}")
    elif host.status == "scanned":
        lines.append("    Findings     none")
    return lines


def _window(cert: dict) -> str:
    start = (cert.get("not_before") or "")[:10] or "?"
    end = (cert.get("not_after") or "")[:10] or "?"
    status = cert.get("status", "unknown").replace("_", " ")
    remaining = cert.get("days_remaining")
    extra = ""
    if isinstance(remaining, int):
        extra = (
            f", {remaining} days remaining"
            if remaining >= 0
            else f", expired {-remaining} days ago"
        )
    return f"{status} {start} → {end}{extra}"


def _stamp(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M")

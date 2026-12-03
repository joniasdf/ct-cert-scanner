"""Markdown export of an assessment."""

from __future__ import annotations

from ct_cert_scanner.models import Assessment
from ct_cert_scanner.pace import pacing_note
from ct_cert_scanner.pqc import pqc_label


def render_markdown(assessment: Assessment) -> str:
    summary = assessment.summary()
    lines: list[str] = []
    lines.append(f"# TLS review: {assessment.domain}")
    lines.append("")
    lines.append(f"**Overall grade: {summary['overall_grade']}**")
    lines.append("")
    lines.append(f"- Source: {assessment.ct_source}")
    lines.append(f"- Started: {assessment.started_at.strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append(f"- Finished: {assessment.finished_at.strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append(
        f"- Certificates: {summary['certificate_count']} "
        f"({summary['certificates_valid']} valid, {summary['certificates_expired']} expired, "
        f"{summary['certificates_expiring']} expiring within {assessment.expiry_days} days)"
    )
    lines.append(
        f"- Hosts: {summary['hosts_scanned']} scanned, {summary['hosts_failed']} unreachable"
    )
    findings = summary["findings"]
    lines.append(
        "- Post-quantum key exchange: "
        f"{summary.get('pqc_ready', 0)} hosts ready, {summary.get('pqc_classical', 0)} classical only. "
        "This is the TLS key exchange, not the certificate."
    )
    lines.append(
        "- Findings: "
        + ", ".join(f"{findings[name]} {name}" for name in ("critical", "high", "medium", "low"))
    )
    note = pacing_note(assessment.options)
    if note:
        lines.append(f"- Pacing: {note}")
    if assessment.ct_notes:
        lines.append("")
        lines.append("## Notes")
        lines.append("")
        for note in assessment.ct_notes:
            lines.append(f"- {note}")

    rows = assessment.finding_rows()
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not rows:
        lines.append("No findings above informational.")
    else:
        lines.append("| Severity | Host | Finding | Detail |")
        lines.append("| --- | --- | --- | --- |")
        for row in rows:
            lines.append(
                "| {severity} | {hostname} | {title} | {detail} |".format(
                    severity=row["severity"],
                    hostname=_cell(row["hostname"]),
                    title=_cell(row["title"]),
                    detail=_cell(row["detail"]),
                )
            )

    lines.append("")
    lines.append("## Hosts")
    lines.append("")
    graded = [host for host in assessment.hosts if host.status != "dns_failure"]
    unresolved = [host for host in assessment.hosts if host.status == "dns_failure"]
    if not graded:
        lines.append("No hosts were scanned.")
    for host in graded:
        marker = " (partial)" if host.status == "partial" else ""
        lines.append(f"### {host.hostname}:{host.port} · grade {host.grade}{marker}")
        lines.append("")
        lines.append(f"- Status: {host.status.replace('_', ' ')}")
        if host.skipped:
            lines.append("- Not finished: " + ", ".join(host.skipped))
        if host.ip_address:
            lines.append(f"- Address: {host.ip_address}")
        if host.error:
            lines.append(f"- Error: {host.error}")
        cert = host.certificate or {}
        if cert:
            lines.append(
                f"- Certificate: {cert.get('common_name') or 'unknown'} "
                f"({cert.get('status', 'unknown')}, {cert.get('not_before', '')} → {cert.get('not_after', '')})"
            )
            lines.append(f"- Issuer: {cert.get('issuer_cn') or cert.get('issuer')}")
            lines.append(f"- Key: {cert.get('key') or 'unknown'}")
            trust = "trusted" if cert.get("trusted") else "not trusted"
            match = (
                "matches the hostname"
                if cert.get("hostname_match")
                else "does not match the hostname"
            )
            lines.append(f"- Chain: {trust}; certificate {match}")
            if cert.get("trust_stores"):
                lines.append(f"- Trust stores: {', '.join(cert['trust_stores'])}")
        supported = [item["version"] for item in host.protocols if item.get("supported")]
        if supported:
            lines.append(f"- Protocols: {', '.join(supported)}")
        weak = [name for item in host.protocols for name in item.get("weak") or []]
        if weak:
            lines.append(f"- Weak ciphers: {', '.join(weak)}")
        if host.pqc:
            lines.append(
                f"- Post-quantum key exchange: {pqc_label(host.pqc)}. {host.pqc.get('detail', '')}"
            )
        if host.checks:
            lines.append(
                "- Checks: " + "; ".join(f"{name} = {value}" for name, value in host.checks.items())
            )
        visible = [item for item in host.findings if item.severity != "info"]
        if visible:
            lines.append("- Findings:")
            for item in visible:
                lines.append(f"  - **{item.severity}** {item.title}. {item.detail}")
        lines.append("")

    if unresolved:
        lines.append("## Not resolvable")
        lines.append("")
        lines.append("These names had no address, so they are not part of the grade.")
        lines.append("")
        for host in unresolved:
            lines.append(f"- {host.hostname}: {host.error or 'Name did not resolve'}")
        lines.append("")

    if assessment.names:
        lines.append("## Names from certificates")
        lines.append("")
        lines.append("| Name | Kind | Note |")
        lines.append("| --- | --- | --- |")
        for note in assessment.names:
            lines.append(f"| {_cell(note.name)} | {note.kind} | {_cell(note.detail)} |")
        lines.append("")

    lines.append("## Certificates")
    lines.append("")
    lines.append("| Status | Not before | Not after | Issuer | Names |")
    lines.append("| --- | --- | --- | --- | --- |")
    for item in assessment.certificate_views():
        lines.append(
            "| {status} | {start} | {end} | {issuer} | {names} |".format(
                status=item["attention"].replace("_", " "),
                start=_cell((item["not_before"] or "")[:10]),
                end=_cell((item["not_after"] or "")[:10]),
                issuer=_cell(item["issuer_cn"]),
                names=_cell(", ".join(item["names"])),
            )
        )
    lines.append("")
    lines.append(
        "Scan only hostnames you are allowed to test. "
        "This report is a point-in-time review, not a guarantee."
    )
    lines.append("")
    return "\n".join(lines)


def _cell(value: str) -> str:
    return (value or "").replace("|", "\\|").replace("\n", " ")

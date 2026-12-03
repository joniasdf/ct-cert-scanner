"""Printable PDF built from HTML. WeasyPrint does the layout."""

from __future__ import annotations

from html import escape
from pathlib import Path

from ct_cert_scanner.formatting import plural
from ct_cert_scanner.models import Assessment
from ct_cert_scanner.pace import pacing_note

_CSS = """
@page {
  size: A4;
  margin: 16mm 14mm 18mm 14mm;
  @bottom-left {
    content: "ct-cert-scanner  ·  authorized testing only";
    font-family: "Liberation Sans", sans-serif;
    font-size: 8.5pt;
    color: #6e675c;
  }
  @bottom-right {
    content: counter(page) " / " counter(pages);
    font-family: "Liberation Sans", sans-serif;
    font-size: 8.5pt;
    color: #6e675c;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; color: #1c1914; font-family: "Liberation Sans", sans-serif; font-size: 10pt; line-height: 1.4; }
h1, h2, h3 { font-family: "Liberation Serif", serif; font-weight: 500; margin: 0; }
.kicker { letter-spacing: 0.16em; text-transform: uppercase; font-size: 8.5pt; color: #5e574c; }
.cover h1 { font-size: 32pt; line-height: 1.05; margin: 8px 0 10px; }
.lede { font-size: 11.5pt; max-width: 160mm; }
.grade {
  display: inline-block;
  border: 1.5pt solid #1b332c;
  color: #1b332c;
  font-family: "Liberation Serif", serif;
  font-size: 22pt;
  padding: 4px 12px 2px;
  margin: 12px 0;
}
.stats { width: 100%; border-collapse: separate; border-spacing: 6px 0; margin: 14px 0 8px; }
.stats td { background: #f6f1e7; padding: 8px 8px 7px; width: 25%; vertical-align: top; }
.stats span { display: block; font-size: 8pt; letter-spacing: 0.06em; text-transform: uppercase; color: #5e574c; }
.stats strong { font-family: "Liberation Serif", serif; font-size: 16pt; font-weight: 500; }
h2 { font-size: 16pt; margin: 18px 0 8px; padding-top: 4px; border-top: 1.5pt solid #1b332c; }
h3 { font-size: 12.5pt; margin: 12px 0 4px; }
table.data { width: 100%; border-collapse: collapse; }
table.data th { text-align: left; font-size: 8pt; letter-spacing: 0.05em; text-transform: uppercase; color: #5e574c; border-bottom: 0.6pt solid #1c1914; padding: 4px 5px; }
table.data td { border-bottom: 0.4pt solid #e4d9c8; padding: 4px 5px; vertical-align: top; font-size: 9pt; }
tr.expired td { background: #fdeceb; }
tr.expiring td { background: #fbf1dc; }
.sev-critical, .sev-high { color: #9f2d2d; font-weight: 700; }
.sev-medium { color: #8a5a10; font-weight: 700; }
.sev-low { color: #1d6b45; font-weight: 700; }
.host { page-break-inside: avoid; margin: 0 0 10px; }
.muted { color: #5e574c; }
ul { margin: 4px 0 0 16px; padding: 0; }
.note { font-size: 9pt; color: #5e574c; }
"""


class PdfError(RuntimeError):
    """PDF rendering is unavailable or failed."""


def render_pdf_html(assessment: Assessment) -> str:
    summary = assessment.summary()
    title = f"TLS review — {assessment.domain}"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{escape(title)}</title>
<style>{_CSS}</style>
</head>
<body>
<section class="cover">
  <p class="kicker">Certificate transparency and TLS review</p>
  <h1>{escape(assessment.domain)}</h1>
  <p class="lede">Overall grade</p>
  <div class="grade">{escape(summary["overall_grade"])}</div>
  <p class="note">{escape(assessment.ct_source)} · {escape(assessment.finished_at.strftime("%d %B %Y %H:%M UTC"))}</p>
  <table class="stats"><tr>
    {_stat("Hosts scanned", summary["hosts_scanned"])}
    {_stat("Unreachable", summary["hosts_failed"])}
    {_stat("CT certificates", summary["certificate_count"])}
    {_stat("Expired in CT", summary["certificates_expired"])}
  </tr><tr>
    {_stat("Valid in CT", summary["certificates_valid"])}
    {_stat("Expiring soon", summary["certificates_expiring"])}
    {_stat("Critical", summary["findings"]["critical"])}
    {_stat("High", summary["findings"]["high"])}
    {_stat("PQC ready", summary.get("pqc_ready", 0))}
  </tr></table>
  <p class="note">Post-quantum status is the TLS 1.3 key exchange only (hybrid groups such as X25519MLKEM768). Certificates remain classical RSA or ECDSA.</p>
  {f'<p class="note">{escape(pacing_note(assessment.options) or "")}</p>' if pacing_note(assessment.options) else ""}
  <p class="note">Window for “expiring soon” is {assessment.expiry_days} days.
  Grades: A no issues, B low, C medium, D high, F critical. Unreachable hosts are N/A and do not lower the grade.</p>
  {_notes(assessment)}
</section>
<h2>Findings by severity</h2>
{_findings(assessment)}
<h2>Per-host details</h2>
{_hosts(assessment)}
<h2>Certificate Transparency inventory</h2>
<p class="note">{escape(_inventory_intro(assessment, summary))}</p>
{_certificates(assessment)}
</body></html>
"""


def render_pdf_bytes(assessment: Assessment) -> bytes:
    try:
        from weasyprint import HTML
    except ImportError as exc:
        raise PdfError(_install_hint()) from exc
    try:
        document = HTML(string=render_pdf_html(assessment)).write_pdf()
    except Exception as exc:
        raise PdfError(f"WeasyPrint could not write the PDF ({exc}). {_install_hint()}") from exc
    if not document:
        raise PdfError("WeasyPrint returned an empty PDF.")
    return document


def write_pdf(assessment: Assessment, path: Path) -> None:
    path.write_bytes(render_pdf_bytes(assessment))


def _install_hint() -> str:
    return (
        "Install WeasyPrint's system libraries, for example on Debian/Ubuntu: "
        "libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 shared-mime-info fonts-liberation."
    )


def _stat(label: str, value: object) -> str:
    return f"<td><span>{escape(label)}</span><strong>{escape(str(value))}</strong></td>"


def _notes(assessment: Assessment) -> str:
    if not assessment.ct_notes:
        return ""
    items = "".join(f"<li>{escape(note)}</li>" for note in assessment.ct_notes)
    return f"<ul>{items}</ul>"


def _inventory_intro(assessment: Assessment, summary: dict) -> str:
    return (
        f"{summary['certificate_count']} unique certificates from {assessment.ct_source}. "
        f"{summary['issuer_count']} issuers. "
        f"{plural(summary['wildcard_count'], 'wildcard')} recorded and not dialed directly."
    )


def _findings(assessment: Assessment) -> str:
    rows = assessment.finding_rows()
    if not rows:
        return "<p>No findings above informational.</p>"
    body = []
    for row in rows:
        body.append(
            "<tr>"
            f"<td class='sev-{escape(row['severity'])}'>{escape(row['severity'])}</td>"
            f"<td>{escape(row['hostname'])}</td>"
            f"<td>{escape(row['title'])}</td>"
            f"<td>{escape(row['detail'])}</td>"
            "</tr>"
        )
    return (
        "<table class='data'><thead><tr><th>Severity</th><th>Host</th><th>Finding</th><th>Detail</th></tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table>"
    )


def _hosts(assessment: Assessment) -> str:
    graded = [host for host in assessment.hosts if host.status != "dns_failure"]
    unresolved = [host for host in assessment.hosts if host.status == "dns_failure"]
    if not graded and not unresolved:
        return "<p>No hosts were scanned.</p>"
    blocks = []
    for host in graded:
        cert = host.certificate or {}
        grade = host.grade + (" partial" if host.status == "partial" else "")
        lines = [
            f"<div class='host'><h3>{escape(host.hostname)}:{host.port} · {escape(grade)}</h3>",
            f"<p class='note'>{escape(host.status.replace('_', ' '))}",
        ]
        if host.ip_address:
            lines.append(f" · {escape(host.ip_address)}")
        lines.append("</p>")
        if host.error:
            lines.append(f"<p>{escape(host.error)}</p>")
        if cert:
            trust = "trusted" if cert.get("trusted") else "not trusted"
            stores = ", ".join(cert.get("trust_stores") or [])
            match = "hostname matches" if cert.get("hostname_match") else "hostname does not match"
            lines.append("<ul>")
            lines.append(
                f"<li>Leaf {escape(str(cert.get('common_name') or 'unknown'))}, "
                f"{escape(str(cert.get('key') or ''))}, "
                f"{escape(_day(cert.get('not_before')))} → {escape(_day(cert.get('not_after')))} "
                f"({escape(str(cert.get('status', 'unknown')).replace('_', ' '))})</li>"
            )
            lines.append(
                f"<li>Issuer {escape(str(cert.get('issuer_cn') or cert.get('issuer') or ''))}</li>"
            )
            lines.append(
                f"<li>Chain {escape(trust)}"
                + (f" by {escape(stores)}" if stores else "")
                + f"; {escape(match)}</li>"
            )
            if cert.get("validation_error"):
                lines.append(f"<li>{escape(str(cert['validation_error']))}</li>")
            lines.append("</ul>")
        supported = [
            f"{item['version']} ({len(item.get('suites') or [])})"
            for item in host.protocols
            if item.get("supported")
        ]
        absent = [item["version"] for item in host.protocols if item.get("supported") is False]
        if supported:
            lines.append(f"<p>Offered: {escape(', '.join(supported))}</p>")
        if absent:
            lines.append(f"<p class='note'>Not offered: {escape(', '.join(absent))}</p>")
        weak = [name for item in host.protocols for name in item.get("weak") or []]
        if weak:
            lines.append(f"<p>Weak ciphers: {escape('; '.join(weak))}</p>")
        pqc = host.pqc or {}
        if pqc:
            group = pqc.get("group") or (
                "not negotiated" if pqc.get("supported") is False else "not tested"
            )
            lines.append(
                f"<p>Post-quantum key exchange: {escape(str(group))}. Certificate remains classical.</p>"
            )
        if host.skipped:
            lines.append(f"<p>Not finished: {escape(', '.join(host.skipped))}</p>")
        if host.status in {"scanned", "partial"} and host.checks:
            bits = [f"{name}: {value}" for name, value in host.checks.items()]
            lines.append(f"<p class='note'>{escape(' · '.join(bits))}</p>")
        visible = [item for item in host.findings if item.severity != "info"]
        if visible:
            lines.append("<ul>")
            for item in visible:
                lines.append(
                    f"<li><span class='sev-{escape(item.severity)}'>{escape(item.severity)}</span> "
                    f"{escape(item.title)}. {escape(item.detail)}</li>"
                )
            lines.append("</ul>")
        lines.append("</div>")
        blocks.append("".join(lines))
    if unresolved:
        items = "".join(
            f"<li>{escape(host.hostname)} — {escape(host.error or 'Name did not resolve')}</li>"
            for host in unresolved
        )
        blocks.append(
            "<h2>Not resolvable</h2>"
            "<p class='note'>These names had no address, so they are not part of the grade.</p>"
            f"<ul>{items}</ul>"
        )
    return "".join(blocks)


def _certificates(assessment: Assessment) -> str:
    body = []
    for item in assessment.certificate_views():
        kind = item["attention"]
        css = "expired" if kind == "expired" else "expiring" if kind == "expiring" else ""
        names = ", ".join(item["names"])
        body.append(
            f"<tr class='{css}'>"
            f"<td>{escape(kind.replace('_', ' '))}</td>"
            f"<td>{escape(_day(item['not_before']))}</td>"
            f"<td>{escape(_day(item['not_after']))}</td>"
            f"<td>{escape(item['issuer_cn'])}</td>"
            f"<td>{escape(names)}</td>"
            "</tr>"
        )
    if not body:
        return "<p>No certificates.</p>"
    return (
        "<table class='data'><thead><tr><th>Status</th><th>Not before</th><th>Not after</th>"
        f"<th>Issuer</th><th>Names</th></tr></thead><tbody>{''.join(body)}</tbody></table>"
    )


def _day(value: object) -> str:
    return str(value or "")[:10]

"""Self-contained HTML export. The web UI is a separate interactive page."""

from __future__ import annotations

from html import escape

from ct_cert_scanner.models import Assessment
from ct_cert_scanner.pace import pacing_note

_CSS = """
:root {
  color-scheme: light;
  --ink: #1c1914;
  --muted: #5e574c;
  --paper: #f4efe6;
  --card: #fffdf8;
  --line: #e4d9c8;
  --pine: #1b332c;
  --good: #1d6b45;
  --bad: #9f2d2d;
  --warn: #8a5a10;
  --info: #24507a;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font: 15px/1.5 "Liberation Sans", "Segoe UI", sans-serif;
}
header.top {
  background: var(--pine);
  color: #f6f1e7;
  padding: 28px 8vw 24px;
}
header.top p { margin: 0; letter-spacing: 0.14em; text-transform: uppercase; font-size: 12px; opacity: 0.75; }
header.top h1 { margin: 8px 0 0; font-family: "Liberation Serif", Georgia, serif; font-weight: 500; font-size: 42px; }
.wrap { padding: 28px 8vw 64px; max-width: 1100px; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 8px 0 28px; }
.card {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px 16px;
  min-width: 140px;
}
.card span { display: block; color: var(--muted); font-size: 12px; letter-spacing: 0.04em; text-transform: uppercase; }
.card strong { font-family: "Liberation Serif", Georgia, serif; font-size: 28px; font-weight: 500; }
.grade-A { color: var(--good); } .grade-B { color: #1f6a78; } .grade-C { color: var(--warn); }
.grade-D, .grade-F { color: var(--bad); }
h2 { font-family: "Liberation Serif", Georgia, serif; font-weight: 500; font-size: 28px; margin: 32px 0 12px; }
table { width: 100%; border-collapse: collapse; background: var(--card); }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 14px; }
th { font-size: 12px; letter-spacing: 0.04em; text-transform: uppercase; color: var(--muted); }
.pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px; }
.attention-expired, .sev-critical, .sev-high { background: #fdeceb; color: var(--bad); }
.attention-expiring, .sev-medium { background: #fbf1dc; color: var(--warn); }
.attention-valid, .sev-low { background: #e7f5ee; color: var(--good); }
.attention-not_yet_valid, .sev-info { background: #e7f0f8; color: var(--info); }
details { background: var(--card); border: 1px solid var(--line); border-radius: 12px; margin: 0 0 10px; padding: 10px 14px; }
summary { cursor: pointer; font-weight: 600; }
.meta { color: var(--muted); }
ul.clean { margin: 8px 0; padding-left: 18px; }
footer { color: var(--muted); font-size: 13px; margin-top: 28px; }
"""


def render_html(assessment: Assessment) -> str:
    summary = assessment.summary()
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f"<title>TLS review — {escape(assessment.domain)}</title>",
        f"<style>{_CSS}</style></head><body>",
        "<header class='top'>",
        "<p>ct-cert-scanner</p>",
        f"<h1>{escape(assessment.domain)}</h1>",
        (
            f"<p style='letter-spacing:0;text-transform:none;margin-top:8px'>"
            f"Grade {escape(summary['overall_grade'])} · {escape(assessment.ct_source)} · "
            f"{escape(assessment.finished_at.strftime('%Y-%m-%d %H:%M UTC'))}</p>"
        ),
        "</header><main class='wrap'>",
        _cards(summary, assessment.expiry_days),
        _pacing(assessment),
        "<h2>Findings</h2>",
        _findings_table(assessment),
        "<h2>Hosts</h2>",
        _hosts(assessment),
        "<h2>Names</h2>",
        _names(assessment),
        "<h2>Certificates</h2>",
        _certificates(assessment),
        "<footer>Scan only names you are allowed to test. This is a point-in-time review.</footer>",
        "</main></body></html>",
    ]
    return "\n".join(parts)


def _pacing(assessment: Assessment) -> str:
    note = pacing_note(assessment.options)
    if not note:
        return ""
    return f"<p class='meta'>{escape(note)}</p>"


def _cards(summary: dict, expiry_days: int) -> str:
    items = [
        ("Grade", summary["overall_grade"], f"grade-{summary['overall_grade']}"),
        ("Hosts scanned", str(summary["hosts_scanned"]), ""),
        ("Unreachable", str(summary["hosts_failed"]), ""),
        ("Valid certs", str(summary["certificates_valid"]), ""),
        ("Expired certs", str(summary["certificates_expired"]), ""),
        (f"Expiring ≤ {expiry_days}d", str(summary["certificates_expiring"]), ""),
        ("Critical", str(summary["findings"]["critical"]), ""),
        ("High", str(summary["findings"]["high"]), ""),
        ("PQC ready", str(summary.get("pqc_ready", 0)), ""),
    ]
    cards = []
    for label, value, css in items:
        cards.append(
            f"<div class='card'><span>{escape(label)}</span><strong class='{css}'>{escape(value)}</strong></div>"
        )
    return "<section class='cards'>" + "".join(cards) + "</section>"


def _findings_table(assessment: Assessment) -> str:
    rows = assessment.finding_rows()
    if not rows:
        return "<p>No findings above informational.</p>"
    body = []
    for row in rows:
        body.append(
            "<tr>"
            f"<td><span class='pill sev-{escape(row['severity'])}'>{escape(row['severity'])}</span></td>"
            f"<td>{escape(row['hostname'])}</td>"
            f"<td>{escape(row['title'])}<div class='meta'>{escape(row['detail'])}</div></td>"
            "</tr>"
        )
    return (
        "<table><thead><tr><th>Severity</th><th>Host</th><th>Finding</th></tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table>"
    )


def _hosts(assessment: Assessment) -> str:
    graded = [host for host in assessment.hosts if host.status != "dns_failure"]
    unresolved = [host for host in assessment.hosts if host.status == "dns_failure"]
    if not graded and not unresolved:
        return "<p>No hosts were scanned.</p>"
    blocks = []
    if not graded:
        blocks.append("<p>No hosts were scanned.</p>")
    for host in graded:
        cert = host.certificate or {}
        grade = host.grade + (" partial" if host.status == "partial" else "")
        bits = [f"Grade {grade}", host.status.replace("_", " ")]
        if host.ip_address:
            bits.append(host.ip_address)
        inner = [f"<p class='meta'>{escape(' · '.join(bits))}</p>"]
        if host.skipped:
            inner.append(f"<p>Not finished: {escape(', '.join(host.skipped))}</p>")
        if host.error:
            inner.append(f"<p>{escape(host.error)}</p>")
        if cert:
            inner.append(
                "<ul class='clean'>"
                f"<li>Certificate {escape(str(cert.get('common_name') or 'unknown'))}, "
                f"{escape(str(cert.get('status', 'unknown')))}, "
                f"{escape(_date(cert.get('not_before')))} → {escape(_date(cert.get('not_after')))}</li>"
                f"<li>Issuer {escape(str(cert.get('issuer_cn') or ''))}</li>"
                f"<li>{escape(str(cert.get('key') or ''))}, "
                f"{'trusted' if cert.get('trusted') else 'not trusted'}, "
                f"{'hostname matches' if cert.get('hostname_match') else 'hostname does not match'}</li>"
                "</ul>"
            )
        pqc = host.pqc or {}
        if pqc:
            inner.append(
                f"<p>Post-quantum key exchange: {escape(str(pqc.get('group') or pqc.get('detail') or 'not tested'))}. "
                "The certificate remains classical.</p>"
            )
        supported = [item["version"] for item in host.protocols if item.get("supported")]
        if supported:
            inner.append(f"<p>Protocols: {escape(', '.join(supported))}</p>")
        weak = [name for item in host.protocols for name in item.get("weak") or []]
        if weak:
            inner.append(f"<p>Weak ciphers: {escape('; '.join(weak))}</p>")
        if host.checks:
            inner.append(
                "<ul class='clean'>"
                + "".join(
                    f"<li>{escape(name)}: {escape(value)}</li>"
                    for name, value in host.checks.items()
                )
                + "</ul>"
            )
        visible = [item for item in host.findings if item.severity != "info"]
        if visible:
            inner.append(
                "<ul class='clean'>"
                + "".join(
                    f"<li><span class='pill sev-{escape(item.severity)}'>{escape(item.severity)}</span> "
                    f"{escape(item.title)}. {escape(item.detail)}</li>"
                    for item in visible
                )
                + "</ul>"
            )
        blocks.append(
            "<details>"
            f"<summary>{escape(host.hostname)}:{host.port} · {escape(grade)}</summary>"
            + "".join(inner)
            + "</details>"
        )
    if unresolved:
        items = "".join(
            f"<li>{escape(host.hostname)} — {escape(host.error or 'Name did not resolve')}</li>"
            for host in unresolved
        )
        blocks.append(
            "<h2>Not resolvable</h2>"
            "<p class='meta'>These names had no address, so they are not part of the grade.</p>"
            f"<ul class='clean'>{items}</ul>"
        )
    return "".join(blocks)


def _names(assessment: Assessment) -> str:
    if not assessment.names:
        return "<p>No extra name notes.</p>"
    body = "".join(
        "<tr>"
        f"<td>{escape(note.name)}</td><td>{escape(note.kind)}</td><td>{escape(note.detail)}</td>"
        "</tr>"
        for note in assessment.names
    )
    return (
        "<table><thead><tr><th>Name</th><th>Kind</th><th>Note</th></tr></thead>"
        f"<tbody>{body}</tbody></table>"
    )


def _certificates(assessment: Assessment) -> str:
    body = []
    for item in assessment.certificate_views():
        body.append(
            "<tr>"
            f"<td><span class='pill attention-{escape(item['attention'])}'>"
            f"{escape(item['attention'].replace('_', ' '))}</span></td>"
            f"<td>{escape(_date(item['not_before']))}</td>"
            f"<td>{escape(_date(item['not_after']))}</td>"
            f"<td>{escape(item['issuer_cn'])}</td>"
            f"<td>{escape(', '.join(item['names']))}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr><th>Status</th><th>Not before</th><th>Not after</th>"
        f"<th>Issuer</th><th>Names</th></tr></thead><tbody>{''.join(body)}</tbody></table>"
    )


def _date(value: object) -> str:
    text = str(value or "")
    return text[:10]

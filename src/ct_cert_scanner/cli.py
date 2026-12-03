"""Command-line entry point for scans and the local web UI."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from ct_cert_scanner import __version__
from ct_cert_scanner.assess import run_assessment
from ct_cert_scanner.ct import CtLookupError
from ct_cert_scanner.domain import DomainError, normalize_domain
from ct_cert_scanner.models import (
    SEVERITY_ORDER,
    Assessment,
    ScanOptions,
    default_connect_failures,
    default_connect_jitter,
    default_host_deadline,
    default_host_timeout,
    default_per_ip_concurrency,
    default_probe_jitter,
    default_scan_deadline,
    validate_options,
)
from ct_cert_scanner.pdf import PdfError, render_pdf_bytes
from ct_cert_scanner.report_html import render_html
from ct_cert_scanner.report_markdown import render_markdown
from ct_cert_scanner.report_text import render_text

_EXAMPLES = """
examples:
  ct-cert-scanner example.com
  ct-cert-scanner example.com --max-hosts 10 --pdf review.pdf --json review.json
  ct-cert-scanner --exclude-expired --ct-only example.com
  ct-cert-scanner serve
  ct-cert-scanner serve --host 127.0.0.1 --port 8080
  ct-cert-scanner serve --base-path /certs
"""


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    logging.getLogger("sslyze").setLevel(logging.ERROR)
    logging.getLogger("nassl").setLevel(logging.ERROR)
    if args and args[0] in {"serve", "server"}:
        return _serve(args[1:])
    if args and args[0] in {"-V", "--version"}:
        print(__version__)
        return 0
    return _scan(args)


def _serve(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="ct-cert-scanner serve",
        description="Start the local web UI.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    parser.add_argument(
        "--base-path",
        default=None,
        help=(
            "Public URL prefix, such as /certs, when the UI is mounted under a subpath. "
            "Defaults to CT_CERT_SCANNER_BASE_PATH, then X-Forwarded-Prefix, then /."
        ),
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help=(
            "Directory for saved scans. Defaults to CT_CERT_SCANNER_DATA_DIR or "
            "~/.local/share/ct-cert-scanner."
        ),
    )
    parsed = parser.parse_args(argv)
    if not 1 <= parsed.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    from ct_cert_scanner.web.basepath import BasePathError, configured_base_path

    try:
        base_path = configured_base_path(parsed.base_path)
    except BasePathError as exc:
        parser.error(str(exc))
    import uvicorn

    from ct_cert_scanner.web.app import create_app
    from ct_cert_scanner.web.jobs import default_data_dir

    data_dir = Path(parsed.data_dir).expanduser() if parsed.data_dir else default_data_dir()
    public = f"http://{parsed.host}:{parsed.port}{base_path}/"
    print(f"ct-cert-scanner listening on {public}", file=sys.stderr)
    print(f"Saving scans in {data_dir}", file=sys.stderr)
    uvicorn.run(
        create_app(base_path=base_path, data_dir=data_dir),
        host=parsed.host,
        port=parsed.port,
        log_level="info",
    )
    return 0


def _scan(argv: list[str]) -> int:
    parser = _scan_parser()
    parsed = parser.parse_args(argv)
    domain = parsed.domain
    if not domain:
        if not sys.stdin.isatty():
            parser.error("Pass a domain, or run in a terminal to be prompted.")
        try:
            domain = input("Domain name: ").strip()
        except EOFError:
            print("A domain name is required.", file=sys.stderr)
            return 2
    try:
        options = validate_options(
            ScanOptions(
                domain=normalize_domain(domain),
                port=parsed.port,
                max_hosts=parsed.max_hosts,
                ct_timeout=parsed.ct_timeout,
                ct_retries=parsed.ct_retries,
                ct_limit=parsed.ct_limit,
                exclude_expired=parsed.exclude_expired,
                postgres_fallback=not parsed.no_postgres,
                certspotter_fallback=not parsed.no_certspotter,
                concurrency=parsed.concurrency,
                per_server_connections=parsed.connections,
                network_timeout=parsed.network_timeout,
                network_retries=parsed.network_retries,
                host_timeout=parsed.host_timeout,
                connect_jitter=parsed.connect_jitter,
                probe_jitter=parsed.probe_jitter,
                per_ip_concurrency=parsed.per_ip_concurrency,
                host_deadline=parsed.host_deadline,
                scan_deadline=parsed.scan_deadline,
                connect_failures=parsed.connect_failures,
                full=parsed.full,
                ct_only=parsed.ct_only,
                expiry_days=parsed.expiry_days,
            )
        )
    except DomainError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    def on_progress(event) -> None:
        if not parsed.quiet and not event.quiet:
            print(f"→ {event.message}", file=sys.stderr)

    try:
        assessment = run_assessment(options, on_progress=on_progress)
    except (CtLookupError, DomainError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130

    try:
        _write_outputs(assessment, parsed)
    except (OSError, PdfError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if parsed.fail_on:
        threshold = SEVERITY_ORDER.index(parsed.fail_on)
        for host in assessment.hosts:
            for finding in host.findings:
                if (
                    finding.severity in SEVERITY_ORDER
                    and SEVERITY_ORDER.index(finding.severity) <= threshold
                ):
                    return 1
    return 0


def _write_outputs(assessment: Assessment, parsed: argparse.Namespace) -> None:
    writes = {
        "json": parsed.json,
        "html": parsed.html,
        "markdown": parsed.markdown,
        "pdf": parsed.pdf,
    }
    stdout_formats = [name for name, path in writes.items() if path == "-"]
    if len(stdout_formats) > 1:
        raise PdfError("Only one report can be written to stdout. Pick a single format with '-'.")

    text_to_stdout = not parsed.quiet and not stdout_formats
    if text_to_stdout:
        color = parsed.color == "always" or (parsed.color == "auto" and sys.stdout.isatty())
        sys.stdout.write(render_text(assessment, color=color))

    for name, path in writes.items():
        if not path:
            continue
        payload = _render_named(assessment, name)
        if path == "-":
            if isinstance(payload, bytes):
                sys.stdout.buffer.write(payload)
            else:
                sys.stdout.write(payload)
            continue
        target = Path(path)
        if target.parent and str(target.parent) not in {"", "."}:
            target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(payload, bytes):
            target.write_bytes(payload)
        else:
            target.write_text(payload, encoding="utf-8")
        print(f"Wrote {target}", file=sys.stderr)


def _render_named(assessment: Assessment, name: str) -> str | bytes:
    if name == "json":
        return json.dumps(assessment.to_dict(), indent=2) + "\n"
    if name == "html":
        return render_html(assessment)
    if name == "markdown":
        return render_markdown(assessment)
    if name == "pdf":
        return render_pdf_bytes(assessment)
    raise PdfError(f"Unknown format {name}")


def _scan_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ct-cert-scanner",
        description=(
            "Look up a domain in Certificate Transparency logs and review each "
            "resolvable hostname with sslyze."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=_EXAMPLES,
    )
    parser.add_argument("domain", nargs="?", help="Domain to assess. Prompted when omitted.")
    parser.add_argument("--port", type=int, default=443, help="TLS port to scan (default: 443)")
    parser.add_argument(
        "--max-hosts", type=int, default=25, help="Maximum hostnames to scan (default: 25)"
    )
    parser.add_argument(
        "--ct-timeout", type=float, default=45.0, help="Seconds to wait for one CT request"
    )
    parser.add_argument("--ct-retries", type=int, default=4, help="Attempts per crt.sh JSON query")
    parser.add_argument(
        "--ct-limit", type=int, default=2000, help="Maximum unique certificates to keep"
    )
    parser.add_argument(
        "--exclude-expired", action="store_true", help="Ask CT sources to skip expired certificates"
    )
    parser.add_argument(
        "--no-postgres", action="store_true", help="Do not fall back to crt.sh Postgres"
    )
    parser.add_argument(
        "--no-certspotter", action="store_true", help="Do not fall back to Cert Spotter"
    )
    parser.add_argument(
        "--concurrency", type=int, default=6, help="Hosts scanned at once (default: 6)"
    )
    parser.add_argument(
        "--connections", type=int, default=4, help="Connections per host (default: 4)"
    )
    parser.add_argument(
        "--network-timeout", type=int, default=8, help="TLS connection timeout in seconds"
    )
    parser.add_argument(
        "--network-retries",
        type=int,
        default=0,
        help="Extra attempts after a TLS connection times out (default: 0)",
    )
    parser.add_argument(
        "--host-timeout",
        type=int,
        default=default_host_timeout(),
        help=(
            "Seconds of TLS work allowed for one host. Connection waits are not included "
            "(default: 120, or CT_CERT_SCANNER_HOST_TIMEOUT)"
        ),
    )
    parser.add_argument(
        "--connect-jitter",
        default=default_connect_jitter(),
        help=(
            "Random delay before the first connection of each host and each check, "
            "as MIN-MAX seconds. 0 disables it "
            "(default: 0.5-10, or CT_CERT_SCANNER_CONNECT_JITTER)"
        ),
    )
    parser.add_argument(
        "--probe-jitter",
        default=default_probe_jitter(),
        help=(
            "Shorter delay before later probes on the same host, as MIN-MAX seconds. "
            "0 disables it (default: 0.1-1, or CT_CERT_SCANNER_PROBE_JITTER)"
        ),
    )
    parser.add_argument(
        "--host-deadline",
        type=int,
        default=default_host_deadline(),
        help=(
            "Wall-clock seconds for one host, including waits and queueing "
            "(default: 600, or CT_CERT_SCANNER_HOST_DEADLINE)"
        ),
    )
    parser.add_argument(
        "--scan-deadline",
        type=int,
        default=default_scan_deadline(),
        help=(
            "Wall-clock seconds for the whole scan. It always finishes with partial results "
            "(default: 1800, or CT_CERT_SCANNER_SCAN_DEADLINE)"
        ),
    )
    parser.add_argument(
        "--connect-failures",
        type=int,
        default=default_connect_failures(),
        help=(
            "Consecutive connection timeouts before the rest of a host is skipped "
            "(default: 2, or CT_CERT_SCANNER_CONNECT_FAILURES)"
        ),
    )
    parser.add_argument(
        "--per-ip-concurrency",
        type=int,
        default=default_per_ip_concurrency(),
        help=(
            "Connections open at once to one resolved address "
            "(default: 2, or CT_CERT_SCANNER_PER_IP_CONCURRENCY)"
        ),
    )
    parser.add_argument(
        "--full", action="store_true", help="Also test session resumption and elliptic curves"
    )
    parser.add_argument(
        "--ct-only", action="store_true", help="Look up certificates and do not scan hosts"
    )
    parser.add_argument(
        "--expiry-days", type=int, default=30, help="Days ahead to call a certificate expiring"
    )
    parser.add_argument("--json", metavar="PATH", help="Write a JSON report (use - for stdout)")
    parser.add_argument("--html", metavar="PATH", help="Write a standalone HTML report")
    parser.add_argument("--markdown", "--md", metavar="PATH", help="Write a Markdown report")
    parser.add_argument("--pdf", metavar="PATH", help="Write a PDF report")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    parser.add_argument(
        "--quiet", action="store_true", help="Suppress progress and the terminal report"
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        help="Exit 1 when a finding at this severity or worse is present",
    )
    parser.add_argument("-V", "--version", action="version", version=__version__)
    return parser

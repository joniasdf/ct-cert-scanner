# ct-cert-scanner

Look up a domain in Certificate Transparency logs, collect the hostnames on those
certificates, and review each one that answers on TLS.

The command-line tool prints a report and can write JSON, Markdown, HTML, and
PDF. `ct-cert-scanner serve` starts a local web UI with live progress, a
filterable report, and the same exports.

Scan only names you are allowed to test. Certificate Transparency lists names
that appeared on a certificate. It does not prove you control them.

## Install

Python 3.10 or newer.

```bash
pip install -e ".[dev]"
```

PDF export uses [WeasyPrint](https://doc.courtbouillon.org/weasyprint/). On
Debian or Ubuntu, install its libraries first:

```bash
sudo apt-get install libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 \
  shared-mime-info fonts-liberation libharfbuzz-subset0
```

The scan itself does not need those packages. `--pdf` and the PDF button fail
with an install hint if they are missing. JSON, Markdown, and HTML still write.

## Command line

Pass a domain, or omit it and type one at the prompt.

```bash
ct-cert-scanner example.com
ct-cert-scanner example.com --max-hosts 10 --pdf review.pdf --json review.json
ct-cert-scanner example.com --html review.html --markdown review.md
ct-cert-scanner --exclude-expired --ct-only example.com
```

`--ct-only` stops after the certificate inventory. `--full` adds session
resumption and elliptic-curve checks on top of the default TLS review.

### Sample output

This is a real run on 2 December 2026:

```bash
ct-cert-scanner example.com --max-hosts 6
```

crt.sh returned 170 rows. After deduplication that was 48 certificates.
`*.example.com` was not dialed; `example.com` was scanned instead. Four names
did not resolve and were reported. `support.example.com` was past the host cap.
Both hosts that answered were grade B because HSTS was not set. The same run
wrote [`docs/sample-report.pdf`](docs/sample-report.pdf).

```text
ct-cert-scanner  example.com
Overall grade B   crt.sh JSON   2026-12-02 08:07 → 2026-12-02 08:08 UTC

Certificate Transparency
  48 unique certificates   9 valid   39 expired   5 expiring within 30 days   19 issuers
  6 hostnames to scan, 1 wildcard, 6 ignored, 1 past the host cap
  crt.sh JSON returned 170 rows before deduplication.

  STATUS          NOT AFTER    ISSUER
  expiring        2026-12-02   Sectigo Public Server Authentication CA OV R36
                  example.com, www.example.com
  expiring        2026-12-13   Sectigo Public Server Authentication CA DV R36
                  *.example.com, example.com
  expiring        2026-12-21   Sectigo Public Server Authentication CA DV E36
                  *.example.com, example.com
  expiring        2026-12-25   Cloudflare TLS Issuing ECC CA 3
                  *.example.com, example.com
  expiring        2026-12-25   Cloudflare TLS Issuing ECC CA 3
                  *.example.com, example.com
  valid           2027-05-03   EM DV TLS CA - G3B
                  emudhra-lab.example.com
  valid           2027-05-03   EM DV TLS CA - G3B
                  emudhra-lab.example.com
  valid           2027-08-01   EM DV TLS CA - G3B
                  emudhra-lab.example.com
  expired         2011-10-01   SAS Public CA v1
                  *.hosted.jivesoftware.com, subjectname@example.com
  expired         2011-10-01   SAS Public CA v1
                  *.uat3.hosted.jivesoftware.com, subjectname@example.com
  expired         2015-11-13   DigiCert SHA2 High Assurance Server CA
                  www.example.org, example.com, www.example.com
  expired         2017-07-14   thawte SSL CA - G2
                  *.example.com, example.com, m.example.com, www.example.com
  expired         2017-07-14   thawte SSL CA - G2
                  example.com, m.testexample.com, www.example.com
  35 more certificates are in the JSON, HTML, and PDF reports.

Wildcards
  *.example.com
    Wildcard names cannot be scanned directly. example.com is scanned instead.

Names not scanned
  www.example.org  (Name is not part of this domain.)
  user@example.com  (Email addresses are not scanned.)
  m.testexample.com  (Name is not part of this domain.)
  *.uat3.hosted.jivesoftware.com  (Wildcard is not a scannable name under this domain.)
  subjectname@example.com  (Email addresses are not scanned.)
  *.hosted.jivesoftware.com  (Wildcard is not a scannable name under this domain.)

Over the host cap
  support.example.com

TLS review

  example.com:443   B   172.66.147.243   scanned
    Certificate  example.com
                 valid 2026-11-24 → 2027-02-22, 82 days remaining  EC 256 secp256r1  sha256
                 trusted (Android, Apple, Java, Mozilla, Windows); hostname matches
    Protocols    TLS 1.2 (20), TLS 1.3 (3)
    Checks       Heartbleed not vulnerable  ROBOT not vulnerable  CCS not vulnerable
                 Compression not supported  Renegotiation secure  HSTS not set
    Findings
      LOW       HSTS is not set
               The response did not include a Strict-Transport-Security header.

  www.example.com:443   B   172.66.147.243   scanned
    Certificate  example.com
                 valid 2026-11-24 → 2027-02-22, 82 days remaining  EC 256 secp256r1  sha256
                 trusted (Android, Apple, Java, Mozilla, Windows); hostname matches
    Protocols    TLS 1.2 (20), TLS 1.3 (3)
    Checks       Heartbleed not vulnerable  ROBOT not vulnerable  CCS not vulnerable
                 Compression not supported  Renegotiation secure  HSTS not set
    Findings
      LOW       HSTS is not set
               The response did not include a Strict-Transport-Security header.

  dev.example.com:443   N/A   no address   dns failure
    Name did not resolve

  emudhra-lab.example.com:443   N/A   no address   dns failure
    Name did not resolve

  m.example.com:443   N/A   no address   dns failure
    Name did not resolve

  products.example.com:443   N/A   no address   dns failure
    Name did not resolve

Findings: 0 critical, 0 high, 0 medium, 2 low.  Scanned 2, unreachable 4.
```

Addresses move. A later run of the same names came back on different Cloudflare
addresses. That is the network, not a parser change.

## Web UI

```bash
ct-cert-scanner serve
```

Open `http://127.0.0.1:8080`. The server binds to localhost. Enter a domain,
watch the Certificate Transparency lookup and each TLS scan, then read the
report: summary cards, a grade per host, expired and expiring rows highlighted,
sortable and filterable tables, and expandable host details.

To publish it under a subpath, set the prefix the browser uses. The flag and
the environment variable are the same setting; the flag wins when both are set.

```bash
ct-cert-scanner serve --base-path /certs
CT_CERT_SCANNER_BASE_PATH=/certs ct-cert-scanner serve
```

That prefix is used for every page, stylesheet, script, API call, progress
stream, and PDF or other download. With no prefix configured, the UI still
lives at `/`.

The app accepts the prefix whether or not the reverse proxy removes it before
forwarding. If neither the flag nor the variable is set, an `X-Forwarded-Prefix`
header (or the ASGI `root_path`) supplies it for that request. Set
`--base-path` when the process is reachable by anyone but the proxy, so a
client cannot choose the prefix. Leave the process on localhost otherwise.

Caddy, prefix removed by the proxy (`handle_path`). The app sees `/` and still
writes links under `/certs`:

```caddyfile
joni.rapanen.fi {
	handle_path /certs/* {
		reverse_proxy 127.0.0.1:8080
	}
}
```

```bash
ct-cert-scanner serve --host 127.0.0.1 --port 8080 --base-path /certs
```

The same Caddy block can send the prefix instead of configuring the process:

```caddyfile
handle_path /certs/* {
	reverse_proxy 127.0.0.1:8080 {
		header_up X-Forwarded-Prefix /certs
	}
}
```

Caddy, prefix left on the request (`handle`). The app sees `/certs/...` and
strips that prefix before routing:

```caddyfile
joni.rapanen.fi {
	handle /certs/* {
		reverse_proxy 127.0.0.1:8080
	}
}
```

Use the same `--base-path /certs`, or `header_up X-Forwarded-Prefix /certs`,
so the app knows which prefix to remove and which prefix to put on links.
`handle` without either of those leaves `/certs` on the path and the UI, which
is mounted at `/`, will not find its routes.

![Home page](docs/images/ui-home.png)

![Live progress while crt.sh is queried](docs/images/ui-progress.png)

![Report for example.com](docs/images/ui-report.png)

![Expanded host](docs/images/ui-host-detail.png)

![Certificate table, expired rows highlighted](docs/images/ui-certificates.png)

These screenshots are from a real web scan of `example.com` on 2 December 2026,
with the host cap set to 4. crt.sh was the source. The grade was B. Export
buttons on that page download PDF, JSON, Markdown, and HTML for the same scan.

While a scan runs, the page keeps a per-host status table and a timestamped
activity log. The log names the Certificate Transparency source, retries,
DNS results, and each TLS check as it finishes, including the hybrid
post-quantum key exchange probe. Hosts that have already finished stay in
that table, with a grade, while slower hosts are still running. Every 15
seconds the log names the hosts still in progress, and the event stream
sends a heartbeat so a reverse proxy does not close a quiet connection.
If the stream drops, the page reconnects and polls the saved scan. It shows
"scan failed" only when the server recorded an error. Reopening a finished
scan still shows the timeline. It collapses after the report appears.

A single host cannot hold the scan open. `--host-timeout` (default 120
seconds, or `CT_CERT_SCANNER_HOST_TIMEOUT`) stops that host, marks it
`timeout`, and continues with the others. The first connectivity timeout
also skips the remaining TLS checks for that host, instead of waiting for
every cipher and vulnerability probe to time out on its own. One host
raising an error is recorded on that host and does not discard the report.
If the time limit arrives after some checks have finished, those results are
kept. The host is marked partial, graded from what was collected, and counted
in the overall grade. Names that do not resolve are listed separately and are
not part of that grade.

Before a connection, the scanner waits a random delay so the scan does not
look like a denial of service. `--connect-jitter` (default `0.5-10` seconds,
or `0` to turn it off) applies between hosts and before the first connection
of each host and of each check. Later probes on that same host use the
shorter `--probe-jitter` (default `0.1-1` seconds). Waiting before every
cipher probe made a single host take tens of minutes. Names that resolve to
the same address share `--per-ip-concurrency` open connections (default 2).
Each wait is logged (`Waiting 3.2 s before connecting to host`). The longer
and shorter waits do not count toward `--host-timeout`, which is TLS work
time only.

A host also has a wall-clock `--host-deadline` (default 600 seconds, including
waits and queueing). The whole scan has `--scan-deadline` (default 1800
seconds, 30 minutes). Either one stops new connections, keeps whatever checks
already finished, and the scan still ends as done. After
`--connect-failures` consecutive connection timeouts (default 2), further
sockets to that host are not opened. A server that accepts TCP and never
finishes TLS cannot keep the scan running. `CT_CERT_SCANNER_CONNECT_JITTER`,
`CT_CERT_SCANNER_PROBE_JITTER`, `CT_CERT_SCANNER_HOST_DEADLINE`,
`CT_CERT_SCANNER_SCAN_DEADLINE`, and `CT_CERT_SCANNER_CONNECT_FAILURES`
override the defaults. The same values are stored with the scan.

![Activity log for rapanen.fi, including the post-quantum probe](docs/images/ui-pqc-report.png)

Post-quantum status is key exchange only. A host is PQC ready when it
negotiates a hybrid TLS 1.3 group such as `X25519MLKEM768` (also
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024` when OpenSSL offers them, and
`X25519Kyber768Draft00` if that OpenSSL build still lists it). The scanner
sends a ClientHello that offers only those groups, using OpenSSL 3.5 or newer:

```bash
openssl s_client -connect host:443 -servername host -tls1_3 \
  -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 -brief
```

The certificate stays classical (RSA or ECDSA). Set `CT_CERT_SCANNER_OPENSSL`
to the OpenSSL 3.5 binary if the system `openssl` is older. Without it, the
PQC column says "not tested" and the rest of the scan still runs. The summary
counts how many scanned hosts are PQC ready. The badge does not change the grade.

![PQC column for rapanen.fi](docs/images/ui-pqc-column.png)

On 2 December 2026, `cloudflare.com` and the hosts under `rapanen.fi`
negotiated `X25519MLKEM768`. `github.com` and `wikipedia.org` did not, and are
reported as classical key exchange.

More on the pages and the HTTP API: [docs/web-ui.md](docs/web-ui.md).

## PDF

```bash
ct-cert-scanner example.com --pdf review.pdf
```

The PDF is a print layout from the same results: a cover with the grade and
counts, findings by severity, one section per host, and the certificate list.
Expired and expiring rows are shaded. WeasyPrint does the rendering.

The file checked in at [`docs/sample-report.pdf`](docs/sample-report.pdf) is the
PDF from the command-line run quoted above (4 pages).

![First page of the sample PDF](docs/images/sample-pdf.png)

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--port` | 443 | TLS port |
| `--max-hosts` | 25 | Cap on hostnames actually scanned (1–200). Apex, then `www`, then the rest alphabetically |
| `--expiry-days` | 30 | A still-valid certificate inside this window is "expiring" |
| `--ct-timeout` | 45 | Seconds for one CT HTTP request |
| `--ct-retries` | 4 | Attempts per crt.sh JSON query |
| `--ct-limit` | 2000 | Maximum unique certificates kept |
| `--exclude-expired` | off | Ask the CT source to skip expired certificates |
| `--no-postgres` | off | Do not fall back to crt.sh Postgres |
| `--no-certspotter` | off | Do not fall back to Cert Spotter |
| `--concurrency` | 6 | Hosts scanned at once |
| `--connections` | 4 | Parallel connections per host |
| `--network-timeout` | 8 | Seconds for one TLS connection. Not retried unless `--network-retries` is raised |
| `--network-retries` | 0 | Extra attempts after a connection timeout |
| `--host-timeout` | `CT_CERT_SCANNER_HOST_TIMEOUT`, or 120 | Seconds of TLS work for one host. Polite connection waits are not included. A slower host is marked `timeout` and the scan continues |
| `--connect-jitter` | `CT_CERT_SCANNER_CONNECT_JITTER`, or `0.5-10` | Delay before the first connection of each host and each check, as `MIN-MAX` seconds. `0` disables it |
| `--probe-jitter` | `CT_CERT_SCANNER_PROBE_JITTER`, or `0.1-1` | Shorter delay before later probes on the same host. `0` disables it |
| `--per-ip-concurrency` | `CT_CERT_SCANNER_PER_IP_CONCURRENCY`, or 2 | Connections open at once to one resolved address. Names that share a firewall share this cap |
| `--host-deadline` | `CT_CERT_SCANNER_HOST_DEADLINE`, or 600 | Wall-clock seconds for one host, including waits. New connections stop and partial results are kept |
| `--scan-deadline` | `CT_CERT_SCANNER_SCAN_DEADLINE`, or 1800 | Wall-clock seconds for the whole scan. It always finishes |
| `--connect-failures` | `CT_CERT_SCANNER_CONNECT_FAILURES`, or 2 | Consecutive connection timeouts before the rest of that host is skipped |
| `--full` | off | Also test session resumption and elliptic curves |
| `--ct-only` | off | Inventory only, no TLS scans |
| `--json` `--html` `--markdown` `--pdf` |  | Write that report. `-` means stdout |
| `--color` | auto | `auto`, `always`, or `never` |
| `--quiet` | off | No progress, no terminal report |
| `--fail-on` | off | Exit 1 on `critical`, `high`, `medium`, or `low` (and worse) |
| `serve --host` `--port` | `127.0.0.1:8080` | Web UI bind address |
| `serve --base-path` | `CT_CERT_SCANNER_BASE_PATH`, or `/` | Public prefix, such as `/certs`. Also read from `X-Forwarded-Prefix` when unset |
| `serve --data-dir` | `CT_CERT_SCANNER_DATA_DIR`, or `~/.local/share/ct-cert-scanner` | Saved scans. A restart can still open a finished report |
| `CT_CERT_SCANNER_OPENSSL` | `openssl` on `PATH` | OpenSSL 3.5+ binary used for the hybrid key-exchange probe |

The web form exposes the same scan settings under Options.

## How Certificate Transparency lookup works

crt.sh's JSON API is queried twice: once for the domain, and once for
`%.<domain>` so subdomains are included. Each request is retried with backoff
on timeouts, HTTP errors, and bodies that are not JSON. Rows are kept only when
an identity is the domain or a subdomain of it. Repeat log entries of the same
certificate are merged on serial number.

If the JSON API fails outright, the scanner tries crt.sh's public read-only
Postgres database (`guest` on `certwatch`), then the Cert Spotter issuance API.
The report names whichever source answered. Cert Spotter often returns a
smaller, mostly unexpired set.

Hostnames come from common names and subject alternative names. A wildcard such
as `*.example.com` is listed and is not connected to. The name under the star
(`example.com`) is scanned instead, when it is in scope. Email addresses and
names outside the domain are listed and skipped. A name that does not resolve,
or that never completes a handshake, is a row in the report. It does not stop
the run.

Details and the SQL used for the Postgres fallback: [docs/ct-lookup.md](docs/ct-lookup.md).

## Checks and grades

sslyze 6.3 is used through its Python API. The scanner does not shell out.
For each host that answers, the review covers:

- certificate chain trust, expiry, and whether the leaf matches the hostname
- SSL 2.0 through TLS 1.3, and weak cipher suites
- Heartbleed, ROBOT, OpenSSL CCS injection
- TLS compression (CRIME), renegotiation, TLS_FALLBACK_SCSV, extended master secret, TLS 1.3 early data
- HTTP Strict-Transport-Security

The host grade follows the worst finding: A none, B low, C medium, D high,
F critical. A host that was not scanned is N/A and does not lower the overall
grade. Missing HSTS is low, so a modern host without HSTS is a B. SSL 2.0,
SSL 3.0, an expired leaf, a hostname mismatch, Heartbleed, CCS injection, and
a strong ROBOT oracle are critical.

The rubric is in [docs/checks.md](docs/checks.md).

## Limitations

- crt.sh is a shared free service. It is slow, it returns 502 when it is busy,
  and it will refuse extra Postgres clients (`max_client_conn`). Retries and
  the fallbacks exist because of that. A large domain can still hit
  `--ct-limit` or the server's own statement timeout.
- Cert Spotter is not a full historical archive. Treat a Cert Spotter result
  as a partial inventory and read the source line in the report.
- Wildcards cannot be scanned. Only the base name is, and only if it is a real
  hostname under the domain you asked for.
- Names are whatever was put on a certificate. Shared certificates include
  other customers' domains; those are shown on the certificate and are not
  scanned. Expired names and names that no longer resolve are still listed.
- The tool opens real TLS connections and sends the probes sslyze uses to
  detect Heartbleed, ROBOT, and CCS injection. Run it only against hosts you
  are allowed to test.
- Results are a point-in-time review. A grade is not a guarantee, and passing
  these checks is not the same as a full application assessment.
- This project's code is MIT. sslyze, which it imports, is AGPL-3.0. Shipping
  a combined program can bring AGPL obligations along with that dependency.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

Unit tests cover certificate parsing, deduplication, wildcard handling, cipher
classification, grades, report rendering, PDF generation, and the web API.
Network calls are mocked. GitHub Actions runs the same lint and tests on
Python 3.11 and 3.12.

The live check used while building this was `example.com`, via both the CLI
and the web UI, including a PDF download from the page.

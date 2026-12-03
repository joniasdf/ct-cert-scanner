# Web UI and PDF export

## Start the UI

```bash
ct-cert-scanner serve
```

The server listens on `http://127.0.0.1:8080`. Bind another interface only when
you mean to:

```bash
ct-cert-scanner serve --host 127.0.0.1 --port 8743
```

The default bind address is the loopback interface. The page is a local control
panel for the same scan the CLI runs. It is not an anonymous proxy: anyone who
can open the port can start scans, so leave it on localhost unless the host is
already restricted.

## Subpath

The UI can be mounted at a prefix such as `https://joni.rapanen.fi/certs/`.
Pages, static files, the scan API, the progress stream, and the PDF, JSON,
Markdown, and HTML downloads all use that prefix. With no prefix, those URLs
stay at `/`.

```bash
ct-cert-scanner serve --base-path /certs
```

`CT_CERT_SCANNER_BASE_PATH` sets the same value. The command-line flag wins
when both are present. A value of `/`, empty, or omitted means the site root.
The prefix is a URL path: `/certs` and `certs` are the same, and `..` is rejected.

Two proxy layouts both work with that one setting.

`handle_path` deletes `/certs` before the request reaches the app, so the app
sees `/` and `/api/scans`. It still has to emit `/certs/...` links, because
that is what the browser requests.

```caddyfile
joni.rapanen.fi {
	handle_path /certs/* {
		reverse_proxy 127.0.0.1:8080
	}
}
```

`handle` forwards `/certs/api/scans` unchanged. The app removes `/certs` and
then routes the rest.

```caddyfile
joni.rapanen.fi {
	handle /certs/* {
		reverse_proxy 127.0.0.1:8080
	}
}
```

If you would rather not pass `--base-path`, have Caddy declare the prefix.
This works for both `handle_path` and `handle`:

```caddyfile
handle_path /certs/* {
	reverse_proxy 127.0.0.1:8080 {
		header_up X-Forwarded-Prefix /certs
	}
}
```

An ASGI `root_path` of `/certs` (uvicorn `--root-path /certs`) is used the same
way when the flag, the environment variable, and the header are all unset.
An explicit `--base-path` is not replaced by the header. Prefer the flag when
anything other than your proxy can open the port.

## Saved scans

Each scan is written under `--data-dir` (or `CT_CERT_SCANNER_DATA_DIR`, or
`~/.local/share/ct-cert-scanner`). Restarting the process keeps finished
reports, including PDF export. A scan that was still running when the process
stopped is marked interrupted, and the page says so instead of spinning.

If the id is not on this server, the scan page explains that and the API
returns 404 with `This scan is not on this server.`

Give the directory a volume in a container, or a restart will start empty:

```bash
ct-cert-scanner serve --base-path /certs --data-dir /var/lib/ct-cert-scanner
```

## Using it

1. Enter a domain. A URL such as `https://example.com/path` is accepted and
   reduced to `example.com`.
2. Open **Options** for the port, host cap, per-host timeout, host and scan
   deadlines, connect and probe jitter, connections per address, expiry
   window, CT retries, and fallbacks. Defaults match the CLI. Host timeout is
   120 seconds of TLS work. The host deadline is 600 seconds of wall-clock
   time, and the scan deadline is 1800 seconds. Connect jitter defaults to
   `0.5-10` and probe jitter to `0.1-1` (`0` disables either). Connections
   per address default to 2. The environment variables
   `CT_CERT_SCANNER_HOST_TIMEOUT`, `CT_CERT_SCANNER_HOST_DEADLINE`,
   `CT_CERT_SCANNER_SCAN_DEADLINE`, `CT_CERT_SCANNER_CONNECT_JITTER`,
   `CT_CERT_SCANNER_PROBE_JITTER`, `CT_CERT_SCANNER_PER_IP_CONCURRENCY`, and
   `CT_CERT_SCANNER_CONNECT_FAILURES` override those defaults.
3. Submit. The browser opens `/scans/<id>` (or `/certs/scans/<id>` when a
   prefix is configured) and follows progress with a server-sent event stream:
   CT attempts, deduplicated certificate count, each host as it connects, and
   each host as it finishes.
4. While it runs, the page shows which source is being queried, how long the
   wait has lasted, DNS results, and each TLS check. A per-host table updates
   in place. The activity log is timestamped, collapsible, and kept with the
   saved scan, so opening a finished scan still shows the timeline.
5. Finished hosts show their grade in the live table, and in a short results
   table, while other hosts are still running. Every 15 seconds the log says
   which hosts are still in progress. The event stream also sends a comment
   heartbeat every 15 seconds so a proxy does not treat a quiet host as a
   dead connection.
6. If the stream drops, the page reconnects and keeps polling
   `GET /api/scans/<id>`. It loads the report when the saved scan is `done`.
   It says "scan failed" only when the backend status is `error`.
7. When the scan completes, the same page becomes the report. Hosts that
   stopped early still show the checks that finished, with a partial marker
   next to the grade. Names that did not resolve are listed under Not
   resolvable and are not part of the grade. The log collapses; open Activity
   to read it again. Refreshing a finished scan renders the report again,
   including its timeline.

The report has:

- a grade stamp and summary cards (hosts, unreachable names, valid and expired
  CT certificates, certificates inside the expiry window, finding counts)
- a host table you can filter (all, problems, unreachable, expiring) and sort
  by column, including a post-quantum key-exchange badge
- a summary count of hosts that negotiated a hybrid post-quantum group
  (the certificate itself stays classical)
- a search box over hostnames, issuers, and names
- expandable per-host details: certificate, trust, hostname match, protocols,
  weak ciphers, and each check
- a certificate table with expired rows tinted red and expiring rows tinted
  amber, with its own status filter
- export links for PDF, JSON, Markdown, and HTML

Two scans can run at once. A third request is rejected until one finishes.
Refresh the scan page to reconnect; a finished scan renders the report again.

## PDF

The PDF is produced with WeasyPrint from a print layout, not a screenshot of
the page. It has:

- a cover with the domain, overall grade, and summary counts
- findings grouped by severity
- one section per host (certificate, protocols, checks, findings)
- the Certificate Transparency inventory, with expired and expiring rows shaded

From the CLI:

```bash
ct-cert-scanner example.com --pdf review.pdf
```

From the web UI, use **Download PDF**, which fetches
`/api/scans/<id>/export.pdf` under the configured prefix. The same scan also
exports JSON, Markdown, and HTML from the buttons next to it.

WeasyPrint needs Pango and related libraries. On Debian or Ubuntu:

```bash
sudo apt-get install libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 \
  shared-mime-info fonts-liberation libharfbuzz-subset0
```

If those libraries are missing, the scan still finishes and the other report
formats still write. `--pdf` and the PDF button return a clear error instead.

## API

The UI is a thin client over these routes:

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/scans` | Start a scan. Body is JSON of the same options as the CLI |
| `GET` | `/api/scans/{id}` | Status, error, and the progress event list |
| `GET` | `/api/scans/{id}/events` | Server-sent events, including a final `eof` event |
| `GET` | `/api/scans/{id}/report` | Full report JSON once the scan has finished |
| `GET` | `/api/scans/{id}/export.pdf` | PDF download |
| `GET` | `/api/scans/{id}/export.json` | JSON download |
| `GET` | `/api/scans/{id}/export.md` | Markdown download |
| `GET` | `/api/scans/{id}/export.html` | Standalone HTML download |

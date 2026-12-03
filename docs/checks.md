# TLS checks and grades

Scans use sslyze's Python API (6.3.x). The scanner does not shell out to the
`sslyze` command. Hosts are scanned together, with `--concurrency` servers at
once (default 6) and `--connections` parallel connections per server (default 4).
Each host is scanned on its own, up to `--concurrency` hosts at once (default 6).
The TLS checks still run in three groups (certificate, protocols and ciphers, then
vulnerability and HTTP checks). The hybrid post-quantum probe is a separate
OpenSSL 3.5+ `s_client` connection after those groups. It does not change the grade.
A connection waits `--network-timeout` seconds (default 8) and is not retried
unless `--network-retries` is raised (default 0).

One host has a work budget of `--host-timeout` seconds (default 120, or
`CT_CERT_SCANNER_HOST_TIMEOUT`). When that budget passes, the host is
recorded as `timeout` and the scan moves on. Time spent waiting for a free
per-address slot, and the random connect delay, does not consume the budget.
If the first check cannot complete a handshake (a timeout or other
connectivity failure), later sslyze commands for that host are skipped
instead of each waiting out their own timeout. A tarpitting server can no
longer hold the rest of the scan. An exception while scanning one host is
recorded on that host. The other hosts are still scanned, and the report is
still written.

Every new sslyze socket goes through `SslConnection.connect`. The first
connection of a host, and the first connection of each check, waits
`--connect-jitter` (default `0.5-10` seconds). Later probes on that same host
wait `--probe-jitter` (default `0.1-1` seconds). `0` disables either delay.
`--per-ip-concurrency` (default 2) is how many connections may be open to one
resolved address. The live log records each wait.

`--host-timeout` is TLS work time and does not include those waits.
`--host-deadline` (default 600 seconds) is wall-clock time and does include
them. After `--connect-failures` consecutive connection timeouts (default 2),
no further socket is opened to that host, including cipher probes that were
still queued. `--scan-deadline` (default 1800 seconds) stops the whole scan.
In every case the checks that already finished are kept and the scan ends
as done.

A host that does not resolve is a DNS failure. Those names are listed under
"Not resolvable" and are not part of the grade. A host that resolves but
never completes a handshake is a connectivity error or a timeout with no TLS
data. Those are grade `N/A`.

If the per-host budget runs out after some checks have finished, the host is
`partial`. The certificate, protocols, and other completed checks are kept
and graded. The report names the checks that did not finish. Partial hosts
count as scanned and their letter is included in the overall grade, with a
partial marker so the letter is not read as a complete review.

## Checks

| Check | sslyze command | What a bad result means |
| --- | --- | --- |
| Certificate | `certificate_info` | Chain trust against the stores sslyze ships, expiry, hostname match against the leaf CN and DNS SANs, key type and size, SHA-1 in the chain, legacy Symantec anchor, chain order, embedded SCTs |
| Protocols and ciphers | `ssl_2_0` through `tls_1_3` cipher suites | Which versions are accepted, and which suites are weak |
| Heartbleed | `heartbleed` | OpenSSL heartbeat leak |
| ROBOT | `robot` | RSA padding oracle. A strong oracle is critical; a weak oracle is high; an inconsistent result is medium |
| CCS injection | `openssl_ccs_injection` | CVE-2014-0224 |
| Compression | `tls_compression` | CRIME |
| Renegotiation | `session_renegotiation` | Missing secure renegotiation, or client-initiated renegotiation |
| Fallback SCSV | `tls_fallback_scsv` | Downgrade signaling, flagged when TLS 1.2 or older is also accepted |
| Extended master secret | `tls_extended_master_secret` | Flagged as low when TLS 1.2 is accepted without it |
| Early data | `tls_1_3_early_data` | 0-RTT accepted. Low, because of replay |
| HSTS | `http_headers` | Missing `Strict-Transport-Security`, or `max-age` under 180 days |
| Resumption and curves | `session_resumption`, `elliptic_curves` | Only with `--full` |
| Post-quantum key exchange | OpenSSL 3.5+ `s_client -tls1_3 -groups` | Hybrid groups only (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and a Kyber hybrid if that OpenSSL still lists it). A completed handshake means the host negotiated one of those groups. This does not change the grade. The certificate is still classical. |

Weak suites are anonymous or export ciphers, NULL, RC4, RC2, DES, 3DES, IDEA,
SEED, Kerberos suites, MD5, and symmetric keys under 128 bits. The match uses
both the RFC name and the OpenSSL name.

SSL 2.0 and SSL 3.0 are critical. TLS 1.0 and TLS 1.1 are medium. A version
probe that errors is reported as a failed check, not as "protocol disabled".

Hostname match follows the usual single-label wildcard rule: `*.example.com`
matches `www.example.com` and does not match `example.com` or `a.b.example.com`.

## Grades

The host grade is the worst finding. Informational notes, including DNS and
connection failures, do not lower a grade.

| Worst finding | Grade |
| --- | --- |
| none | A |
| low | B |
| medium | C |
| high | D |
| critical | F |
| host not scanned | N/A |

The overall grade is the worst grade among hosts that completed a scan.

Critical findings include an expired leaf, a hostname mismatch, Heartbleed,
CCS injection, a strong ROBOT oracle, and SSL 2.0 or SSL 3.0. High findings
include an untrusted chain, weak ciphers, SHA-1 in the chain, a small RSA or
EC key, CRIME, insecure renegotiation, and client-initiated renegotiation.
A certificate inside the `--expiry-days` window (default 30) is medium.
Missing HSTS is low, so a modern host without HSTS is a B. That is deliberate:
HSTS is reported, and it is not treated as a broken handshake.

`--fail-on critical|high|medium|low` exits 1 when any finding at that severity
or worse is present. The default exit code stays 0 when the scan itself
succeeded, findings included.

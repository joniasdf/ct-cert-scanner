# Certificate Transparency lookup

`ct-cert-scanner` treats Certificate Transparency as an inventory of names, then
scans only the names that belong to the domain you asked about.

## What is queried

Two crt.sh JSON searches run, one after the other:

- `q=<domain>` for the apex
- `q=%.<domain>` for names ending in `.<domain>`

`%` is a SQL `LIKE` wildcard. `%.example.com` matches `www.example.com` and
`dev.example.com`. It does not match the apex, which is why both queries exist.
Pass `--exclude-expired` to add crt.sh's `exclude=expired` filter.

Each request waits up to `--ct-timeout` seconds (default 45) and is retried
`--ct-retries` times (default 4) with backoff. A retry happens on timeouts,
HTTP errors, empty bodies, and pages that are not JSON. crt.sh often returns
502 or an HTML error page when it is busy; the retry loop is there for that.

Rows from both queries are merged. A row is kept only when a DNS name, a
wildcard base, or an email domain on the certificate is the requested domain
or a subdomain of it. crt.sh's full-text search sometimes returns unrelated
identities; those are discarded.

## Deduplication

crt.sh returns one row per log entry, so the same certificate appears many
times. Rows that share a serial number (hex, ignoring colons and case) are one
certificate. Names are unioned. If one copy has `Issuer Not Found` and another
has a real issuer, the real issuer is kept. Rows without a serial fall back to
the crt.sh certificate id.

The merged list is capped at `--ct-limit` (default 2000), newest `not_before`
first. The report says when that cap was hit.

## Hostnames

Names come from `name_value` (newline-separated common name and SANs) and from
`common_name`.

| Name | What happens |
| --- | --- |
| `www.example.com` | Scanned, if it is in scope and under the host cap |
| `*.example.com` | Reported as a wildcard. `example.com` is scanned instead |
| `user@example.com` | Ignored. Email addresses are not hosts |
| `other.example.net` | Ignored. Not part of the requested domain |
| A name that does not resolve | Reported as a DNS failure. The run continues |

The host cap keeps the apex, then `www`, then the remaining names in alphabetical
order. Names past the cap are listed and not scanned.

## Fallbacks

If every JSON request fails, two other sources are tried. Both can be turned off.

1. **crt.sh Postgres** (`--no-postgres` disables it). Read-only connection as
   `guest` to database `certwatch` on `crt.sh:5432`. The pooler rejects
   `statement_timeout` as a startup parameter, so the client sets it after
   connecting and ignores a rejection. The query uses the `certwatch` full-text
   index and then filters `name_value` to the domain, a wildcard of the domain,
   or a subdomain. Each matching identity is its own row; deduplication puts the
   names back together. This path can take tens of seconds and can be cancelled
   by the server. It is a fallback, not the primary path. Zero rows from the
   JSON API, whether the request failed or the body was an empty list, are
   treated as a miss. Zero rows from Postgres after that are a miss too, and
   the scanner continues to Cert Spotter instead of reporting an empty inventory.
2. **Cert Spotter** (`--no-certspotter` disables it).
   `https://api.certspotter.com/v1/issuances` with `include_subdomains` and
   `match_wildcards`. The public API often returns a smaller, mostly unexpired
   set and can rate-limit. The report names this source when it is used.

If every source fails, the command exits 1 and the web UI marks the scan failed.
An empty answer from the last source that responded means the domain has no
matching certificates in that source.

## What this is not

Certificate Transparency records names that were placed on a certificate. It
does not list every host in a zone, and it does not prove you control those
hosts. Historical certificates include names that no longer exist.
